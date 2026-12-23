import { createHash, timingSafeEqual } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { Database } from "bun:sqlite";
import { StripeError, deriveLicenseKey, verifyStripeSignature } from "./stripe.js";
import {
  buildPurchaseConfirmationEmail,
  formatAmount,
  sendEmailVerificationMessage,
  sendPasswordResetMessage,
} from "./email.js";
import {
  EMAIL_VERIFICATION_TTL_SECONDS,
  PASSWORD_RESET_TTL_SECONDS,
  SESSION_COOKIE,
  SESSION_TTL_SECONDS,
  buildSessionCookie,
  cleanEmail,
  cleanEmailVerificationToken,
  cleanPasswordResetToken,
  clearSessionCookie,
  hashEmailVerificationToken,
  hashPassword,
  hashPasswordResetToken,
  hashSessionToken,
  newEmailVerificationToken,
  newPasswordResetToken,
  newSessionToken,
  parseCookies,
  resolveMinecraftProfile,
  validPassword,
  verifyPassword,
} from "./accounts.js";

export const USERNAME_PATTERN = /^[A-Za-z0-9_]{3,16}$/;
export const SESSION_ID_PATTERN = /^cs_(?:test|live)_[A-Za-z0-9_-]{4,200}$/;
const MAX_BODY_BYTES = 16_384;
const MAX_WEBHOOK_BYTES = 262_144;
const CHECKOUT_PRODUCT_ID = "bazaarsolved-lifetime";
export const EMAIL_VERIFICATION_SENT_MESSAGE =
  "If that account needs email verification, a new verification link is on its way. Check your inbox and spam folder.";
export const TERMS_VERSION = "2026-12-22";

/** Checkout page text that repeats the no-refund policy and terms link. */
export function checkoutTermsNotice(baseUrl) {
  const base = String(baseUrl || "").trim().replace(/\/+$/, "");
  if (!/^https?:\/\//i.test(base)) return { submit: "", afterSubmit: "" };
  return {
    termsAcceptance:
      "I accept the [Terms of Sale](" +
      base +
      "/terms.html#refunds), including that all sales are final and no refunds are available except where the law requires one.",
    submit:
      "**All sales are final. No refunds, except where the law requires one.** Digital access is delivered to your BazaarSolved dashboard after payment. If delivery fails, contact support first so we can fix it. By paying, you accept the [Terms of Sale](" +
      base +
      "/terms.html#refunds).",
    afterSubmit:
      "Payment complete. All sales are final. [Open your dashboard](" +
      base +
      "/dashboard.html) to download the jar. Need help? [Contact support](" +
      base +
      "/terms.html#contact).",
  };
}

/** Validates a Minecraft Java username. Returns the trimmed name or null. */
export function cleanUsername(value) {
  if (typeof value !== "string") return null;
  const name = value.trim();
  return USERNAME_PATTERN.test(name) ? name : null;
}

/** Validates a Stripe Checkout Session id. Returns the trimmed id or null. */
export function cleanSessionId(value) {
  if (typeof value !== "string") return null;
  const id = value.trim();
  return SESSION_ID_PATTERN.test(id) ? id : null;
}

function hashLicenseKey(key) {
  return createHash("sha256").update(key, "utf8").digest("hex");
}

/** Opens the SQLite database and creates the whitelist and license tables. */
export function openDatabase(dbPath) {
  if (dbPath !== ":memory:") {
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
  }
  const db = new Database(dbPath);
  db.exec("PRAGMA journal_mode = WAL;");
  db.exec(`
    CREATE TABLE IF NOT EXISTS whitelist (
      minecraft_username TEXT PRIMARY KEY COLLATE NOCASE,
      license_key_hash TEXT UNIQUE,
      source TEXT NOT NULL DEFAULT 'stripe',
      active INTEGER NOT NULL DEFAULT 1,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS licenses (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      license_key_hash TEXT NOT NULL UNIQUE,
      stripe_session_id TEXT NOT NULL UNIQUE,
      stripe_payment_intent TEXT,
      customer_email TEXT,
      amount_total INTEGER,
      currency TEXT,
      active INTEGER NOT NULL DEFAULT 1,
      user_id INTEGER,
      terms_accepted_at INTEGER,
      terms_version TEXT,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_licenses_payment_intent ON licenses(stripe_payment_intent);
    CREATE TABLE IF NOT EXISTS revoked_payments (
      stripe_payment_intent TEXT PRIMARY KEY,
      reason TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      email TEXT NOT NULL UNIQUE COLLATE NOCASE,
      password_hash TEXT NOT NULL,
      minecraft_username TEXT,
      minecraft_uuid TEXT,
      active INTEGER NOT NULL DEFAULT 1,
      email_verified INTEGER NOT NULL DEFAULT 1,
      email_verified_at INTEGER,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
    CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);
    CREATE TABLE IF NOT EXISTS password_resets (
      token_hash TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_password_resets_user_id ON password_resets(user_id);
    CREATE INDEX IF NOT EXISTS idx_password_resets_expires_at ON password_resets(expires_at);
    CREATE TABLE IF NOT EXISTS email_verifications (
      token_hash TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL,
      expires_at INTEGER NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_email_verifications_user_id ON email_verifications(user_id);
    CREATE INDEX IF NOT EXISTS idx_email_verifications_expires_at ON email_verifications(expires_at);
    CREATE TABLE IF NOT EXISTS purchase_emails (
      stripe_session_id TEXT PRIMARY KEY,
      status TEXT NOT NULL,
      provider_id TEXT,
      error TEXT,
      attempts INTEGER NOT NULL DEFAULT 0,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
  `);
  const licenseColumns = db.query("PRAGMA table_info(licenses)").all();
  if (!licenseColumns.some((column) => column.name === "user_id")) {
    db.exec("ALTER TABLE licenses ADD COLUMN user_id INTEGER");
  }
  if (!licenseColumns.some((column) => column.name === "terms_accepted_at")) {
    db.exec("ALTER TABLE licenses ADD COLUMN terms_accepted_at INTEGER");
  }
  if (!licenseColumns.some((column) => column.name === "terms_version")) {
    db.exec("ALTER TABLE licenses ADD COLUMN terms_version TEXT");
  }
  const userColumns = db.query("PRAGMA table_info(users)").all();
  if (!userColumns.some((column) => column.name === "email_verified")) {
    db.exec("ALTER TABLE users ADD COLUMN email_verified INTEGER NOT NULL DEFAULT 1");
  }
  if (!userColumns.some((column) => column.name === "email_verified_at")) {
    db.exec("ALTER TABLE users ADD COLUMN email_verified_at INTEGER");
  }
  db.exec("CREATE INDEX IF NOT EXISTS idx_licenses_user_id ON licenses(user_id);");
  db.exec(
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_users_minecraft_username ON users(minecraft_username COLLATE NOCASE) WHERE minecraft_username IS NOT NULL;"
  );
  db.exec(
    "CREATE UNIQUE INDEX IF NOT EXISTS idx_licenses_one_active_per_user ON licenses(user_id) WHERE active = 1 AND user_id IS NOT NULL;"
  );
  return db;
}

/** Small in-memory fixed-window rate limiter. */
export function createRateLimiter({ windowMs, max, now = Date.now }) {
  const hits = new Map();
  return (key) => {
    const at = now();
    const cutoff = at - windowMs;
    let entries = hits.get(key);
    if (!entries) {
      entries = [];
      hits.set(key, entries);
    }
    while (entries.length && entries[0] <= cutoff) entries.shift();
    if (hits.size > 10_000) {
      for (const [entryKey, stamps] of hits) {
        if (!stamps.length || stamps[stamps.length - 1] <= cutoff) hits.delete(entryKey);
      }
    }
    if (entries.length >= max) return false;
    entries.push(at);
    return true;
  };
}

function createResetLinkForUser(db, user, base, timestamp) {
  const expiresAt = timestamp + PASSWORD_RESET_TTL_SECONDS * 1000;
  const token = newPasswordResetToken();
  const tokenHash = hashPasswordResetToken(token);
  const cleanup = db.query("DELETE FROM password_resets WHERE expires_at <= ?");
  const selectOld = db.query(
    "SELECT token_hash, user_id, expires_at, created_at FROM password_resets WHERE user_id = ?"
  );
  const removeOld = db.query("DELETE FROM password_resets WHERE user_id = ?");
  const insert = db.query(
    "INSERT INTO password_resets (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)"
  );
  let previousResets = [];
  const save = db.transaction(() => {
    cleanup.run(timestamp);
    previousResets = selectOld.all(user.id).filter((row) => row.expires_at > timestamp);
    removeOld.run(user.id);
    insert.run(tokenHash, user.id, expiresAt, timestamp);
  });
  save();
  return {
    resetUrl: `${base}/reset-password.html#token=${encodeURIComponent(token)}`,
    expiresAt,
    tokenHash,
    previousResets,
  };
}

function createVerificationLinkForUser(db, user, base, timestamp) {
  const expiresAt = timestamp + EMAIL_VERIFICATION_TTL_SECONDS * 1000;
  const token = newEmailVerificationToken();
  const tokenHash = hashEmailVerificationToken(token);
  const cleanup = db.query("DELETE FROM email_verifications WHERE expires_at <= ?");
  const selectOld = db.query(
    "SELECT token_hash, user_id, expires_at, created_at FROM email_verifications WHERE user_id = ?"
  );
  const removeOld = db.query("DELETE FROM email_verifications WHERE user_id = ?");
  const insert = db.query(
    "INSERT INTO email_verifications (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)"
  );
  let previousVerifications = [];
  const save = db.transaction(() => {
    cleanup.run(timestamp);
    previousVerifications = selectOld.all(user.id).filter((row) => row.expires_at > timestamp);
    removeOld.run(user.id);
    insert.run(tokenHash, user.id, expiresAt, timestamp);
  });
  save();
  return {
    verifyUrl: `${base}/verify-email.html#token=${encodeURIComponent(token)}`,
    expiresAt,
    tokenHash,
    previousVerifications,
  };
}

/**
 * Rolls back a verification link after a failed resend. The previous link is
 * restored only if the failed link is still the current row, so a newer resend
 * request is never overwritten.
 */
function restorePreviousEmailVerification({ db, userId, tokenHash, previousVerifications = [] } = {}) {
  if (!userId || !tokenHash) return false;
  const deleteNew = db.query("DELETE FROM email_verifications WHERE token_hash = ? AND user_id = ?");
  const insertOld = db.query(
    "INSERT OR IGNORE INTO email_verifications (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)"
  );
  const restore = db.transaction(() => {
    const removed = deleteNew.run(tokenHash, userId);
    if (!removed || removed.changes !== 1) return false;
    for (const row of previousVerifications) {
      insertOld.run(row.token_hash, row.user_id, row.expires_at, row.created_at);
    }
    return true;
  });
  return restore();
}

/**
 * Creates a one-time email verification link for an active, unverified
 * account. Unknown, disabled, and already verified accounts return the same
 * empty result so the public resend form does not reveal which emails have
 * accounts.
 */
function createEmailVerificationForRequest({ db, email, baseUrl, now = Date.now } = {}) {
  const clean = cleanEmail(email);
  if (!clean) {
    return { ok: false, status: 400, body: { ok: false, code: "invalid_email", error: "Enter a valid email address." } };
  }
  const base = String(baseUrl || "").trim().replace(/\/+$/, "");
  if (!/^https?:\/\//i.test(base)) {
    return {
      ok: false,
      status: 503,
      body: {
        ok: false,
        code: "verification_unavailable",
        error: "Set PUBLIC_BASE_URL before creating an email verification link.",
      },
    };
  }
  const timestamp = typeof now === "function" ? now() : now;
  const user = db
    .query("SELECT id, email, active, email_verified FROM users WHERE email = ? COLLATE NOCASE")
    .get(clean);
  if (!user || user.active !== 1 || user.email_verified === 1) {
    return {
      ok: true,
      status: 200,
      body: { ok: true },
      email: clean,
      userId: null,
      verifyUrl: null,
      expiresAt: null,
      tokenHash: null,
      previousVerifications: [],
    };
  }
  const verification = createVerificationLinkForUser(db, user, base, timestamp);
  return {
    ok: true,
    status: 200,
    body: { ok: true },
    email: user.email,
    userId: user.id,
    verifyUrl: verification.verifyUrl,
    expiresAt: verification.expiresAt,
    tokenHash: verification.tokenHash,
    previousVerifications: verification.previousVerifications,
  };
}

/**
 * Rolls back a public reset link after a failed email send. The previous link
 * is restored only if the failed link is still the current row, so a newer
 * reset request is never overwritten.
 */
export function restorePreviousPasswordReset({ db, userId, tokenHash, previousResets = [] } = {}) {
  if (!userId || !tokenHash) return false;
  const deleteNew = db.query("DELETE FROM password_resets WHERE token_hash = ? AND user_id = ?");
  const insertOld = db.query(
    "INSERT OR IGNORE INTO password_resets (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)"
  );
  const restore = db.transaction(() => {
    const removed = deleteNew.run(tokenHash, userId);
    if (!removed || removed.changes !== 1) return false;
    for (const row of previousResets) {
      insertOld.run(row.token_hash, row.user_id, row.expires_at, row.created_at);
    }
    return true;
  });
  return restore();
}

/**
 * Creates a one-time password reset link for an active website account. Only
 * the SHA-256 hash of the token is stored. A new link replaces any older link
 * for the same account. Support can send the returned link manually.
 */
export function createPasswordReset({ db, email, baseUrl, now = Date.now } = {}) {
  const fail = (status, code, error) => ({ ok: false, status, body: { ok: false, code, error } });
  const clean = cleanEmail(email);
  if (!clean) return fail(400, "invalid_email", "Enter a valid email address.");
  const base = String(baseUrl || "").trim().replace(/\/+$/, "");
  if (!/^https?:\/\//i.test(base)) {
    return fail(503, "reset_unavailable", "Set PUBLIC_BASE_URL before creating a password reset link.");
  }
  const user = db
    .query("SELECT id, email, active FROM users WHERE email = ? COLLATE NOCASE")
    .get(clean);
  if (!user) return fail(404, "account_not_found", "No website account uses that email address.");
  if (user.active !== 1) return fail(403, "account_disabled", "This account is disabled.");
  const timestamp = typeof now === "function" ? now() : now;
  const reset = createResetLinkForUser(db, user, base, timestamp);
  return {
    ok: true,
    status: 200,
    body: {
      ok: true,
      email: user.email,
      resetUrl: reset.resetUrl,
      expiresAt: reset.expiresAt,
    },
    tokenHash: reset.tokenHash,
  };
}

/**
 * Creates a password reset link for the public forgot-password form. Unknown
 * and disabled accounts return the same successful shape with no link so the
 * response does not reveal which emails have accounts.
 */
export function createPasswordResetForRequest({ db, email, baseUrl, now = Date.now } = {}) {
  const fail = (status, code, error) => ({ ok: false, status, body: { ok: false, code, error } });
  const clean = cleanEmail(email);
  if (!clean) return fail(400, "invalid_email", "Enter a valid email address.");
  const base = String(baseUrl || "").trim().replace(/\/+$/, "");
  if (!/^https?:\/\//i.test(base)) {
    return fail(503, "reset_unavailable", "Set PUBLIC_BASE_URL before creating a password reset link.");
  }
  const timestamp = typeof now === "function" ? now() : now;
  const user = db
    .query("SELECT id, email, active FROM users WHERE email = ? COLLATE NOCASE")
    .get(clean);
  if (!user || user.active !== 1) {
    return {
      ok: true,
      status: 200,
      body: { ok: true },
      email: clean,
      resetUrl: null,
      expiresAt: null,
      tokenHash: null,
    };
  }
  const reset = createResetLinkForUser(db, user, base, timestamp);
  return {
    ok: true,
    status: 200,
    body: { ok: true },
    email: user.email,
    userId: user.id,
    resetUrl: reset.resetUrl,
    expiresAt: reset.expiresAt,
    tokenHash: reset.tokenHash,
    previousResets: reset.previousResets,
  };
}

function json(status, body, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...extraHeaders,
    },
  });
}

async function readTextBody(request, maxBytes) {
  const declared = Number(request.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) return null;
  const text = await request.text();
  if (Buffer.byteLength(text, "utf8") > maxBytes) return null;
  return text;
}

async function readJson(request) {
  const text = await readTextBody(request, MAX_BODY_BYTES);
  if (text === null) return null;
  try {
    const value = JSON.parse(text);
    return value && typeof value === "object" && !Array.isArray(value) ? value : null;
  } catch {
    return null;
  }
}

function safeTextEquals(given, expected) {
  const givenHash = createHash("sha256").update(given, "utf8").digest();
  const expectedHash = createHash("sha256").update(expected, "utf8").digest();
  return timingSafeEqual(givenHash, expectedHash);
}

function authMatches(request, adminToken) {
  if (!adminToken) return false;
  const header = request.headers.get("authorization") || "";
  const match = /^Bearer\s+(.+)$/i.exec(header);
  if (!match) return false;
  return safeTextEquals(match[1], adminToken);
}

function cleanClientAddress(value) {
  if (typeof value !== "string") return "";
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > 64) return "";
  if (trimmed === "unknown") return trimmed;
  return /^[0-9A-Fa-f:.]+$/.test(trimmed) ? trimmed : "";
}

/** True only when the request carries the shared proxy secret from the site Worker. */
function proxySecretMatches(request, proxySecret) {
  const expected = typeof proxySecret === "string" ? proxySecret.trim() : "";
  if (!expected) return false;
  const header = request.headers.get("x-bazaarsolved-proxy-secret");
  const given = typeof header === "string" ? header.trim() : "";
  if (!given) return false;
  return safeTextEquals(given, expected);
}

/**
 * Resolves the address used for rate limiting. By default only the direct socket
 * peer is used and forwarded headers are ignored, so callers cannot spoof
 * buckets. With trustProxy enabled, trust the address the site Worker saw
 * (x-bazaarsolved-client-ip) only when the request also carries the shared
 * x-bazaarsolved-proxy-secret value, so a direct caller cannot forge it.
 * Otherwise use the rightmost X-Forwarded-For entry: the address one trusted
 * reverse proxy appends for its own client. Enable trustProxy only when the
 * server is behind trusted proxies.
 */
function clientIp(request, server, trustProxy, proxySecret = "") {
  if (trustProxy) {
    if (proxySecretMatches(request, proxySecret)) {
      const workerClient = cleanClientAddress(request.headers.get("x-bazaarsolved-client-ip"));
      if (workerClient) return workerClient;
    }
    const forwarded = request.headers.get("x-forwarded-for");
    if (forwarded) {
      const parts = forwarded.split(",").map((part) => part.trim()).filter(Boolean);
      if (parts.length) return parts[parts.length - 1];
    }
  }
  try {
    const direct = server?.requestIP?.(request);
    if (direct?.address) return direct.address;
  } catch {
    // Fall through to the local bucket when the socket address is unavailable.
  }
  return trustProxy ? "unknown" : "local";
}

function formatRow(row) {
  return {
    minecraftUsername: row.minecraft_username,
    active: row.active === 1,
    source: row.source,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function formatLicense(row) {
  return {
    sessionId: row.stripe_session_id,
    customerEmail: row.customer_email,
    paymentIntent: row.stripe_payment_intent,
    amountTotal: row.amount_total,
    currency: row.currency,
    active: row.active === 1,
    userId: row.user_id ?? null,
    accountManaged: row.user_id != null,
    termsAcceptedAt: row.terms_accepted_at ?? null,
    termsVersion: row.terms_version ?? null,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
  };
}

function isPaidSession(session) {
  return Boolean(
    session &&
      typeof session === "object" &&
      session.object === "checkout.session" &&
      session.status === "complete" &&
      session.payment_status === "paid"
  );
}

function sessionMatchesOrder(session, priceCents, currency) {
  return Boolean(
    session &&
      Number.isInteger(session.amount_total) &&
      session.amount_total === priceCents &&
      typeof session.currency === "string" &&
      session.currency.toLowerCase() === currency
  );
}

/** Returns a clean public HTTPS origin, or "" for a local, insecure, or non-origin value. */
export function publicHttpsOrigin(value) {
  const origin = typeof value === "string" ? value.trim().replace(/\/+$/, "") : "";
  if (!origin || !/^https:\/\//i.test(origin)) return "";
  try {
    const parsed = new URL(origin);
    if (!parsed.hostname || parsed.username || parsed.password || parsed.search || parsed.hash) return "";
    const host = parsed.hostname.toLowerCase();
    if (host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]") return "";
    return parsed.pathname === "/" || parsed.pathname === "" ? origin : "";
  } catch {
    return "";
  }
}

export const TEST_KEY_HTTPS_WARNING =
  "Test Stripe key is set with a public HTTPS PUBLIC_BASE_URL; buyers cannot pay with real cards until STRIPE_SECRET_KEY is set to a live key.";

/** Returns a startup warning when a test key is paired with a public HTTPS origin. */
export function testKeyHttpsWarning(stripeMode, publicBaseUrl = "") {
  const mode = typeof stripeMode === "string" ? stripeMode.trim().toLowerCase() : "";
  if (mode !== "test" || !publicHttpsOrigin(publicBaseUrl)) return "";
  return TEST_KEY_HTTPS_WARNING;
}

/**
 * Single readiness contract for checkout, health, and server startup warnings.
 * Test mode needs Stripe and a license secret. Live mode also needs an HTTPS
 * public origin, the downloadable jar, a webhook signing secret, and a database
 * with no test-mode orders.
 */
export function checkoutReadiness({
  stripeMode = "unconfigured",
  licenseSecret = "",
  stripeWebhookSecret = "",
  publicBaseUrl = "",
  jarAvailable = false,
  testOrderCount = 0,
} = {}) {
  const reasons = [];
  if (stripeMode === "unconfigured") reasons.push("stripe_unconfigured");
  if (!licenseSecret) reasons.push("license_secret_missing");
  if (stripeMode === "live") {
    if (!publicHttpsOrigin(publicBaseUrl)) reasons.push("public_base_url_invalid");
    if (!jarAvailable) reasons.push("jar_missing");
    if (!stripeWebhookSecret) reasons.push("webhook_secret_missing");
    if (Number(testOrderCount) > 0) reasons.push("test_orders_present");
  }
  return { ready: reasons.length === 0, reasons };
}

/**
 * Builds the fetch handler for the BazaarSolved store API and static site.
 *
 * Stripe Checkout creates paid orders. Each paid Checkout Session creates one
 * license record for the signed-in website account, and the account's Minecraft
 * username is whitelisted. The mod only asks the username check endpoint; it
 * never holds Stripe or license signing secrets.
 */
export function createApp({
  db,
  stripe = null,
  stripeWebhookSecret = "",
  licenseSecret = "",
  emailClient = null,
  adminToken = "",
  siteDir = "",
  allowedOrigins = [],
  trustProxy = false,
  proxySecret = "",
  publicBaseUrl = "",
  priceCents = 2499,
  currency = "usd",
  productName = "BazaarSolved Lifetime",
  productDescription = "",
  modJarPath = "",
  resolveMinecraft = resolveMinecraftProfile,
  cookieSecure = null,
  now = Date.now,
  rateLimits = {},
} = {}) {
  const defaultLimits = {
    check: { windowMs: 60_000, max: 180 },
    checkout: { windowMs: 10 * 60_000, max: 30 },
    confirm: { windowMs: 60_000, max: 60 },
    download: { windowMs: 60_000, max: 120 },
    auth: { windowMs: 10 * 60_000, max: 60 },
    forgot: { windowMs: 10 * 60_000, max: 10 },
  };
  const limits = {
    check: { ...defaultLimits.check, ...(rateLimits.check || {}) },
    checkout: { ...defaultLimits.checkout, ...(rateLimits.checkout || {}) },
    confirm: { ...defaultLimits.confirm, ...(rateLimits.confirm || {}) },
    download: { ...defaultLimits.download, ...(rateLimits.download || {}) },
    auth: { ...defaultLimits.auth, ...(rateLimits.auth || {}) },
    forgot: { ...defaultLimits.forgot, ...(rateLimits.forgot || {}) },
  };
  const checkLimiter = createRateLimiter({ ...limits.check, now });
  const checkoutLimiter = createRateLimiter({ ...limits.checkout, now });
  const confirmLimiter = createRateLimiter({ ...limits.confirm, now });
  const downloadLimiter = createRateLimiter({ ...limits.download, now });
  const authLimiter = createRateLimiter({ ...limits.auth, now });
  const forgotLimiter = createRateLimiter({ ...limits.forgot, now });

  const stripeConfigured = Boolean(
    stripe &&
      typeof stripe.createCheckoutSession === "function" &&
      typeof stripe.retrieveCheckoutSession === "function"
  );
  const stripeMode = stripeConfigured
    ? ["live", "test"].includes(stripe.mode)
      ? stripe.mode
      : "unknown"
    : "unconfigured";
  const originOverride = String(publicBaseUrl || "").trim().replace(/\/+$/, "");
  const cleanPrice = Number.isInteger(priceCents) && priceCents > 0 ? priceCents : 2499;
  const cleanCurrency = /^[A-Za-z]{3}$/.test(String(currency || "")) ? String(currency).toLowerCase() : "usd";
  const cleanProductName = typeof productName === "string" && productName.trim() ? productName.trim() : "BazaarSolved Lifetime";
  const cleanProductDescription = typeof productDescription === "string" ? productDescription.trim() : "";
  const originSet = new Set(allowedOrigins.filter(Boolean));
  const resolvedSiteDir = siteDir ? path.resolve(siteDir) : "";
  const resolvedJarPath = modJarPath ? path.resolve(modJarPath) : "";
  const emailEnabled = Boolean(emailClient && typeof emailClient.send === "function");

  function emailOrigin() {
    return originOverride && /^https?:\/\//i.test(originOverride) ? originOverride : "";
  }

  async function jarExists() {
    if (!resolvedJarPath) return false;
    try {
      return await Bun.file(resolvedJarPath).exists();
    } catch {
      return false;
    }
  }

  const corsHeaders = (request) => {
    const origin = request.headers.get("origin");
    if (!origin || !originSet.has(origin)) return {};
    return {
      "Access-Control-Allow-Origin": origin,
      "Access-Control-Allow-Methods": "GET, HEAD, POST, OPTIONS",
      "Access-Control-Allow-Headers": "Content-Type",
      "Access-Control-Allow-Credentials": "true",
      Vary: "Origin",
    };
  };

  const selectByName = db.query(
    "SELECT minecraft_username, license_key_hash, source, active, created_at, updated_at FROM whitelist WHERE minecraft_username = ? COLLATE NOCASE"
  );
  const selectByHash = db.query(
    "SELECT minecraft_username, license_key_hash, source, active, created_at, updated_at FROM whitelist WHERE license_key_hash = ?"
  );
  const insertManual = db.query(
    "INSERT INTO whitelist (minecraft_username, license_key_hash, source, active, created_at, updated_at) VALUES (?, NULL, 'manual', 1, ?, ?)"
  );
  const insertLicensed = db.query(
    "INSERT INTO whitelist (minecraft_username, license_key_hash, source, active, created_at, updated_at) VALUES (?, ?, ?, 1, ?, ?)"
  );
  const updateActive = db.query(
    "UPDATE whitelist SET active = ?, updated_at = ? WHERE minecraft_username = ? COLLATE NOCASE"
  );
  const deleteByName = db.query("DELETE FROM whitelist WHERE minecraft_username = ? COLLATE NOCASE");
  const listRows = db.query(
    "SELECT minecraft_username, license_key_hash, source, active, created_at, updated_at FROM whitelist ORDER BY created_at ASC LIMIT 500"
  );
  const disableWhitelistByHash = db.query(
    "UPDATE whitelist SET active = 0, updated_at = ? WHERE license_key_hash = ?"
  );
  const selectLicenseByHash = db.query(
    "SELECT license_key_hash, stripe_session_id, stripe_payment_intent, customer_email, amount_total, currency, active, user_id, terms_accepted_at, terms_version, created_at, updated_at FROM licenses WHERE license_key_hash = ?"
  );
  const selectLicenseBySession = db.query(
    "SELECT license_key_hash, stripe_session_id, stripe_payment_intent, customer_email, amount_total, currency, active, user_id, terms_accepted_at, terms_version, created_at, updated_at FROM licenses WHERE stripe_session_id = ?"
  );
  const selectLicenseByPaymentIntent = db.query(
    "SELECT license_key_hash, stripe_session_id, stripe_payment_intent, customer_email, amount_total, currency, active, user_id, terms_accepted_at, terms_version, created_at, updated_at FROM licenses WHERE stripe_payment_intent = ? ORDER BY id ASC LIMIT 1"
  );
  const selectLicensesByEmail = db.query(
    "SELECT license_key_hash, stripe_session_id, stripe_payment_intent, customer_email, amount_total, currency, active, user_id, terms_accepted_at, terms_version, created_at, updated_at FROM licenses WHERE customer_email = ? ORDER BY created_at DESC LIMIT 25"
  );
  const selectActiveLicenseByUser = db.query(
    "SELECT license_key_hash, stripe_session_id, stripe_payment_intent, customer_email, amount_total, currency, active, user_id, terms_accepted_at, terms_version, created_at, updated_at FROM licenses WHERE user_id = ? AND active = 1 ORDER BY id DESC LIMIT 1"
  );
  const selectLatestLicenseByUser = db.query(
    "SELECT license_key_hash, stripe_session_id, stripe_payment_intent, customer_email, amount_total, currency, active, user_id, terms_accepted_at, terms_version, created_at, updated_at FROM licenses WHERE user_id = ? ORDER BY id DESC LIMIT 1"
  );
  const attachLicenseUser = db.query(
    "UPDATE licenses SET user_id = ?, updated_at = ? WHERE stripe_session_id = ? AND user_id IS NULL"
  );
  const renameWhitelistByHash = db.query(
    "UPDATE whitelist SET minecraft_username = ?, updated_at = ? WHERE license_key_hash = ?"
  );
  const selectUserByEmail = db.query("SELECT * FROM users WHERE email = ? COLLATE NOCASE");
  const selectUserById = db.query("SELECT * FROM users WHERE id = ?");
  const selectUserByMinecraft = db.query("SELECT * FROM users WHERE minecraft_username = ? COLLATE NOCASE");
  const insertUser = db.query(
    "INSERT INTO users (email, password_hash, minecraft_username, minecraft_uuid, active, email_verified, email_verified_at, created_at, updated_at) VALUES (?, ?, ?, ?, 1, ?, ?, ?, ?)"
  );
  const updateUserMinecraft = db.query(
    "UPDATE users SET minecraft_username = ?, minecraft_uuid = ?, updated_at = ? WHERE id = ?"
  );
  const updateUserEmail = db.query("UPDATE users SET email = ?, updated_at = ? WHERE id = ?");
  const insertSession = db.query(
    "INSERT INTO sessions (token_hash, user_id, expires_at, created_at) VALUES (?, ?, ?, ?)"
  );
  const selectSessionByHash = db.query(
    "SELECT token_hash, user_id, expires_at FROM sessions WHERE token_hash = ?"
  );
  const deleteSessionByHash = db.query("DELETE FROM sessions WHERE token_hash = ?");
  const deleteSessionsByUser = db.query("DELETE FROM sessions WHERE user_id = ?");
  const deleteExpiredSessions = db.query("DELETE FROM sessions WHERE expires_at <= ?");
  const selectPasswordResetByHash = db.query(
    "SELECT token_hash, user_id, expires_at, created_at FROM password_resets WHERE token_hash = ?"
  );
  const deletePasswordResetsByUser = db.query("DELETE FROM password_resets WHERE user_id = ?");
  const deleteExpiredPasswordResets = db.query("DELETE FROM password_resets WHERE expires_at <= ?");
  const updateUserPassword = db.query("UPDATE users SET password_hash = ?, updated_at = ? WHERE id = ?");
  const markEmailVerified = db.query(
    "UPDATE users SET email_verified = 1, email_verified_at = COALESCE(email_verified_at, ?), updated_at = ? WHERE id = ?"
  );
  const selectEmailVerificationByHash = db.query(
    "SELECT token_hash, user_id, expires_at, created_at FROM email_verifications WHERE token_hash = ?"
  );
  const deleteEmailVerificationsByUser = db.query("DELETE FROM email_verifications WHERE user_id = ?");
  const deleteExpiredEmailVerifications = db.query("DELETE FROM email_verifications WHERE expires_at <= ?");
  const enableLicenseByHash = db.query(
    "UPDATE licenses SET active = 1, updated_at = ? WHERE license_key_hash = ?"
  );
  const enableWhitelistByHash = db.query(
    "UPDATE whitelist SET active = 1, updated_at = ? WHERE license_key_hash = ?"
  );
  const deleteRevokedPayment = db.query(
    "DELETE FROM revoked_payments WHERE stripe_payment_intent = ?"
  );
  const insertLicense = db.query(
    "INSERT INTO licenses (license_key_hash, stripe_session_id, stripe_payment_intent, customer_email, amount_total, currency, active, user_id, terms_accepted_at, terms_version, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
  );
  const insertRevokedPayment = db.query(
    "INSERT OR IGNORE INTO revoked_payments (stripe_payment_intent, reason, created_at) VALUES (?, ?, ?)"
  );
  const selectRevokedPayment = db.query(
    "SELECT stripe_payment_intent FROM revoked_payments WHERE stripe_payment_intent = ?"
  );
  const disableLicenseByHash = db.query(
    "UPDATE licenses SET active = 0, updated_at = ? WHERE license_key_hash = ?"
  );
  const countLicenses = db.query("SELECT COUNT(*) AS total FROM licenses");
  const countTestLicenses = db.query("SELECT COUNT(*) AS total FROM licenses WHERE stripe_session_id LIKE 'cs_test_%'");
  const claimPurchaseEmail = db.query(`
    INSERT INTO purchase_emails (stripe_session_id, status, attempts, created_at, updated_at)
    VALUES (?, 'sending', 1, ?, ?)
    ON CONFLICT(stripe_session_id) DO UPDATE SET
      status = 'sending',
      provider_id = NULL,
      error = NULL,
      attempts = purchase_emails.attempts + 1,
      updated_at = excluded.updated_at
    WHERE purchase_emails.status = 'failed'
       OR (purchase_emails.status = 'sending' AND purchase_emails.updated_at <= ?)
  `);
  const markPurchaseEmailSent = db.query(
    "UPDATE purchase_emails SET status = 'sent', provider_id = ?, error = NULL, updated_at = ? WHERE stripe_session_id = ?"
  );
  const markPurchaseEmailFailed = db.query(
    "UPDATE purchase_emails SET status = 'failed', error = ?, updated_at = ? WHERE stripe_session_id = ?"
  );
  const selectRetryablePurchaseEmails = db.query(`
    SELECT l.license_key_hash, l.stripe_session_id, l.stripe_payment_intent, l.customer_email,
           l.amount_total, l.currency, l.active, l.user_id, l.terms_accepted_at, l.terms_version,
           l.created_at, l.updated_at
    FROM purchase_emails pe
    JOIN licenses l ON l.stripe_session_id = pe.stripe_session_id AND l.active = 1 AND l.user_id IS NOT NULL
    JOIN users u ON u.id = l.user_id AND u.active = 1 AND u.email_verified = 1
    WHERE pe.status IN ('failed', 'sending') AND pe.attempts < 5 AND pe.updated_at <= ?
    ORDER BY pe.updated_at ASC
    LIMIT 20
  `);

  let serverRef = null;

  function requestIsSecure(request) {
    if (cookieSecure === true) return true;
    if (cookieSecure === false) return false;
    if (originOverride) return /^https:\/\//i.test(originOverride);
    try {
      return new URL(request.url).protocol === "https:";
    } catch {
      return false;
    }
  }

  function currentUser(request) {
    const cookies = parseCookies(request.headers.get("cookie"));
    const token = cookies[SESSION_COOKIE];
    if (!token) return null;
    const tokenHash = hashSessionToken(token);
    const session = selectSessionByHash.get(tokenHash);
    if (!session) return null;
    if (session.expires_at <= now()) {
      deleteSessionByHash.run(tokenHash);
      return null;
    }
    const user = selectUserById.get(session.user_id);
    if (!user || user.active !== 1) return null;
    return user;
  }

  function createUserSession(userId, timestamp) {
    const token = newSessionToken();
    insertSession.run(hashSessionToken(token), userId, timestamp + SESSION_TTL_SECONDS * 1000, timestamp);
    return token;
  }

  function sessionResponse(request, status, body, token, clear = false) {
    const secure = requestIsSecure(request);
    const cookie = clear ? clearSessionCookie({ secure }) : buildSessionCookie(token, { secure });
    return json(status, body, { "Set-Cookie": cookie });
  }

  function publicUser(user) {
    return {
      id: user.id,
      email: user.email,
      emailVerified: user.email_verified === 1,
      minecraftUsername: user.minecraft_username || "",
      minecraftUuid: user.minecraft_uuid || null,
      createdAt: user.created_at,
    };
  }

  function accountPayload(user) {
    const activeLicense = selectActiveLicenseByUser.get(user.id) || null;
    const latestLicense = activeLicense || selectLatestLicenseByUser.get(user.id) || null;
    const whitelistRow = activeLicense ? selectByHash.get(activeLicense.license_key_hash) : null;
    const license = latestLicense
      ? {
          sessionId: latestLicense.stripe_session_id,
          active: latestLicense.active === 1,
          amountTotal: latestLicense.amount_total,
          currency: latestLicense.currency,
          createdAt: latestLicense.created_at,
          updatedAt: latestLicense.updated_at,
          downloadable: latestLicense.active === 1,
        }
      : null;
    return {
      ok: true,
      user: publicUser(user),
      license,
      access: {
        active: Boolean(activeLicense),
        whitelisted: Boolean(
          activeLicense &&
            whitelistRow &&
            whitelistRow.active === 1 &&
            user.minecraft_username &&
            whitelistRow.minecraft_username.toLowerCase() === user.minecraft_username.toLowerCase()
        ),
        linkedUsername: whitelistRow && whitelistRow.active === 1 ? whitelistRow.minecraft_username : null,
      },
    };
  }

  function sessionTermsAcceptance(session) {
    const metadata = session?.metadata && typeof session.metadata === "object" ? session.metadata : {};
    const rawAt = typeof metadata.terms_accepted_at === "string" ? metadata.terms_accepted_at.trim() : "";
    const acceptedAt = /^\d{10,16}$/.test(rawAt) ? Number(rawAt) : null;
    const version =
      typeof metadata.terms_version === "string" && metadata.terms_version.trim()
        ? metadata.terms_version.trim().slice(0, 40)
        : null;
    return { acceptedAt, version };
  }

  function sessionAccountId(session) {
    let raw = null;
    if (
      session?.metadata &&
      typeof session.metadata === "object" &&
      typeof session.metadata.account_id === "string"
    ) {
      raw = session.metadata.account_id;
    }
    if (!raw && typeof session?.client_reference_id === "string") {
      const match = /^bs-user-(\d+)$/.exec(session.client_reference_id);
      if (match) raw = match[1];
    }
    if (!raw || !/^\d+$/.test(raw)) return null;
    const id = Number(raw);
    if (!Number.isSafeInteger(id) || id <= 0) return null;
    return selectUserById.get(id) ? id : null;
  }

  function disableLicenseRecord(row, timestamp) {
    const disable = db.transaction(() => {
      disableLicenseByHash.run(timestamp, row.license_key_hash);
      disableWhitelistByHash.run(timestamp, row.license_key_hash);
    });
    disable();
  }

  /**
   * Links an existing unattached license row to an account. If the account
   * already has a different active license, the extra order is attached as a
   * disabled duplicate so each account has at most one active license.
   */
  function attachLicenseToUser(existing, userId, timestamp) {
    if (!existing || existing.user_id != null || !userId) return existing;
    if (existing.active === 1) {
      const otherActive = selectActiveLicenseByUser.get(userId);
      if (otherActive && otherActive.stripe_session_id !== existing.stripe_session_id) {
        disableLicenseRecord(existing, timestamp);
      }
    }
    attachLicenseUser.run(userId, timestamp, existing.stripe_session_id);
    return selectLicenseBySession.get(existing.stripe_session_id) || existing;
  }

  /**
   * Stores the license row for a paid Stripe Checkout Session. Only the
   * internal hash is saved in SQLite. Safe to call more than once for the same
   * session. Links the row to the website account in the Stripe metadata when
   * present. If a refund or dispute for the payment arrived first, the license
   * is created disabled so an out-of-order webhook cannot restore it. A second
   * paid order for an account that already has an active license is stored as
   * a disabled duplicate; support handles the extra payment.
   */
  function issueLicense(session, timestamp, fallbackUserId = null) {
    const sessionId = cleanSessionId(session?.id);
    if (!sessionId || !licenseSecret) return null;
    const licenseValue = deriveLicenseKey(sessionId, licenseSecret);
    if (!licenseValue) return null;
    const keyHash = hashLicenseKey(licenseValue);
    const paymentIntent = typeof session.payment_intent === "string" ? session.payment_intent : null;
    const revoked = Boolean(paymentIntent && selectRevokedPayment.get(paymentIntent));
    const candidateUserId = fallbackUserId != null ? fallbackUserId : sessionAccountId(session);
    const candidateUser = candidateUserId ? selectUserById.get(candidateUserId) : null;
    const userId = candidateUser && candidateUser.active === 1 ? candidateUser.id : null;
    let existing = selectLicenseBySession.get(sessionId);
    if (existing) {
      if (revoked && existing.active === 1) {
        disableLicenseRecord(existing, timestamp);
        existing = selectLicenseBySession.get(sessionId);
      }
      if (existing.user_id == null && userId) {
        existing = attachLicenseToUser(existing, userId, timestamp);
      }
      return { row: existing };
    }
    const rawEmail =
      typeof session.customer_details?.email === "string"
        ? session.customer_details.email
        : typeof session.customer_email === "string"
          ? session.customer_email
          : "";
    const email = rawEmail.trim().toLowerCase() || null;
    const amount = Number.isInteger(session.amount_total) ? session.amount_total : null;
    const currencyCode = typeof session.currency === "string" ? session.currency.toLowerCase() : null;
    const otherActive = userId ? selectActiveLicenseByUser.get(userId) : null;
    const duplicateActive = Boolean(otherActive && otherActive.stripe_session_id !== sessionId);
    const orderMismatch = !sessionMatchesOrder(session, cleanPrice, cleanCurrency);
    const activeValue = revoked || duplicateActive || orderMismatch ? 0 : 1;
    const terms = sessionTermsAcceptance(session);
    try {
      insertLicense.run(
        keyHash,
        sessionId,
        paymentIntent,
        email,
        amount,
        currencyCode,
        activeValue,
        userId,
        terms.acceptedAt,
        terms.version,
        timestamp,
        timestamp
      );
      if (revoked) disableWhitelistByHash.run(timestamp, keyHash);
    } catch (error) {
      let raced = selectLicenseBySession.get(sessionId);
      if (!raced) throw error;
      if (raced.user_id == null && userId) {
        raced = attachLicenseToUser(raced, userId, timestamp);
      }
      return { row: raced };
    }
    return { row: selectLicenseBySession.get(sessionId), orderMismatch };
  }

  /**
   * Keeps the whitelist entry for a website account in sync with its latest
   * active license and linked Minecraft username. Disabled entries stay
   * disabled so a refund or admin disable is never overridden.
   */
  function syncWhitelistForUser(userId, timestamp) {
    const user = selectUserById.get(userId);
    if (!user || user.active !== 1 || !user.minecraft_username) return { synced: false, reason: "no_user" };
    const license = selectActiveLicenseByUser.get(userId);
    if (!license) return { synced: false, reason: "no_license" };
    const username = user.minecraft_username;
    const existingByHash = selectByHash.get(license.license_key_hash);
    if (existingByHash) {
      if (existingByHash.active !== 1) return { synced: false, reason: "disabled" };
      if (existingByHash.minecraft_username.toLowerCase() !== username.toLowerCase()) {
        const byName = selectByName.get(username);
        if (byName && byName.license_key_hash !== license.license_key_hash) {
          return { synced: false, reason: "username_taken" };
        }
        try {
          renameWhitelistByHash.run(username, timestamp, license.license_key_hash);
        } catch {
          return { synced: false, reason: "username_taken" };
        }
      }
      return { synced: true };
    }
    const byName = selectByName.get(username);
    if (byName) {
      if (byName.license_key_hash === license.license_key_hash) {
        return byName.active === 1 ? { synced: true } : { synced: false, reason: "disabled" };
      }
      return { synced: false, reason: "username_taken" };
    }
    try {
      insertLicensed.run(username, license.license_key_hash, "stripe", timestamp, timestamp);
      return { synced: true };
    } catch {
      return { synced: false, reason: "username_taken" };
    }
  }

  function disableLicenseByPaymentIntent(paymentIntent, timestamp, reason = "revoked") {
    if (typeof paymentIntent !== "string" || !paymentIntent) return false;
    insertRevokedPayment.run(paymentIntent, reason, timestamp);
    const row = selectLicenseByPaymentIntent.get(paymentIntent);
    if (!row) return false;
    disableLicenseRecord(row, timestamp);
    return true;
  }

  async function resolvePaymentIntent(object) {
    if (!object || typeof object !== "object") return "";
    if (typeof object.payment_intent === "string" && object.payment_intent) {
      return object.payment_intent;
    }
    if (object.payment_intent && typeof object.payment_intent.id === "string") {
      return object.payment_intent.id;
    }
    const chargeId =
      object.object === "charge" && typeof object.id === "string"
        ? object.id
        : object.object === "dispute" && typeof object.charge === "string"
          ? object.charge
          : "";
    if (!chargeId) return "";
    if (!stripeConfigured || typeof stripe.retrieveCharge !== "function") {
      throw new StripeError("Stripe is not configured for charge lookup", 0, "stripe_unavailable");
    }
    const charge = await stripe.retrieveCharge(chargeId);
    if (typeof charge?.payment_intent === "string" && charge.payment_intent) return charge.payment_intent;
    return "";
  }

  async function sessionForWebhookEvent(object) {
    if (!object || typeof object !== "object" || object.object !== "checkout.session") return null;
    if (typeof object.payment_status === "string" && typeof object.status === "string") {
      return object;
    }
    if (typeof object.id === "string") {
      if (!stripeConfigured || typeof stripe.retrieveCheckoutSession !== "function") {
        throw new StripeError("Stripe is not configured for session lookup", 0, "stripe_unavailable");
      }
      return await stripe.retrieveCheckoutSession(object.id);
    }
    return null;
  }

  async function lookupMinecraftForAccount(username, previousUuid = null) {
    let result;
    try {
      result = await resolveMinecraft(username);
    } catch {
      result = null;
    }
    if (result && result.status === "ok" && result.uuid) {
      const canonical = result.username ? cleanUsername(result.username) || username : username;
      return { username: canonical, uuid: result.uuid };
    }
    if (result && result.status === "not_found") {
      return { username, uuid: null };
    }
    return { username, uuid: previousUuid };
  }

  async function sendPasswordResetEmail({ email, resetUrl, tokenHash, baseUrl }) {
    if (!emailEnabled || !resetUrl) return { sent: false, code: "email_not_configured" };
    const base = String(baseUrl || "").replace(/\/+$/, "");
    return sendPasswordResetMessage(emailClient, {
      email,
      resetUrl,
      tokenHash,
      expiresMinutes: Math.round(PASSWORD_RESET_TTL_SECONDS / 60),
      supportUrl: base ? `${base}/terms.html#contact` : "",
    });
  }

  async function sendEmailVerificationEmail({ email, verifyUrl, tokenHash, baseUrl }) {
    if (!emailEnabled || !verifyUrl) return { sent: false, code: "email_not_configured" };
    const base = String(baseUrl || "").replace(/\/+$/, "");
    return sendEmailVerificationMessage(emailClient, {
      email,
      verifyUrl,
      tokenHash,
      expiresHours: Math.round(EMAIL_VERIFICATION_TTL_SECONDS / 3600),
      supportUrl: base ? `${base}/terms.html#contact` : "",
    });
  }

  async function sendPurchaseConfirmation(licenseRow, timestamp) {
    if (!emailEnabled || !licenseRow) return { sent: false, code: "email_not_configured" };
    if (licenseRow.active !== 1 || licenseRow.user_id == null) return { sent: false, code: "not_eligible" };
    const user = selectUserById.get(licenseRow.user_id);
    if (!user || user.active !== 1 || !user.email) return { sent: false, code: "no_user" };
    if (user.email_verified !== 1) return { sent: false, code: "email_unverified" };
    const sessionId = licenseRow.stripe_session_id;
    if (!sessionId) return { sent: false, code: "no_session" };
    const base = emailOrigin();
    if (!base) return { sent: false, code: "missing_base_url" };
    const claim = claimPurchaseEmail.run(sessionId, timestamp, timestamp, timestamp - 60_000);
    if (!claim || claim.changes !== 1) return { sent: false, code: "already_sent" };
    const template = buildPurchaseConfirmationEmail({
      email: user.email,
      minecraftUsername: user.minecraft_username || "",
      dashboardUrl: `${base}/dashboard.html`,
      productName: cleanProductName,
      amountText: formatAmount(licenseRow.amount_total, licenseRow.currency),
      termsUrl: `${base}/terms.html`,
      supportUrl: `${base}/terms.html#contact`,
    });
    if (!template) {
      markPurchaseEmailFailed.run("invalid_email_template", timestamp, sessionId);
      return { sent: false, code: "invalid_email_template" };
    }
    let result;
    try {
      result = await emailClient.send({
        to: user.email,
        ...template,
        idempotencyKey: `bazaarradar-purchase-${sessionId}`,
      });
    } catch {
      result = { sent: false, code: "email_failed", error: "Email send failed." };
    }
    if (result?.sent) {
      markPurchaseEmailSent.run(typeof result.id === "string" ? result.id : null, timestamp, sessionId);
      return { sent: true, id: result.id || null };
    }
    const code = typeof result?.code === "string" && result.code ? result.code : "email_failed";
    markPurchaseEmailFailed.run(code, timestamp, sessionId);
    console.warn(`Purchase confirmation email was not sent: ${code}`);
    return { sent: false, code };
  }

  async function retryPurchaseEmails() {
    if (!emailEnabled || !emailOrigin()) return 0;
    const timestamp = now();
    const rows = selectRetryablePurchaseEmails.all(timestamp - 60_000);
    let sent = 0;
    for (const row of rows) {
      const result = await sendPurchaseConfirmation(row, timestamp);
      if (result?.sent) sent += 1;
    }
    return sent;
  }

  async function resendPurchaseEmail(sessionId) {
    const id = cleanSessionId(sessionId);
    if (!id) return { ok: false, code: "invalid_session", error: "Give a valid Stripe Checkout Session id." };
    if (!emailEnabled) return { ok: false, code: "email_not_configured", error: "Email delivery is not configured." };
    if (!emailOrigin()) return { ok: false, code: "missing_base_url", error: "Set PUBLIC_BASE_URL before sending email." };
    const row = selectLicenseBySession.get(id);
    if (!row) return { ok: false, code: "not_found", error: "No license found for that Checkout Session." };
    if (row.active !== 1 || row.user_id == null) {
      return { ok: false, code: "not_eligible", error: "That order is not an active license linked to a website account." };
    }
    const result = await sendPurchaseConfirmation(row, now());
    if (result?.sent) return { ok: true, sent: true, id: result.id || null };
    const messages = {
      already_sent: "A purchase confirmation was already sent or is being sent for that order.",
      email_not_configured: "Email delivery is not configured.",
      missing_base_url: "Set PUBLIC_BASE_URL before sending email.",
      not_eligible: "That order is not an active license linked to a website account.",
      no_user: "The linked account is missing or disabled.",
      email_unverified: "The linked account has not verified its email address.",
      no_session: "That order has no Checkout Session id.",
    };
    return {
      ok: false,
      code: result?.code || "email_failed",
      error: messages[result?.code] || "Could not send the purchase confirmation email. Try again later.",
    };
  }

  async function handleSignup(request) {
    const ip = clientIp(request, serverRef, trustProxy, proxySecret);
    if (!authLimiter(ip)) {
      return json(429, { ok: false, code: "rate_limited", error: "Too many account attempts. Wait 10 minutes and try again." });
    }
    const body = await readJson(request);
    if (!body) {
      return json(400, { ok: false, code: "bad_request", error: "Send a JSON body with email, password, and minecraftUsername." });
    }
    const email = cleanEmail(body.email);
    if (!email) {
      return json(400, { ok: false, code: "invalid_email", error: "Enter a valid email address." });
    }
    if (!validPassword(body.password)) {
      return json(400, { ok: false, code: "weak_password", error: "Use a password with 8 to 200 characters." });
    }
    const username = cleanUsername(body.minecraftUsername);
    if (!username) {
      return json(400, {
        ok: false,
        code: "invalid_username",
        error: "Enter your Minecraft Java username with 3 to 16 letters, numbers, or underscores.",
      });
    }
    if (selectUserByEmail.get(email)) {
      return json(409, { ok: false, code: "email_taken", error: "An account with that email already exists. Sign in instead." });
    }
    if (selectUserByMinecraft.get(username)) {
      return json(409, { ok: false, code: "username_taken", error: "That Minecraft username is already linked to another account." });
    }
    const verificationRequired = emailEnabled && Boolean(emailOrigin());
    const profile = await lookupMinecraftForAccount(username);
    let passwordHash;
    try {
      passwordHash = await hashPassword(body.password);
    } catch {
      return json(500, { ok: false, code: "server_error", error: "Could not create the account right now. Try again." });
    }
    const timestamp = now();
    let userId;
    try {
      const result = insertUser.run(
        email,
        passwordHash,
        profile.username,
        profile.uuid,
        verificationRequired ? 0 : 1,
        verificationRequired ? null : timestamp,
        timestamp,
        timestamp
      );
      userId = Number(result.lastInsertRowid);
    } catch (error) {
      const message = String(error?.message || "");
      if (message.includes("users.minecraft_username")) {
        return json(409, { ok: false, code: "username_taken", error: "That Minecraft username is already linked to another account." });
      }
      return json(409, { ok: false, code: "email_taken", error: "An account with that email already exists. Sign in instead." });
    }
    const user = selectUserById.get(userId);
    if (!user) {
      return json(500, { ok: false, code: "server_error", error: "Could not create the account right now. Try again." });
    }
    let verificationSent = false;
    if (verificationRequired) {
      const base = emailOrigin();
      try {
        const verification = createVerificationLinkForUser(db, user, base, timestamp);
        const sent = await sendEmailVerificationEmail({
          email: user.email,
          verifyUrl: verification.verifyUrl,
          tokenHash: verification.tokenHash,
          baseUrl: base,
        });
        verificationSent = Boolean(sent?.sent);
        if (!verificationSent) {
          console.warn(`Email verification email was not sent: ${sent?.code || "email_failed"}`);
        }
      } catch {
        console.warn("Email verification email was not sent: email_failed");
      }
    }
    deleteExpiredSessions.run(timestamp);
    const token = createUserSession(user.id, timestamp);
    return sessionResponse(request, 201, { ...accountPayload(user), verificationSent }, token);
  }

  async function handleLogin(request) {
    const ip = clientIp(request, serverRef, trustProxy, proxySecret);
    if (!authLimiter(ip)) {
      return json(429, { ok: false, code: "rate_limited", error: "Too many sign-in attempts. Wait 10 minutes and try again." });
    }
    const body = await readJson(request);
    if (!body) {
      return json(400, { ok: false, code: "bad_request", error: "Send a JSON body with email and password." });
    }
    const email = cleanEmail(body.email);
    const password = typeof body.password === "string" ? body.password : "";
    const user = email ? selectUserByEmail.get(email) : null;
    const ok = user ? await verifyPassword(password, user.password_hash) : false;
    if (!user || !ok) {
      return json(401, { ok: false, code: "invalid_credentials", error: "Email or password is wrong." });
    }
    if (user.active !== 1) {
      return json(403, { ok: false, code: "account_disabled", error: "This account is disabled. Contact support." });
    }
    const timestamp = now();
    deleteExpiredSessions.run(timestamp);
    const token = createUserSession(user.id, timestamp);
    return sessionResponse(request, 200, accountPayload(user), token);
  }

  async function handleForgotPassword(request) {
    const ip = clientIp(request, serverRef, trustProxy, proxySecret);
    if (!forgotLimiter(ip)) {
      return json(429, {
        ok: false,
        code: "rate_limited",
        error: "Too many reset requests. Wait 10 minutes and try again.",
      });
    }
    const body = await readJson(request);
    if (!body) return json(400, { ok: false, code: "bad_request", error: "Send a JSON body with email." });
    const email = cleanEmail(body.email);
    if (!email) return json(400, { ok: false, code: "invalid_email", error: "Enter a valid email address." });
    if (!emailEnabled) {
      return json(503, {
        ok: false,
        code: "email_unavailable",
        error: "Automatic email is not set up. Contact support for a password reset link.",
      });
    }
    const base = emailOrigin();
    if (!base) {
      return json(503, {
        ok: false,
        code: "reset_unavailable",
        error: "Password reset is not available right now. Contact support.",
      });
    }
    const reset = createPasswordResetForRequest({ db, email, baseUrl: base, now });
    if (!reset.ok) return json(reset.status, reset.body);
    if (reset.resetUrl) {
      const failed = (code) => {
        console.warn(`Password reset email was not sent: ${code}`);
        restorePreviousPasswordReset({
          db,
          userId: reset.userId,
          tokenHash: reset.tokenHash,
          previousResets: reset.previousResets,
        });
      };
      // Send after the generic response so response timing does not reveal
      // whether an account exists.
      sendPasswordResetEmail({
        email: reset.email,
        resetUrl: reset.resetUrl,
        tokenHash: reset.tokenHash,
        baseUrl: base,
      })
        .then((sent) => {
          if (!sent?.sent) failed(sent?.code || "email_failed");
        })
        .catch(() => failed("email_failed"));
    }
    return json(200, {
      ok: true,
      message: "If an account uses that email address, a reset link is on its way. Check your inbox and spam folder.",
    });
  }

  async function handleResendVerification(request) {
    const ip = clientIp(request, serverRef, trustProxy, proxySecret);
    if (!forgotLimiter(ip)) {
      return json(429, {
        ok: false,
        code: "rate_limited",
        error: "Too many email requests. Wait 10 minutes and try again.",
      });
    }
    const body = await readJson(request);
    if (!body) return json(400, { ok: false, code: "bad_request", error: "Send a JSON body with email." });
    const email = cleanEmail(body.email);
    if (!email) return json(400, { ok: false, code: "invalid_email", error: "Enter a valid email address." });
    if (!emailEnabled) {
      return json(503, {
        ok: false,
        code: "email_unavailable",
        error: "Automatic email is not set up. Contact support.",
      });
    }
    const base = emailOrigin();
    if (!base) {
      return json(503, {
        ok: false,
        code: "verification_unavailable",
        error: "Email verification is not available right now. Contact support.",
      });
    }
    const verification = createEmailVerificationForRequest({ db, email, baseUrl: base, now });
    if (!verification.ok) return json(verification.status, verification.body);
    if (verification.verifyUrl) {
      const failed = (code) => {
        console.warn(`Email verification email was not sent: ${code}`);
        restorePreviousEmailVerification({
          db,
          userId: verification.userId,
          tokenHash: verification.tokenHash,
          previousVerifications: verification.previousVerifications,
        });
      };
      // Send after the generic response so response timing does not reveal
      // whether an account exists or still needs verification.
      sendEmailVerificationEmail({
        email: verification.email,
        verifyUrl: verification.verifyUrl,
        tokenHash: verification.tokenHash,
        baseUrl: base,
      })
        .then((sent) => {
          if (!sent?.sent) failed(sent?.code || "email_failed");
        })
        .catch(() => failed("email_failed"));
    }
    return json(200, { ok: true, message: EMAIL_VERIFICATION_SENT_MESSAGE });
  }

  async function handleVerifyEmail(request) {
    const ip = clientIp(request, serverRef, trustProxy, proxySecret);
    if (!authLimiter(ip)) {
      return json(429, { ok: false, code: "rate_limited", error: "Too many account attempts. Wait 10 minutes and try again." });
    }
    const body = await readJson(request);
    if (!body) return json(400, { ok: false, code: "bad_request", error: "Send a JSON body with token." });
    const token = cleanEmailVerificationToken(body.token);
    const invalidLink = () =>
      json(400, {
        ok: false,
        code: "invalid_verification_token",
        error: "This verification link is invalid or has expired. Sign in and request a new link.",
      });
    if (!token) return invalidLink();
    const timestamp = now();
    deleteExpiredEmailVerifications.run(timestamp);
    const tokenHash = hashEmailVerificationToken(token);
    const verificationRow = selectEmailVerificationByHash.get(tokenHash);
    if (!verificationRow || verificationRow.expires_at <= timestamp) return invalidLink();
    const user = selectUserById.get(verificationRow.user_id);
    if (!user || user.active !== 1) {
      return json(403, { ok: false, code: "account_disabled", error: "This account is disabled. Contact support." });
    }
    const confirm = db.transaction(() => {
      const fresh = selectEmailVerificationByHash.get(tokenHash);
      if (!fresh || fresh.expires_at <= timestamp) return { ok: false, disabled: false };
      const freshUser = selectUserById.get(fresh.user_id);
      if (!freshUser || freshUser.active !== 1) return { ok: false, disabled: true };
      markEmailVerified.run(timestamp, timestamp, freshUser.id);
      deleteEmailVerificationsByUser.run(freshUser.id);
      return { ok: true };
    });
    const outcome = confirm();
    if (!outcome.ok) {
      if (outcome.disabled) {
        return json(403, { ok: false, code: "account_disabled", error: "This account is disabled. Contact support." });
      }
      return invalidLink();
    }
    deleteExpiredEmailVerifications.run(timestamp);
    return json(200, {
      ok: true,
      verified: true,
      message: "Email verified. You can now buy BazaarSolved.",
    });
  }

  async function handleResetPassword(request) {
    const ip = clientIp(request, serverRef, trustProxy, proxySecret);
    if (!authLimiter(ip)) {
      return json(429, { ok: false, code: "rate_limited", error: "Too many account attempts. Wait 10 minutes and try again." });
    }
    const body = await readJson(request);
    if (!body) {
      return json(400, { ok: false, code: "bad_request", error: "Send a JSON body with token and password." });
    }
    const token = cleanPasswordResetToken(body.token);
    const invalidLink = () =>
      json(400, {
        ok: false,
        code: "invalid_reset_token",
        error: "This reset link is invalid or has expired. Request a new link on the dashboard or contact support.",
      });
    if (!token) return invalidLink();
    if (!validPassword(body.password)) {
      return json(400, { ok: false, code: "weak_password", error: "Use a password with 8 to 200 characters." });
    }
    const timestamp = now();
    const requester = currentUser(request);
    deleteExpiredPasswordResets.run(timestamp);
    const tokenHash = hashPasswordResetToken(token);
    const resetRow = selectPasswordResetByHash.get(tokenHash);
    if (!resetRow || resetRow.expires_at <= timestamp) return invalidLink();
    const user = selectUserById.get(resetRow.user_id);
    if (!user || user.active !== 1) {
      return json(403, { ok: false, code: "account_disabled", error: "This account is disabled. Contact support." });
    }
    let passwordHash;
    try {
      passwordHash = await hashPassword(body.password);
    } catch {
      return json(500, { ok: false, code: "server_error", error: "Could not update your password right now. Try again." });
    }
    const consume = db.transaction(() => {
      const fresh = selectPasswordResetByHash.get(tokenHash);
      if (!fresh || fresh.expires_at <= timestamp) return { ok: false, disabled: false };
      const freshUser = selectUserById.get(fresh.user_id);
      if (!freshUser || freshUser.active !== 1) return { ok: false, disabled: true };
      updateUserPassword.run(passwordHash, timestamp, freshUser.id);
      markEmailVerified.run(timestamp, timestamp, freshUser.id);
      deletePasswordResetsByUser.run(freshUser.id);
      deleteEmailVerificationsByUser.run(freshUser.id);
      deleteSessionsByUser.run(freshUser.id);
      return { ok: true, userId: freshUser.id };
    });
    const outcome = consume();
    if (!outcome.ok) {
      if (outcome.disabled) {
        return json(403, { ok: false, code: "account_disabled", error: "This account is disabled. Contact support." });
      }
      return invalidLink();
    }
    deleteExpiredPasswordResets.run(timestamp);
    deleteExpiredSessions.run(timestamp);
    const headers = {};
    if (requester && requester.id === outcome.userId) {
      headers["Set-Cookie"] = clearSessionCookie({ secure: requestIsSecure(request) });
    }
    return json(200, { ok: true, message: "Password updated. Sign in with your new password." }, headers);
  }

  async function handleLogout(request) {
    const cookies = parseCookies(request.headers.get("cookie"));
    const token = cookies[SESSION_COOKIE];
    if (token) deleteSessionByHash.run(hashSessionToken(token));
    return sessionResponse(request, 200, { ok: true }, "", true);
  }

  function handleAccountGet(request) {
    const user = currentUser(request);
    if (!user) {
      return json(401, { ok: false, code: "login_required", error: "Sign in to open your dashboard." });
    }
    return json(200, accountPayload(user));
  }

  async function handleAccountMinecraft(request) {
    const user = currentUser(request);
    if (!user) {
      return json(401, { ok: false, code: "login_required", error: "Sign in to change your Minecraft username." });
    }
    const ip = clientIp(request, serverRef, trustProxy, proxySecret);
    if (!authLimiter(ip)) {
      return json(429, { ok: false, code: "rate_limited", error: "Too many changes. Wait 10 minutes and try again." });
    }
    const body = await readJson(request);
    if (!body) return json(400, { ok: false, code: "bad_request", error: "Send a JSON body with minecraftUsername." });
    const username = cleanUsername(body.minecraftUsername);
    if (!username) {
      return json(400, {
        ok: false,
        code: "invalid_username",
        error: "Enter your Minecraft Java username with 3 to 16 letters, numbers, or underscores.",
      });
    }
    const other = selectUserByMinecraft.get(username);
    if (other && other.id !== user.id) {
      return json(409, { ok: false, code: "username_taken", error: "That Minecraft username is already linked to another account." });
    }
    const sameName = Boolean(user.minecraft_username) && user.minecraft_username.toLowerCase() === username.toLowerCase();
    const profile = await lookupMinecraftForAccount(username, sameName ? user.minecraft_uuid : null);
    const finalName = profile.username;
    const otherAfter = selectUserByMinecraft.get(finalName);
    if (otherAfter && otherAfter.id !== user.id) {
      return json(409, { ok: false, code: "username_taken", error: "That Minecraft username is already linked to another account." });
    }
    const activeLicense = selectActiveLicenseByUser.get(user.id) || null;
    const latestLicense = activeLicense || selectLatestLicenseByUser.get(user.id) || null;
    if (latestLicense) {
      const linked = selectByHash.get(latestLicense.license_key_hash);
      if (linked && linked.minecraft_username.toLowerCase() !== finalName.toLowerCase()) {
        const byName = selectByName.get(finalName);
        if (byName && byName.license_key_hash !== latestLicense.license_key_hash) {
          return json(409, {
            ok: false,
            code: "username_already_linked",
            error: "That Minecraft username is already linked to another license. Contact support if this is your account.",
          });
        }
      }
    }
    const timestamp = now();
    let updated;
    try {
      const change = db.transaction(() => {
        updateUserMinecraft.run(finalName, profile.uuid, timestamp, user.id);
        if (latestLicense) {
          const linked = selectByHash.get(latestLicense.license_key_hash);
          if (linked && linked.minecraft_username.toLowerCase() !== finalName.toLowerCase()) {
            renameWhitelistByHash.run(finalName, timestamp, latestLicense.license_key_hash);
          }
        }
        if (activeLicense) syncWhitelistForUser(user.id, timestamp);
        return selectUserById.get(user.id);
      });
      updated = change();
    } catch (error) {
      const message = String(error?.message || "");
      if (message.includes("users.minecraft_username")) {
        return json(409, { ok: false, code: "username_taken", error: "That Minecraft username is already linked to another account." });
      }
      return json(409, {
        ok: false,
        code: "username_already_linked",
        error: "That Minecraft username is already linked to another license. Contact support if this is your account.",
      });
    }
    return json(200, accountPayload(updated || selectUserById.get(user.id)));
  }

  async function handleAccountEmail(request) {
    const user = currentUser(request);
    if (!user) {
      return json(401, { ok: false, code: "login_required", error: "Sign in to change your account email." });
    }
    const ip = clientIp(request, serverRef, trustProxy, proxySecret);
    if (!authLimiter(ip)) {
      return json(429, { ok: false, code: "rate_limited", error: "Too many account attempts. Wait 10 minutes and try again." });
    }
    if (user.email_verified === 1) {
      return json(409, {
        ok: false,
        code: "email_already_verified",
        error: "This account email is already verified. Contact support if you need to change it.",
      });
    }
    const body = await readJson(request);
    if (!body) {
      return json(400, { ok: false, code: "bad_request", error: "Send a JSON body with email and password." });
    }
    const email = cleanEmail(body.email);
    if (!email) {
      return json(400, { ok: false, code: "invalid_email", error: "Enter a valid email address." });
    }
    const password = typeof body.password === "string" ? body.password : "";
    const ok = await verifyPassword(password, user.password_hash);
    if (!ok) {
      return json(403, { ok: false, code: "invalid_password", error: "Your password is wrong." });
    }
    if (email === user.email.toLowerCase()) {
      return json(400, {
        ok: false,
        code: "same_email",
        error: "That is already your account email. Use Resend verification email if you still need the link.",
      });
    }
    const existing = selectUserByEmail.get(email);
    if (existing && existing.id !== user.id) {
      return json(409, { ok: false, code: "email_taken", error: "An account with that email already exists. Sign in instead." });
    }
    const base = emailOrigin();
    if (!emailEnabled || !base) {
      return json(503, {
        ok: false,
        code: "verification_unavailable",
        error: "Email verification is not available right now. Contact support.",
      });
    }
    const timestamp = now();
    try {
      updateUserEmail.run(email, timestamp, user.id);
    } catch (error) {
      const message = String(error?.message || "");
      if (message.includes("users.email")) {
        return json(409, { ok: false, code: "email_taken", error: "An account with that email already exists. Sign in instead." });
      }
      return json(500, { ok: false, code: "server_error", error: "Could not change your email right now. Try again." });
    }
    const updated = selectUserById.get(user.id) || { ...user, email };
    let verificationSent = false;
    try {
      const verification = createVerificationLinkForUser(db, updated, base, timestamp);
      const sent = await sendEmailVerificationEmail({
        email: updated.email,
        verifyUrl: verification.verifyUrl,
        tokenHash: verification.tokenHash,
        baseUrl: base,
      });
      verificationSent = Boolean(sent?.sent);
      if (!verificationSent) {
        console.warn(`Email verification email was not sent: ${sent?.code || "email_failed"}`);
      }
    } catch {
      console.warn("Email verification email was not sent: email_failed");
    }
    return json(200, { ...accountPayload(updated), verificationSent });
  }

  async function handleAccountConfirm(request) {
    const user = currentUser(request);
    if (!user) {
      return json(401, { ok: false, code: "login_required", error: "Sign in to confirm your order." });
    }
    const ip = clientIp(request, serverRef, trustProxy, proxySecret);
    if (!confirmLimiter(ip)) {
      return json(429, { ok: false, code: "rate_limited", error: "Too many attempts. Wait a minute and try again." });
    }
    const body = await readJson(request);
    if (!body) return json(400, { ok: false, code: "bad_request", error: "Send a JSON body with sessionId." });
    const sessionId = cleanSessionId(body.sessionId);
    if (!sessionId) {
      return json(400, { ok: false, code: "invalid_session", error: "Checkout session id is missing or invalid." });
    }
    if (!stripeConfigured) {
      return json(503, { ok: false, code: "payment_unavailable", error: "Payment verification is not connected to Stripe yet. Check back soon." });
    }
    if (!licenseSecret) {
      return json(503, { ok: false, code: "license_unavailable", error: "License delivery is not configured yet. Contact support." });
    }
    let session;
    try {
      session = await stripe.retrieveCheckoutSession(sessionId);
    } catch (error) {
      if (error instanceof StripeError && error.status === 404) {
        return json(404, { ok: false, code: "session_not_found", error: "We could not find that checkout session. Contact support if you were charged." });
      }
      return json(503, { ok: false, code: "stripe_unavailable", error: "Could not verify your payment right now. Try again in a minute." });
    }
    if (!session || session.id !== sessionId) {
      return json(404, { ok: false, code: "session_not_found", error: "We could not find that checkout session. Contact support if you were charged." });
    }
    const existing = selectLicenseBySession.get(sessionId);
    if (existing && existing.user_id != null && existing.user_id !== user.id) {
      return json(403, { ok: false, code: "not_owner", error: "That checkout belongs to a different account." });
    }
    const sessionAccount = sessionAccountId(session);
    const rawEmail =
      typeof session.customer_details?.email === "string"
        ? session.customer_details.email
        : typeof session.customer_email === "string"
          ? session.customer_email
          : "";
    const sessionEmail = cleanEmail(rawEmail);
    if (sessionAccount !== user.id && !(sessionAccount === null && sessionEmail === user.email)) {
      return json(403, { ok: false, code: "not_owner", error: "That checkout belongs to a different account." });
    }
    if (!isPaidSession(session)) {
      const unpaid = session.payment_status === "unpaid" || session.payment_status === "no_payment_required";
      return json(402, {
        ok: false,
        code: unpaid ? "not_paid" : "not_complete",
        error: unpaid
          ? "Payment is not complete yet. If you just paid, wait a moment and try again."
          : "This checkout session is not complete. Contact support if you were charged.",
      });
    }
    let issued;
    try {
      issued = issueLicense(session, now(), user.id);
    } catch {
      issued = null;
    }
    if (!issued || !issued.row) {
      return json(503, { ok: false, code: "license_unavailable", error: "Could not confirm your order right now. Try again in a minute." });
    }
    if (issued.row.user_id !== user.id) {
      return json(403, { ok: false, code: "not_owner", error: "That checkout belongs to a different account." });
    }
    if (issued.row.active === 1) {
      syncWhitelistForUser(user.id, now());
      await sendPurchaseConfirmation(issued.row, now());
    }
    const freshUser = selectUserById.get(user.id) || user;
    const accountActive = Boolean(selectActiveLicenseByUser.get(user.id));
    return json(200, {
      ...accountPayload(freshUser),
      confirmed: true,
      licenseActive: accountActive,
      duplicateOrder: issued.row.active !== 1 && accountActive,
    });
  }

  async function handleCheckout(request) {
    const ip = clientIp(request, serverRef, trustProxy, proxySecret);
    if (!checkoutLimiter(ip)) {
      return json(429, {
        ok: false,
        code: "rate_limited",
        error: "Too many checkout attempts. Wait 10 minutes and try again.",
      });
    }
    const user = currentUser(request);
    if (!user) {
      return json(401, {
        ok: false,
        code: "login_required",
        error: "Sign in or create an account before checkout.",
      });
    }
    if (selectActiveLicenseByUser.get(user.id)) {
      return json(409, {
        ok: false,
        code: "already_owned",
        error: "This account already owns BazaarSolved. Download it from your dashboard.",
      });
    }
    if (user.email_verified !== 1) {
      return json(403, {
        ok: false,
        code: "email_not_verified",
        error:
          "Verify your email address before checkout. Open the link from your verification email, or resend it from your dashboard.",
      });
    }
    if (!stripeConfigured) {
      return json(503, {
        ok: false,
        code: "checkout_unavailable",
        error: "Checkout is not connected to Stripe yet. Check back soon.",
      });
    }
    if (!licenseSecret) {
      return json(503, {
        ok: false,
        code: "license_unavailable",
        error: "Checkout is not ready right now. Check back soon.",
      });
    }
    const testOrderCount = stripeMode === "live" ? countTestLicenses.get()?.total || 0 : 0;
    const readiness = checkoutReadiness({
      stripeMode,
      licenseSecret,
      stripeWebhookSecret,
      publicBaseUrl: originOverride,
      jarAvailable: await jarExists(),
      testOrderCount,
    });
    if (!readiness.ready) {
      return json(503, {
        ok: false,
        code: "checkout_unavailable",
        error: "Checkout is not ready right now. Check back soon.",
      });
    }
    let base = originOverride;
    if (!base) {
      try {
        base = new URL(request.url).origin.replace(/\/+$/, "");
      } catch {
        base = "";
      }
    }
    if (!/^https?:\/\//i.test(base)) {
      return json(503, {
        ok: false,
        code: "checkout_unavailable",
        error: "Checkout is not configured correctly yet. Check back soon.",
      });
    }
    const body = await readJson(request);
    if (!body || body.acceptTerms !== true) {
      return json(400, {
        ok: false,
        code: "terms_required",
        error: "Accept the Terms of Sale and the no-refund policy before checkout.",
      });
    }
    const timestamp = now();
    try {
      const session = await stripe.createCheckoutSession({
        successUrl: `${base}/dashboard.html?checkout=success&session_id={CHECKOUT_SESSION_ID}`,
        cancelUrl: `${base}/dashboard.html?checkout=cancelled`,
        priceCents: cleanPrice,
        currency: cleanCurrency,
        productName: cleanProductName,
        productDescription: cleanProductDescription,
        customerEmail: user.email,
        clientReferenceId: `bs-user-${user.id}`,
        metadata: {
          product: CHECKOUT_PRODUCT_ID,
          account_id: String(user.id),
          terms_accepted_at: String(timestamp),
          terms_version: TERMS_VERSION,
        },
        customText: checkoutTermsNotice(base),
      });
      if (!session || typeof session.url !== "string" || !/^https:\/\//i.test(session.url)) {
        throw new StripeError("Stripe did not return a checkout URL", 0, "missing_checkout_url");
      }
      return json(200, { ok: true, url: session.url });
    } catch {
      return json(502, {
        ok: false,
        code: "checkout_failed",
        error: "Could not start checkout right now. Try again in a minute.",
      });
    }
  }

  async function serveJarFile(request) {
    if (!resolvedJarPath) {
      return json(503, { ok: false, code: "download_unavailable", error: "The mod download is not available right now. Contact support." });
    }
    const file = Bun.file(resolvedJarPath);
    if (!(await jarExists())) {
      return json(503, { ok: false, code: "download_unavailable", error: "The mod download is not available right now. Contact support." });
    }
    const filename = path.basename(resolvedJarPath).replace(/["\r\n]/g, "") || "bazaar-radar-1.0.0.jar";
    return new Response(request.method === "HEAD" ? null : file, {
      status: 200,
      headers: {
        "Content-Type": "application/java-archive",
        "Content-Disposition": `attachment; filename="${filename}"`,
        "Cache-Control": "private, no-store",
        "X-Content-Type-Options": "nosniff",
        "Content-Length": String(file.size),
      },
    });
  }

  async function handleDownload(request) {
    const ip = clientIp(request, serverRef, trustProxy, proxySecret);
    if (!downloadLimiter(ip)) {
      return json(429, { ok: false, code: "rate_limited", error: "Too many download attempts. Wait a minute and try again." });
    }
    const user = currentUser(request);
    if (!user) {
      return json(401, { ok: false, code: "login_required", error: "Sign in to download BazaarSolved." });
    }
    const activeLicense = selectActiveLicenseByUser.get(user.id);
    if (!activeLicense) {
      const latest = selectLatestLicenseByUser.get(user.id);
      if (latest) {
        return json(403, {
          ok: false,
          code: "license_disabled",
          error: "This license is disabled. Contact support for help.",
        });
      }
      return json(403, {
        ok: false,
        code: "no_license",
        error: "This account does not own BazaarSolved yet.",
      });
    }
    return serveJarFile(request);
  }

  async function handleStripeWebhook(request) {
    if (!stripeWebhookSecret) {
      return json(503, { ok: false, code: "webhook_unavailable", error: "Stripe webhook is not configured." });
    }
    const raw = await readTextBody(request, MAX_WEBHOOK_BYTES);
    if (raw === null) {
      return json(413, { ok: false, code: "payload_too_large", error: "Webhook payload is too large." });
    }
    const signature = request.headers.get("stripe-signature");
    if (!verifyStripeSignature({ rawBody: raw, header: signature, secret: stripeWebhookSecret, now: now() })) {
      return json(400, { ok: false, code: "invalid_signature", error: "Invalid Stripe signature." });
    }
    let event;
    try {
      event = JSON.parse(raw);
    } catch {
      return json(400, { ok: false, code: "invalid_payload", error: "Invalid JSON." });
    }
    const type = typeof event?.type === "string" ? event.type : "";
    const object = event?.data?.object;
    try {
      if (type === "checkout.session.completed" || type === "checkout.session.async_payment_succeeded") {
        const session = await sessionForWebhookEvent(object);
        if (session && isPaidSession(session)) {
          if (!licenseSecret) {
            return json(500, { ok: false, code: "license_unavailable", error: "License records are not configured." });
          }
          const issued = issueLicense(session, now());
          if (!issued) {
            return json(500, { ok: false, code: "license_unavailable", error: "Could not create the license." });
          }
          if (issued.orderMismatch) {
            console.warn("Paid Stripe session did not match the configured price or currency; stored the order disabled.");
          }
          if (issued.row?.user_id && issued.row.active === 1) {
            syncWhitelistForUser(issued.row.user_id, now());
            await sendPurchaseConfirmation(issued.row, now());
          }
        }
      } else if (type === "charge.refunded" || type === "charge.dispute.created") {
        const paymentIntent = await resolvePaymentIntent(object);
        if (paymentIntent) {
          disableLicenseByPaymentIntent(paymentIntent, now(), type === "charge.refunded" ? "refund" : "dispute");
        }
      }
      return json(200, { received: true, type });
    } catch {
      return json(500, { ok: false, code: "webhook_failed", error: "Could not process the Stripe event." });
    }
  }

  function handleWhitelistCheck(request, url) {
    const ip = clientIp(request, serverRef, trustProxy, proxySecret);
    if (!checkLimiter(ip)) {
      return json(429, { whitelisted: false, error: "Too many checks. Wait a minute and try again." });
    }
    const username = cleanUsername(url.searchParams.get("username"));
    if (!username) {
      return json(400, { whitelisted: false, error: "Invalid Minecraft username." });
    }
    const row = selectByName.get(username);
    return json(200, { whitelisted: Boolean(row && row.active === 1) });
  }

  function entryCanBeEnabled(entry) {
    if (!entry || !entry.license_key_hash) return true;
    const license = selectLicenseByHash.get(entry.license_key_hash);
    return Boolean(license && license.active === 1);
  }

  async function handleAdmin(request, url) {
    if (!adminToken) {
      return json(503, { ok: false, code: "admin_disabled", error: "Admin API is not enabled." });
    }
    if (!authMatches(request, adminToken)) {
      return json(401, { ok: false, code: "unauthorized", error: "Missing or wrong admin token." });
    }
    if (request.method === "GET") {
      const filter = cleanUsername(url.searchParams.get("username"));
      if (url.searchParams.has("username")) {
        if (!filter) return json(400, { ok: false, error: "Invalid Minecraft username." });
        const row = selectByName.get(filter);
        return json(200, { ok: true, entries: row ? [formatRow(row)] : [] });
      }
      return json(200, { ok: true, entries: listRows.all().map((row) => formatRow(row)) });
    }
    if (request.method !== "POST") {
      return json(405, { ok: false, error: "Use GET or POST." });
    }
    const body = await readJson(request);
    if (!body) return json(400, { ok: false, error: "Send a JSON body." });
    const username = cleanUsername(body.minecraftUsername);
    if (!username) return json(400, { ok: false, error: "Invalid Minecraft username." });
    const action = typeof body.action === "string" ? body.action.trim().toLowerCase() : "add";
    const timestamp = now();
    const existing = selectByName.get(username);
    if (action === "add") {
      if (existing) {
        if (!entryCanBeEnabled(existing)) {
          return json(409, {
            ok: false,
            code: "license_disabled",
            error: "That license is disabled. Restore the license after the refund or dispute is resolved before enabling this entry.",
          });
        }
        updateActive.run(1, timestamp, existing.minecraft_username);
        return json(200, { ok: true, action, entry: formatRow(selectByName.get(username)) });
      }
      insertManual.run(username, timestamp, timestamp);
      return json(201, { ok: true, action, entry: formatRow(selectByName.get(username)) });
    }
    if (action === "enable" || action === "disable") {
      if (!existing) return json(404, { ok: false, code: "not_found", error: "Minecraft username is not on the whitelist." });
      if (action === "enable" && !entryCanBeEnabled(existing)) {
        return json(409, {
          ok: false,
          code: "license_disabled",
          error: "That license is disabled. Restore the license after the refund or dispute is resolved before enabling this entry.",
        });
      }
      updateActive.run(action === "enable" ? 1 : 0, timestamp, existing.minecraft_username);
      return json(200, { ok: true, action, entry: formatRow(selectByName.get(username)) });
    }
    if (action === "remove") {
      if (!existing) return json(404, { ok: false, code: "not_found", error: "Minecraft username is not on the whitelist." });
      deleteByName.run(existing.minecraft_username);
      return json(200, { ok: true, action, minecraftUsername: existing.minecraft_username });
    }
    return json(400, { ok: false, error: "Action must be add, enable, disable, or remove." });
  }

  async function handleAdminPasswordReset(request) {
    if (!adminToken) {
      return json(503, { ok: false, code: "admin_disabled", error: "Admin API is not enabled." });
    }
    if (!authMatches(request, adminToken)) {
      return json(401, { ok: false, code: "unauthorized", error: "Missing or wrong admin token." });
    }
    if (request.method !== "POST") {
      return json(405, { ok: false, error: "Use POST." });
    }
    const body = await readJson(request);
    if (!body) return json(400, { ok: false, code: "bad_request", error: "Send a JSON body with email." });
    const base = emailOrigin();
    const result = createPasswordReset({ db, email: body.email, baseUrl: base, now });
    if (!result.ok) return json(result.status, result.body);
    let emailSent = false;
    if (emailEnabled) {
      const sent = await sendPasswordResetEmail({
        email: result.body.email,
        resetUrl: result.body.resetUrl,
        tokenHash: result.tokenHash,
        baseUrl: base,
      });
      emailSent = Boolean(sent?.sent);
      if (!emailSent) console.warn(`Admin password reset email was not sent: ${sent?.code || "email_failed"}`);
    }
    return json(result.status, { ...result.body, emailSent });
  }

  async function handleAdminLicense(request, url) {
    if (!adminToken) {
      return json(503, { ok: false, code: "admin_disabled", error: "Admin API is not enabled." });
    }
    if (!authMatches(request, adminToken)) {
      return json(401, { ok: false, code: "unauthorized", error: "Missing or wrong admin token." });
    }
    if (request.method === "GET") {
      if (url.searchParams.has("session_id")) {
        const sessionId = cleanSessionId(url.searchParams.get("session_id"));
        if (!sessionId) return json(400, { ok: false, code: "invalid_session", error: "Invalid Stripe Checkout Session id." });
        const row = selectLicenseBySession.get(sessionId);
        if (!row) return json(404, { ok: false, code: "not_found", error: "No license found for that Checkout Session." });
        return json(200, { ok: true, license: formatLicense(row) });
      }
      if (url.searchParams.has("email")) {
        const email = String(url.searchParams.get("email") || "").trim().toLowerCase();
        if (!email || email.length > 254 || !email.includes("@")) {
          return json(400, { ok: false, code: "invalid_email", error: "Pass a buyer email address." });
        }
        const entries = selectLicensesByEmail.all(email).map(formatLicense);
        return json(200, { ok: true, entries });
      }
      return json(400, { ok: false, code: "bad_request", error: "Pass session_id or email." });
    }
    if (request.method !== "POST") {
      return json(405, { ok: false, error: "Use GET or POST." });
    }
    const body = await readJson(request);
    if (!body) return json(400, { ok: false, error: "Send a JSON body." });
    const action = typeof body.action === "string" ? body.action.trim().toLowerCase() : "";
    if (action !== "restore") {
      return json(400, { ok: false, error: "Action must be restore." });
    }
    const sessionId = cleanSessionId(body.sessionId);
    if (!sessionId) return json(400, { ok: false, code: "invalid_session", error: "Invalid Stripe Checkout Session id." });
    const row = selectLicenseBySession.get(sessionId);
    if (!row) return json(404, { ok: false, code: "not_found", error: "No license found for that Checkout Session." });
    if (row.user_id != null) {
      const otherActive = selectActiveLicenseByUser.get(row.user_id);
      if (otherActive && otherActive.stripe_session_id !== row.stripe_session_id) {
        return json(409, {
          ok: false,
          code: "another_active_license",
          error: "This account already has another active license. Resolve that license first.",
        });
      }
    }
    const timestamp = now();
    const restore = db.transaction(() => {
      enableLicenseByHash.run(timestamp, row.license_key_hash);
      enableWhitelistByHash.run(timestamp, row.license_key_hash);
      if (row.stripe_payment_intent) deleteRevokedPayment.run(row.stripe_payment_intent);
    });
    restore();
    return json(200, { ok: true, action: "restore", sessionId, active: true });
  }

  async function serveStatic(request, url) {
    if (!resolvedSiteDir) return new Response("Not found", { status: 404 });
    if (request.method !== "GET" && request.method !== "HEAD") {
      return new Response("Method not allowed", { status: 405, headers: { Allow: "GET, HEAD" } });
    }
    let pathname;
    try {
      pathname = decodeURIComponent(url.pathname);
    } catch {
      return new Response("Bad request", { status: 400 });
    }
    if (pathname === "/") pathname = "/index.html";
    const target = path.resolve(resolvedSiteDir, "." + pathname);
    if (target !== resolvedSiteDir && !target.startsWith(resolvedSiteDir + path.sep)) {
      return new Response("Not found", { status: 404 });
    }
    const file = Bun.file(target);
    let exists = false;
    try {
      exists = await file.exists();
    } catch {
      exists = false;
    }
    if (!exists) return new Response("Not found", { status: 404 });
    return new Response(request.method === "HEAD" ? null : file, {
      headers: {
        "Cache-Control": "no-cache",
        "X-Content-Type-Options": "nosniff",
      },
    });
  }

  async function fetchHandler(request, server) {
    serverRef = server || serverRef;
    const url = new URL(request.url);
    const cors = corsHeaders(request);
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: cors });
    }
    let response;
    try {
      if (url.pathname === "/api/auth/signup" && request.method === "POST") {
        response = await handleSignup(request);
      } else if (url.pathname === "/api/auth/login" && request.method === "POST") {
        response = await handleLogin(request);
      } else if (url.pathname === "/api/auth/logout" && request.method === "POST") {
        response = await handleLogout(request);
      } else if (url.pathname === "/api/auth/forgot-password" && request.method === "POST") {
        response = await handleForgotPassword(request);
      } else if (url.pathname === "/api/auth/reset-password" && request.method === "POST") {
        response = await handleResetPassword(request);
      } else if (url.pathname === "/api/auth/verify-email" && request.method === "POST") {
        response = await handleVerifyEmail(request);
      } else if (url.pathname === "/api/auth/resend-verification" && request.method === "POST") {
        response = await handleResendVerification(request);
      } else if (url.pathname === "/api/account" && request.method === "GET") {
        response = handleAccountGet(request);
      } else if (url.pathname === "/api/account/minecraft" && request.method === "POST") {
        response = await handleAccountMinecraft(request);
      } else if (url.pathname === "/api/account/email" && request.method === "POST") {
        response = await handleAccountEmail(request);
      } else if (url.pathname === "/api/account/confirm" && request.method === "POST") {
        response = await handleAccountConfirm(request);
      } else if (url.pathname === "/api/checkout" && request.method === "POST") {
        response = await handleCheckout(request);
      } else if (url.pathname === "/api/download" && (request.method === "GET" || request.method === "HEAD")) {
        response = await handleDownload(request);
      } else if (url.pathname === "/api/stripe/webhook" && request.method === "POST") {
        response = await handleStripeWebhook(request);
      } else if (url.pathname === "/api/whitelist/check" && request.method === "GET") {
        response = handleWhitelistCheck(request, url);
      } else if (url.pathname === "/api/admin/whitelist") {
        response = await handleAdmin(request, url);
      } else if (url.pathname === "/api/admin/license") {
        response = await handleAdminLicense(request, url);
      } else if (url.pathname === "/api/admin/password-reset") {
        response = await handleAdminPasswordReset(request);
      } else if (url.pathname === "/api/health" && request.method === "GET") {
        const totalLicenses = countLicenses.get()?.total || 0;
        const testOrderCount = countTestLicenses.get()?.total || 0;
        const jarAvailable = await jarExists();
        const readiness = checkoutReadiness({
          stripeMode,
          licenseSecret,
          stripeWebhookSecret,
          publicBaseUrl: originOverride,
          jarAvailable,
          testOrderCount,
        });
        response = json(200, {
          ok: true,
          service: "bazaarsolved-store",
          checkoutConfigured: stripeConfigured,
          checkoutReady: readiness.ready,
          checkoutBlockedReasons: readiness.reasons,
          stripeMode,
          licenseConfigured: Boolean(licenseSecret && (stripeConfigured || totalLicenses > 0)),
          webhookConfigured: Boolean(stripeWebhookSecret),
          proxySecretConfigured: Boolean(typeof proxySecret === "string" && proxySecret.trim()),
          adminEnabled: Boolean(adminToken),
          emailConfigured: Boolean(emailEnabled && emailOrigin()),
          emailVerificationRequired: Boolean(emailEnabled && emailOrigin()),
          downloadConfigured: jarAvailable,
        });
      } else if (url.pathname.startsWith("/api/")) {
        response = json(404, { ok: false, error: "Unknown API route." });
      } else {
        response = await serveStatic(request, url);
      }
    } catch {
      response = json(500, { ok: false, error: "Server error." });
    }
    if (Object.keys(cors).length) {
      for (const [key, value] of Object.entries(cors)) response.headers.set(key, value);
    }
    return response;
  }

  return { fetch: fetchHandler, retryPurchaseEmails, resendPurchaseEmail };
}
