/**
 * BazaarSolved store server.
 * - Serves the static site in ../site.
 * - Website accounts (email + password + Minecraft username) with cookie sessions
 *   and one-time password reset links sent by email (manual reset CLI fallback).
 * - Creates Stripe Checkout Sessions for signed-in accounts.
 * - Issues one license per paid Stripe Checkout Session and links it to the account.
 * - Sends purchase confirmation emails and whitelists the account's Minecraft username.
 * - Answers the mod's username check and serves the jar only to active accounts.
 *
 * Run from the project root with Bun:
 *   bun run license-server/server.js
 *
 * Environment:
 *   PORT                  Port to listen on (default 4790)
 *   HOST                  Bind address (default 127.0.0.1; set 0.0.0.0 on a host)
 *   DATABASE_PATH         SQLite file (default license-server/data/bazaarsolved.sqlite)
 *   SITE_DIR              Static site folder (default ../site)
 *   PUBLIC_BASE_URL       Public site origin for Stripe redirects (e.g. https://bazaarsolved.freebuff.site; later https://www.bazaarsolved.com)
 *   STRIPE_SECRET_KEY     Stripe API key (sk_live_..., sk_test_..., rk_live_..., or rk_test_...)
 *   STRIPE_WEBHOOK_SECRET Stripe webhook signing secret for /api/stripe/webhook (whsec_...)
 *   STRIPE_API_BASE       Optional Stripe API base (default https://api.stripe.com)
 *   LICENSE_KEY_SECRET    Long random secret used to derive stored license record hashes; keep it stable
 *   RESEND_API_KEY        Resend API key for password reset and purchase confirmation emails
 *   EMAIL_FROM            Verified sender, e.g. BazaarSolved <support@bazaarsolved.com>
 *   EMAIL_REPLY_TO        Optional reply-to address for support replies
 *   EMAIL_API_BASE        Optional Resend API base (default https://api.resend.com)
 *   PRICE_CENTS           Price in cents (default 2499)
 *   CURRENCY              Three-letter currency code (default usd)
 *   PRODUCT_NAME          Product name shown at Stripe Checkout (default BazaarSolved Lifetime)
 *   PRODUCT_DESCRIPTION   Optional product description shown at Stripe Checkout
 *   MOD_JAR_PATH          Path to the jar buyers download (default mod/build/libs/bazaar-radar-1.0.0.jar)
 *   ADMIN_TOKEN           Secret token for admin support actions, including password reset links
 *   SITE_ORIGIN           Comma-separated browser origins allowed to call the API
 *   STORE_PROXY_SECRET    Shared secret with the site Worker. The store trusts
 *                         x-bazaarsolved-client-ip only when the request carries
 *                         this secret in x-bazaarsolved-proxy-secret.
 *   TRUST_PROXY           Set true only behind the site Worker and its HTTPS
 *                         reverse proxy (for per-buyer rate limiting)
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { checkoutReadiness, createApp, openDatabase, testKeyHttpsWarning } from "./whitelist.js";
import { createEmailClientFromEnv } from "./email.js";
import { createStripeClient } from "./stripe.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..");
const PORT = Number(process.env.PORT) > 0 ? Number(process.env.PORT) : 4790;
const HOST = process.env.HOST || "127.0.0.1";
const DB_PATH = process.env.DATABASE_PATH || path.join(HERE, "data", "bazaarsolved.sqlite");
const SITE_DIR = process.env.SITE_DIR ? path.resolve(process.env.SITE_DIR) : path.join(ROOT, "site");
const MOD_JAR_PATH = process.env.MOD_JAR_PATH
  ? path.resolve(process.env.MOD_JAR_PATH)
  : path.join(ROOT, "mod", "build", "libs", "bazaar-radar-1.0.0.jar");
let modJarExists = false;
try {
  modJarExists = fs.existsSync(MOD_JAR_PATH);
} catch {
  modJarExists = false;
}

function positiveInt(value, fallback) {
  const parsed = Number(value);
  return Number.isInteger(parsed) && parsed > 0 ? parsed : fallback;
}

const stripe = createStripeClient({
  secretKey: process.env.STRIPE_SECRET_KEY || "",
  apiBase: process.env.STRIPE_API_BASE || undefined,
});
const licenseSecret = process.env.LICENSE_KEY_SECRET || "";
const stripeWebhookSecret = process.env.STRIPE_WEBHOOK_SECRET || "";
const emailClient = createEmailClientFromEnv(process.env);
const priceCents = positiveInt(process.env.PRICE_CENTS, 2499);
const currency = /^[A-Za-z]{3}$/.test(process.env.CURRENCY || "") ? process.env.CURRENCY.toLowerCase() : "usd";
const productName = (process.env.PRODUCT_NAME || "BazaarSolved Lifetime").trim() || "BazaarSolved Lifetime";
const productDescription = (process.env.PRODUCT_DESCRIPTION || "").trim();
const publicBaseUrl = (process.env.PUBLIC_BASE_URL || "").trim();
const cookieSecure = publicBaseUrl ? /^https:\/\//i.test(publicBaseUrl) : null;

const db = openDatabase(DB_PATH);
const app = createApp({
  db,
  stripe,
  stripeWebhookSecret,
  licenseSecret,
  emailClient,
  adminToken: process.env.ADMIN_TOKEN || "",
  siteDir: SITE_DIR,
  allowedOrigins: (process.env.SITE_ORIGIN || "").split(",").map((origin) => origin.trim()).filter(Boolean),
  trustProxy: process.env.TRUST_PROXY === "1" || process.env.TRUST_PROXY === "true",
  proxySecret: process.env.STORE_PROXY_SECRET || "",
  publicBaseUrl,
  priceCents,
  currency,
  productName,
  productDescription,
  modJarPath: MOD_JAR_PATH,
  cookieSecure,
});

const server = Bun.serve({
  port: PORT,
  hostname: HOST,
  fetch: (request, srv) => app.fetch(request, srv),
});

console.log(`BazaarSolved store server listening on http://${HOST}:${server.port}`);
console.log(`Static site: ${SITE_DIR}`);
console.log(`Database: ${DB_PATH}`);
console.log(`Checkout mode: ${stripe ? `Stripe Checkout (${stripe.mode} key)` : "not configured (set STRIPE_SECRET_KEY)"}`);
console.log(`License records: ${stripe && licenseSecret ? "paid Stripe orders" : "not configured"}`);
console.log(`Email delivery: ${emailClient ? "Resend" : "not configured (manual reset links only)"}`);
console.log(`Accounts: enabled (sessions cookie${cookieSecure ? ", Secure" : ""}; password reset links by email or support)`);
if (emailClient && publicBaseUrl && /^https?:\/\//i.test(publicBaseUrl.trim())) {
  console.log("Email verification: new accounts must verify their email before checkout");
}
console.log(`Price: ${priceCents} ${currency.toUpperCase()} (${productName})`);
console.log(`Download jar: ${MOD_JAR_PATH}${modJarExists ? "" : " (missing)"}`);

if (!process.env.PUBLIC_BASE_URL) {
  console.warn(
    stripe?.mode === "live"
      ? "PUBLIC_BASE_URL is not set; live checkout is blocked until an HTTPS URL is set."
      : "PUBLIC_BASE_URL is not set; checkout redirects will use the request origin."
  );
}
if (!stripeWebhookSecret) {
  console.warn("STRIPE_WEBHOOK_SECRET is not set; /api/stripe/webhook is disabled.");
}
if (!licenseSecret) {
  console.warn("LICENSE_KEY_SECRET is not set; paid orders cannot create licenses or unlock downloads.");
} else if (licenseSecret.length < 32) {
  console.warn("LICENSE_KEY_SECRET is short; use at least 32 random characters and keep it stable.");
}
if (!emailClient) {
  console.warn(
    "Email delivery is not configured; verification emails, password reset links, and purchase confirmations are not sent, and new accounts skip email verification. Set RESEND_API_KEY and EMAIL_FROM, or use admin.js password-reset as the manual fallback."
  );
} else if (!publicBaseUrl) {
  console.warn(
    "PUBLIC_BASE_URL is not set; email links, email verification, and purchase confirmations are disabled until it is set."
  );
}
if (emailClient && publicBaseUrl) {
  const retryTimer = setInterval(async () => {
    try {
      const sent = await app.retryPurchaseEmails();
      if (sent > 0) console.log(`Retried purchase confirmation emails: ${sent} sent.`);
    } catch {
      console.warn("Could not retry failed purchase confirmation emails.");
    }
  }, 60_000);
  if (typeof retryTimer.unref === "function") retryTimer.unref();
}
if (!process.env.ADMIN_TOKEN) {
  console.warn("ADMIN_TOKEN is not set; the admin whitelist API is disabled.");
}
if ((process.env.TRUST_PROXY === "1" || process.env.TRUST_PROXY === "true") && !(process.env.STORE_PROXY_SECRET || "").trim()) {
  console.warn("TRUST_PROXY is on but STORE_PROXY_SECRET is not set; x-bazaarsolved-client-ip is ignored, so buyers share the proxy address for rate limits.");
}
if (stripe && stripe.mode === "unknown") {
  console.warn(
    "STRIPE_SECRET_KEY does not start with sk_live_, sk_test_, rk_live_, or rk_test_; check that it is a valid Stripe API key."
  );
}
const testKeyWarning = testKeyHttpsWarning(stripe?.mode, publicBaseUrl);
if (testKeyWarning) {
  console.warn(testKeyWarning);
}
let testOrderCount = 0;
try {
  testOrderCount = db.query("SELECT COUNT(*) AS total FROM licenses WHERE stripe_session_id LIKE 'cs_test_%'").get()?.total || 0;
} catch {
  testOrderCount = 0;
}
const readiness = checkoutReadiness({
  stripeMode: stripe ? ["live", "test"].includes(stripe.mode) ? stripe.mode : "unknown" : "unconfigured",
  licenseSecret,
  stripeWebhookSecret,
  publicBaseUrl,
  jarAvailable: modJarExists,
  testOrderCount,
});
if (!readiness.ready) {
  const liveMessages = {
    license_secret_missing: "Live checkout is blocked until LICENSE_KEY_SECRET is set.",
    public_base_url_invalid:
      "Live checkout is blocked: set PUBLIC_BASE_URL to a public HTTPS origin with no path, such as https://your-domain.example.",
    jar_missing: "Live checkout is blocked: put the mod jar at MOD_JAR_PATH.",
    webhook_secret_missing:
      "Live checkout is blocked until STRIPE_WEBHOOK_SECRET is set from the live webhook endpoint.",
    test_orders_present: `Live checkout is blocked because the database contains ${testOrderCount} test-mode order(s); use a separate live DATABASE_PATH.`,
  };
  if (stripe && stripe.mode === "live") {
    for (const reason of readiness.reasons) {
      if (liveMessages[reason]) console.warn(liveMessages[reason]);
    }
  }
}
