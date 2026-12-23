/**
 * BazaarSolved whitelist admin CLI.
 *
 * Usage (from project root):
 *   bun run license-server/admin.js list
 *   bun run license-server/admin.js add <minecraftUsername>
 *   bun run license-server/admin.js enable <minecraftUsername>
 *   bun run license-server/admin.js disable <minecraftUsername>
 *   bun run license-server/admin.js remove <minecraftUsername>
 *   bun run license-server/admin.js license <checkoutSessionId|buyerEmail>
 *   bun run license-server/admin.js password-reset <buyerEmail>
 *   bun run license-server/admin.js resend-purchase <checkoutSessionId>
 *
 * `password-reset` creates a one-time reset link for the website account and
 * prints it as a manual fallback. If RESEND_API_KEY and EMAIL_FROM are set, it
 * also sends the link to the account email automatically. Set PUBLIC_BASE_URL
 * to the public site URL so links point at your domain (default
 * http://127.0.0.1:4790).
 *
 * `resend-purchase` sends the purchase confirmation email again for an active
 * order linked to an account, using the same duplicate check and sender as the
 * server. Set PUBLIC_BASE_URL, RESEND_API_KEY, and EMAIL_FROM first.
 *
 * Uses DATABASE_PATH when set, otherwise the same default file as server.js.
 * Set DATABASE_PATH to the live database when you run support commands against
 * a deployed store.
 */
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createEmailClientFromEnv, sendPasswordResetMessage } from "./email.js";
import { cleanSessionId, cleanUsername, createApp, createPasswordReset, openDatabase } from "./whitelist.js";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const DB_PATH = process.env.DATABASE_PATH || path.join(HERE, "data", "bazaarsolved.sqlite");
const [actionRaw, argRaw] = process.argv.slice(2);
const action = (actionRaw || "list").toLowerCase();
const db = openDatabase(DB_PATH);

const selectByName = db.query(
  "SELECT minecraft_username, license_key_hash, source, active, created_at, updated_at FROM whitelist WHERE minecraft_username = ? COLLATE NOCASE"
);
const insertManual = db.query(
  "INSERT INTO whitelist (minecraft_username, license_key_hash, source, active, created_at, updated_at) VALUES (?, NULL, 'manual', 1, ?, ?)"
);
const updateActive = db.query(
  "UPDATE whitelist SET active = ?, updated_at = ? WHERE minecraft_username = ? COLLATE NOCASE"
);
const deleteByName = db.query("DELETE FROM whitelist WHERE minecraft_username = ? COLLATE NOCASE");
const allRows = db.query(
  "SELECT minecraft_username, source, active, created_at, updated_at FROM whitelist ORDER BY created_at ASC"
);
const selectLicenseByHash = db.query(
  "SELECT license_key_hash, active FROM licenses WHERE license_key_hash = ?"
);
const selectLicenseBySession = db.query(
  "SELECT license_key_hash, stripe_session_id, stripe_payment_intent, customer_email, amount_total, currency, active, user_id, terms_accepted_at, terms_version, created_at, updated_at FROM licenses WHERE stripe_session_id = ?"
);
const selectLicensesByEmail = db.query(
  "SELECT license_key_hash, stripe_session_id, stripe_payment_intent, customer_email, amount_total, currency, active, user_id, terms_accepted_at, terms_version, created_at, updated_at FROM licenses WHERE customer_email = ? ORDER BY created_at DESC LIMIT 25"
);

function show(row) {
  if (!row) {
    console.log("No entry.");
    return;
  }
  console.log(
    `${row.minecraft_username}\t${row.active === 1 ? "active" : "disabled"}\tsource=${row.source}\tupdated=${new Date(
      row.updated_at
    ).toISOString()}`
  );
}

function fail(message) {
  console.error(message);
  process.exit(1);
}

function canEnable(existing) {
  if (!existing || !existing.license_key_hash) return true;
  const license = selectLicenseByHash.get(existing.license_key_hash);
  return Boolean(license && license.active === 1);
}

function formatTermsAccepted(row) {
  return row.terms_accepted_at
    ? new Date(row.terms_accepted_at).toISOString() + (row.terms_version ? ` (version ${row.terms_version})` : "")
    : "(not recorded)";
}

function showLicense(arg) {
  if (!arg) fail("Give a Stripe Checkout Session id or a buyer email address.");
  if (arg.includes("@")) {
    const email = arg.trim().toLowerCase();
    const rows = selectLicensesByEmail.all(email);
    if (!rows.length) {
      console.log("No licenses found for that email.");
      return;
    }
    for (const row of rows) {
      console.log(
        `${row.stripe_session_id}\t${row.active === 1 ? "active" : "disabled"}\t${row.customer_email}\t${row.amount_total} ${String(
          row.currency || ""
        ).toUpperCase()}\taccount=${row.user_id != null ? "#" + row.user_id : "(not linked)"}\tterms=${formatTermsAccepted(row)}\t${new Date(
          row.created_at
        ).toISOString()}`
      );
    }
    return;
  }
  const sessionId = cleanSessionId(arg);
  if (!sessionId) fail("Give a valid Stripe Checkout Session id (cs_test_... or cs_live_...) or a buyer email address.");
  const row = selectLicenseBySession.get(sessionId);
  if (!row) fail(`No license found for ${sessionId}.`);
  console.log(`Session: ${row.stripe_session_id}`);
  console.log(`Status: ${row.active === 1 ? "active" : "disabled"}`);
  console.log(`Email: ${row.customer_email || "(none)"}`);
  console.log(`Account: ${row.user_id != null ? "#" + row.user_id + " (managed in the website dashboard)" : "(not linked)"}`);
  console.log(`Payment: ${row.stripe_payment_intent || "(none)"}`);
  console.log(`Amount: ${row.amount_total} ${String(row.currency || "").toUpperCase()}`);
  console.log(`Created: ${new Date(row.created_at).toISOString()}`);
  console.log(`Terms accepted: ${formatTermsAccepted(row)}`);
}

const now = Date.now();
if (action === "list") {
  const rows = allRows.all();
  if (!rows.length) {
    console.log("Whitelist is empty.");
  } else {
    for (const row of rows) show(row);
  }
} else if (action === "license") {
  showLicense(argRaw);
} else if (action === "resend-purchase") {
  if (!argRaw) fail("Give a Stripe Checkout Session id (cs_test_... or cs_live_...).");
  const sessionId = cleanSessionId(argRaw);
  if (!sessionId) fail("Give a valid Stripe Checkout Session id (cs_test_... or cs_live_...).");
  const emailClient = createEmailClientFromEnv(process.env);
  const publicBaseUrl = (process.env.PUBLIC_BASE_URL || "").trim();
  const app = createApp({
    db,
    stripe: null,
    adminToken: "",
    emailClient,
    publicBaseUrl,
    productName: process.env.PRODUCT_NAME || "BazaarSolved Lifetime",
    currency: process.env.CURRENCY || "usd",
  });
  const result = await app.resendPurchaseEmail(sessionId);
  if (!result.ok) fail(result.error);
  console.log(`Purchase confirmation email sent for ${sessionId}.`);
} else if (action === "password-reset") {
  if (!argRaw) fail("Give the website account email address.");
  const baseUrl = (process.env.PUBLIC_BASE_URL || "http://127.0.0.1:4790").trim();
  const result = createPasswordReset({ db, email: argRaw, baseUrl });
  if (!result.ok) fail(result.body.error);
  console.log(`Account: ${result.body.email}`);
  console.log(`Reset link: ${result.body.resetUrl}`);
  console.log(`Expires: ${new Date(result.body.expiresAt).toISOString()} (one use)`);
  console.log("Send this link only to the email owner. A new link cancels older links.");
  const emailClient = createEmailClientFromEnv(process.env);
  if (!emailClient) {
    console.log("Email: not configured. Send the reset link manually.");
  } else {
    const base = baseUrl.replace(/\/+$/, "");
    const sent = await sendPasswordResetMessage(emailClient, {
      email: result.body.email,
      resetUrl: result.body.resetUrl,
      tokenHash: result.tokenHash,
      supportUrl: `${base}/terms.html#contact`,
    });
    if (sent?.sent) {
      console.log("Email: sent automatically.");
    } else {
      console.log(`Email: not sent (${sent?.error || sent?.code || "email service failed"}). Send the reset link manually.`);
    }
  }
} else {
  const username = cleanUsername(argRaw);
  if (!username) fail("Give a Minecraft username with 3 to 16 letters, numbers, or underscores.");
  const existing = selectByName.get(username);
  if (action === "add") {
    if (existing) {
      if (!canEnable(existing)) {
        fail("That license is disabled. Restore the license after the refund or dispute is resolved before enabling this entry.");
      }
      updateActive.run(1, now, existing.minecraft_username);
      show(selectByName.get(username));
    } else {
      insertManual.run(username, now, now);
      show(selectByName.get(username));
    }
  } else if (action === "enable" || action === "disable") {
    if (!existing) fail(`No whitelist entry for ${username}.`);
    if (action === "enable" && !canEnable(existing)) {
      fail("That license is disabled. Restore the license after the refund or dispute is resolved before enabling this entry.");
    }
    updateActive.run(action === "enable" ? 1 : 0, now, existing.minecraft_username);
    show(selectByName.get(username));
  } else if (action === "remove") {
    if (!existing) fail(`No whitelist entry for ${username}.`);
    deleteByName.run(existing.minecraft_username);
    console.log(`Removed ${existing.minecraft_username} from the whitelist.`);
  } else {
    fail("Action must be list, add, enable, disable, remove, license, password-reset, or resend-purchase.");
  }
}
