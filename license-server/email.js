const DEFAULT_EMAIL_API_BASE = "https://api.resend.com";
const DEFAULT_TIMEOUT_MS = 8000;

function cleanHeader(value) {
  return typeof value === "string" ? value.replace(/[\r\n]+/g, " ").trim() : "";
}

function cleanUrl(value) {
  const raw = typeof value === "string" ? value.trim() : "";
  return /^https?:\/\//i.test(raw) ? raw : "";
}

export function escapeHtml(value) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/** Formats integer cents as "24.99 USD" for email text. */
export function formatAmount(amountTotal, currency) {
  if (!Number.isInteger(amountTotal)) return "";
  const amount = (amountTotal / 100).toFixed(2);
  const code = typeof currency === "string" && currency.trim() ? currency.trim().toUpperCase() : "";
  return code ? `${amount} ${code}` : amount;
}

/**
 * Creates a small Resend client that sends one email per HTTPS request.
 * Returns null when the API key or sender address is missing so callers can
 * keep manual reset links and support as a fallback.
 */
export function createEmailClient({
  apiKey = "",
  from = "",
  replyTo = "",
  apiBase = DEFAULT_EMAIL_API_BASE,
  fetchImpl = fetch,
  timeoutMs = DEFAULT_TIMEOUT_MS,
} = {}) {
  const key = cleanHeader(apiKey);
  const sender = cleanHeader(from);
  if (!key || !sender || typeof fetchImpl !== "function") return null;
  const base = String(apiBase || DEFAULT_EMAIL_API_BASE).trim().replace(/\/+$/, "") || DEFAULT_EMAIL_API_BASE;
  const reply = cleanHeader(replyTo);

  async function send({ to, subject, text = "", html = "", idempotencyKey = "" } = {}) {
    const recipient = cleanHeader(to);
    const cleanSubject = cleanHeader(subject);
    if (!recipient || !cleanSubject || (!text && !html)) {
      return { sent: false, code: "invalid_email", error: "Email address, subject, and body are required." };
    }
    const payload = { from: sender, to: [recipient], subject: cleanSubject };
    if (text) payload.text = String(text);
    if (html) payload.html = String(html);
    if (reply) payload.reply_to = reply;
    const headers = {
      Authorization: `Bearer ${key}`,
      "Content-Type": "application/json",
    };
    const idempotency = cleanHeader(idempotencyKey);
    if (idempotency) headers["Idempotency-Key"] = idempotency;
    let response;
    try {
      response = await fetchImpl(`${base}/emails`, {
        method: "POST",
        headers,
        body: JSON.stringify(payload),
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch {
      return { sent: false, code: "email_unreachable", error: "Could not reach the email service." };
    }
    let data = null;
    try {
      data = await response.json();
    } catch {
      data = null;
    }
    if (!response.ok) {
      return {
        sent: false,
        code: "email_failed",
        status: response.status,
        error:
          typeof data?.message === "string" && data.message
            ? data.message
            : "The email service rejected the message.",
      };
    }
    return { sent: true, id: typeof data?.id === "string" ? data.id : null };
  }

  return { send, from: sender, replyTo: reply || null };
}

/** Creates the Resend client from server environment variables. */
export function createEmailClientFromEnv(env = process.env) {
  return createEmailClient({
    apiKey: env?.RESEND_API_KEY || "",
    from: env?.EMAIL_FROM || "",
    replyTo: env?.EMAIL_REPLY_TO || "",
    apiBase: env?.EMAIL_API_BASE || undefined,
  });
}

/** Builds and sends a password reset email, returning a safe status object. */
export async function sendPasswordResetMessage(
  client,
  { email = "", resetUrl = "", tokenHash = "", supportUrl = "", expiresMinutes = 60 } = {}
) {
  if (!client || typeof client.send !== "function") {
    return { sent: false, code: "email_not_configured" };
  }
  if (!resetUrl) return { sent: false, code: "invalid_reset_url" };
  const template = buildPasswordResetEmail({ email, resetUrl, expiresMinutes, supportUrl });
  if (!template) return { sent: false, code: "invalid_email_template" };
  try {
    const result = await client.send({
      to: email,
      ...template,
      idempotencyKey: `bazaarradar-reset-${tokenHash || ""}`,
    });
    return result && typeof result === "object"
      ? result
      : { sent: false, code: "email_failed", error: "Email service returned no result." };
  } catch {
    return { sent: false, code: "email_failed", error: "Email send failed." };
  }
}

/** Builds subject, plain text, and HTML for a one-time password reset email. */
export function buildPasswordResetEmail({ email = "", resetUrl = "", expiresMinutes = 60, supportUrl = "" } = {}) {
  const url = cleanUrl(resetUrl);
  if (!url) return null;
  const minutes = Number.isFinite(expiresMinutes) && expiresMinutes > 0 ? Math.round(expiresMinutes) : 60;
  const help = cleanUrl(supportUrl);
  const account = cleanHeader(email);
  const subject = "Reset your BazaarSolved password";
  const lines = [
    `We received a request to reset the password for your BazaarSolved account${account ? ` (${account})` : ""}.`,
    "",
    `Open this one-time link within ${minutes} minutes:`,
    url,
    "",
    "The link works once. Saving a new password signs out all signed-in devices.",
    "If you did not ask for this, ignore this email. Do not share this link.",
  ];
  if (help) lines.push("", `Need help? ${help}`);
  const html = [
    `<p>We received a request to reset the password for your BazaarSolved account${account ? ` (<strong>${escapeHtml(account)}</strong>)` : ""}.</p>`,
    `<p>Open this one-time link within ${minutes} minutes:</p>`,
    `<p><a href="${escapeHtml(url)}">Reset your password</a></p>`,
    "<p>The link works once. Saving a new password signs out all signed-in devices.<br>If you did not ask for this, ignore this email. Do not share this link.</p>",
    help ? `<p>Need help? <a href="${escapeHtml(help)}">Contact support</a></p>` : "",
  ]
    .filter(Boolean)
    .join("\n");
  return { subject, text: lines.join("\n"), html };
}

/** Builds and sends an email verification message, returning a safe status object. */
export async function sendEmailVerificationMessage(
  client,
  { email = "", verifyUrl = "", tokenHash = "", supportUrl = "", expiresHours = 24 } = {}
) {
  if (!client || typeof client.send !== "function") {
    return { sent: false, code: "email_not_configured" };
  }
  if (!verifyUrl) return { sent: false, code: "invalid_verify_url" };
  const template = buildEmailVerificationEmail({ email, verifyUrl, expiresHours, supportUrl });
  if (!template) return { sent: false, code: "invalid_email_template" };
  try {
    const result = await client.send({
      to: email,
      ...template,
      idempotencyKey: `bazaarradar-verify-${tokenHash || ""}`,
    });
    return result && typeof result === "object"
      ? result
      : { sent: false, code: "email_failed", error: "Email service returned no result." };
  } catch {
    return { sent: false, code: "email_failed", error: "Email send failed." };
  }
}

/** Builds subject, plain text, and HTML for a one-time email verification message. */
export function buildEmailVerificationEmail({ email = "", verifyUrl = "", expiresHours = 24, supportUrl = "" } = {}) {
  const url = cleanUrl(verifyUrl);
  if (!url) return null;
  const hours = Number.isFinite(expiresHours) && expiresHours > 0 ? Math.round(expiresHours) : 24;
  const help = cleanUrl(supportUrl);
  const account = cleanHeader(email);
  const subject = "Verify your BazaarSolved email address";
  const lines = [
    `Confirm this email address for your BazaarSolved account${account ? ` (${account})` : ""}.`,
    "",
    `Open this one-time link within ${hours} hours:`,
    url,
    "",
    "You need to verify your email before you can buy BazaarSolved. Purchase confirmations and password reset links are sent to this address.",
    "If you did not create an account, ignore this email. Do not share this link.",
  ];
  if (help) lines.push("", `Need help? ${help}`);
  const html = [
    `<p>Confirm this email address for your BazaarSolved account${account ? ` (<strong>${escapeHtml(account)}</strong>)` : ""}.</p>`,
    `<p>Open this one-time link within ${hours} hours:</p>`,
    `<p><a href="${escapeHtml(url)}">Verify your email</a></p>`,
    "<p>You need to verify your email before you can buy BazaarSolved. Purchase confirmations and password reset links are sent to this address.<br>If you did not create an account, ignore this email. Do not share this link.</p>",
    help ? `<p>Need help? <a href="${escapeHtml(help)}">Contact support</a></p>` : "",
  ]
    .filter(Boolean)
    .join("\n");
  return { subject, text: lines.join("\n"), html };
}

/** Builds subject, plain text, and HTML for a paid order confirmation email. */
export function buildPurchaseConfirmationEmail({
  email = "",
  minecraftUsername = "",
  dashboardUrl = "",
  productName = "BazaarSolved Lifetime",
  amountText = "",
  termsUrl = "",
  supportUrl = "",
} = {}) {
  const dashboard = cleanUrl(dashboardUrl);
  if (!dashboard) return null;
  const product = cleanHeader(productName) || "BazaarSolved Lifetime";
  const username = cleanHeader(minecraftUsername);
  const amount = cleanHeader(amountText);
  const terms = cleanUrl(termsUrl);
  const help = cleanUrl(supportUrl);
  const account = cleanHeader(email);
  const subject = `Your ${product} purchase is confirmed`;
  const lines = [
    "Your payment is confirmed.",
    "",
    `Product: ${product}`,
    ...(amount ? [`Amount: ${amount}`] : []),
    username ? `Minecraft username with access: ${username}` : "Your BazaarSolved account has access.",
    "",
    `Open your dashboard to download the jar: ${dashboard}`,
    account
      ? `Sign in with the email address on your account (${account}).`
      : "Sign in with the email address on your account.",
    "",
    "If you change your Minecraft username, update it in the dashboard before you next launch Minecraft.",
    "All sales are final. No refunds, except where the law requires one. If something is wrong with your delivery, contact support first so we can fix it.",
    "BazaarSolved is a pre-release build; use automation only in your own sandbox.",
  ];
  if (terms) lines.push(`Terms: ${terms}`);
  if (help) lines.push(`Need help? ${help}`);
  const html = [
    "<p>Your payment is confirmed.</p>",
    `<p><strong>Product:</strong> ${escapeHtml(product)}${amount ? `<br><strong>Amount:</strong> ${escapeHtml(amount)}` : ""}${
      username ? `<br><strong>Minecraft username with access:</strong> ${escapeHtml(username)}` : ""
    }</p>`,
    `<p>Open your dashboard to download the jar: <a href="${escapeHtml(dashboard)}">${escapeHtml(dashboard)}</a><br>Sign in with the email address on your account${
      account ? ` (${escapeHtml(account)})` : ""
    }.</p>`,
    "<p>If you change your Minecraft username, update it in the dashboard before you next launch Minecraft.</p>",
    "<p>All sales are final. No refunds, except where the law requires one. If something is wrong with your delivery, contact support first so we can fix it.</p>",
    "<p>BazaarSolved is a pre-release build; use automation only in your own sandbox.</p>",
    terms ? `<p><a href="${escapeHtml(terms)}">Terms of Sale</a></p>` : "",
    help ? `<p>Need help? <a href="${escapeHtml(help)}">Contact support</a></p>` : "",
  ]
    .filter(Boolean)
    .join("\n");
  return { subject, text: lines.join("\n"), html };
}
