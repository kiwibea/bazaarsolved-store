import { createHmac, timingSafeEqual } from "node:crypto";

export const DEFAULT_STRIPE_API_BASE = "https://api.stripe.com";
export const STRIPE_SIGNATURE_TOLERANCE_SECONDS = 300;
const KEY_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

/** Classifies a Stripe API key without exposing it. */
export function stripeKeyMode(secretKey) {
  const key = typeof secretKey === "string" ? secretKey.trim() : "";
  if (!key) return "unconfigured";
  if (/^(?:sk|rk)_live_/.test(key)) return "live";
  if (/^(?:sk|rk)_test_/.test(key)) return "test";
  return "unknown";
}

const KEY_DOMAIN = "bazaarsolved-license-v1:";

/** Error raised by the small Stripe REST client. status 0 means network failure. */
export class StripeError extends Error {
  constructor(message, status = 0, code = "") {
    super(message);
    this.name = "StripeError";
    this.status = status;
    this.code = code;
  }
}

/**
 * Derives a stable internal license value from a Stripe Checkout Session id.
 * Only its SHA-256 hash is saved. The value is recomputed for existing rows,
 * but it is never shown to buyers or accepted from clients.
 */
export function deriveLicenseKey(sessionId, secret) {
  if (typeof sessionId !== "string" || !sessionId.trim() || typeof secret !== "string" || !secret) {
    return "";
  }
  const digest = createHmac("sha256", secret).update(KEY_DOMAIN + sessionId.trim(), "utf8").digest();
  let bits = "";
  for (const byte of digest) {
    bits += byte.toString(2).padStart(8, "0");
    if (bits.length >= 100) break;
  }
  const chars = [];
  for (let i = 0; i < 100; i += 5) {
    chars.push(KEY_ALPHABET[parseInt(bits.slice(i, i + 5), 2)]);
  }
  const groups = [];
  for (let i = 0; i < chars.length; i += 5) {
    groups.push(chars.slice(i, i + 5).join(""));
  }
  return `BS-${groups.join("-")}`;
}

/**
 * Checks the Stripe-Signature header without the Stripe SDK.
 * Signed payload is "<t>.<rawBody>" with HMAC-SHA256 using the endpoint secret.
 * At least one v1 signature must match in constant time and the timestamp must
 * be within five minutes of now. Other schemes (v0, secret, payload) are ignored.
 */
export function verifyStripeSignature({
  rawBody,
  header,
  secret,
  toleranceSeconds = STRIPE_SIGNATURE_TOLERANCE_SECONDS,
  now = Date.now(),
} = {}) {
  if (typeof secret !== "string" || !secret) return false;
  if (typeof rawBody !== "string" || typeof header !== "string" || !header.trim()) return false;
  let timestamp = null;
  const signatures = [];
  for (const part of header.split(",")) {
    const index = part.indexOf("=");
    if (index < 0) continue;
    const key = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    if (key === "t") {
      const parsed = Number(value);
      if (Number.isFinite(parsed)) timestamp = parsed;
    } else if (key === "v1" && value) {
      signatures.push(value);
    }
  }
  if (timestamp === null || signatures.length === 0) return false;
  const expected = createHmac("sha256", secret).update(`${timestamp}.${rawBody}`, "utf8").digest("hex");
  const expectedBytes = Buffer.from(expected, "utf8");
  let matched = false;
  for (const signature of signatures) {
    const candidate = Buffer.from(signature.toLowerCase(), "utf8");
    if (candidate.length === expectedBytes.length && timingSafeEqual(candidate, expectedBytes)) {
      matched = true;
    }
  }
  if (!matched) return false;
  const nowSeconds = Math.floor((Number.isFinite(now) ? now : Date.now()) / 1000);
  const tolerance = Number.isFinite(toleranceSeconds) && toleranceSeconds > 0
    ? toleranceSeconds
    : STRIPE_SIGNATURE_TOLERANCE_SECONDS;
  return Math.abs(nowSeconds - timestamp) <= tolerance;
}

/**
 * Tiny Stripe v1 REST client using fetch only. No SDK dependency.
 * Returns null when no secret key is configured.
 */
export function createStripeClient({
  secretKey = "",
  apiBase = DEFAULT_STRIPE_API_BASE,
  fetchImpl = fetch,
  timeoutMs = 15_000,
} = {}) {
  const key = typeof secretKey === "string" ? secretKey.trim() : "";
  if (!key || typeof fetchImpl !== "function") return null;
  const mode = stripeKeyMode(key);
  const base = String(apiBase || DEFAULT_STRIPE_API_BASE).replace(/\/+$/, "");

  async function request(method, path, form = null) {
    const headers = {
      Authorization: `Bearer ${key}`,
      Accept: "application/json",
      "User-Agent": "BazaarSolved-Store/1.0",
    };
    let body;
    if (form instanceof URLSearchParams) {
      headers["Content-Type"] = "application/x-www-form-urlencoded";
      body = form.toString();
    }
    let response;
    try {
      response = await fetchImpl(base + path, {
        method,
        headers,
        body,
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (error) {
      const timedOut = error?.name === "TimeoutError" || error?.name === "AbortError";
      throw new StripeError(timedOut ? "Stripe request timed out" : "Stripe request failed", 0, "network_error");
    }
    let data = null;
    try {
      data = await response.json();
    } catch {
      data = null;
    }
    if (!response.ok) {
      throw new StripeError(
        data?.error?.message || `Stripe returned HTTP ${response.status}`,
        response.status,
        data?.error?.code || "stripe_error"
      );
    }
    if (!data || typeof data !== "object") {
      throw new StripeError("Stripe returned an invalid response", response.status, "invalid_response");
    }
    return data;
  }

  return {
    mode,
    createCheckoutSession({
      successUrl,
      cancelUrl,
      priceCents,
      currency = "usd",
      productName,
      productDescription = "",
      customerEmail = "",
      clientReferenceId = "",
      metadata = {},
      customText = {},
    } = {}) {
      const form = new URLSearchParams();
      form.set("mode", "payment");
      form.set("success_url", successUrl);
      form.set("cancel_url", cancelUrl);
      if (customerEmail) {
        form.set("customer_email", customerEmail);
      }
      form.set("line_items[0][quantity]", "1");
      form.set("line_items[0][price_data][currency]", String(currency).toLowerCase());
      form.set("line_items[0][price_data][unit_amount]", String(priceCents));
      form.set("line_items[0][price_data][product_data][name]", productName);
      if (productDescription) {
        form.set("line_items[0][price_data][product_data][description]", productDescription);
      }
      if (clientReferenceId) {
        form.set("client_reference_id", clientReferenceId);
      }
      const submitText = typeof customText?.submit === "string" ? customText.submit.trim().slice(0, 1200) : "";
      if (submitText) {
        form.set("custom_text[submit][message]", submitText);
      }
      const afterSubmitText =
        typeof customText?.afterSubmit === "string" ? customText.afterSubmit.trim().slice(0, 1200) : "";
      if (afterSubmitText) {
        form.set("custom_text[after_submit][message]", afterSubmitText);
      }
      const termsAcceptanceText =
        typeof customText?.termsAcceptance === "string" ? customText.termsAcceptance.trim().slice(0, 1200) : "";
      if (termsAcceptanceText) {
        form.set("consent_collection[terms_of_service]", "required");
        form.set("custom_text[terms_of_service_acceptance][message]", termsAcceptanceText);
      }
      for (const [metaKey, metaValue] of Object.entries(metadata || {})) {
        if (metaValue !== undefined && metaValue !== null) {
          form.set(`metadata[${metaKey}]`, String(metaValue));
        }
      }
      return request("POST", "/v1/checkout/sessions", form);
    },
    retrieveCheckoutSession(sessionId) {
      return request("GET", `/v1/checkout/sessions/${encodeURIComponent(sessionId)}`);
    },
    retrieveCharge(chargeId) {
      return request("GET", `/v1/charges/${encodeURIComponent(chargeId)}`);
    },
  };
}
