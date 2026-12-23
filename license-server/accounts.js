import { createHash, randomBytes } from "node:crypto";

export const SESSION_COOKIE = "bs_session";
export const SESSION_TTL_SECONDS = 30 * 24 * 60 * 60;
export const PASSWORD_RESET_TTL_SECONDS = 60 * 60;
export const EMAIL_VERIFICATION_TTL_SECONDS = 24 * 60 * 60;
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const OPAQUE_TOKEN_PATTERN = /^[A-Za-z0-9_-]{32,128}$/;

/** Normalizes and validates an account email. Returns the lower-case email or null. */
export function cleanEmail(value) {
  if (typeof value !== "string") return null;
  const email = value.trim().toLowerCase();
  if (!email || email.length > 254 || !EMAIL_PATTERN.test(email)) return null;
  return email;
}

/** Passwords must be 8 to 200 characters. */
export function validPassword(value) {
  return typeof value === "string" && value.length >= 8 && value.length <= 200;
}

export async function hashPassword(password) {
  return Bun.password.hash(password);
}

export async function verifyPassword(password, hash) {
  if (typeof password !== "string" || typeof hash !== "string" || !hash) return false;
  try {
    return await Bun.password.verify(password, hash);
  } catch {
    return false;
  }
}

function newOpaqueToken() {
  return randomBytes(32).toString("base64url");
}

function hashOpaqueToken(token) {
  return createHash("sha256").update(String(token), "utf8").digest("hex");
}

export function newSessionToken() {
  return newOpaqueToken();
}

export function hashSessionToken(token) {
  return hashOpaqueToken(token);
}

/** Normalizes and validates a password reset token. Returns the token or null. */
export function cleanPasswordResetToken(value) {
  if (typeof value !== "string") return null;
  const token = value.trim();
  return OPAQUE_TOKEN_PATTERN.test(token) ? token : null;
}

export function newPasswordResetToken() {
  return newOpaqueToken();
}

export function hashPasswordResetToken(token) {
  return hashOpaqueToken(token);
}

/** Normalizes and validates an email verification token. Returns the token or null. */
export function cleanEmailVerificationToken(value) {
  if (typeof value !== "string") return null;
  const token = value.trim();
  return OPAQUE_TOKEN_PATTERN.test(token) ? token : null;
}

export function newEmailVerificationToken() {
  return newOpaqueToken();
}

export function hashEmailVerificationToken(token) {
  return hashOpaqueToken(token);
}

export function parseCookies(header) {
  const cookies = {};
  if (typeof header !== "string" || !header.trim()) return cookies;
  for (const part of header.split(";")) {
    const index = part.indexOf("=");
    if (index < 0) continue;
    const key = part.slice(0, index).trim();
    const value = part.slice(index + 1).trim();
    if (!key) continue;
    try {
      cookies[key] = decodeURIComponent(value);
    } catch {
      cookies[key] = value;
    }
  }
  return cookies;
}

export function buildSessionCookie(token, { maxAgeSeconds = SESSION_TTL_SECONDS, secure = false } = {}) {
  return `${SESSION_COOKIE}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${Math.max(
    0,
    Math.floor(maxAgeSeconds)
  )}${secure ? "; Secure" : ""}`;
}

export function clearSessionCookie({ secure = false } = {}) {
  return `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0${secure ? "; Secure" : ""}`;
}

/** Formats 32 hex characters as a dashed lower-case Minecraft UUID, or returns null. */
export function formatMinecraftUuid(value) {
  if (typeof value !== "string") return null;
  const hex = value.trim().replace(/-/g, "").toLowerCase();
  if (!/^[0-9a-f]{32}$/.test(hex)) return null;
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/**
 * Looks up a Minecraft Java username at Mojang's public profile endpoint.
 * Returns { status: "ok", uuid, username } or status "not_found"/"unavailable".
 * Signup still works when the lookup is unavailable; no UUID is saved then.
 */
export async function resolveMinecraftProfile(
  username,
  { fetchImpl = fetch, timeoutMs = 5000, apiBase = "https://api.mojang.com" } = {}
) {
  if (typeof username !== "string" || !username.trim() || typeof fetchImpl !== "function") {
    return { status: "unavailable", uuid: null, username: null };
  }
  try {
    const url = `${String(apiBase).replace(/\/+$/, "")}/users/profiles/minecraft/${encodeURIComponent(username.trim())}`;
    const response = await fetchImpl(url, {
      headers: { Accept: "application/json" },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (response.status === 204 || response.status === 404) {
      return { status: "not_found", uuid: null, username: null };
    }
    if (!response.ok) return { status: "unavailable", uuid: null, username: null };
    const data = await response.json();
    const uuid = formatMinecraftUuid(data?.id);
    if (!uuid) return { status: "unavailable", uuid: null, username: null };
    return {
      status: "ok",
      uuid,
      username: typeof data?.name === "string" && data.name.trim() ? data.name.trim() : null,
    };
  } catch {
    return { status: "unavailable", uuid: null, username: null };
  }
}
