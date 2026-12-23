(() => {
  "use strict";

  /* ------------------------------------------------------------------ */
  /* Email verification page: one-time link, verify, clear the hash      */
  /* ------------------------------------------------------------------ */

  const config = window.BAZAARSOLVED_SITE || {};
  const readText = (value, fallback = "") =>
    typeof value === "string" && value.trim() ? value.trim() : fallback;
  const apiBase = readText(config.apiBase).replace(/\/+$/, "");
  const endpoint = (path) => apiBase + path;
  const TOKEN_PATTERN = /^[A-Za-z0-9_-]{32,128}$/;

  const $ = (id) => document.getElementById(id);
  const node = {
    alert: $("verify-alert"),
    checking: $("verify-checking"),
    checkingText: $("verify-checking-text"),
    error: $("verify-error"),
    errorText: $("verify-error-text"),
    success: $("verify-success"),
    missing: $("verify-missing"),
  };

  if (!node.checking) return;

  const hashParams = new URLSearchParams(window.location.hash.replace(/^#/, ""));
  const rawToken = (hashParams.get("token") || "").trim();
  const token = TOKEN_PATTERN.test(rawToken) ? rawToken : "";

  const applyMessage = (element, text, kind = "") => {
    if (!element) return;
    element.classList.remove("is-ok", "is-error");
    if (kind === "ok") element.classList.add("is-ok");
    else if (kind === "error") element.classList.add("is-error");
    element.textContent = text || "";
    element.hidden = !text;
  };

  function clearTokenFromUrl() {
    try {
      window.history.replaceState(null, "", window.location.pathname);
    } catch {
      /* history is optional */
    }
  }

  function showState(state) {
    node.checking.hidden = state !== "checking";
    if (node.error) node.error.hidden = state !== "error";
    node.success.hidden = state !== "success";
    node.missing.hidden = state !== "missing";
  }

  function showError(text) {
    if (node.errorText) node.errorText.textContent = text;
    showState("error");
  }

  async function verify() {
    if (!token) {
      showState("missing");
      return;
    }
    showState("checking");
    let response;
    try {
      response = await fetch(endpoint("/api/auth/verify-email"), {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        credentials: "include",
        cache: "no-store",
        body: JSON.stringify({ token }),
      });
    } catch {
      const text = "Could not reach the BazaarSolved server. Check your connection and try again.";
      showError(text);
      applyMessage(node.alert, text, "error");
      return;
    }
    let data = null;
    try {
      data = await response.json();
    } catch {
      data = null;
    }
    if (response.ok) {
      clearTokenFromUrl();
      showState("success");
      applyMessage(node.alert, (data && data.message) || "Email verified. You can now buy BazaarSolved.", "ok");
      return;
    }
    if (data && data.code === "invalid_verification_token") {
      clearTokenFromUrl();
      showState("missing");
      applyMessage(
        node.alert,
        data.error || "This verification link is invalid or has expired. Sign in and request a new link.",
        "error"
      );
      return;
    }
    const message = (data && data.error) || "Could not verify your email right now. Refresh this page to try again.";
    showError(message);
    applyMessage(node.alert, message, "error");
  }

  verify();
})();
