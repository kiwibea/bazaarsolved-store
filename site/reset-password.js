(() => {
  "use strict";

  /* ------------------------------------------------------------------ */
  /* Password reset page: one-time link, new password, sign out old     */
  /* ------------------------------------------------------------------ */

  const config = window.BAZAARSOLVED_SITE || {};
  const readText = (value, fallback = "") =>
    typeof value === "string" && value.trim() ? value.trim() : fallback;
  const apiBase = readText(config.apiBase).replace(/\/+$/, "");
  const endpoint = (path) => apiBase + path;
  const TOKEN_PATTERN = /^[A-Za-z0-9_-]{32,128}$/;

  const $ = (id) => document.getElementById(id);
  const node = {
    alert: $("reset-alert"),
    form: $("reset-form"),
    missing: $("reset-missing"),
    success: $("reset-success"),
    password: $("reset-password"),
    confirm: $("reset-confirm"),
    error: $("reset-error"),
    submit: $("reset-submit"),
  };

  if (!node.form) return;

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

  function showMissing(clearUrl = true) {
    node.form.hidden = true;
    node.success.hidden = true;
    node.missing.hidden = false;
    if (clearUrl) clearTokenFromUrl();
  }

  function showForm() {
    node.missing.hidden = true;
    node.success.hidden = true;
    node.form.hidden = false;
  }

  async function handleSubmit(event) {
    event.preventDefault();
    applyMessage(node.error, "");
    applyMessage(node.alert, "");
    const password = node.password.value;
    const confirm = node.confirm.value;
    if (password.length < 8 || password.length > 200) {
      applyMessage(node.error, "Use a password with 8 to 200 characters.", "error");
      node.password.focus();
      return;
    }
    if (password !== confirm) {
      applyMessage(node.error, "The passwords do not match.", "error");
      node.confirm.focus();
      return;
    }
    const idle = node.submit.textContent;
    node.submit.disabled = true;
    node.submit.textContent = "Saving…";
    let response;
    try {
      response = await fetch(endpoint("/api/auth/reset-password"), {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        credentials: "include",
        cache: "no-store",
        body: JSON.stringify({ token, password }),
      });
    } catch {
      node.submit.disabled = false;
      node.submit.textContent = idle;
      applyMessage(
        node.error,
        "Could not reach the BazaarSolved server. Check your connection and try again.",
        "error"
      );
      return;
    }
    let data = null;
    try {
      data = await response.json();
    } catch {
      data = null;
    }
    node.submit.disabled = false;
    node.submit.textContent = idle;
    if (!response.ok) {
      const text =
        (data && data.error) || "Could not update your password right now. Try again.";
      if (data && data.code === "invalid_reset_token") {
        showMissing();
        applyMessage(node.alert, text, "error");
      } else {
        applyMessage(node.error, text, "error");
      }
      return;
    }
    node.password.value = "";
    node.confirm.value = "";
    node.form.hidden = true;
    node.missing.hidden = true;
    node.success.hidden = false;
    clearTokenFromUrl();
    applyMessage(
      node.alert,
      (data && data.message) || "Password updated. Sign in with your new password.",
      "ok"
    );
  }

  node.form.addEventListener("submit", handleSubmit);
  if (!token) showMissing();
  else showForm();
})();
