(() => {
  "use strict";

  /* ------------------------------------------------------------------ */
  /* Dashboard account flow: signup, signin, checkout, download          */
  /* ------------------------------------------------------------------ */

  const config = window.BAZAARSOLVED_SITE || {};
  const readText = (value, fallback = "") =>
    typeof value === "string" && value.trim() ? value.trim() : fallback;
  const apiBase = readText(config.apiBase).replace(/\/+$/, "");
  const endpoint = (path) => apiBase + path;
  const price = readText(config.price, "$24.99 USD");
  const PENDING_KEY = "bs_pending_checkout";
  const USERNAME_PATTERN = /^[A-Za-z0-9_]{3,16}$/;

  const $ = (id) => document.getElementById(id);
  const node = {
    alert: $("dashboard-alert"),
    authView: $("auth-view"),
    dashboardView: $("dashboard-view"),
    tabLogin: $("tab-login"),
    tabSignup: $("tab-signup"),
    loginForm: $("login-form"),
    signupForm: $("signup-form"),
    loginEmail: $("login-email"),
    loginPassword: $("login-password"),
    loginError: $("login-error"),
    forgotBtn: $("forgot-btn"),
    forgotPanel: $("forgot-panel"),
    forgotEmail: $("forgot-email"),
    forgotSubmit: $("forgot-submit"),
    forgotMsg: $("forgot-msg"),
    loginSubmit: $("login-submit"),
    signupEmail: $("signup-email"),
    signupPassword: $("signup-password"),
    signupUsername: $("signup-username"),
    signupError: $("signup-error"),
    signupSubmit: $("signup-submit"),
    signOut: $("sign-out"),
    dashboardUsername: $("dashboard-username"),
    dashboardEmail: $("dashboard-email"),
    accessStatus: $("access-status"),
    accessTitle: $("access-title"),
    accessCopy: $("access-copy"),
    downloadError: $("download-error"),
    downloadBtn: $("download-btn"),
    disabledSupport: $("disabled-support"),
    licenseFacts: $("license-facts"),
    accessLinked: $("access-linked"),
    licenseState: $("license-state"),
    buyCard: $("buy-card"),
    ackRules: $("ack-rules"),
    ackTerms: $("ack-terms"),
    buyError: $("buy-error"),
    buyBtn: $("buy-btn"),
    verifyCard: $("verify-card"),
    verifyEmail: $("verify-email"),
    verifyMsg: $("verify-msg"),
    verifyResend: $("verify-resend"),
    verifyEmailForm: $("verify-email-form"),
    verifyNewEmail: $("verify-new-email"),
    verifyPassword: $("verify-password"),
    verifyChangeMsg: $("verify-change-msg"),
    verifyChangeSubmit: $("verify-change-submit"),
    accountEmail: $("account-email"),
    accountUsername: $("account-username"),
    accountUuidRow: $("account-uuid-row"),
    accountUuid: $("account-uuid"),
    minecraftForm: $("minecraft-form"),
    minecraftUsername: $("minecraft-username"),
    minecraftMsg: $("minecraft-msg"),
    minecraftSubmit: $("minecraft-submit"),
  };

  if (!node.authView || !node.dashboardView) return;

  const state = {
    user: null,
    license: null,
    access: { active: false, whitelisted: false, linkedUsername: null },
  };
  let buying = false;
  let pendingSession = null;

  const delay = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  const applyMessage = (element, text, kind = "") => {
    if (!element) return;
    element.classList.remove("is-ok", "is-error");
    if (kind === "ok") element.classList.add("is-ok");
    else if (kind === "error") element.classList.add("is-error");
    element.textContent = text || "";
    element.hidden = !text;
  };

  const setMessage = (element, text, kind = "") => applyMessage(element, text, kind);
  const showAlert = (text, kind = "") => applyMessage(node.alert, text, kind);

  async function request(path, { method = "GET", body } = {}) {
    const headers = { Accept: "application/json" };
    const init = { method, headers, credentials: "include", cache: "no-store" };
    if (body !== undefined) {
      headers["Content-Type"] = "application/json";
      init.body = JSON.stringify(body);
    }
    let response;
    try {
      response = await fetch(endpoint(path), init);
    } catch {
      return {
        ok: false,
        status: 0,
        data: {
          code: "network_error",
          error: "Could not reach the BazaarSolved server. Check your connection and try again.",
        },
      };
    }
    let data = null;
    try {
      data = await response.json();
    } catch {
      data = null;
    }
    return { ok: response.ok, status: response.status, data };
  }

  function setForgotOpen(open) {
    if (!node.forgotPanel || !node.forgotBtn) return;
    node.forgotPanel.hidden = !open;
    node.forgotBtn.setAttribute("aria-expanded", open ? "true" : "false");
    if (open) {
      setMessage(node.forgotMsg, "");
      if (node.forgotEmail && !node.forgotEmail.value.trim() && node.loginEmail?.value.trim()) {
        node.forgotEmail.value = node.loginEmail.value.trim();
      }
    }
  }

  async function handleForgot() {
    if (!node.forgotEmail || !node.forgotSubmit || !node.forgotMsg) return;
    const email = node.forgotEmail.value.trim();
    setMessage(node.forgotMsg, "");
    if (!email || (node.forgotEmail.checkValidity && !node.forgotEmail.checkValidity())) {
      setMessage(node.forgotMsg, "Enter a valid email address for your account.", "error");
      node.forgotEmail.focus();
      return;
    }
    const idle = node.forgotSubmit.textContent;
    node.forgotSubmit.disabled = true;
    node.forgotSubmit.textContent = "Sending…";
    const res = await request("/api/auth/forgot-password", {
      method: "POST",
      body: { email },
    });
    node.forgotSubmit.disabled = false;
    node.forgotSubmit.textContent = idle;
    if (!res.ok || !res.data) {
      setMessage(
        node.forgotMsg,
        (res.data && res.data.error) || "Could not send the reset email right now. Try again or contact support.",
        "error"
      );
      return;
    }
    setMessage(
      node.forgotMsg,
      res.data.message || "If an account uses that email address, a reset link is on its way. Check your inbox and spam folder.",
      "ok"
    );
  }

  function setAuthTab(tab) {
    const isLogin = tab !== "signup";
    node.authView.hidden = false;
    node.dashboardView.hidden = true;
    setForgotOpen(false);
    node.loginForm.hidden = !isLogin;
    node.signupForm.hidden = isLogin;
    [
      [node.tabLogin, isLogin],
      [node.tabSignup, !isLogin],
    ].forEach(([button, active]) => {
      if (!button) return;
      button.classList.toggle("is-active", active);
      button.setAttribute("aria-selected", active ? "true" : "false");
      button.tabIndex = active ? 0 : -1;
    });
    setMessage(node.loginError, "");
    setMessage(node.signupError, "");
  }

  function showAuthView(tab = "login") {
    state.user = null;
    state.license = null;
    state.access = { active: false, whitelisted: false, linkedUsername: null };
    setAuthTab(tab);
  }

  const syncBuyButton = () => {
    if (!node.buyBtn) return;
    node.buyBtn.disabled = buying || !(node.ackRules?.checked && node.ackTerms?.checked);
    node.buyBtn.textContent = buying ? "Opening checkout…" : "Continue to checkout — " + price;
  };

  function renderAccount() {
    const user = state.user;
    if (!user) return;
    const license = state.license;
    const access = state.access || { active: false, whitelisted: false, linkedUsername: null };
    const hasActive = Boolean(access.active);
    const hasLicense = Boolean(license);
    const disabled = hasLicense && !license.active;

    node.dashboardUsername.textContent = user.minecraftUsername || "player";
    node.dashboardEmail.textContent = user.email;
    node.accountEmail.textContent = user.email;
    node.accountUsername.textContent = user.minecraftUsername || "—";
    node.accountUuid.textContent = user.minecraftUuid || "—";
    node.accountUuidRow.hidden = !user.minecraftUuid;
    node.minecraftUsername.value = user.minecraftUsername || "";

    let statusText = "No license yet";
    let statusClass = "";
    let title = "Get BazaarSolved to unlock the mod.";
    let copy =
      "Create your order below to unlock BazaarSolved for " +
      (user.minecraftUsername || "your Minecraft username") +
      ". After payment, the jar download and mod access appear here.";

    if (hasActive && access.whitelisted) {
      statusText = "Access active";
      statusClass = " is-active";
      title = "Your mod access is ready.";
      copy =
        "Minecraft username " +
        user.minecraftUsername +
        " is whitelisted while your license is active. Download the jar, put it in your mods folder with Fabric API, then launch Minecraft 26.2.";
    } else if (hasActive) {
      statusText = "Whitelist sync needed";
      statusClass = " is-warn";
      title = "Your license is active, but this username is not whitelisted.";
      copy = access.linkedUsername
        ? "Your license is linked to " +
          access.linkedUsername +
          " on the whitelist, not " +
          user.minecraftUsername +
          ". Change your Minecraft username to match if that is your account, or contact support."
        : "Your license is active, but this username is not whitelisted yet. Submit your username below to retry the sync. If it still fails, contact support.";
    } else if (disabled) {
      statusText = "Access disabled";
      statusClass = " is-warn";
      title = "This license is disabled.";
      copy =
        "Access is disabled after a refund, dispute, or support action. If you think this is a mistake, contact support with your Stripe receipt.";
    }

    node.accessStatus.textContent = statusText;
    node.accessStatus.className = "license-status" + statusClass;
    node.accessTitle.textContent = title;
    node.accessCopy.textContent = copy;
    node.downloadBtn.hidden = !hasActive;
    node.downloadBtn.disabled = false;
    node.downloadBtn.textContent = "Download BazaarSolved jar";
    if (node.disabledSupport) node.disabledSupport.hidden = !disabled;
    node.licenseFacts.hidden = !hasLicense;
    node.accessLinked.textContent = access.linkedUsername || user.minecraftUsername || "—";
    node.licenseState.textContent = hasActive ? "Active" : disabled ? "Disabled" : "—";
    const needsVerification = user.emailVerified === false && !hasActive && !disabled;
    if (node.verifyCard) {
      node.verifyCard.hidden = !needsVerification;
      if (node.verifyEmail) node.verifyEmail.textContent = user.email || "your email address";
      if (needsVerification) setMessage(node.verifyMsg, "");
    }
    node.buyCard.hidden = hasActive || disabled || needsVerification;
    node.buyError.hidden = true;
    if (!node.buyCard.hidden) syncBuyButton();
  }

  function applyAccount(data) {
    if (!data || !data.user) return;
    state.user = data.user;
    state.license = data.license || null;
    state.access = data.access || { active: false, whitelisted: false, linkedUsername: null };
    node.authView.hidden = true;
    node.dashboardView.hidden = false;
    renderAccount();
  }

  async function loadAccount() {
    const res = await request("/api/account");
    if (res.ok && res.data && res.data.user) {
      applyAccount(res.data);
      return true;
    }
    if (res.status === 401) {
      showAuthView("login");
      return false;
    }
    showAlert(
      (res.data && res.data.error) || "Could not load your account right now. Refresh the page to try again.",
      "error"
    );
    return false;
  }

  function clearPending() {
    pendingSession = null;
    try {
      sessionStorage.removeItem(PENDING_KEY);
    } catch {
      pendingSession = null;
    }
  }

  async function confirmCheckout(sessionId) {
    if (!sessionId) return;
    let res = null;
    for (let attempt = 0; attempt < 5; attempt += 1) {
      res = await request("/api/account/confirm", { method: "POST", body: { sessionId } });
      if (res.ok) break;
      if (
        res.status === 402 &&
        res.data &&
        res.data.code === "not_paid" &&
        attempt < 4
      ) {
        showAlert("Payment received. Waiting for Stripe to confirm your order…", "");
        await delay(2000);
        continue;
      }
      break;
    }

    if (res && res.ok && res.data && res.data.user) {
      clearPending();
      applyAccount(res.data);
      if (res.data.duplicateOrder) {
        showAlert(
          "Your account already has an active license. This extra payment did not add a second license. Contact support with your Stripe receipt.",
          "error"
        );
      } else if (res.data.licenseActive) {
        showAlert(
          "Payment confirmed. Your license is active and your Minecraft username is whitelisted. Download the jar below.",
          "ok"
        );
      } else {
        showAlert(
          "Your order was found, but the license is not active. Contact support with your Stripe receipt.",
          "error"
        );
      }
      return;
    }
    if (res && res.status === 401) {
      setAuthTab("login");
      showAlert("Sign in to finish confirming your order.", "error");
      return;
    }
    if (res && res.status === 403) {
      clearPending();
      await loadAccount();
      showAlert(
        (res.data && res.data.error) || "That checkout belongs to a different account.",
        "error"
      );
      return;
    }
    if (res && res.status === 402) {
      await loadAccount();
      if (state.access && state.access.active) {
        clearPending();
        showAlert(
          "Payment confirmed. Your license is active and your Minecraft username is whitelisted. Download the jar below.",
          "ok"
        );
      } else {
        showAlert(
          "Payment is still processing. If you just paid, refresh this page in a minute or contact support with your Stripe receipt.",
          ""
        );
      }
      return;
    }
    await loadAccount();
    if (state.access && state.access.active) {
      clearPending();
      showAlert(
        "Payment confirmed. Your license is active and your Minecraft username is whitelisted. Download the jar below.",
        "ok"
      );
      return;
    }
    showAlert(
      (res && res.data && res.data.error) ||
        "Could not confirm your order right now. Stripe may still be processing it. Refresh this page in a minute or contact support.",
      "error"
    );
  }

  function readCheckoutReturn() {
    const params = new URLSearchParams(window.location.search);
    const checkout = params.get("checkout");
    const sessionId = params.get("session_id");
    let saved = null;
    try {
      saved = sessionStorage.getItem(PENDING_KEY);
    } catch {
      saved = null;
    }
    if (checkout === "success" && sessionId) {
      pendingSession = sessionId;
      try {
        sessionStorage.setItem(PENDING_KEY, sessionId);
      } catch {
        pendingSession = sessionId;
      }
    } else if (checkout === "success" && saved) {
      pendingSession = saved;
    }
    if (params.has("checkout") || params.has("session_id")) {
      params.delete("checkout");
      params.delete("session_id");
      const query = params.toString();
      try {
        window.history.replaceState(
          null,
          "",
          window.location.pathname + (query ? "?" + query : "") + window.location.hash
        );
      } catch {
        /* history is optional */
      }
    }
    return { checkout };
  }

  async function handleAuthSubmit(kind, event) {
    event.preventDefault();
    const isLogin = kind === "login";
    const errorEl = isLogin ? node.loginError : node.signupError;
    const button = isLogin ? node.loginSubmit : node.signupSubmit;
    setMessage(errorEl, "");
    const payload = isLogin
      ? { email: node.loginEmail.value.trim(), password: node.loginPassword.value }
      : {
          email: node.signupEmail.value.trim(),
          password: node.signupPassword.value,
          minecraftUsername: node.signupUsername.value.trim(),
        };
    if (!payload.email || !payload.password) {
      setMessage(errorEl, "Enter your email and password.", "error");
      return;
    }
    if (!isLogin && !USERNAME_PATTERN.test(payload.minecraftUsername)) {
      setMessage(
        errorEl,
        "Enter your Minecraft Java username with 3 to 16 letters, numbers, or underscores.",
        "error"
      );
      node.signupUsername.focus();
      return;
    }
    const idle = button.textContent;
    button.disabled = true;
    button.textContent = isLogin ? "Signing in…" : "Creating account…";
    const res = await request(isLogin ? "/api/auth/login" : "/api/auth/signup", {
      method: "POST",
      body: payload,
    });
    button.disabled = false;
    button.textContent = idle;
    if (!res.ok || !res.data || !res.data.user) {
      setMessage(
        errorEl,
        (res.data && res.data.error) ||
          (isLogin ? "Could not sign in right now. Try again." : "Could not create the account right now. Try again."),
        "error"
      );
      return;
    }
    node.loginPassword.value = "";
    node.signupPassword.value = "";
    applyAccount(res.data);
    if (!isLogin && res.data.user.emailVerified === false) {
      showAlert(
        res.data.verificationSent === false
          ? "Account created, but we could not send the verification email yet. Use Resend verification email in your dashboard before checkout."
          : "Account created. Check your email and open the verification link before you buy BazaarSolved.",
        ""
      );
    } else {
      showAlert(isLogin ? "Signed in. Welcome back." : "Account created. Your dashboard is ready.", "ok");
    }
    if (pendingSession) await confirmCheckout(pendingSession);
  }

  async function handleLogout() {
    node.signOut.disabled = true;
    const res = await request("/api/auth/logout", { method: "POST" });
    node.signOut.disabled = false;
    if (!res.ok) {
      showAlert("Could not sign out right now. Try again.", "error");
      return;
    }
    clearPending();
    showAuthView("login");
    node.loginPassword.value = "";
    node.signupPassword.value = "";
    showAlert("You are signed out.", "ok");
  }

  async function handleMinecraft(event) {
    event.preventDefault();
    const username = node.minecraftUsername.value.trim();
    if (!USERNAME_PATTERN.test(username)) {
      setMessage(
        node.minecraftMsg,
        "Enter your Minecraft Java username with 3 to 16 letters, numbers, or underscores.",
        "error"
      );
      return;
    }
    setMessage(node.minecraftMsg, "");
    const idle = node.minecraftSubmit.textContent;
    node.minecraftSubmit.disabled = true;
    node.minecraftSubmit.textContent = "Updating…";
    const res = await request("/api/account/minecraft", {
      method: "POST",
      body: { minecraftUsername: username },
    });
    node.minecraftSubmit.disabled = false;
    node.minecraftSubmit.textContent = idle;
    if (!res.ok || !res.data || !res.data.user) {
      setMessage(
        node.minecraftMsg,
        (res.data && res.data.error) || "Could not update your Minecraft username. Try again.",
        "error"
      );
      return;
    }
    applyAccount(res.data);
    const active = Boolean(res.data.access && res.data.access.active);
    const whitelisted = Boolean(res.data.access && res.data.access.whitelisted);
    setMessage(
      node.minecraftMsg,
      whitelisted
        ? "Minecraft username updated and whitelisted."
        : active
          ? "Minecraft username updated, but the whitelist could not be synced. Contact support."
          : "Minecraft username updated.",
      whitelisted || !active ? "ok" : "error"
    );
    showAlert(
      "Minecraft username updated to " + res.data.user.minecraftUsername + ".",
      whitelisted || !active ? "ok" : "error"
    );
  }

  async function handleResendVerification() {
    const email = state.user && state.user.email;
    if (!node.verifyResend || !node.verifyMsg || !email) return;
    const idle = node.verifyResend.textContent;
    node.verifyResend.disabled = true;
    node.verifyResend.textContent = "Sending…";
    setMessage(node.verifyMsg, "");
    const res = await request("/api/auth/resend-verification", {
      method: "POST",
      body: { email },
    });
    node.verifyResend.disabled = false;
    node.verifyResend.textContent = idle;
    if (!res.ok || !res.data) {
      setMessage(
        node.verifyMsg,
        (res.data && res.data.error) || "Could not send a verification email right now. Try again or contact support.",
        "error"
      );
      return;
    }
    setMessage(
      node.verifyMsg,
      res.data.message || "If that account needs email verification, a new verification link is on its way. Check your inbox and spam folder.",
      "ok"
    );
  }

  async function handleChangeEmail(event) {
    event.preventDefault();
    if (!node.verifyEmailForm || !node.verifyNewEmail || !node.verifyPassword || !node.verifyChangeMsg) return;
    const email = node.verifyNewEmail.value.trim();
    const password = node.verifyPassword.value;
    setMessage(node.verifyChangeMsg, "");
    if (!email || (node.verifyNewEmail.checkValidity && !node.verifyNewEmail.checkValidity())) {
      setMessage(node.verifyChangeMsg, "Enter a valid email address.", "error");
      node.verifyNewEmail.focus();
      return;
    }
    if (!password) {
      setMessage(node.verifyChangeMsg, "Enter your account password.", "error");
      node.verifyPassword.focus();
      return;
    }
    const idle = node.verifyChangeSubmit ? node.verifyChangeSubmit.textContent : "";
    if (node.verifyChangeSubmit) {
      node.verifyChangeSubmit.disabled = true;
      node.verifyChangeSubmit.textContent = "Saving…";
    }
    const res = await request("/api/account/email", { method: "POST", body: { email, password } });
    if (node.verifyChangeSubmit) {
      node.verifyChangeSubmit.disabled = false;
      node.verifyChangeSubmit.textContent = idle;
    }
    if (!res.ok || !res.data || !res.data.user) {
      setMessage(
        node.verifyChangeMsg,
        (res.data && res.data.error) || "Could not change your email right now. Try again or contact support.",
        "error"
      );
      return;
    }
    node.verifyPassword.value = "";
    node.verifyNewEmail.value = "";
    applyAccount(res.data);
    setMessage(
      node.verifyChangeMsg,
      res.data.verificationSent === false
        ? "Email changed, but we could not send the new verification link yet. Use Resend verification email."
        : "Email changed. We sent a new verification link to " + res.data.user.email + ".",
      res.data.verificationSent === false ? "error" : "ok"
    );
  }

  async function handleBuy() {
    if (buying) return;
    if (!(node.ackRules && node.ackRules.checked && node.ackTerms && node.ackTerms.checked)) {
      setMessage(node.buyError, "Accept both statements before checkout.", "error");
      return;
    }
    buying = true;
    setMessage(node.buyError, "");
    syncBuyButton();
    const res = await request("/api/checkout", { method: "POST", body: { acceptTerms: true } });
    buying = false;
    if (node.buyCard.hidden) return;
    syncBuyButton();
    if (res.status === 401) {
      setAuthTab("login");
      showAlert("Sign in or create an account before checkout.", "error");
      return;
    }
    if (res.status === 409 && res.data && res.data.code === "already_owned") {
      await loadAccount();
      showAlert(
        "This account already owns BazaarSolved. Your download is in the dashboard.",
        "ok"
      );
      return;
    }
    if (res.status === 403 && res.data && res.data.code === "email_not_verified") {
      await loadAccount();
      showAlert(
        res.data.error ||
          "Verify your email address before checkout. Open the link from your verification email, or resend it from your dashboard.",
        "error"
      );
      return;
    }
    if (!res.ok || !res.data || typeof res.data.url !== "string" || !/^https:\/\//i.test(res.data.url)) {
      setMessage(
        node.buyError,
        (res.data && res.data.error) || "Could not start checkout right now. Try again in a minute.",
        "error"
      );
      return;
    }
    window.location.assign(res.data.url);
  }

  async function handleDownload() {
    node.downloadBtn.disabled = true;
    node.downloadBtn.textContent = "Preparing download…";
    setMessage(node.downloadError, "");
    let response;
    try {
      response = await fetch(endpoint("/api/download"), {
        method: "GET",
        credentials: "include",
        cache: "no-store",
      });
    } catch {
      node.downloadBtn.disabled = false;
      node.downloadBtn.textContent = "Download BazaarSolved jar";
      setMessage(node.downloadError, "Could not reach the download server. Check your connection and try again.", "error");
      return;
    }
    if (!response.ok) {
      let data = null;
      try {
        data = await response.json();
      } catch {
        data = null;
      }
      node.downloadBtn.disabled = false;
      node.downloadBtn.textContent = "Download BazaarSolved jar";
      if (response.status === 401) {
        showAuthView("login");
        showAlert("Sign in to download BazaarSolved.", "error");
        return;
      }
      if (response.status === 403) {
        await loadAccount();
        if (state.license && !state.license.active) {
          showAlert(
            (data && data.error) || "This license is disabled. Contact support for help.",
            "error"
          );
          return;
        }
      }
      setMessage(
        node.downloadError,
        (data && data.error) || "Could not download the jar right now. Try again in a minute.",
        "error"
      );
      return;
    }
    let blob;
    try {
      blob = await response.blob();
    } catch {
      node.downloadBtn.disabled = false;
      node.downloadBtn.textContent = "Download BazaarSolved jar";
      setMessage(node.downloadError, "The download was interrupted. Try again.", "error");
      return;
    }
    const disposition = response.headers.get("content-disposition") || "";
    const match = /filename="?([^";]+)"?/i.exec(disposition);
    const filename = match && match[1] ? match[1] : "bazaar-radar-1.0.0.jar";
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 1500);
    node.downloadBtn.disabled = false;
    node.downloadBtn.textContent = "Download BazaarSolved jar";
    showAlert(
      "Download started: " + filename + ". Put the jar and Fabric API in your mods folder for Minecraft 26.2.",
      "ok"
    );
  }

  function wireEvents() {
    node.tabLogin?.addEventListener("click", () => setAuthTab("login"));
    node.tabSignup?.addEventListener("click", () => setAuthTab("signup"));
    const authTabs = [node.tabLogin, node.tabSignup].filter(Boolean);
    authTabs.forEach((button, index) => {
      button.addEventListener("keydown", (event) => {
        let next = null;
        if (event.key === "ArrowRight" || event.key === "ArrowDown") {
          next = authTabs[(index + 1) % authTabs.length];
        } else if (event.key === "ArrowLeft" || event.key === "ArrowUp") {
          next = authTabs[(index - 1 + authTabs.length) % authTabs.length];
        } else if (event.key === "Home") {
          next = authTabs[0];
        } else if (event.key === "End") {
          next = authTabs[authTabs.length - 1];
        }
        if (!next) return;
        event.preventDefault();
        setAuthTab(next.dataset.authTab);
        next.focus();
      });
    });
    node.loginForm?.addEventListener("submit", (event) => handleAuthSubmit("login", event));
    node.signupForm?.addEventListener("submit", (event) => handleAuthSubmit("signup", event));
    node.forgotBtn?.addEventListener("click", () => setForgotOpen(Boolean(node.forgotPanel?.hidden)));
    node.forgotSubmit?.addEventListener("click", handleForgot);
    node.forgotEmail?.addEventListener("keydown", (event) => {
      if (event.key === "Enter") {
        event.preventDefault();
        handleForgot();
      }
    });
    node.signOut?.addEventListener("click", handleLogout);
    node.minecraftForm?.addEventListener("submit", handleMinecraft);
    node.ackRules?.addEventListener("change", syncBuyButton);
    node.ackTerms?.addEventListener("change", syncBuyButton);
    node.buyBtn?.addEventListener("click", handleBuy);
    node.verifyResend?.addEventListener("click", handleResendVerification);
    node.verifyEmailForm?.addEventListener("submit", handleChangeEmail);
    node.downloadBtn?.addEventListener("click", handleDownload);
  }

  async function init() {
    wireEvents();
    const ret = readCheckoutReturn();
    const signedIn = await loadAccount();
    if (!signedIn) {
      if (pendingSession) {
        showAlert("Sign in or create an account to finish confirming your order.", "");
      } else if (ret.checkout === "cancelled") {
        showAlert("Checkout was cancelled. No payment was taken.", "");
      }
      return;
    }
    if (pendingSession) {
      await confirmCheckout(pendingSession);
    } else if (ret.checkout === "cancelled") {
      showAlert("Checkout was cancelled. No payment was taken.", "");
    }
  }

  init();
})();
