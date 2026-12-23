(() => {
  "use strict";

  /* ------------------------------------------------------------------ */
  /* Store settings, catalog labels, and support links                  */
  /* ------------------------------------------------------------------ */

  const config = window.BAZAARSOLVED_SITE || {};
  const readText = (value, fallback = "") =>
    typeof value === "string" && value.trim() ? value.trim() : fallback;
  const customerPortalUrl = readText(config.customerPortalUrl);
  const supportEmail = readText(config.supportEmail);
  const supportUrl = readText(config.supportUrl);
  const price = readText(config.price, "$24.99 USD");
  const productName = readText(config.productName, "BazaarSolved Lifetime");

  document.querySelectorAll("[data-price]").forEach((node) => {
    node.textContent = price;
  });
  document.querySelectorAll("[data-checkout-label]").forEach((node) => {
    node.textContent = "Get BazaarSolved — " + price;
  });
  document.querySelectorAll("[data-product-name]").forEach((node) => {
    node.textContent = productName;
  });

  document.querySelectorAll("[data-portal-wrap]").forEach((wrap) => {
    const link = wrap.querySelector("[data-portal-link]");
    if (customerPortalUrl && link) {
      link.href = customerPortalUrl;
      wrap.hidden = false;
    } else {
      wrap.hidden = true;
    }
  });
  document.querySelectorAll("[data-portal-fallback]").forEach((node) => {
    node.hidden = Boolean(customerPortalUrl);
  });

  const supportHref = supportUrl || (supportEmail ? "mailto:" + supportEmail : "");
  document.querySelectorAll("[data-support-link]").forEach((link) => {
    if (supportHref) {
      link.href = supportHref;
      link.textContent = supportUrl ? "Open the support page" : supportEmail;
      link.hidden = false;
    } else {
      link.hidden = true;
    }
  });
  document.querySelectorAll("[data-support-fallback]").forEach((node) => {
    node.hidden = Boolean(supportHref);
  });

  /* ------------------------------------------------------------------ */
  /* Buy buttons open the account dashboard                             */
  /* ------------------------------------------------------------------ */

  document.querySelectorAll("[data-checkout]").forEach((button) => {
    button.addEventListener("click", () => {
      window.location.assign("dashboard.html");
    });
  });
})();
