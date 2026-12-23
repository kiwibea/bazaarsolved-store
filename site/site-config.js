/*
 * BazaarSolved site settings.
 *
 * The site uses its own accounts (email + password + Minecraft Java username)
 * with an HTTP-only session cookie, plus Stripe (https://stripe.com) for
 * payments. The license-server/ folder creates accounts, creates Stripe
 * Checkout Sessions for signed-in accounts, links paid orders to the account,
 * whitelists the account's Minecraft username, and serves the jar download from
 * the account dashboard.
 *
 * To open the store:
 *   1. Create a Stripe account. Copy your secret key and add a webhook endpoint
 *      for https://your-domain.example/api/stripe/webhook.
 *   2. Start license-server/ with:
 *        STRIPE_SECRET_KEY=sk_live_... or sk_test_...
 *        STRIPE_WEBHOOK_SECRET=whsec_...
 *        LICENSE_KEY_SECRET=<long random secret; keep it stable>
 *        PUBLIC_BASE_URL=https://your-domain.example
 *        PRICE_CENTS=2499
 *        CURRENCY=usd
 *        MOD_JAR_PATH=/path/to/bazaar-radar-1.0.0.jar
 *      Subscribe the webhook to checkout.session.completed,
 *      checkout.session.async_payment_succeeded, charge.refunded, and
 *      charge.dispute.created. Use snapshot events (the Stripe default).
 *   3. Serve site/ from license-server/ (it serves the site and /api/* on one
 *      origin), or set apiBase to the full URL of that server and add this
 *      site's origin to SITE_ORIGIN on the server (cookies need HTTPS and a
 *      matching site setup when the API is on another origin).
 *   4. Keep the price below in sync with PRICE_CENTS and CURRENCY on the server.
 *      Buyers create or sign in to an account on dashboard.html, accept the
 *      warnings and terms there, then go to Stripe Checkout. Stripe returns
 *      them to dashboard.html?checkout=success&session_id=... where the paid
 *      order is confirmed if the webhook has not linked it yet.
 *   5. customerPortalUrl is optional. Paste a Stripe no-code customer portal
 *      login link (Dashboard > Billing > Customer portal) for receipts and
 *      billing, or leave it empty.
 *   6. Set supportEmail (or supportUrl) to a real contact for buyers. Account,
 *      delivery, username-change, and billing help use this contact. Password
 *      reset works by email when the server has RESEND_API_KEY and EMAIL_FROM.
 *      Support can still create a manual link with admin.js password-reset in
 *      license-server/README.md. The admin lookup can find an order by Checkout
 *      Session id or buyer email. When email delivery and PUBLIC_BASE_URL are
 *      set, new accounts verify their email from the link before checkout.
 *      Without email delivery, signup marks the address verified so local
 *      demos still work.
 */
window.BAZAARSOLVED_SITE = {
  apiBase: "",
  customerPortalUrl: "",
  productName: "BazaarSolved Lifetime",
  price: "$24.99 USD",
  supportEmail: "",
  supportUrl: ""
};
