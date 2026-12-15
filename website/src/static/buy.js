// Checkout for LocalGateKeys Pro (the only script on the site; see /buy and _headers).
//
// A random claim token is made in this browser and passed to Paddle as custom
// data (lgk_claim). The licence Worker stores the licence under that token, and
// Paddle sends the buyer to https://<licence host>/license/<token> after paying.
// The token never leaves this browser except to Paddle and the Worker.
//
// Paddle payment links (?_ptxn=txn_...) are refused: Paddle.js would open that
// transaction, whose custom data (and so the licence page) was chosen by
// whoever created it, not by this browser (audit 2026-10-24 M-2).
(function () {
  "use strict";

  var root = document.getElementById("buy");
  var button = document.getElementById("open-checkout");
  var statusLine = document.getElementById("checkout-status");
  var after = document.getElementById("after-purchase");
  var link = document.getElementById("licence-link");
  var KEY = "lgk_claim";
  var TOKEN_RE = /^[A-Za-z0-9_-]{43}$/;

  function setStatus(text) {
    statusLine.textContent = text;
  }

  // Must run before Paddle.Initialize, which opens ?_ptxn= checkouts itself.
  function stripPaymentLink() {
    var url;
    try { url = new URL(window.location.href); } catch (e) { return false; }
    if (!url.searchParams.has("_ptxn")) return false;
    url.searchParams.delete("_ptxn");
    try {
      window.history.replaceState(window.history.state, "", url.pathname + url.search + url.hash);
    } catch (e) {
      window.location.replace(url.pathname + url.search + url.hash);
    }
    return true;
  }

  var hadPaymentLink = stripPaymentLink();

  function newClaim() {
    var bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    var text = "";
    for (var i = 0; i < bytes.length; i++) text += String.fromCharCode(bytes[i]);
    return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  // Keep one token per tab, so reopening the checkout after closing it still
  // leads to the same licence page. Forget it once a purchase completes: the
  // next checkout from this tab (a second PC, a gift) gets a fresh token, so it
  // gets its own licence page instead of the first purchase's (scan F1).
  function claim() {
    var token = null;
    try { token = sessionStorage.getItem(KEY); } catch (e) { token = null; }
    if (!token || !TOKEN_RE.test(token)) {
      token = newClaim();
      try { sessionStorage.setItem(KEY, token); } catch (e) { /* private mode: token lives in memory only */ }
    }
    return token;
  }

  function forgetClaim() {
    try { sessionStorage.removeItem(KEY); } catch (e) { /* nothing stored */ }
  }

  var token = claim();
  var licenceUrl = root.dataset.licenceBase + token;
  var completedClaim = null;

  function rotateClaim() {
    token = claim();
    if (token === completedClaim) {
      // The stored token could not be forgotten: never reuse a paid one.
      token = newClaim();
      try { sessionStorage.setItem(KEY, token); } catch (e) { /* memory only */ }
    }
    licenceUrl = root.dataset.licenceBase + token;
  }

  function showLicenceLink() {
    link.href = licenceUrl;
    after.hidden = false;
  }

  if (!window.Paddle || !window.Paddle.Initialize) {
    setStatus("The checkout could not be loaded. Check that nothing is blocking cdn.paddle.com, reload the page, or email support@localgatekeys.app.");
    return;
  }

  window.Paddle.Initialize({
    token: root.dataset.paddleToken,
    eventCallback: function (event) {
      if (!event || !event.name) return;
      if (event.name === "checkout.completed") {
        var data = event.data || {};
        var paidClaim = data.custom_data ? data.custom_data.lgk_claim : (data.customData ? data.customData.lgk_claim : null);
        // A repeated event for the purchase this page already completed: its link is shown.
        if (completedClaim !== null && paidClaim === completedClaim) return;
        if (paidClaim !== token) {
          // Not the checkout this page opened: never link to a licence page
          // this browser did not choose.
          setStatus("Payment received, but not for the checkout opened on this page. Find your licence at https://licenses.localgatekeys.app/recover with the order number from your receipt, or email support@localgatekeys.app.");
          return;
        }
        // The link (and Paddle's success URL) keep this purchase's token; the
        // next checkout from this tab gets a new one when it opens.
        showLicenceLink();
        completedClaim = token;
        forgetClaim();
        setStatus("Payment received. Taking you to your licence page...");
      } else if (event.name === "checkout.closed") {
        setStatus("Checkout closed. Nothing was charged unless you completed the payment.");
      } else if (event.name === "checkout.error") {
        setStatus("The checkout reported an error. Please try again, or email support@localgatekeys.app.");
      }
    }
  });

  // A sale: the page carries a Paddle discount and the sale's last day (UTC). After that day the
  // checkout opens at the regular price again and the sale line is hidden, even before the site is rebuilt.
  function saleDiscount() {
    var id = root.dataset.discountId;
    var end = Date.parse((root.dataset.saleEnds || "") + "T23:59:59Z");
    return id && isFinite(end) && Date.now() <= end ? id : null;
  }

  var saleNote = document.getElementById("sale-note");
  if (saleNote && !saleDiscount()) saleNote.hidden = true;

  function openCheckout() {
    if (token === completedClaim) rotateClaim();
    var options = {
      items: [{ priceId: root.dataset.priceId, quantity: 1 }],
      customData: { lgk_claim: token },
      settings: {
        displayMode: "overlay",
        locale: "en",
        allowLogout: true,
        successUrl: licenceUrl
      }
    };
    var discount = saleDiscount();
    if (discount) options.discountId = discount;
    window.Paddle.Checkout.open(options);
    setStatus("Checkout open.");
  }

  button.disabled = false;
  button.addEventListener("click", openCheckout);
  if (hadPaymentLink) {
    // Do not open anything automatically from a link someone sent.
    setStatus("Payment links are not used on this site. Use the Open secure checkout button to buy here.");
  } else {
    setStatus("Ready.");
    openCheckout();
  }
})();
