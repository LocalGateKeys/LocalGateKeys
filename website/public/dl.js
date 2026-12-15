// Counts clicks on app-store / add-on download links: our own counter (/api/dl, no cookies or personal data)
// Owner opt-out: open any page with ?notrack=1 once and this browser is never counted (?notrack=0 undoes it).
// Bump ?v= in layout.html after editing (Cloudflare caches .js).
(function () {
  // [host, path prefix, store]. Matched on the parsed link, so a store name inside a query string never counts.
  var STORES = [
    ["apps.microsoft.com", "/", "microsoft_store"],
    ["apps.apple.com", "/", "app_store"],
    ["play.google.com", "/store", "google_play"],
    ["chromewebstore.google.com", "/", "chrome_web_store"],
    ["microsoftedge.microsoft.com", "/", "edge_addons"],
    ["addons.mozilla.org", "/", "firefox_addons"],
    ["play.google.com", "/apps/testing", "android_beta_optin"],
    ["groups.google.com", "/g/localgatekeys", "android_beta_group"]
  ];
  // The Android testing section of the download page (only on this site, not the help page's Android tab).
  var JOIN_HASHES = { "#android": 1, "#android-beta": 1 };

  function storeOf(href) {
    var u;
    try { u = new URL(href, location.href); } catch (e) { return null; }
    if (u.origin === location.origin) {
      return /\/download(\.html)?$/.test(u.pathname) && JOIN_HASHES[u.hash] ? "android_join_testing" : null;
    }
    if (u.protocol !== "https:") return null;
    for (var i = 0; i < STORES.length; i++) {
      if (u.hostname === STORES[i][0] && u.pathname.indexOf(STORES[i][1]) === 0) return STORES[i][2];
    }
    return null;
  }

  function optedOut() {
    try {
      return localStorage.getItem("lgk_notrack") === "1";
    } catch (e) { return false; }
  }

  try {
    var m = /[?&]notrack=([01])/.exec(location.search);
    if (m) {
      if (m[1] === "1") localStorage.setItem("lgk_notrack", "1"); else localStorage.removeItem("lgk_notrack");
    }
  } catch (e) { /* storage blocked: count normally */ }

  document.addEventListener("click", function (e) {
    var a = e.target.closest && e.target.closest("a[href]");
    if (!a || optedOut()) return;
    var store = storeOf(a.href);
    if (store) {
      var data = { store: store, label: (a.textContent || "").trim().slice(0, 100), page: location.pathname };
      // Google Ads click ID, only when this page was opened from an ad (?gclid=...). Read from the address at
      // click time and never stored in the browser; the server erases it after 90 days.
      var g = /[?&]gclid=([A-Za-z0-9_-]{20,150})(?:&|$)/.exec(location.search);
      if (g) data.gclid = g[1];
      try {
        var body = JSON.stringify(data);
        if (!(navigator.sendBeacon && navigator.sendBeacon("/api/dl", new Blob([body], { type: "application/json" })))) {
          fetch("/api/dl", { method: "POST", body: body, keepalive: true, headers: { "content-type": "application/json" } });
        }
      } catch (err) { /* counting must never break the link */ }
    }
  });
})();
