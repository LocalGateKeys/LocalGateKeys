// POST /api/dl — counts one download-button click. Body: {"store","label","page","gclid"?}.
// Stores no IP address or cookie: only time, store, button text, page and country, plus the Google Ads click ID
// when the visitor came from an ad (for the Google Ads conversion import, /api/stats?format=gads). The click ID
// is erased by the hourly click-retention Worker after 90 days, Google's import window.
// Accepts only same-site POSTs (Origin, or Referer when Origin is absent) with a known store, a site path and a
// short label (pentest finding W-01). Retention runs independently of click traffic.
// Rate: this function keeps no per-visitor state (no IP is stored), so it cannot limit one client. What it
// does limit is the total: at most MAX_CLICKS_PER_MINUTE rows are written per 60 seconds, site-wide, which
// bounds the D1 writes (the account's D1 quota is shared with other Workers) and the rows a flood can add;
// past it a click is answered 429 and not stored (the visitor's link still opens). A per-IP limit is a
// Cloudflare WAF rate-limiting rule on POST /api/dl, set in the dashboard, not here.
const ORIGIN = "https://localgatekeys.app";
// Keep in step with the STORES table in src/static/dl.js.
const STORES = new Set([
  "microsoft_store", "app_store", "google_play", "chrome_web_store", "edge_addons", "firefox_addons",
  "android_beta_optin", "android_beta_group", "android_join_testing",
]);
const MAX_BODY = 1024;
const MAX_LABEL = 100;
// Site-wide cap on stored clicks per 60 s. Real traffic is a few clicks a minute.
export const MAX_CLICKS_PER_MINUTE = 20;
const PAGE_RE = /^\/[A-Za-z0-9._~\/-]{0,199}$/;
export const GCLID_RE = /^[A-Za-z0-9_-]{20,150}$/;

function sameSite(request) {
  const origin = request.headers.get("Origin");
  if (origin !== null) return origin === ORIGIN;
  const referer = request.headers.get("Referer");
  if (!referer) return false;
  try {
    return new URL(referer).origin === ORIGIN;
  } catch {
    return false;
  }
}

export function validClick(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) return false;
  if (typeof body.store !== "string" || !STORES.has(body.store)) return false;
  if (body.label !== undefined && (typeof body.label !== "string" || body.label.length > MAX_LABEL)) return false;
  if (body.page !== undefined && (typeof body.page !== "string" || !PAGE_RE.test(body.page))) return false;
  if (body.gclid !== undefined && (typeof body.gclid !== "string" || !GCLID_RE.test(body.gclid))) return false;
  return true;
}

export async function onRequestPost({ request, env }) {
  if (!sameSite(request)) return new Response(null, { status: 403 });
  const declared = Number(request.headers.get("Content-Length"));
  if (declared > MAX_BODY) return new Response(null, { status: 413 });
  let body;
  try {
    const text = await request.text();
    if (new TextEncoder().encode(text).length > MAX_BODY) return new Response(null, { status: 413 });
    body = JSON.parse(text);
  } catch {
    return new Response(null, { status: 400 });
  }
  if (!validClick(body)) return new Response(null, { status: 400 });
  const cc = request.cf && request.cf.country;
  const country = typeof cc === "string" && /^[A-Z]{2}$/.test(cc) ? cc : "";
  // One statement: the row is inserted only while fewer than MAX_CLICKS_PER_MINUTE rows are from the last 60 s.
  // D1 runs a database's statements one at a time, so concurrent requests cannot pass the check together. The
  // count reads at most MAX_CLICKS_PER_MINUTE index rows; a refused click writes nothing.
  const now = Math.floor(Date.now() / 1000);
  const result = await env.CLICKS.prepare(
    "INSERT INTO clicks (ts, store, label, page, country, gclid) SELECT ?1, ?2, ?3, ?4, ?5, ?6 " +
      "WHERE (SELECT COUNT(*) FROM (SELECT 1 FROM clicks WHERE ts > ?1 - 60 LIMIT ?7)) < ?7",
  )
    .bind(now, body.store, body.label || "", body.page || "", country, body.gclid || "", MAX_CLICKS_PER_MINUTE)
    .run();
  if (result?.meta?.changes === 0) return new Response(null, { status: 429, headers: { "Retry-After": "60" } });
  return new Response(null, { status: 204 });
}
