// GET /api/stats — live download-click counts (owner only). ?format=gads returns the clicks that came from a
// Google Ads ad as a Google Ads offline conversion CSV (conversion "Store click"), for a scheduled or manual import. HTTP Basic auth: any username, password = the
// STATS_KEY Pages secret, compared in constant time. The key is never read from the URL (findings W-02, W-03).
// The key is the only protection in code: this function keeps no state, so failed attempts are not counted or
// limited here, and STATS_KEY must be long and random. Limiting attempts is a Cloudflare WAF rate-limiting rule
// (or an Access policy) on /api/stats, set in the dashboard.
const esc = (s) => String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c]));

// Constant time in the secret's content; a length mismatch is folded in instead of returning early.
export function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  let d = a.length ^ b.length;
  for (let i = 0; i < b.length; i++) d |= (i < a.length ? a.charCodeAt(i) : 0) ^ b.charCodeAt(i);
  return d === 0;
}

// Every response carries these. The page needs only the site stylesheet.
const SECURITY_HEADERS = {
  "content-security-policy":
    "default-src 'none'; style-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "x-content-type-options": "nosniff",
  "x-frame-options": "DENY",
  "referrer-policy": "no-referrer",
  "cache-control": "no-store",
  "x-robots-tag": "noindex",
};

function respond(body, status, extra) {
  return new Response(body, { status, headers: { ...SECURITY_HEADERS, ...extra } });
}

// Password from "Authorization: Basic base64(user:password)"; the username is ignored.
function basicPassword(request) {
  const h = request.headers.get("Authorization") || "";
  const m = /^Basic\s+([A-Za-z0-9+/=]+)\s*$/i.exec(h);
  if (!m) return null;
  let decoded;
  try {
    decoded = new TextDecoder().decode(Uint8Array.from(atob(m[1]), (c) => c.charCodeAt(0)));
  } catch {
    return null;
  }
  const i = decoded.indexOf(":");
  return i < 0 ? null : decoded.slice(i + 1);
}

export function authorized(request, env) {
  const pw = basicPassword(request);
  return Boolean(env.STATS_KEY) && pw !== null && safeEqual(pw, env.STATS_KEY);
}

const table = (title, cols, rows) =>
  `<h2>${esc(title)}</h2><table><tr>${cols.map((c) => `<th>${esc(c)}</th>`).join("")}</tr>` +
  (rows.length ? rows.map((r) => `<tr>${r.map((v) => `<td>${esc(v)}</td>`).join("")}</tr>`).join("")
    : `<tr><td colspan="${cols.length}">No clicks yet</td></tr>`) + "</table>";

export const CONVERSION_NAME = "Store click";
const GADS_WINDOW_SECONDS = 90 * 86400;

// A stored value is untrusted (anyone can post to /api/dl): a cell that a spreadsheet would read as a formula
// (= + - @, tab or CR first) gets a leading apostrophe, and separators or quotes get the cell quoted.
export function csvCell(value) {
  let v = String(value);
  if (/^[=+\-@\t\r]/.test(v)) v = "'" + v;
  return /[",\r\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v;
}

// Rows {gclid, ts} (oldest first) -> Google Ads click-conversion CSV, times in UTC. One row per click ID: the
// first click counts, repeats of the same ID are left out.
export function gadsCsv(rows) {
  const t = (ts) => new Date(ts * 1000).toISOString().slice(0, 19).replace("T", " ");
  const seen = new Set();
  const lines = [];
  for (const r of rows) {
    if (seen.has(r.gclid)) continue;
    seen.add(r.gclid);
    lines.push(`${csvCell(r.gclid)},${CONVERSION_NAME},${t(r.ts)}`);
  }
  return ["Parameters:TimeZone=+0000", "Google Click ID,Conversion Name,Conversion Time"]
    .concat(lines).join("\r\n") + "\r\n";
}

export async function onRequestGet({ request, env }) {
  if (!authorized(request, env)) {
    return respond("Authentication required", 401, {
      "content-type": "text/plain; charset=utf-8",
      "www-authenticate": 'Basic realm="stats", charset="UTF-8"',
    });
  }
  const now = Math.floor(Date.now() / 1000);
  if (new URL(request.url).searchParams.get("format") === "gads") {
    const rows = await env.CLICKS.prepare("SELECT gclid, ts FROM clicks WHERE gclid != '' AND ts > ? ORDER BY id")
      .bind(now - GADS_WINDOW_SECONDS).all();
    return respond(gadsCsv(rows.results), 200, { "content-type": "text/csv; charset=utf-8" });
  }
  const db = env.CLICKS;
  const [byStore, recent] = await Promise.all([
    db.prepare(`SELECT store,
        SUM(ts > ?1 - 3600) AS h1, SUM(ts > ?1 - 86400) AS d1, SUM(ts > ?1 - 604800) AS d7, COUNT(*) AS total
        FROM clicks GROUP BY store ORDER BY total DESC`).bind(now).all(),
    db.prepare("SELECT ts, store, label, page, country FROM clicks ORDER BY id DESC LIMIT 50").all(),
  ]);
  const sum = (k) => byStore.results.reduce((a, r) => a + (r[k] || 0), 0);
  const fmt = (ts) => new Date(ts * 1000).toISOString().replace("T", " ").slice(0, 19) + " UTC";
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><meta name="robots" content="noindex">
<meta http-equiv="refresh" content="30"><title>Download clicks</title><link rel="stylesheet" href="/styles.css">
</head><body class="stats-page"><main class="stats-page__main">
<h1>Download clicks</h1><p>Live, refreshes every 30 s. Last hour: ${sum("h1")} · 24 h: ${sum("d1")} · 7 days: ${sum("d7")} · all time: ${sum("total")}</p>
${table("By store", ["Store", "Last hour", "24 h", "7 days", "All time"],
    byStore.results.map((r) => [r.store, r.h1, r.d1, r.d7, r.total]))}
${table("Latest 50 clicks", ["Time", "Store", "Button", "Page", "Country"],
    recent.results.map((r) => [fmt(r.ts), r.store, r.label, r.page, r.country]))}
</main></body></html>`;
  return respond(html, 200, { "content-type": "text/html; charset=utf-8" });
}
