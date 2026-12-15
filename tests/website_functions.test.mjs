// node --test tests/website_functions.test.mjs : the download counter's gclid handling and the Google Ads export.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import { validClick, onRequestPost, MAX_CLICKS_PER_MINUTE } from "../website/functions/api/dl.js";
import { csvCell, gadsCsv, onRequestGet } from "../website/functions/api/stats.js";

const GCLID = "Cj0KCQiA_example-gclid_1234567890";

test("validClick accepts a good gclid and rejects bad ones", () => {
  const base = { store: "microsoft_store", label: "Get it", page: "/download.html" };
  assert.equal(validClick(base), true);
  assert.equal(validClick({ ...base, gclid: GCLID }), true);
  for (const bad of ["short", "x".repeat(151), "abc,def=ghi;jkl<mno>pqrs", 42, null]) {
    assert.equal(validClick({ ...base, gclid: bad }), false, String(bad));
  }
});

function fakeDb(rows = []) {
  const calls = [];
  const stmt = (sql) => ({
    sql,
    bind(...args) { calls.push({ sql, args }); return this; },
    run: async () => ({}),
    all: async () => ({ results: rows }),
  });
  return { calls, prepare: stmt, batch: async () => [] };
}

test("POST /api/dl stores the gclid", async () => {
  const db = fakeDb();
  const body = JSON.stringify({ store: "app_store", page: "/", gclid: GCLID });
  const request = new Request("https://localgatekeys.app/api/dl", {
    method: "POST", body, headers: { Origin: "https://localgatekeys.app" },
  });
  const r = await onRequestPost({ request, env: { CLICKS: db } });
  assert.equal(r.status, 204);
  assert.equal(boundColumn(db.calls[0], "gclid"), GCLID);
});

// The value bound to a named column of an "INSERT INTO t (a, b, ...) ..." call (values bound in column order).
function boundColumn(call, column) {
  const cols = /INSERT INTO \w+ \(([^)]*)\)/i.exec(call.sql)[1].split(",").map((c) => c.trim());
  assert.ok(cols.includes(column), call.sql);
  return call.args[cols.indexOf(column)];
}

test("POST /api/dl from another origin is refused and writes nothing", async () => {
  const db = fakeDb();
  const body = JSON.stringify({ store: "app_store", page: "/", gclid: GCLID });
  const request = new Request("https://localgatekeys.app/api/dl", {
    method: "POST", body, headers: { Origin: "https://evil.example" },
  });
  const r = await onRequestPost({ request, env: { CLICKS: db } });
  assert.equal(r.status, 403);
  assert.equal(db.calls.length, 0);
});

test("gadsCsv writes Google's click-conversion format in UTC", () => {
  const csv = gadsCsv([{ gclid: GCLID, ts: 1764633600 }]);
  assert.equal(csv, "Parameters:TimeZone=+0000\r\nGoogle Click ID,Conversion Name,Conversion Time\r\n" +
    `${GCLID},Store click,2025-12-02 00:00:00\r\n`);
});

test("GET /api/stats?format=gads needs the key and returns CSV", async () => {
  const env = { STATS_KEY: "secret", CLICKS: fakeDb([{ gclid: GCLID, ts: 1764633600 }]) };
  const url = "https://localgatekeys.app/api/stats?format=gads";
  assert.equal((await onRequestGet({ request: new Request(url), env })).status, 401);
  const auth = { Authorization: "Basic " + btoa("x:secret") };
  const r = await onRequestGet({ request: new Request(url, { headers: auth }), env });
  assert.equal(r.status, 200);
  assert.match(r.headers.get("content-type"), /text\/csv/);
  assert.match(await r.text(), /Store click/);
});

test("GET /api/stats refuses a wrong key", async () => {
  const env = { STATS_KEY: "secret", CLICKS: fakeDb([{ gclid: GCLID, ts: 1764633600 }]) };
  const url = "https://localgatekeys.app/api/stats?format=gads";
  const auth = { Authorization: "Basic " + btoa("x:wrong") };
  const r = await onRequestGet({ request: new Request(url, { headers: auth }), env });
  assert.equal(r.status, 401);
  assert.doesNotMatch(await r.text(), /Store click/);
});

test("GET /api/stats renders its layout from the same-origin stylesheet allowed by CSP", async () => {
  const env = { STATS_KEY: "secret", CLICKS: fakeDb() };
  const auth = { Authorization: "Basic " + btoa("x:secret") };
  const r = await onRequestGet({ request: new Request("https://localgatekeys.app/api/stats", { headers: auth }), env });
  const html = await r.text();
  assert.equal(r.status, 200);
  assert.match(r.headers.get("content-security-policy"), /style-src 'self'/);
  assert.match(html, /<link rel="stylesheet" href="\/styles\.css">/);
  assert.match(html, /<main class="stats-page__main">/);
  assert.doesNotMatch(html, /<style\b|\sstyle=/i);
  const css = fs.readFileSync(new URL("../website/src/static/styles.css", import.meta.url), "utf8");
  assert.match(css, /\.stats-page__main\s*\{[^}]*max-width:\s*900px/s);
});

test("gadsCsv neutralises formula cells and lists each click ID once", () => {
  const csv = gadsCsv([{ gclid: "=X", ts: 0 }, { gclid: "abc", ts: 1 }, { gclid: "abc", ts: 2 }]);
  const rows = csv.split("\r\n").slice(2, -1);
  assert.deepEqual(rows, ["'=X,Store click,1970-01-01 00:00:00", "abc,Store click,1970-01-01 00:00:01"]);
});

test("csvCell prefixes formula starts and quotes separators", () => {
  assert.equal(csvCell("-a,b"), "\"'-a,b\"");
  assert.equal(csvCell("a\"b"), "\"a\"\"b\"");
  assert.equal(csvCell("plain"), "plain");
});

// --- /api/dl site-wide cap, against a real SQLite with the production schema ---
async function sqliteD1() {
  const { DatabaseSync } = await import("node:sqlite");
  const fs = await import("node:fs");
  const db = new DatabaseSync(":memory:");
  db.exec(fs.readFileSync(new URL("../website/clicks-schema.sql", import.meta.url), "utf8"));
  const stmt = (sql, args = []) => ({
    bind: (...a) => stmt(sql, a),
    all: async () => ({ results: db.prepare(sql).all(...args) }),
    run: async () => ({ meta: { changes: db.prepare(sql).run(...args).changes } }),
  });
  return { db, prepare: (sql) => stmt(sql) };
}
const clickPost = (env) => onRequestPost({
  env,
  request: new Request("https://localgatekeys.app/api/dl", {
    method: "POST", body: JSON.stringify({ store: "app_store", page: "/" }), headers: { Origin: "https://localgatekeys.app" },
  }),
});

test("POST /api/dl: a parallel burst stores exactly the site-wide cap", async () => {
  const env = { CLICKS: await sqliteD1() };
  const rs = await Promise.all(Array.from({ length: 100 }, () => clickPost(env)));
  assert.equal(rs.filter((r) => r.status === 204).length, MAX_CLICKS_PER_MINUTE);
  assert.equal(rs.filter((r) => r.status === 429).length, 100 - MAX_CLICKS_PER_MINUTE);
});

test("POST /api/dl: past the cap a click is 429 and not stored; rows older than 60 s do not count", async () => {
  const env = { CLICKS: await sqliteD1() };
  for (let i = 0; i < MAX_CLICKS_PER_MINUTE; i++) assert.equal((await clickPost(env)).status, 204);
  const r = await clickPost(env);
  assert.equal(r.status, 429);
  assert.equal(r.headers.get("Retry-After"), "60");
  assert.equal(env.CLICKS.db.prepare("SELECT COUNT(*) AS n FROM clicks").get().n, MAX_CLICKS_PER_MINUTE);
  env.CLICKS.db.exec("UPDATE clicks SET ts = ts - 61");
  assert.equal((await clickPost(env)).status, 204);
});
