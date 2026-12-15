/* Recently generated passwords (spec 2026-12-01, G3/G6/G7/G8/G9): the
 * service worker's record_generated / generated_offer / save_generated, the
 * in-memory queue for a locked or closed app, the popup's copy through the app
 * with its fallback, and the Safari background's same messages. */
"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");
const nodeCrypto = require("node:crypto");
const { JSDOM } = require("jsdom");
const { getMessage } = require("./i18n-stub.cjs");

const EXT = path.join(__dirname, "..", "..", "browser-extension");
const read = name => fs.readFileSync(path.join(EXT, name), "utf8");
const TOP = "https://example.test/signup";
const ORIGIN = "https://example.test";
const SECRET = "Gen-3rated!Secret-Value-42";
const ENTRY = "0123456789abcdef";
const NONCE = "ab".repeat(16);
const plain = v => JSON.parse(JSON.stringify(v));
const unrefTimeout = (f, ms) => { const t = setTimeout(f, ms); t.unref?.(); return t; };

// ---- background.js with a fake chrome.*: native replies come from `native(request)`.
function harness({ native = () => ({ ok: true }), tabUrl = TOP, frames: extraFrames = {} } = {}) {
  const id = "testextension";
  const clock = { now: 1_700_000_000_000 };
  class FakeDate extends Date { static now() { return clock.now; } }
  let listener;
  const calls = [], storageWrites = [];
  const frames = { 0: { documentId: "doc-top", url: TOP, documentLifecycle: "active", errorOccurred: false, parentFrameId: -1 }, ...extraFrames };
  const area = name => ({
    get: async () => ({}),
    set: async items => { storageWrites.push({ area: name, items: plain(items) }); },
    remove: async keys => { storageWrites.push({ area: name, remove: plain(keys) }); },
  });
  const tab = { id: 8, url: tabUrl, active: true, discarded: false };
  const chrome = {
    i18n: { getMessage },
    runtime: {
      id, getManifest: () => ({ version: "0.4.14", permissions: [] }), getURL: p => `chrome-extension://${id}/${p}`,
      onMessage: { addListener: f => { listener = f; } },
      sendNativeMessage: (host, req) => { calls.push(plain(req)); return Promise.resolve(native(req)); },
    },
    storage: { local: area("local"), session: area("session"), sync: area("sync") },
    webNavigation: { getFrame: async ({ frameId }) => frames[frameId], onDOMContentLoaded: { addListener() {} }, onCompleted: { addListener() {} }, onHistoryStateUpdated: { addListener() {} } },
    tabs: { get: async () => ({ ...tab }), query: async () => [{ ...tab }], sendMessage: () => Promise.resolve() },
  };
  const context = vm.createContext({ chrome, URL, Map, Set, Promise, setTimeout: unrefTimeout, clearTimeout, Uint8Array, btoa, Date: FakeDate,
    crypto: { randomUUID: () => nodeCrypto.randomUUID(), getRandomValues: a => nodeCrypto.getRandomValues(a) },
    fetch: async () => ({ ok: false }) });
  vm.runInContext(read("api.js"), context);
  vm.runInContext(read("background.js"), context);
  const pageSender = (extra = {}) => ({ id, tab: { id: 8 }, frameId: 0, documentId: "doc-top", url: TOP, ...extra });
  const popupSender = { id, url: `chrome-extension://${id}/popup.html` };
  let op = 0;
  const send = (request, sender) => new Promise(resolve => listener(request, sender, r => resolve(plain(r))));
  const fromPopup = request => send(request, popupSender);
  const fromPage = (request, extra) => send({ origin: ORIGIN, operation_id: `op-${++op}`, user_gesture: true, ...request }, pageSender(extra));
  const settle = () => new Promise(r => setImmediate(r));
  return { calls, storageWrites, clock, tab, fromPopup, fromPage, settle };
}
const records = h => h.calls.filter(c => c.action === "record_generated_browser");

// ---- record_generated from the popup

test("popup copy, app unlocked: the app keeps and copies it, the reply carries its clear time and no value", async () => {
  const h = harness({ native: () => ({ ok: true, recorded: true, clear_seconds: 20 }) });
  const r = await h.fromPopup({ type: "record_generated", value: SECRET, via: "copy", clear: true });
  assert.deepEqual(r, { ok: true, kept: "app", copied: true, clear_seconds: 20 });
  const [sent] = records(h);
  assert.equal(sent.value, SECRET);
  assert.equal(sent.via, "copy");
  assert.equal(sent.clear, true);
  assert.equal(sent.origin, ORIGIN, "the active tab's origin, from the browser");
  assert.equal(JSON.parse(sent.context)[2], ORIGIN);
});

test("popup copy on a page that is not http(s): no origin is sent", async () => {
  const h = harness({ native: () => ({ ok: true, recorded: true, clear_seconds: 0 }), tabUrl: "chrome://newtab/" });
  const r = await h.fromPopup({ type: "record_generated", value: SECRET, via: "copy", clear: true });
  assert.deepEqual(r, { ok: true, kept: "app", copied: true, clear_seconds: 0 });
  assert.equal("origin" in records(h)[0], false);
});

test("popup fill never asks the app to write the clipboard; recorded:false means the popup copies", async () => {
  const h = harness({ native: () => ({ ok: true, recorded: false }) });
  assert.deepEqual(await h.fromPopup({ type: "record_generated", value: SECRET, via: "fill", clear: true }), { ok: true, kept: "app", copied: false });
  assert.equal(records(h)[0].clear, false);
  assert.deepEqual(await h.fromPopup({ type: "record_generated", value: SECRET, via: "copy", clear: true }), { ok: true, kept: "app", copied: false });
});

test("bad values are refused before reaching the app", async () => {
  const h = harness();
  for (const value of ["", "a".repeat(4097), "ab\u0000cd", "line\nbreak", 42, null]) {
    assert.equal((await h.fromPopup({ type: "record_generated", value, via: "copy", clear: true })).ok, false);
  }
  assert.equal((await h.fromPopup({ type: "record_generated", value: SECRET, via: "paste" })).ok, false);
  assert.equal(records(h).length, 0);
});

// ---- the memory queue

test("locked app: kept in memory only, never in any storage area, and sent again on the next ok answer", async () => {
  let locked = true;
  const h = harness({ native: req => req.action === "record_generated_browser" && locked ? { ok: false, error: "locked" } : { ok: true, recorded: true, clear_seconds: 30 } });
  const r = await h.fromPopup({ type: "record_generated", value: SECRET, via: "copy", clear: true });
  assert.deepEqual(r, { ok: true, kept: "memory", copied: false });
  assert.equal(JSON.stringify(h.storageWrites).includes(SECRET), false, "no storage.* write carries the value");
  locked = false;
  await h.fromPopup({ type: "site_logins" }); // any ok answer from the app
  await h.settle(); await h.settle();
  const sent = records(h);
  assert.equal(sent.length, 2, "retried once");
  assert.equal(sent[1].value, SECRET);
  assert.equal(sent[1].clear, false, "a retry never writes the clipboard");
  await h.fromPopup({ type: "site_logins" });
  await h.settle();
  assert.equal(records(h).length, 2, "gone after the app took it");
  assert.equal(JSON.stringify(h.storageWrites).includes(SECRET), false);
});

test("no app installed: kept in memory", async () => {
  // A rejected native call (host not registered).
  const h2 = harness({ native: () => { throw new Error("Specified native messaging host not found."); } });
  const r = await h2.fromPopup({ type: "record_generated", value: SECRET, via: "copy", clear: true });
  assert.equal(r.kept, "memory");
});

test("queue limit: only the 5 newest wait", async () => {
  let locked = true;
  const h = harness({ native: req => req.action === "record_generated_browser" && locked ? { ok: false, error: "locked" } : { ok: true, recorded: true } });
  for (let i = 0; i < 7; i++) {
    h.clock.now += 1000;
    assert.equal((await h.fromPopup({ type: "record_generated", value: `${SECRET}-${i}`, via: "fill" })).kept, "memory");
  }
  locked = false;
  const before = records(h).length;
  await h.fromPopup({ type: "site_logins" });
  for (let i = 0; i < 8; i++) await h.settle();
  assert.deepEqual(records(h).slice(before).map(c => c.value), [2, 3, 4, 5, 6].map(i => `${SECRET}-${i}`));
});

test("queue expiry: a value older than 30 minutes is not sent", async () => {
  let locked = true;
  const h = harness({ native: req => req.action === "record_generated_browser" && locked ? { ok: false, error: "unavailable" } : { ok: true } });
  await h.fromPopup({ type: "record_generated", value: SECRET, via: "fill" });
  h.clock.now += 30 * 60000;
  locked = false;
  await h.fromPopup({ type: "site_logins" });
  await h.settle(); await h.settle();
  assert.equal(records(h).length, 1, "only the first try");
});

test("still locked at the retry: it waits again", async () => {
  const h = harness({ native: req => req.action === "record_generated_browser" ? { ok: false, error: "locked" } : { ok: true } });
  await h.fromPopup({ type: "record_generated", value: SECRET, via: "fill" });
  await h.fromPopup({ type: "site_logins" });
  await h.settle(); await h.settle();
  await h.fromPopup({ type: "site_logins" });
  await h.settle(); await h.settle();
  assert.equal(records(h).length, 3, "first try plus one retry per ok answer");
});

test("old app (unsupported_action): dropped, not kept, never retried", async () => {
  const h = harness({ native: req => req.action === "record_generated_browser" ? { ok: false, error: "unsupported_action" } : { ok: true } });
  const r = await h.fromPopup({ type: "record_generated", value: SECRET, via: "copy", clear: true });
  assert.deepEqual(r, { ok: true, kept: false, copied: false, old_app: true });
  await h.fromPopup({ type: "site_logins" });
  await h.settle(); await h.settle();
  assert.equal(records(h).length, 1);
});

// ---- record_generated from a page (in-page Generate menu)

test("page record: bound to the browser-reported origin, a fill only, no clipboard", async () => {
  const h = harness({ native: () => ({ ok: true, recorded: true, clear_seconds: 30 }) });
  const r = await h.fromPage({ type: "record_generated", value: SECRET, via: "fill", clear: true });
  assert.deepEqual(r, { ok: true, kept: "app", copied: false });
  const [sent] = records(h);
  assert.equal(sent.origin, ORIGIN);
  assert.equal(sent.clear, false);
  assert.deepEqual(JSON.parse(sent.context).slice(0, 3), [8, "doc-top", ORIGIN]);
});

test("page record: origin rules, gesture, frame and via are enforced", async () => {
  const h = harness({ native: () => ({ ok: true, recorded: true }) });
  assert.equal((await h.fromPage({ type: "record_generated", value: SECRET, via: "fill", origin: "https://other.test" })).ok, false, "claimed origin differs");
  assert.equal((await h.fromPage({ type: "record_generated", value: SECRET, via: "fill", origin: "https://example.test." }, { url: "https://example.test./x" })).ok, false, "trailing-dot host");
  assert.equal((await h.fromPage({ type: "record_generated", value: SECRET, via: "fill", origin: "http://example.test" }, { url: "http://example.test/x" })).ok, false, "plain http public site");
  assert.equal((await h.fromPage({ type: "record_generated", value: SECRET, via: "fill" }, { origin: "null" })).ok, false, "opaque-origin document");
  assert.equal((await h.fromPage({ type: "record_generated", value: SECRET, via: "fill", user_gesture: false })).error, "user_gesture_required");
  assert.equal((await h.fromPage({ type: "record_generated", value: SECRET, via: "copy" })).ok, false, "a page cannot ask for a clipboard copy");
  assert.equal((await h.fromPage({ type: "record_generated", value: "x\u0000y", via: "fill" })).ok, false);
  assert.equal(records(h).length, 0);
});

test("page record: refused from a frame of another site", async () => {
  const frames = {
    0: { documentId: "doc-top", url: "https://top.test/", documentLifecycle: "active", errorOccurred: false, parentFrameId: -1 },
    3: { documentId: "doc-frame", url: TOP, documentLifecycle: "active", errorOccurred: false, parentFrameId: 0 },
  };
  const h = harness({ frames, tabUrl: "https://top.test/" });
  const r = await h.fromPage({ type: "record_generated", value: SECRET, via: "fill" }, { frameId: 3, documentId: "doc-frame" });
  assert.equal(r.error, "destination_changed");
  assert.equal(records(h).length, 0);
});

test("page record: a per-tab budget stops a page from flooding the list", async () => {
  const h = harness({ native: () => ({ ok: true, recorded: true }) });
  for (let i = 0; i < 10; i++) assert.equal((await h.fromPage({ type: "record_generated", value: `${SECRET}${i}`, via: "fill" })).ok, true);
  assert.equal((await h.fromPage({ type: "record_generated", value: SECRET, via: "fill" })).error, "rate_limited");
  h.clock.now += 61000;
  assert.equal((await h.fromPage({ type: "record_generated", value: SECRET, via: "fill" })).ok, true);
});

// ---- generated_offer / save_generated

test("offer: only yes/no and an entry id, never a password, even if the app sent one", async () => {
  const h = harness({ native: () => ({ ok: true, offer: true, entry_id: ENTRY, value: SECRET, password: SECRET }) });
  const r = await h.fromPopup({ type: "generated_offer" });
  assert.deepEqual(r, { ok: true, offer: true, offer_id: ENTRY, origin: ORIGIN });
  assert.equal(JSON.stringify(r).includes(SECRET), false);
  const sent = h.calls.find(c => c.action === "generated_offer_browser");
  assert.equal(sent.origin, ORIGIN);
});

test("offer: a malformed entry id, an old app or a locked app shows no offer", async () => {
  assert.deepEqual(await harness({ native: () => ({ ok: true, offer: true, entry_id: "../x" }) }).fromPopup({ type: "generated_offer" }), { ok: true, offer: false });
  assert.deepEqual(await harness({ native: () => ({ ok: false, error: "unsupported_action" }) }).fromPopup({ type: "generated_offer" }), { ok: false, error: "unsupported" });
  assert.deepEqual(await harness({ native: () => ({ ok: false, error: "locked" }) }).fromPopup({ type: "generated_offer" }), { ok: false, error: "locked" });
  assert.deepEqual(await harness({ tabUrl: "http://example.test/" }).fromPopup({ type: "generated_offer" }), { ok: false, error: "unsupported_page" }, "plain-http public site");
});

test("offer is popup-only: a page cannot ask for it", async () => {
  const h = harness({ native: () => ({ ok: true, offer: true, entry_id: ENTRY }) });
  const r = await h.fromPage({ type: "generated_offer" });
  assert.equal(r.ok, false);
  assert.equal(h.calls.length, 0);
});

test("save_generated needs the user's click", async () => {
  const h = harness();
  const r = await h.fromPopup({ type: "save_generated", offer_id: ENTRY });
  assert.equal(r.error, "user_gesture_required");
  assert.equal(h.calls.length, 0);
  assert.equal((await h.fromPopup({ type: "save_generated", offer_id: "nothex", user_gesture: true })).ok, false);
  assert.equal(h.calls.length, 0);
});

test("save_generated: a fresh gesture nonce for the same origin and context, then the save; the reply carries no secret", async () => {
  const h = harness({ native: req => req.action === "begin_gesture_browser" ? { ok: true, gesture_nonce: NONCE } : { ok: true, password: SECRET } });
  const r = await h.fromPopup({ type: "save_generated", offer_id: ENTRY, user_gesture: true });
  assert.deepEqual(r, { ok: true });
  const [begin, save] = h.calls;
  assert.equal(begin.action, "begin_gesture_browser");
  assert.equal(begin.user_gesture, true);
  assert.equal(save.action, "save_generated_browser");
  assert.equal(save.gesture_nonce, NONCE);
  assert.equal(save.entry_id, ENTRY);
  assert.equal(save.origin, ORIGIN);
  assert.equal(save.context, begin.context);
});

test("save_generated from a page is refused", async () => {
  const h = harness();
  const r = await h.fromPage({ type: "save_generated", offer_id: ENTRY });
  assert.equal(r.ok, false);
  assert.equal(h.calls.length, 0);
});

// ---- popup generator: copy through the app, or the popup's own copy

// hang: the worker never answers. heldDelay: timers of that delay are held in
// `held` for the test to fire, instead of waiting on the real clock.
function popup({ reply, delay = 0, hang = false, heldDelay = null }) {
  const html = read("popup.html").replace(/<script[^>]*><\/script>/g, "");
  const dom = new JSDOM(html, { url: "chrome-extension://testextension/popup.html", runScripts: "outside-only" });
  const w = dom.window;
  const writes = [], messages = [];
  const status = { text: "", kind: "" };
  w.navigator.clipboard = { writeText: async v => { writes.push(v); } };
  Object.defineProperty(w.navigator, "clipboard", { value: { writeText: async v => { writes.push(v); } } });
  w.chrome = {
    i18n: { getMessage },
    runtime: {
      id: "testextension", getURL: p => `chrome-extension://testextension/${p}`,
      sendMessage: async m => { messages.push(plain(m)); if (hang) return new Promise(() => {}); if (delay) await new Promise(r => setTimeout(r, delay)); return reply === undefined ? undefined : reply; },
    },
    storage: { local: { get: async d => d, set: async () => {} }, session: { get: async d => d, set: async () => {} } },
  };
  w.setStatus = (text, kind) => { status.text = text; status.kind = kind; };
  w.sendCommand = async () => true;
  w.fetch = async () => ({ text: async () => "" });
  const held = [];
  if (heldDelay !== null) {
    const realSetTimeout = w.setTimeout.bind(w);
    w.setTimeout = (f, ms, ...args) => {
      if (ms !== heldDelay) return realSetTimeout(f, ms, ...args);
      held.push(f);
      return -held.length;
    };
  }
  // One script, so the shim's top-level const is shared like separate <script> tags.
  w.eval([read("api.js"), read("generator.js"), read("popup-generator.js")].join("\n;\n"));
  return { w, writes, messages, status, held, close: () => w.close() };
}
async function clickCopy(p) {
  // The generator needs a value first.
  p.w.document.getElementById("gen-refresh").click();
  await new Promise(r => setTimeout(r, 20));
  const value = p.w.document.getElementById("gen-value").textContent;
  p.w.document.getElementById("gen-copy").click();
  return value;
}
const settleFor = ms => new Promise(r => setTimeout(r, ms));

test("popup copy through the app: the popup does not write the clipboard and names the app's clear time", async () => {
  const p = popup({ reply: { ok: true, kept: "app", copied: true, clear_seconds: 20 } });
  const value = await clickCopy(p);
  await settleFor(30);
  assert.ok(value.length >= 8);
  assert.deepEqual(p.messages.at(-1), { type: "record_generated", value, via: "copy", clear: true });
  assert.deepEqual(p.writes, []);
  assert.equal(p.status.text, "Copied. LocalGateKeys clears it in 20 s.");
  p.close();
});

test("popup copy through the app with auto-clear off says only Copied.", async () => {
  const p = popup({ reply: { ok: true, kept: "app", copied: true, clear_seconds: 0 } });
  await clickCopy(p); await settleFor(30);
  assert.deepEqual(p.writes, []);
  assert.equal(p.status.text, "Copied.");
  p.close();
});

const CLEARS = getMessage("popup_clipboard_clears", ["30"]);
for (const [name, reply, note] of [
  ["app not reachable, kept in memory", { ok: true, kept: "memory", copied: false }, "Open LocalGateKeys to keep this password."],
  ["app not open, not kept", { ok: true, kept: false, copied: false }, "The app is not open, so it could not keep this password."],
  ["old app", { ok: true, kept: false, copied: false, old_app: true }, "The app could not keep it."],
  ["app kept it but did not copy", { ok: true, kept: "app", copied: false }, ""],
  ["no worker reply", undefined, ""],
]) {
  test(`popup copy fallback (${name}): the popup writes the clipboard and starts its 30 s clear`, async () => {
    const p = popup({ reply });
    const value = await clickCopy(p);
    await settleFor(30);
    assert.deepEqual(p.writes, [value]);
    assert.equal(p.status.text, note ? `${CLEARS} ${note}` : CLEARS);
    p.close();
  });
}

test("popup copy: no answer within 1.5 s, the popup writes the clipboard itself", async () => {
  const p = popup({ hang: true, heldDelay: 1500 });
  const value = await clickCopy(p);
  await settleFor(30);
  assert.deepEqual(p.writes, [], "still waiting for the app");
  assert.equal(p.held.length, 1, "one 1.5 s wait is armed");
  p.held[0]();
  await settleFor(30);
  assert.deepEqual(p.writes, [value]);
  assert.equal(p.status.text, CLEARS);
  p.close();
});

test("popup Fill on page records the filled value as a fill", async () => {
  const p = popup({ reply: { ok: true, kept: "app" } });
  p.w.document.getElementById("gen-refresh").click();
  await settleFor(20);
  const value = p.w.document.getElementById("gen-value").textContent;
  p.w.document.getElementById("gen-fill").click();
  await settleFor(20);
  assert.deepEqual(p.messages.at(-1), { type: "record_generated", value, via: "fill", clear: false });
  p.close();
});

// ---- Safari background: the same message, today's behaviour when the handler cannot carry it

function safari(native) {
  const id = "safariext";
  let listener;
  const calls = [];
  const ns = {
    i18n: { getMessage },
    runtime: { id, getManifest: () => ({ version: "0.4.14" }), onMessage: { addListener: f => { listener = f; } }, sendMessage: () => Promise.resolve(),
      sendNativeMessage: (app, m) => { calls.push(plain(m)); return Promise.resolve(native(m)); } },
    tabs: { onUpdated: { addListener() {} }, onRemoved: { addListener() {} }, sendMessage: () => Promise.resolve() },
  };
  const context = vm.createContext({ URL, Map, Set, Promise, setTimeout: unrefTimeout, clearTimeout, Uint8Array, Date,
    crypto: { getRandomValues: a => nodeCrypto.getRandomValues(a) }, browser: ns });
  vm.runInContext(read("api.js"), context);
  vm.runInContext(read("background-safari.js"), context);
  const send = request => new Promise(resolve => listener({ origin: ORIGIN, operation_id: "op-1", user_gesture: true, ...request },
    { id, tab: { id: 8, url: TOP }, frameId: 0, url: TOP }, r => resolve(plain(r))));
  return { calls, send };
}

test("Safari: a handler that does not know the action answers nothing useful; no error, not kept", async () => {
  const s = safari(() => null);
  assert.deepEqual(await s.send({ type: "record_generated", value: SECRET, via: "fill" }), { ok: true, kept: false, copied: false, old_app: true });
  assert.equal(s.calls.at(-1).action, "record_generated_browser");
  assert.equal(s.calls.at(-1).origin, ORIGIN);
});

test("Safari: unavailable keeps it in memory and an ok answer sends it again", async () => {
  let ready = false;
  const s = safari(m => m.action === "record_generated_browser" ? (ready ? { ok: true, recorded: true } : { ok: false, error: "unavailable" }) : { ok: true, status: "new" });
  assert.equal((await s.send({ type: "record_generated", value: SECRET, via: "fill" })).kept, "memory");
  ready = true;
  await s.send({ type: "classify_site_browser" });
  await new Promise(r => setImmediate(r)); await new Promise(r => setImmediate(r));
  assert.equal(s.calls.filter(c => c.action === "record_generated_browser").length, 2);
});

test("Safari: gesture and via are checked", async () => {
  const s = safari(() => ({ ok: true }));
  assert.equal((await s.send({ type: "record_generated", value: SECRET, via: "fill", user_gesture: false })).error, "user_gesture_required");
  assert.equal((await s.send({ type: "record_generated", value: SECRET, via: "copy" })).ok, false);
  assert.equal(s.calls.length, 0);
});
