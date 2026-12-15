/* Pentest EXT-1 / EXT-2: the service worker refuses trailing-dot hosts and bounds page-driven
 * pending-save checks (no native request without a capture from the tab; coalescing; a global cap). */
"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");

const EXT = path.join(__dirname, "..", "..", "browser-extension");
const read = name => fs.readFileSync(path.join(EXT, name), "utf8");
const TOP = "https://example.test/login";

function harness({ url = TOP, native, session = {}, safari = false, firefox = false } = {}) {
  let listener; let removed; const calls = [], nudges = [], navListeners = {}; const id = "testextension";
  const frames = { 0: firefox ? { url, errorOccurred: false, parentFrameId: -1 }
    : { documentId: "doc-top", url, documentLifecycle: "active", errorOccurred: false, parentFrameId: -1 } };
  const store = { ...session };
  const chrome = {
    i18n: { getMessage: require("./i18n-stub.cjs").getMessage },
    runtime: {
      id, getManifest: () => ({ version: "0.4.13", permissions: [] }), getURL: p => `chrome-extension://${id}/${p}`,
      onMessage: { addListener: f => listener = f },
      sendNativeMessage: (host, req) => { calls.push(req); return native ? native(req) : Promise.resolve({ ok: true, pending: false }); },
    },
    storage: {
      local: { get: async d => d, set: async () => {} },
      session: { get: async d => ({ ...d, ...store }), set: async v => Object.assign(store, JSON.parse(JSON.stringify(v))) },
    },
    webNavigation: {
      getFrame: async ({ frameId }) => frames[frameId], getAllFrames: async () => [],
      onDOMContentLoaded: { addListener: f => navListeners.dom = f }, onCompleted: { addListener: f => navListeners.completed = f },
      onHistoryStateUpdated: { addListener: f => navListeners.history = f },
    },
    tabs: {
      get: async () => ({ active: true, discarded: false, url }), sendMessage: (tabId, message, options) => { nudges.push({ tabId, message, options }); return Promise.resolve(); },
      onRemoved: { addListener: f => removed = f }, onUpdated: { addListener() {} },
    },
  };
  const context = vm.createContext({ chrome, URL, Set, Map, Promise, setTimeout, clearTimeout, Uint8Array, btoa, crypto: globalThis.crypto, fetch: async () => ({ ok: false }) });
  vm.runInContext(read("api.js"), context);
  vm.runInContext(read(safari ? "background-safari.js" : "background.js"), context);
  const sender = (documentId = "doc-top") => ({ id, tab: { id: 8 }, frameId: 0, ...(firefox ? {} : { documentId }), url });
  const send = (req, who = sender()) => new Promise(resolve => listener({ origin: new URL(url).origin, operation_id: "op1", ...req }, who, r => resolve(r === undefined ? r : JSON.parse(JSON.stringify(r)))));
  return { calls, nudges, navListeners, store, send, sender, removeTab: id => removed(id) };
}
const pendingCalls = h => h.calls.filter(c => c.action === "pending_browser");

test("EXT-2: without a capture from the tab, pending checks never reach the app and nudges are not sent", async () => {
  const h = harness();
  for (let i = 0; i < 50; i++) {
    await h.navListeners.history({ tabId: 8, frameId: 0, url: `${TOP}#${i}` });
    assert.deepEqual(await h.send({ type: "pending_browser" }), { ok: true, pending: false });
  }
  assert.deepEqual(await h.send({ type: "clear_pending_browser" }), { ok: true });
  assert.deepEqual(await h.send({ type: "discard_pending_browser", pending_token: "t" }), { ok: true });
  assert.equal(h.calls.length, 0, "no native request");
  assert.equal(h.nudges.length, 0, "no check_pending_save nudge");
});

test("EXT-2: after a capture the normal save prompt still works; rapid checks of one document are coalesced", async () => {
  const h = harness({ native: req => Promise.resolve(req.action === "pending_browser" ? { ok: true, pending: true, pending_token: "tok", username: "alice", status: "new" } : { ok: true }) });
  await h.send({ type: "capture_browser", username: "alice", password: "pw" });
  await h.navListeners.completed({ tabId: 8, frameId: 0, url: TOP });
  assert.equal(h.nudges.length, 1, "the landing page is asked to check");
  const replies = await Promise.all(Array.from({ length: 20 }, () => h.send({ type: "pending_browser" })));
  assert.ok(replies.every(r => r.pending === true && r.pending_token === "tok"));
  assert.equal(pendingCalls(h).length, 1, "twenty checks, one native request");
  // A save or discard drops the shared reply: the next check asks the app again.
  await h.send({ type: "discard_pending_browser", pending_token: "tok" });
  await h.send({ type: "pending_browser" });
  assert.equal(pendingCalls(h).length, 2);
});

test("EXT-2: at most four pending checks run at once across documents; the rest read nothing waiting", async () => {
  const release = [];
  // Firefox: no documentId, so six documents of the tab differ by their per-document key.
  const h = harness({ firefox: true, native: req => req.action === "pending_browser" ? new Promise(r => release.push(r)) : Promise.resolve({ ok: true }) });
  await h.send({ type: "capture_browser", username: "alice", password: "pw" });
  const waiting = Array.from({ length: 6 }, (_, i) => h.send({ type: "pending_browser", document_key: String(i).repeat(32) }));
  await new Promise(r => setTimeout(r, 20));
  assert.equal(pendingCalls(h).length, 4);
  release.forEach(r => r({ ok: true, pending: false }));
  const replies = await Promise.all(waiting);
  assert.equal(replies.filter(r => r.ok === true && r.pending === false).length, 6);
});

test("EXT-2: the capture mark survives a worker restart (storage.session) and ends with the tab", async () => {
  const first = harness();
  await first.send({ type: "capture_browser", username: "alice", password: "pw" });
  const restarted = harness({ session: first.store });
  await restarted.send({ type: "pending_browser" });
  assert.equal(pendingCalls(restarted).length, 1, "the restarted worker still asks the app");
  restarted.removeTab(8);
  await restarted.send({ type: "pending_browser" }, restarted.sender("doc-next"));
  assert.equal(pendingCalls(restarted).length, 1, "closed tab: answered locally");
});

test("EXT-2: an expired mark (older than the app's 90 s capture lifetime) is ignored", async () => {
  const h = harness({ session: { capture_outstanding_tabs: { 8: Date.now() - 1 } } });
  assert.deepEqual(await h.send({ type: "pending_browser" }), { ok: true, pending: false });
  assert.equal(h.calls.length, 0);
});

test("EXT-1: a trailing-dot host is refused by the worker before any native request", async () => {
  const h = harness({ url: "https://bank.test./login.html" });
  for (const type of ["begin_browser", "begin_totp_browser", "capture_browser", "classify_site_browser"]) {
    const r = await h.send({ type, user_gesture: true, username: "alice", password: "pw" });
    assert.equal(r.ok, false, type);
  }
  assert.equal(h.calls.length, 0);
});

test("EXT-1: the Safari worker refuses a trailing-dot host too", async () => {
  const h = harness({ url: "https://bank.test./login.html", safari: true, native: () => Promise.resolve({ ok: true, status: "new" }) });
  const r = await h.send({ type: "capture_browser", username: "alice", password: "pw", user_gesture: true });
  assert.notEqual(r?.stored, true);
  assert.equal(h.calls.length, 0);
});
