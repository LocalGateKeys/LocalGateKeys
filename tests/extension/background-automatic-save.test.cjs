/* Service worker: the blocked-site list for save offers ("Never on this site"
 * in a tab, the popup's switch) has one writer, so near-simultaneous changes
 * never drop each other's entries. */
"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");

const EXT = path.join(__dirname, "..", "..", "browser-extension");
const read = name => fs.readFileSync(path.join(EXT, name), "utf8");
const KEY = "automatic_save_blocked_origins";

function harness(initial = []) {
  let listener; const id = "testextension";
  const url = "https://site.test/login";
  const store = { [KEY]: [...initial] };
  // Every storage call yields, so interleaved writers would lose entries.
  const later = value => new Promise(resolve => setTimeout(() => resolve(value), 1));
  const chrome = {
    i18n: { getMessage: require("./i18n-stub.cjs").getMessage },
    runtime: {
      id, getManifest: () => ({ version: "0.4.12", permissions: [] }), getURL: p => `chrome-extension://${id}/${p}`,
      onMessage: { addListener: f => listener = f },
      sendNativeMessage: () => Promise.resolve({ ok: true }),
    },
    storage: { local: {
      get: async defaults => later(JSON.parse(JSON.stringify({ ...defaults, ...store }))),
      set: async values => { await later(); Object.assign(store, JSON.parse(JSON.stringify(values))); },
    } },
    webNavigation: {
      getFrame: async () => ({ documentId: "doc-top", url, documentLifecycle: "active", errorOccurred: false, parentFrameId: -1 }),
      onDOMContentLoaded: { addListener() {} }, onCompleted: { addListener() {} }, onHistoryStateUpdated: { addListener() {} },
    },
    tabs: { get: async () => ({ active: true, discarded: false }), sendMessage: () => Promise.resolve() },
  };
  const context = vm.createContext({ chrome, URL, Set, Map, Promise, setTimeout, clearTimeout, Uint8Array, btoa, fetch: async () => ({ ok: false }) });
  vm.runInContext(read("api.js"), context);
  vm.runInContext(read("background.js"), context);
  const call = (req, sender) => new Promise(resolve => listener(req, sender, r => resolve(JSON.parse(JSON.stringify(r ?? null)))));
  const popup = req => call(req, { id, url: `chrome-extension://${id}/popup.html` });
  const tab = req => call({ origin: "https://site.test", operation_id: "op-1", ...req },
    { id, tab: { id: 8 }, frameId: 0, documentId: "doc-top", url });
  return { store, popup, tab };
}

test("popup switch and Never on this site go through one writer", async () => {
  const h = harness(["https://keep.test"]);
  const replies = await Promise.all([
    h.popup({ type: "automatic_save_popup", origin: "https://other.test", blocked: true }),
    h.tab({ type: "never_site_browser" }),
    h.popup({ type: "automatic_save_popup", origin: "https://keep.test", blocked: false }),
  ]);
  for (const r of replies) assert.equal(r.ok, true);
  assert.deepEqual(h.store[KEY], ["https://other.test", "https://site.test"]);
  // Blocking twice keeps one entry; unblocking a site not listed changes nothing.
  assert.equal((await h.popup({ type: "automatic_save_popup", origin: "https://other.test", blocked: true })).ok, true);
  assert.equal((await h.popup({ type: "automatic_save_popup", origin: "https://none.test", blocked: false })).ok, true);
  assert.deepEqual(h.store[KEY], ["https://other.test", "https://site.test"]);
});

test("popup switch: only an origin and a yes/no are accepted, and only from the popup", async () => {
  const h = harness();
  for (const req of [
    { origin: "https://a.test/path", blocked: true },
    { origin: "not a url", blocked: true },
    { origin: "about:blank", blocked: true },
    // Exact origins of schemes that are not web pages.
    { origin: "ftp://a.test", blocked: true },
    { origin: "ws://a.test", blocked: true },
    { origin: "wss://a.test", blocked: true },
    { origin: "https://a.test", blocked: "yes" },
  ]) assert.deepEqual(await h.popup({ type: "automatic_save_popup", ...req }), { ok: false, error: "invalid_request" }, JSON.stringify(req));
  const fromPage = await h.tab({ type: "automatic_save_popup", blocked: true });
  assert.equal(fromPage.ok, false);
  assert.deepEqual(h.store[KEY], []);
  // Plain http sites are web pages too.
  assert.equal((await h.popup({ type: "automatic_save_popup", origin: "http://plain.test", blocked: true })).ok, true);
  assert.deepEqual(h.store[KEY], ["http://plain.test"]);
});
