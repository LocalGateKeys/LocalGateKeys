/* 2FA lock: a locked code gets a readable message in every language, and the next click still works. No network. */
"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");

const EXT = path.join(__dirname, "..", "..", "browser-extension");
const source = fs.readFileSync(path.join(EXT, "background.js"), "utf8");
const shim = fs.readFileSync(path.join(EXT, "api.js"), "utf8");
const TOP = "https://shop.example.test/login";

function harness(responses) {
  let listener; const calls = []; const id = "testextension";
  const frames = { 0: { documentId: "doc-top", url: TOP, documentLifecycle: "active", errorOccurred: false, parentFrameId: -1 } };
  const chrome = {
    i18n: { getMessage: require("./i18n-stub.cjs").getMessage },
    runtime: {
      id, getManifest: () => ({ version: "0.3.3", permissions: ["favicon"] }), getURL: p => `chrome-extension://${id}/${p}`,
      onMessage: { addListener: f => listener = f },
      sendNativeMessage: (host, req) => { calls.push(req); return Promise.resolve({ ...(responses[req.action] ?? { ok: true }) }); },
    },
    webNavigation: { getFrame: async ({ frameId }) => frames[frameId], onDOMContentLoaded: { addListener() {} }, onCompleted: { addListener() {} }, onHistoryStateUpdated: { addListener() {} } },
    tabs: { get: async () => ({ active: true, discarded: false }), sendMessage: () => Promise.resolve() },
  };
  const context = vm.createContext({ chrome, URL, Set, Promise, setTimeout, clearTimeout, Uint8Array, btoa, fetch: async () => ({ ok: false }) });
  vm.runInContext(shim, context); vm.runInContext(source, context);
  const sender = { id, tab: { id: 8 }, frameId: 0, documentId: "doc-top", url: TOP };
  const send = (req = {}) => new Promise(resolve => listener({ origin: "https://shop.example.test", operation_id: "op-otp", user_gesture: true, ...req }, sender, resolve));
  return { calls, send };
}

const LOCKED_TEXT = "2FA codes are locked. Unlock them in LocalGateKeys, then click again.";

test("get_totp_browser refused as locked gets the readable 2FA-locked message", async () => {
  const h = harness({ get_totp_browser: { ok: false, error: "totp_locked" } });
  const r = await h.send({ type: "get_totp_browser", grant: "g1", entry_id: "e1" });
  assert.equal(r.ok, false);
  assert.equal(r.error, "totp_locked");
  assert.equal(r.message, LOCKED_TEXT);
  assert.equal("code" in r, false);
});

test("clicking again after unlocking starts a fresh request and gets the code", async () => {
  const responses = { begin_totp_browser: { ok: true, grant: "g1", choices: [{ entry_id: "e1" }] }, get_totp_browser: { ok: false, error: "totp_locked" } };
  const h = harness(responses);
  assert.equal((await h.send({ type: "begin_totp_browser" })).ok, true);
  assert.equal((await h.send({ type: "get_totp_browser", grant: "g1", entry_id: "e1" })).error, "totp_locked");
  responses.get_totp_browser = { ok: true, code: "123456", remaining: 20 };
  assert.equal((await h.send({ type: "begin_totp_browser" })).ok, true);
  const r = await h.send({ type: "get_totp_browser", grant: "g1", entry_id: "e1" });
  assert.equal(r.ok, true);
  assert.equal(r.code, "123456");
  assert.deepEqual(h.calls.map(c => c.action), ["begin_totp_browser", "get_totp_browser", "begin_totp_browser", "get_totp_browser"]);
  assert.equal(h.calls.some(c => /cancel|release/.test(c.action)), false, "a locked reply is not cancelled, so the grant stays usable");
});

test("the content script maps totp_locked to its own text", () => {
  const content = fs.readFileSync(path.join(EXT, "content.js"), "utf8");
  assert.match(content, /totp_locked:tr\("content_err_totp_locked"\)/);
});

test("every language has both 2FA-locked strings", () => {
  const dir = path.join(EXT, "_locales");
  const en = JSON.parse(fs.readFileSync(path.join(dir, "en", "messages.json"), "utf8"));
  for (const lang of fs.readdirSync(dir)) {
    const messages = JSON.parse(fs.readFileSync(path.join(dir, lang, "messages.json"), "utf8"));
    for (const key of ["bg_err_totp_locked", "content_err_totp_locked"]) {
      const text = messages[key]?.message;
      assert.ok(text, `${lang} ${key}`);
      assert.match(text, /LocalGateKeys/, `${lang} ${key} names the app`);
      if (lang !== "en") assert.notEqual(text, en[key].message, `${lang} ${key} is translated`);
    }
  }
});
