/* The Mac app answers Chrome, Edge and Firefox too: its errors are readable and the copy no longer sends Mac users to Safari. */
"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");

const EXT = path.join(__dirname, "..", "..", "browser-extension");
const source = fs.readFileSync(path.join(EXT, "background.js"), "utf8");
const shim = fs.readFileSync(path.join(EXT, "api.js"), "utf8");
const LOCALES = fs.readdirSync(path.join(EXT, "_locales"));
const messages = locale => JSON.parse(fs.readFileSync(path.join(EXT, "_locales", locale, "messages.json"), "utf8"));
const TOP = "https://shop.example.test/login";

function harness({ response, platform = "Win32", nativeError } = {}) {
  let listener; const id = "testextension";
  const chrome = {
    i18n: { getMessage: require("./i18n-stub.cjs").getMessage },
    runtime: {
      id, getManifest: () => ({ version: "0.3.3", permissions: ["favicon"] }), getURL: p => `chrome-extension://${id}/${p}`,
      onMessage: { addListener: f => listener = f },
      sendNativeMessage: () => nativeError ? Promise.reject(new Error(nativeError)) : Promise.resolve({ ...response }),
    },
    webNavigation: { getFrame: async () => ({ documentId: "doc-top", url: TOP, documentLifecycle: "active", errorOccurred: false, parentFrameId: -1 }),
      onDOMContentLoaded: { addListener() {} }, onCompleted: { addListener() {} }, onHistoryStateUpdated: { addListener() {} } },
    tabs: { get: async () => ({ active: true, discarded: false }), sendMessage: () => Promise.resolve() },
  };
  const context = vm.createContext({ chrome, navigator: { platform }, URL, Set, Promise, setTimeout, clearTimeout, Uint8Array, btoa, fetch: async () => ({ ok: false }) });
  vm.runInContext(shim, context); vm.runInContext(source, context);
  const sender = { id, tab: { id: 8 }, frameId: 0, documentId: "doc-top", url: TOP };
  return req => new Promise(resolve => listener({ origin: "https://shop.example.test", operation_id: "op-1", user_gesture: true, ...req }, sender, resolve));
}

test("caller_not_allowed gets a readable message in every locale", async () => {
  const send = harness({ response: { ok: false, error: "caller_not_allowed" } });
  const r = await send({ type: "begin_totp_browser" });
  assert.equal(r.error, "caller_not_allowed");
  assert.equal(r.message, messages("en").bg_err_caller_not_allowed.message);
  for (const locale of LOCALES) assert.ok(messages(locale).bg_err_caller_not_allowed?.message?.trim(), locale);
});

test("the popup treats caller_not_allowed as a fault the repair steps fix", () => {
  const popup = fs.readFileSync(path.join(EXT, "popup.js"), "utf8");
  const set = popup.match(/const RESTART_ERRORS = new Set\(\[([^\]]*)\]/);
  assert.ok(set && set[1].includes('"caller_not_allowed"'));
});

test("on a Mac only the app-not-installed text mentions Safari", async () => {
  for (const locale of LOCALES) {
    const m = messages(locale);
    assert.doesNotMatch(m.welcome_intro_mac.message, /Safari/, locale);
    assert.doesNotMatch(m.welcome_step_get_mac.message, /Safari/, locale);
    assert.match(m.bg_host_not_registered_mac.message, /Safari/, locale);
  }
  const missing = "Specified native messaging host not found.";
  const mac = await harness({ platform: "MacIntel", nativeError: missing })({ type: "ping" });
  assert.equal(mac.error, "app_not_installed");
  assert.equal(mac.message, messages("en").bg_host_not_registered_mac.message);
  const pc = await harness({ nativeError: missing })({ type: "ping" });
  assert.equal(pc.message, messages("en").bg_host_not_registered.message);
});
