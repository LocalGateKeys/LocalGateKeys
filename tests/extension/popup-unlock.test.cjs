/* The popup's Unlock button (2026-12-01): the locked view's main action asks
 * the desktop app for its usual unlock prompt (unlock_app -> unlock_browser),
 * and the service worker takes that request from the popup only. */
"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");
const path = require("node:path");
const nodeCrypto = require("node:crypto");
const { JSDOM } = require("jsdom");
const { fireAnEvent } = require("jsdom/lib/jsdom/living/helpers/events");
const { implForWrapper } = require("jsdom/lib/jsdom/living/generated/utils");
const MouseEventImpl = require("jsdom/lib/jsdom/living/generated/MouseEvent");
const KeyboardEventImpl = require("jsdom/lib/jsdom/living/generated/KeyboardEvent");
const { getMessage } = require("./i18n-stub.cjs");

const EXT = path.join(__dirname, "..", "..", "browser-extension");
const read = name => fs.readFileSync(path.join(EXT, name), "utf8");
const plain = v => JSON.parse(JSON.stringify(v));
const settle = async (n = 6) => { for (let i = 0; i < n; i++) await new Promise(r => setImmediate(r)); };

// ---- popup.html with popup.js and popup-logins.js against a fake service worker.
function popup({ diagnostics = { ok: true, version: "0.4.15", locked: true }, diagnose = null, unlock = null } = {}) {
  const html = read("popup.html").replace(/<script[^>]*><\/script>/g, "");
  const dom = new JSDOM(html, { url: "chrome-extension://testextension/popup.html", runScripts: "outside-only" });
  const w = dom.window;
  const sent = [];
  const state = { locked: diagnostics.locked === true };
  const pending = [];
  w.chrome = {
    i18n: { getMessage },
    runtime: {
      id: "testextension", getURL: p => `chrome-extension://testextension/${p}`,
      sendMessage: async m => {
        sent.push(plain(m));
        if (m.type === "diagnostics") return diagnose ? diagnose(state) : { ...diagnostics, locked: state.locked };
        if (m.type === "site_logins") return state.locked ? { ok: false, error: "locked" } : { ok: true, logins: [{ entry_id: "e1", title: "Example", username: "ada" }] };
        if (m.type === "generated_offer") return { ok: false, error: "unsupported" };
        if (m.type === "unlock_app") {
          if (unlock) return unlock(state);
          return new Promise(resolve => pending.push(reply => { if (reply?.unlocked === true) state.locked = false; resolve(reply); }));
        }
        return { ok: false, error: "unsupported" };
      },
    },
    tabs: {
      query: async () => [{ id: 17, url: "https://example.test/login" }],
      sendMessage: async (_tab, message) => (message.command === "site_state" ? { ok: true, verdict: null } : { ok: true }),
    },
    storage: { local: { get: async d => d, set: async () => {} } },
    scripting: { executeScript: async () => {} },
    webNavigation: { getAllFrames: async () => [] },
  };
  w.close = () => {};
  // One script, so the shim's top-level const is shared like separate <script> tags.
  w.eval([read("api.js"), read("popup.js"), read("popup-logins.js")].join("\n;\n"));
  const $ = id => w.document.getElementById(id);
  const trustedClick = el => fireAnEvent("click", implForWrapper(el), MouseEventImpl, { bubbles: true, cancelable: true });
  const trustedEnter = el => fireAnEvent("keydown", implForWrapper(el), KeyboardEventImpl, { key: "Enter", bubbles: true, cancelable: true });
  const answer = async reply => { const next = pending.shift(); assert.ok(next, "an unlock request is waiting"); next(reply); await settle(); };
  const unlocks = () => sent.filter(m => m.type === "unlock_app");
  return { w, $, sent, state, pending, answer, unlocks, trustedClick, trustedEnter, close: () => w.close() };
}

test("locked: Unlock is the main action, focused, with a screen-reader label", async () => {
  const p = popup();
  await settle();
  const button = p.$("gate-action");
  assert.equal(p.$("logins-gate").hidden, false);
  assert.equal(p.$("logins-ready").hidden, true);
  assert.equal(button.hidden, false);
  assert.equal(button.textContent, getMessage("popup_unlock_app_button"));
  assert.equal(button.getAttribute("aria-label"), getMessage("popup_unlock_app_label"));
  assert.equal(p.$("gate-text").textContent, getMessage("popup_unlock_explain"));
  assert.equal(p.w.document.activeElement, button, "keyboard focus starts on Unlock");
  assert.equal(p.unlocks().length, 0, "opening the popup never asks to unlock");
  p.close();
});

test("click: one request, a waiting state, a second click does nothing, success shows the unlocked popup", async () => {
  const p = popup();
  await settle();
  p.trustedClick(p.$("gate-action"));
  await settle();
  assert.deepEqual(p.unlocks(), [{ type: "unlock_app", user_gesture: true }]);
  assert.equal(p.$("gate-action").textContent, getMessage("popup_unlock_waiting"));
  assert.equal(p.$("gate-action").getAttribute("aria-busy"), "true");
  assert.equal(p.$("gate-action").hasAttribute("aria-label"), false, "the waiting text is what a screen reader reads");
  for (const id of ["fill", "identity", "card", "save"]) assert.equal(p.$(id).disabled, true, id);
  p.trustedClick(p.$("gate-action"));
  p.trustedEnter(p.w.document.body);
  await settle();
  assert.equal(p.unlocks().length, 1, "a second click while waiting sends nothing");
  await p.answer({ ok: true, unlocked: true });
  await settle();
  assert.equal(p.$("chip").dataset.state, "connected");
  assert.equal(p.$("logins-ready").hidden, false);
  assert.equal(p.$("logins-gate").hidden, true);
  assert.equal(p.$("fill").disabled, false);
  assert.equal(p.$("status").textContent, getMessage("popup_unlocked_now"));
  assert.equal(p.$("site-logins").hidden, false, "this site's logins load without reopening the popup");
  assert.equal(p.$("site-logins").textContent.includes("Example"), true);
  assert.equal(p.sent.filter(m => m.type === "diagnostics").length, 2);
  assert.equal(p.sent.filter(m => m.type === "site_logins").length, 2);
  p.close();
});

test("cancel: quietly back to the Unlock button, focused, no error", async () => {
  const p = popup();
  await settle();
  p.trustedClick(p.$("gate-action"));
  await settle();
  await p.answer({ ok: false, unlocked: false, error: "cancelled" });
  const button = p.$("gate-action");
  assert.equal(button.textContent, getMessage("popup_unlock_app_button"));
  assert.equal(button.disabled, false);
  assert.equal(button.getAttribute("aria-busy"), "false");
  assert.equal(p.$("status").textContent, "");
  assert.equal(p.w.document.activeElement, button);
  assert.equal(p.$("chip").dataset.state, "locked");
  assert.equal(p.sent.filter(m => m.type === "diagnostics").length, 1, "a cancel needs no new check");
  p.trustedClick(button);
  await settle();
  assert.equal(p.unlocks().length, 2, "the button works again");
  p.close();
});

test("Enter on the locked view unlocks, with the key press as the gesture", async () => {
  const p = popup();
  await settle();
  p.w.document.activeElement.blur();
  p.trustedEnter(p.w.document.body);
  await settle();
  assert.deepEqual(p.unlocks(), [{ type: "unlock_app", user_gesture: true }]);
  p.close();
});

test("an older app (unsupported_action): the button goes, the earlier locked view stays, no error", async () => {
  const p = popup({ unlock: () => ({ ok: false, unlocked: false, error: "unsupported_action" }) });
  await settle();
  p.trustedClick(p.$("gate-action"));
  await settle();
  assert.equal(p.$("gate-action").textContent, getMessage("popup_unlock_button"), "the earlier Unlock and fill button");
  assert.notEqual(p.$("gate-action").textContent, getMessage("popup_unlock_app_button"));
  assert.equal(p.$("gate-action").hasAttribute("aria-label"), false);
  assert.equal(p.$("gate-text").textContent, getMessage("popup_unlock_explain"));
  assert.equal(p.$("status").textContent, "", "no error toast");
  p.trustedClick(p.$("gate-action"));
  await settle();
  assert.equal(p.unlocks().length, 1, "the earlier button starts a fill, not another unlock request");
  p.close();
});

test("an app already known not to support it shows the earlier locked view from the start", async () => {
  const p = popup({ diagnostics: { ok: true, version: "0.4.14", locked: true, unlock_supported: false } });
  await settle();
  assert.equal(p.$("gate-action").textContent, getMessage("popup_unlock_button"));
  p.close();
});

test("integration paused: the reason is shown and the Unlock button goes", async () => {
  const p = popup({ unlock: () => ({ ok: false, unlocked: false, error: "integration_disabled" }) });
  await settle();
  p.trustedClick(p.$("gate-action"));
  await settle();
  assert.equal(p.$("status").textContent, getMessage("popup_integration_disabled"));
  assert.notEqual(p.$("gate-action").textContent, getMessage("popup_unlock_app_button"));
  assert.equal(p.$("gate-action").textContent, getMessage("popup_unlock_button"), "the earlier locked view");
  assert.equal(p.unlocks().length, 1);
  p.close();
});

test("busy and cool-down replies explain themselves and keep the button", async () => {
  for (const [error, key] of [["busy", "popup_cmd_busy"], ["rate_limited", "popup_unlock_wait_retry"], ["not_available", "popup_unlock_unavailable"]]) {
    const p = popup({ unlock: () => ({ ok: false, unlocked: false, error }) });
    await settle();
    p.trustedClick(p.$("gate-action"));
    await settle();
    assert.equal(p.$("status").textContent, getMessage(key), error);
    assert.equal(p.$("gate-action").textContent, getMessage("popup_unlock_app_button"), error);
    assert.equal(p.$("gate-action").disabled, false, error);
    p.close();
  }
});

test("app missing, closed or not set up: no Unlock button, today's messages", async () => {
  for (const diagnostics of [{ ok: false, error: "app_not_installed" }, { ok: false, error: "agent_offline" }, { ok: false, error: "client_not_allowed" }, { ok: true, version: "0.4.15" }]) {
    const p = popup({ diagnostics });
    await settle();
    assert.notEqual(p.$("gate-action").dataset.action, "unlock_app", JSON.stringify(diagnostics));
    assert.notEqual(p.$("gate-action").textContent, getMessage("popup_unlock_app_button"));
    p.trustedEnter(p.w.document.body);
    await settle();
    assert.equal(p.unlocks().length, 0);
    p.close();
  }
});

test("unlocked from the start: no Unlock button", async () => {
  const p = popup({ diagnostics: { ok: true, version: "0.4.15", locked: false } });
  await settle();
  assert.equal(p.$("logins-gate").hidden, true);
  assert.equal(p.unlocks().length, 0);
  p.close();
});

// ---- the service worker: the popup's own page only.
function worker({ native = () => ({ ok: true, unlocked: true }), tabUrl = "https://example.test/login" } = {}) {
  const id = "testextension";
  let listener;
  const calls = [];
  const area = { get: async () => ({}), set: async () => {}, remove: async () => {} };
  const tab = { id: 8, url: tabUrl, active: true };
  const chrome = {
    i18n: { getMessage },
    runtime: {
      id, getManifest: () => ({ version: "0.4.15", permissions: [] }), getURL: p => `chrome-extension://${id}/${p}`,
      onMessage: { addListener: f => { listener = f; } },
      sendNativeMessage: (_host, req) => { calls.push(plain(req)); return Promise.resolve().then(() => native(req)); },
    },
    storage: { local: area, session: area, sync: area },
    webNavigation: { getFrame: async () => ({ documentId: "doc-top", url: tabUrl, documentLifecycle: "active", errorOccurred: false, parentFrameId: -1 }), onDOMContentLoaded: { addListener() {} }, onCompleted: { addListener() {} }, onHistoryStateUpdated: { addListener() {} } },
    tabs: { get: async () => ({ ...tab }), query: async () => [{ ...tab }], sendMessage: () => Promise.resolve() },
  };
  const unref = (f, ms) => { const t = setTimeout(f, ms); t.unref?.(); return t; };
  const context = vm.createContext({ chrome, URL, Map, Set, Promise, setTimeout: unref, clearTimeout, Uint8Array, btoa, Date,
    crypto: { randomUUID: () => nodeCrypto.randomUUID(), getRandomValues: a => nodeCrypto.getRandomValues(a) }, fetch: async () => ({ ok: false }) });
  vm.runInContext(read("api.js"), context);
  vm.runInContext(read("background.js"), context);
  const send = (request, sender) => new Promise(resolve => listener(request, sender, r => resolve(plain(r))));
  const popupSender = { id, url: `chrome-extension://${id}/popup.html` };
  return { calls, send, fromPopup: request => send(request, popupSender), id };
}
const unlockCalls = w => w.calls.filter(c => c.action === "unlock_browser");

test("worker: the popup's click asks the app once, with the tab's origin and no secret-bearing reply", async () => {
  const w = worker({ native: () => ({ ok: true, unlocked: true, extra: "dropped" }) });
  const reply = await w.fromPopup({ type: "unlock_app", user_gesture: true });
  assert.deepEqual(reply, { ok: true, unlocked: true });
  const [call] = unlockCalls(w);
  assert.equal(call.origin, "https://example.test");
  assert.equal(call.user_gesture, true);
  assert.equal(call.protocol, 2);
  assert.deepEqual(JSON.parse(call.context).slice(0, 3), [8, "popup", "https://example.test"]);
});

test("worker: without the click flag nothing reaches the app", async () => {
  const w = worker();
  for (const user_gesture of [false, undefined, "true"]) {
    assert.deepEqual(await w.fromPopup({ type: "unlock_app", user_gesture }), { ok: false, unlocked: false, error: "user_gesture_required" });
  }
  assert.equal(unlockCalls(w).length, 0);
});

test("worker: a page, content script, panel frame or extension tab cannot ask for it", async () => {
  const w = worker();
  const senders = [
    { id: w.id, tab: { id: 8 }, frameId: 0, documentId: "doc-top", url: "https://example.test/login", origin: "https://example.test" },
    { id: w.id, tab: { id: 8 }, frameId: 3, url: `chrome-extension://${w.id}/panel.html` },
    { id: w.id, tab: { id: 9 }, frameId: 0, url: `chrome-extension://${w.id}/popup.html` },
    { id: w.id, tab: { id: 9 }, frameId: 0, url: `chrome-extension://${w.id}/welcome.html` },
    { id: "another-extension", url: `chrome-extension://${w.id}/popup.html` },
  ];
  for (const sender of senders) {
    for (const type of ["unlock_app", "unlock_browser"]) {
      const reply = await w.send({ type, user_gesture: true, origin: "https://example.test", operation_id: "op-1" }, sender);
      assert.equal(reply.ok, false, `${type} from ${sender.url}`);
      assert.notEqual(reply.unlocked, true);
    }
  }
  assert.equal(unlockCalls(w).length, 0, "no unlock request ever left the worker");
  assert.equal(w.calls.length, 0);
});

test("worker: a second click while the prompt is open joins the first request", async () => {
  let release;
  const w = worker({ native: () => new Promise(resolve => { release = resolve; }) });
  const one = w.fromPopup({ type: "unlock_app", user_gesture: true });
  const two = w.fromPopup({ type: "unlock_app", user_gesture: true });
  await settle();
  assert.equal(unlockCalls(w).length, 1);
  release({ ok: false, unlocked: false, error: "cancelled" });
  assert.deepEqual(await one, { ok: false, unlocked: false, error: "cancelled" });
  assert.deepEqual(await two, { ok: false, unlocked: false, error: "cancelled" });
  const three = w.fromPopup({ type: "unlock_app", user_gesture: true });
  await settle();
  assert.equal(unlockCalls(w).length, 2, "a later click is a new request");
  release({ ok: true, unlocked: true });
  assert.deepEqual(await three, { ok: true, unlocked: true });
});

test("worker: replies are reduced to a status; an older app is remembered for its version", async () => {
  let reply = { ok: false, error: "unsupported_action" };
  const w = worker({ native: req => (req.action === "ping" ? { ok: true, version: "0.4.14", locked: true } : reply) });
  assert.equal((await w.fromPopup({ type: "diagnostics" })).unlock_supported, undefined);
  assert.deepEqual(await w.fromPopup({ type: "unlock_app", user_gesture: true }), { ok: false, unlocked: false, error: "unsupported_action" });
  assert.equal((await w.fromPopup({ type: "diagnostics" })).unlock_supported, false);
  for (const [error, expected] of [["version_mismatch", "unsupported_action"], ["timeout", "cancelled"], ["busy", "busy"],
    ["rate_limited", "rate_limited"], ["agent_offline", "not_available"], ["integration_disabled", "integration_disabled"], ["cancelled", "cancelled"]]) {
    reply = { ok: false, error, message: "x", choices: [{ username: "ada" }] };
    assert.deepEqual(await w.fromPopup({ type: "unlock_app", user_gesture: true }), { ok: false, unlocked: false, error: expected }, error);
  }
  reply = { ok: true, unlocked: false };
  assert.deepEqual(await w.fromPopup({ type: "unlock_app", user_gesture: true }), { ok: false, unlocked: false, error: "not_available" });
});

test("worker: a newer app version is asked again after an older one said no", async () => {
  let version = "0.4.14";
  const w = worker({ native: req => (req.action === "ping" ? { ok: true, version, locked: true } : { ok: false, error: "unsupported_action" }) });
  await w.fromPopup({ type: "diagnostics" });
  await w.fromPopup({ type: "unlock_app", user_gesture: true });
  version = "0.4.15";
  assert.equal((await w.fromPopup({ type: "diagnostics" })).unlock_supported, undefined);
});

test("worker: a tab that is not a web page never reaches the app", async () => {
  const w = worker({ tabUrl: "chrome://newtab/" });
  assert.deepEqual(await w.fromPopup({ type: "unlock_app", user_gesture: true }), { ok: false, unlocked: false, error: "not_available" });
  assert.equal(unlockCalls(w).length, 0);
});

test("Safari builds never ship the Unlock button", () => {
  const build = read("build-safari-extension.cjs");
  assert.doesNotMatch(build, /"popup\.js"|"background\.js"/, "the desktop popup and worker are not copied");
  for (const name of ["popup-safari.js", "popup-safari.html", "background-safari.js"]) assert.doesNotMatch(read(name), /unlock_app|unlock_browser/, name);
});
