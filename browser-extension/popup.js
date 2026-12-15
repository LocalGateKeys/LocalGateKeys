"use strict";

// The Microsoft Store page of the LocalGateKeys Windows app (same as welcome.js).
const APP_STORE_URL = "https://apps.microsoft.com/detail/9PNWCNLQ6597";
const MAC_APP_URL = "https://apps.apple.com/app/id6825488435";
// On a Mac, "Get the app" offers the Mac app (it answers Chrome, Edge and Firefox too).
const ON_MAC = /mac/i.test(globalThis.navigator?.userAgentData?.platform || globalThis.navigator?.platform || "");
const statusNode = document.getElementById("status");
const siteNode = document.getElementById("site");
const siteStateNode = document.getElementById("site-state");
const chipNode = document.getElementById("chip");
const fillNode = document.getElementById("fill");
const loginsReadyNode = document.getElementById("logins-ready");
const loginsGateNode = document.getElementById("logins-gate");
const gateTextNode = document.getElementById("gate-text");
const gateActionNode = document.getElementById("gate-action");
const generateNode = document.getElementById("generate");
const generatorNode = document.getElementById("generator");
const automaticNode = document.getElementById("automatic");
const automaticHintNode = document.getElementById("automatic-hint");
// Sites where the save prompt is turned off. Every other site asks by default.
const AUTOMATIC_KEY = "automatic_save_blocked_origins";
// "generate" only opens the generator panel (copy works without the app), so it
// is not gated; the panel's "Fill on page" goes through sendCommand like the rest.
const FIELD_ACTION_IDS = ["fill", "identity", "card", "save"];
const PAGE_ACTION_IDS = [...FIELD_ACTION_IDS, "automatic"];
const COMMAND_LABELS = {
  fill_current: tr("popup_fill_login"),
  fill_identity: tr("popup_fill_identity"),
  fill_card: tr("popup_fill_card_label"),
  save_current: tr("popup_save_login"),
  generate_new: tr("popup_generate_password"),
};
// The app is simply not running (or no vault is open in it): an amber "App
// closed", not a fault. Older native hosts answer agent_offline.
const APP_CLOSED_ERRORS = new Set(["agent_offline", "agent_state_missing", "agent_unavailable"]);
// Faults a restart, the app's repair button or a reinstall fixes. The popup
// shows its own text for these (it names the Check again button) instead of
// the app's message, which may name developer steps.
const RESTART_ERRORS = new Set(["agent_state_invalid", "agent_connection_lost", "agent_connection_changed", "unauthorized",
  "bridge_dependencies_missing", "bridge_protocol_error", "bridge_internal_error", "client_not_allowed", "caller_not_allowed",
  "client_pin_unregistered", "client_pin_mismatch", "client_signer_mismatch", "invalid_native_response"]);
const DIAGNOSTIC_ERRORS = {
  version_mismatch: tr("popup_diag_version_mismatch"),
  integration_disabled: tr("popup_integration_disabled"),
  native_host_error: tr("popup_diag_default"),
  timeout: tr("popup_diag_timeout"),
};
for (const code of APP_CLOSED_ERRORS) DIAGNOSTIC_ERRORS[code] = tr("popup_diag_agent_offline");
for (const code of RESTART_ERRORS) DIAGNOSTIC_ERRORS[code] = tr("popup_diag_default");
const POPUP_TEXT_FIRST = new Set([...APP_CLOSED_ERRORS, ...RESTART_ERRORS, "version_mismatch", "timeout"]);
const COMMAND_ERRORS = {
  not_found: tr("popup_cmd_not_found"),
  session_changed: tr("popup_cmd_session_changed"),
  integration_disabled: tr("popup_integration_disabled"),
  destination_changed: tr("popup_cmd_destination_changed"),
  busy: tr("popup_cmd_busy"),
  agent_offline: tr("popup_cmd_offline"),
  identity_not_found: tr("popup_cmd_identity_not_found"),
  invalid_identity_fields: tr("popup_cmd_invalid_identity"),
  user_cancelled: tr("popup_cmd_cancelled"),
  card_not_found: tr("popup_cmd_card_not_found"),
  card_form_not_found: tr("popup_cmd_card_form_not_found"),
  invalid_card_fields: tr("popup_cmd_invalid_card"),
  origin_mismatch: tr("popup_cmd_origin_mismatch"),
  version_mismatch: tr("popup_cmd_version_mismatch"),
  gesture_nonce_invalid: tr("popup_cmd_nonce_invalid"),
  gesture_nonce_required: tr("popup_cmd_nonce_required"),
};

let currentTab = null;
let connectionRequest = null;
let diagnosticsState = "checking";
let commandInFlight = false;
let lastDiagnostics = null;
// The locked view's Unlock button (unlock_app): true while the app's unlock
// prompt is open. unlockSupported turns false when the app does not know the
// request (an older app): the locked view is then the earlier one, whose
// button unlocks by starting a fill.
let unlockInFlight = false;
let unlockSupported = true;
let unlockFocused = false;

// The status line sits right under the logins card and stays in the page
// (empty, zero height) so screen readers announce every new message.
function setStatus(message, kind = "info") {
  statusNode.textContent = message || "";
  statusNode.dataset.kind = kind;
  statusNode.hidden = false;
}

// Header chip: one word for the state, the longer description as its tooltip.
function setConnectionStatus(state, title, description) {
  chipNode.dataset.state = state;
  chipNode.textContent = title;
  chipNode.title = description;
  updateLoginsGate();
}

// "Logins for this site" shows the Fill row when the app can answer, and one
// explanation with a single clear action otherwise.
function updateLoginsGate() {
  let text = "";
  let action = null;
  if (!currentTab && diagnosticsState !== "checking") {
    text = tr("popup_page_unavailable_hint");
  } else if (diagnosticsState === "locked") {
    text = tr("popup_unlock_explain");
    action = unlockSupported ? "unlock_app" : "unlock";
  } else if (diagnosticsState === "offline") {
    text = diagnosticError(lastDiagnostics);
    // App not installed yet: the plain explanation and a button to get it.
    action = lastDiagnostics?.error === "app_not_installed" ? "get_app" : "refresh";
  } else if (diagnosticsState === "setup") {
    text = tr("popup_setup_desc");
    action = "refresh";
  }
  const gated = Boolean(text);
  loginsReadyNode.hidden = gated;
  loginsGateNode.hidden = !gated;
  gateTextNode.textContent = text;
  gateActionNode.hidden = !action;
  gateActionNode.dataset.action = action || "";
  if (action === "unlock_app") {
    gateActionNode.textContent = unlockInFlight ? tr("popup_unlock_waiting") : tr("popup_unlock_app_button");
    if (unlockInFlight) gateActionNode.removeAttribute("aria-label");
    else gateActionNode.setAttribute("aria-label", tr("popup_unlock_app_label"));
  } else {
    gateActionNode.removeAttribute("aria-label");
    if (action) gateActionNode.textContent = action === "unlock" ? tr("popup_unlock_button") : action === "get_app" ? tr(ON_MAC ? "get_mac_app_button" : "get_app_button") : tr("popup_check_again");
  }
  // The Unlock button is the locked view's main action: it takes keyboard focus
  // once, when the view first appears (Enter or Space then unlocks).
  if (action === "unlock_app" && !unlockFocused && typeof gateActionNode.focus === "function") {
    const active = document.activeElement;
    if (!active || active === document.body || active === document.documentElement) {
      unlockFocused = true;
      gateActionNode.focus();
    }
  }
}

function setPageActionsEnabled(enabled) {
  for (const id of PAGE_ACTION_IDS) document.getElementById(id).disabled = !enabled;
}

function setFieldActionsEnabled(enabled) {
  const value = enabled === true && Boolean(currentTab) && !commandInFlight && !unlockInFlight;
  for (const id of FIELD_ACTION_IDS) document.getElementById(id).disabled = !value;
}

function setAutomaticAvailable(enabled) {
  automaticNode.disabled = enabled !== true || !currentTab;
}

function updateFieldActionAvailability() {
  setFieldActionsEnabled(diagnosticsState === "connected" || diagnosticsState === "locked");
  gateActionNode.disabled = commandInFlight || unlockInFlight || Boolean(connectionRequest);
}

function fieldActionsReady() {
  return Boolean(currentTab && (diagnosticsState === "connected" || diagnosticsState === "locked"));
}

function setAutomaticButton(enabled) {
  const value = enabled === true;
  automaticNode.dataset.enabled = value ? "true" : "false";
  automaticNode.setAttribute("aria-checked", String(value));
  // The label is fixed ("Ask to save logins on this site"); the tooltip names what a click does.
  automaticNode.title = value
    ? tr("popup_auto_turn_off")
    : tr("popup_auto_turn_on");
  automaticHintNode.textContent = value
    ? tr("popup_auto_on_hint")
    : tr("popup_auto_off_hint");
}

function actionableError(response, fallback) {
  if (response?.message) return response.message;
  return COMMAND_ERRORS[response?.error] || fallback;
}

function diagnosticError(response) {
  if (POPUP_TEXT_FIRST.has(response?.error)) return DIAGNOSTIC_ERRORS[response.error];
  if (response?.message) return response.message;
  return DIAGNOSTIC_ERRORS[response?.error] || tr("popup_diag_default");
}

// Not running or not installed yet is amber; anything else that failed is red.
function offlineChip(response) {
  if (APP_CLOSED_ERRORS.has(response?.error)) return { state: "closed", title: tr("popup_state_closed") };
  if (response?.error === "app_not_installed") return { state: "missing", title: tr("popup_state_offline") };
  return { state: "offline", title: tr("popup_state_offline") };
}

// ping is unauthenticated metadata: {ok, version, locked} only. It carries no
// lease, profile, protocol or integration-enabled flag. Whether the integration
// is paused (integration_disabled) or the protocol differs (version_mismatch)
// is reported by the first real action and shown on the page by content.js.
function applyDiagnostics(response) {
  lastDiagnostics = response;
  if (response?.unlock_supported === false) unlockSupported = false;
  if (!response?.ok) {
    diagnosticsState = "offline";
    const chip = offlineChip(response);
    setConnectionStatus(chip.state, chip.title, diagnosticError(response));
    updateFieldActionAvailability();
    return "offline";
  }
  if (response.locked === true) {
    diagnosticsState = "locked";
    setConnectionStatus("locked", tr("popup_state_locked"), tr("popup_locked_desc"));
    updateFieldActionAvailability();
    return "locked";
  }
  if (response.locked !== false) {
    diagnosticsState = "setup";
    setConnectionStatus("setup", tr("popup_state_setup"), tr("popup_setup_desc"));
    updateFieldActionAvailability();
    return "setup";
  }
  diagnosticsState = "connected";
  const version = typeof response.version === "string" && response.version ? tr("popup_version_suffix",response.version) : "";
  setConnectionStatus("connected", tr("popup_chip_unlocked"), tr("popup_ready_version",version));
  updateFieldActionAvailability();
  return "connected";
}

async function refreshConnection({ announce = false } = {}) {
  if (connectionRequest) return connectionRequest;
  gateActionNode.disabled = true;
  gateActionNode.setAttribute("aria-busy", "true");
  diagnosticsState = "checking";
  updateFieldActionAvailability();
  setConnectionStatus("checking", tr("popup_chip_checking"), tr("popup_checking_connection_desc"));
  connectionRequest = (async () => {
    try {
      const response = await api.runtime.sendMessage({ type: "diagnostics" });
      const state = applyDiagnostics(response);
      if (announce) {
        if (state === "connected") setStatus(tr("popup_refreshed_ready"), "success");
        else if (state === "locked") setStatus(tr("popup_refreshed_locked"), "info");
        else if (state === "setup") setStatus(tr("popup_refreshed_setup"), "error");
        else setStatus(tr("popup_connection_unavailable"), APP_CLOSED_ERRORS.has(response?.error) || response?.error === "app_not_installed" ? "info" : "error");
      }
      return response;
    } catch {
      const response = { ok: false, error: "native_host_error" };
      applyDiagnostics(response);
      if (announce) setStatus(tr("popup_connection_unavailable"), "error");
      return response;
    } finally {
      connectionRequest = null;
      gateActionNode.disabled = commandInFlight || unlockInFlight;
      gateActionNode.setAttribute("aria-busy", "false");
    }
  })();
  return connectionRequest;
}

async function automaticOrigins() {
  const result = await api.storage.local.get({ [AUTOMATIC_KEY]: [] });
  return Array.isArray(result[AUTOMATIC_KEY])
    ? result[AUTOMATIC_KEY].filter(value => typeof value === "string")
    : [];
}

async function updateAutomaticButton() {
  if (!currentTab) return false;
  try {
    const enabled = !(await automaticOrigins()).includes(new URL(currentTab.url).origin);
    setAutomaticButton(enabled);
    return enabled;
  } catch {
    setAutomaticButton(false);
    setStatus(tr("popup_auto_read_failed"), "error");
    return false;
  }
}

async function toggleAutomatic() {
  if (!currentTab) {
    setStatus(tr("popup_auto_need_page"), "error");
    return;
  }
  automaticNode.disabled = true;
  automaticNode.setAttribute("aria-busy", "true");
  try {
    const currentOrigin = new URL(currentTab.url).origin;
    const origins = await automaticOrigins();
    const enabled = !origins.includes(currentOrigin);
    // The service worker writes the list (one writer with "Never on this site").
    const reply = await api.runtime.sendMessage({ type: "automatic_save_popup", origin: currentOrigin, blocked: enabled });
    if (reply?.ok !== true) throw new Error("not saved");
    setAutomaticButton(!enabled);
    setStatus(
      enabled ? tr("popup_auto_now_off") : tr("popup_auto_now_on"),
      "success",
    );
  } catch {
    setStatus(tr("popup_auto_update_failed"), "error");
  } finally {
    automaticNode.disabled = !currentTab;
    automaticNode.setAttribute("aria-busy", "false");
  }
}

// Frames the content script may run in: the top frame plus iframes whose URL
// shares the tab's origin (the service worker re-checks the full ancestor
// chain before any native call). Cross-origin frames are never injected.
async function sameOriginFrameIds(tab) {
  const ids = [0];
  let frames = [];
  try { frames = (await api.webNavigation.getAllFrames({ tabId: tab.id })) || []; } catch { return ids; }
  let topOrigin;
  try { topOrigin = new URL(tab.url).origin; } catch { return ids; }
  for (const frame of frames) {
    if (!Number.isInteger(frame.frameId) || frame.frameId <= 0 || frame.errorOccurred) continue;
    try { if (new URL(frame.url).origin === topOrigin) ids.push(frame.frameId); } catch { /* opaque frame URL */ }
  }
  return ids.sort((a, b) => a - b);
}

// sourceButton: the control the user pressed when it is not the command's own
// button (the locked state's "Unlock in the desktop app" runs fill_current).
async function sendCommand(command, extra = {}, sourceButton = null) {
  if (commandInFlight || unlockInFlight) return false;
  if (!currentTab) {
    setStatus(tr("popup_need_login_page"), "error");
    return;
  }
  if (!fieldActionsReady()) {
    const message = diagnosticsState === "checking"
      ? tr("popup_wait_checking")
      : diagnosticsState === "locked"
        ? tr("popup_unlock_on_action")
        : diagnosticsState === "setup"
            ? tr("popup_finish_setup_refresh")
            : tr("popup_actions_unavailable");
    setStatus(message, diagnosticsState === "locked" ? "info" : "error");
    return;
  }
  commandInFlight = true;
  updateFieldActionAvailability();
  const buttonId = {fill_current:"fill", fill_identity:"identity", fill_card:"card", save_current:"save", generate_new:"generate"}[command];
  const button = sourceButton || document.getElementById(buttonId);
  button.setAttribute("aria-busy", "true");
  setStatus(tr("popup_looking",COMMAND_LABELS[command]), "info");
  let restoreFocus = false;
  try {
    const frameIds = await sameOriginFrameIds(currentTab);
    const files = ["api.js", "heuristics.js", "login-safety.js", "content.js"];
    try {
      await api.scripting.executeScript({ target: { tabId: currentTab.id, frameIds }, files });
    } catch {
      // A listed subframe may have navigated away meanwhile; the top frame alone is still valid.
      frameIds.splice(0, frameIds.length, 0);
      await api.scripting.executeScript({ target: { tabId: currentTab.id, frameIds }, files });
    }
    // Ask the top frame first, then each same-origin iframe, until one owns a matching field.
    let response = null;
    for (const frameId of frameIds) {
      try { response = await api.tabs.sendMessage(currentTab.id, { command, ...extra }, { frameId }); } catch { response = null; }
      if (response?.ok) break;
    }
    if (response?.ok) {
      setStatus(tr("popup_started",COMMAND_LABELS[command]), "success");
      setTimeout(() => window.close(), 500);
      return true;
    } else {
      const fallback = command === "fill_current"
        ? tr("popup_fb_login")
        : command === "fill_identity"
          ? tr("popup_fb_identity")
        : command === "fill_card"
          ? tr("popup_cmd_card_form_not_found")
        : command === "save_current"
          ? tr("popup_fb_save")
          : tr("popup_fb_generate");
      setStatus(actionableError(response, fallback), "error");
      restoreFocus = true;
    }
  } catch {
    setStatus(tr("popup_page_unreachable"), "error");
    restoreFocus = true;
  } finally {
    commandInFlight = false;
    button.setAttribute("aria-busy", "false");
    updateFieldActionAvailability();
    // Disabling the focused button while the command runs makes browsers drop
    // keyboard focus. On recoverable failure, return it to the action that
    // needs attention after the action buttons are enabled again.
    if (restoreFocus && !button.disabled && typeof button.focus === "function") button.focus();
  }
}

// Phishing shield: the page's content script asks the app for the verdict
// (computed there with the saved origins, which never leave it) and returns
// it. No verdict (locked vault, no app) shows no state.
const SITE_STATES = {
  exact: () => tr("site_verified"),
  related: () => tr("site_related"),
  lookalike: () => tr("popup_site_lookalike_explain"),
  unknown: () => tr("site_new"),
};
async function refreshSiteState(tab) {
  let response = null;
  try { response = await api.tabs.sendMessage(tab.id, { command: "site_state" }, { frameId: 0 }); } catch { response = null; }
  const kind = response?.verdict?.kind;
  const label = Object.hasOwn(SITE_STATES, kind) ? SITE_STATES[kind]() : "";
  siteStateNode.textContent = label;
  siteStateNode.dataset.state = label ? kind : "";
  siteStateNode.hidden = !label;
}

// Fills every data-i18n element from the locale catalog; the English text in
// popup.html stays as the fallback. textContent only, never innerHTML.
function applyTranslations() {
  if (typeof document.querySelectorAll !== "function") return;
  for (const el of document.querySelectorAll("[data-i18n]")) el.textContent = tr(el.dataset.i18n);
  for (const el of document.querySelectorAll("[data-i18n-aria-label]")) el.setAttribute("aria-label", tr(el.dataset.i18nAriaLabel));
  for (const el of document.querySelectorAll("[data-i18n-title]")) el.setAttribute("title", tr(el.dataset.i18nTitle));
  for (const el of document.querySelectorAll("[data-i18n-placeholder]")) el.setAttribute("placeholder", tr(el.dataset.i18nPlaceholder));
}

// "Save the password you generated here": shown at the top of the site
// section when the app has a password generated for this exact site in the
// last day and no saved login for it. The popup gets only an entry id, never
// the password (offer_id is the app's id for that list entry). An older app (or a locked one) answers no offer.
const genOfferNode = document.getElementById("gen-offer");
const genOfferSaveNode = document.getElementById("gen-offer-save");
let generatedOfferId = null;
async function refreshGeneratedOffer() {
  if (!genOfferNode) return;
  let reply = null;
  try { reply = await api.runtime.sendMessage({ type: "generated_offer" }); } catch { reply = null; }
  const show = reply?.ok === true && reply.offer === true && typeof reply.offer_id === "string";
  generatedOfferId = show ? reply.offer_id : null;
  genOfferNode.hidden = !show;
}
async function saveGeneratedOffer(event) {
  if (!generatedOfferId || genOfferSaveNode.disabled) return;
  genOfferSaveNode.disabled = true;
  let reply = null;
  try {
    reply = await api.runtime.sendMessage({ type: "save_generated", offer_id: generatedOfferId, user_gesture: event?.isTrusted === true });
  } catch { reply = null; }
  genOfferSaveNode.disabled = false;
  if (reply?.ok === true) {
    generatedOfferId = null;
    genOfferNode.hidden = true;
    setStatus(tr("popup_gen_offer_saved"), "success");
    return;
  }
  if (["unsupported_action", "unsupported", "not_found"].includes(reply?.error)) { generatedOfferId = null; genOfferNode.hidden = true; }
  setStatus(typeof reply?.message === "string" && reply.message ? reply.message : tr("popup_gen_offer_failed"), "error");
}
genOfferSaveNode?.addEventListener("click", saveGeneratedOffer);

// The locked view's Unlock button: the desktop app shows its usual unlock
// prompt (Windows Hello or the master password; Touch ID or the password on a
// Mac). Nothing is filled, copied or shown. A cancel goes back to the button
// quietly; once unlocked, the popup shows its unlocked view.
async function unlockApp(trusted) {
  if (unlockInFlight || commandInFlight || connectionRequest || diagnosticsState !== "locked" || !unlockSupported) return;
  unlockInFlight = true;
  setStatus("", "info");
  updateLoginsGate();
  updateFieldActionAvailability();
  gateActionNode.setAttribute("aria-busy", "true");
  let reply = null;
  try {
    reply = await api.runtime.sendMessage({ type: "unlock_app", user_gesture: trusted === true });
  } catch { reply = null; }
  unlockInFlight = false;
  gateActionNode.setAttribute("aria-busy", "false");
  if (reply?.ok === true && reply.unlocked === true) {
    await showUnlocked();
    return;
  }
  const error = reply?.error;
  if (error === "unsupported_action") {
    // An older app: its earlier locked view, without an error.
    unlockSupported = false;
  } else if (error === "busy") {
    setStatus(tr("popup_cmd_busy"), "info");
  } else if (error === "rate_limited") {
    setStatus(tr("popup_unlock_wait_retry"), "info");
  } else if (error === "integration_disabled") {
    // ping cannot tell that the integration is paused: say so and fall back to
    // the earlier locked view, whose fill reports the pause the usual way.
    unlockSupported = false;
    setStatus(tr("popup_integration_disabled"), "info");
  } else if (error !== "cancelled") {
    setStatus(tr("popup_unlock_unavailable"), "info");
  }
  updateLoginsGate();
  updateFieldActionAvailability();
  if (!gateActionNode.hidden && !gateActionNode.disabled && typeof gateActionNode.focus === "function") gateActionNode.focus();
  // Anything but a plain cancel: the app may have closed or locked differently meanwhile.
  if (error && !["cancelled", "busy", "rate_limited", "unsupported_action", "integration_disabled"].includes(error)) await refreshConnection();
}

// Unlocked: the popup redraws as if it had just opened on an unlocked app.
async function showUnlocked() {
  const response = await refreshConnection();
  if (diagnosticsState !== "connected") return response;
  setStatus(tr("popup_unlocked_now"), "success");
  if (currentTab) await Promise.all([refreshSiteState(currentTab), refreshGeneratedOffer()]);
  // popup-logins.js reloads this site's login list.
  if (typeof document.dispatchEvent === "function" && typeof CustomEvent === "function") document.dispatchEvent(new CustomEvent("lgk-unlocked"));
  if (!fillNode.disabled && typeof fillNode.focus === "function") fillNode.focus();
  return response;
}

async function initialize() {
  applyTranslations();
  try {
    const [tab] = await api.tabs.query({ active: true, currentWindow: true });
    const url = new URL(tab?.url || "");
    if (!tab || !["https:", "http:"].includes(url.protocol)) throw new Error("unsupported_page");
    currentTab = tab;
    siteNode.textContent = url.origin;
    setFieldActionsEnabled(false);
    setAutomaticAvailable(true);
    await Promise.all([refreshConnection(), updateAutomaticButton(), refreshSiteState(tab), refreshGeneratedOffer()]);
  } catch {
    currentTab = null;
    siteNode.textContent = tr("popup_page_unavailable");
    setPageActionsEnabled(false);
    updateLoginsGate();
    await refreshConnection();
  }
}

for (const [id, command] of [["fill", "fill_current"], ["identity", "fill_identity"], ["card", "fill_card"], ["save", "save_current"]]) {
  document.getElementById(id).addEventListener("click", () => sendCommand(command));
}
// "Generate password" opens the existing generator panel; its "Fill on page"
// sends generate_new with the value shown there.
generateNode.addEventListener("click", () => {
  generatorNode.open = !generatorNode.open;
  generateNode.setAttribute("aria-expanded", String(generatorNode.open));
  const target = generatorNode.open ? document.getElementById("gen-fill") : null;
  if (target && typeof target.focus === "function") target.focus();
});
generatorNode.addEventListener("toggle", () => generateNode.setAttribute("aria-expanded", String(generatorNode.open)));
// Locked: choosing an action is what makes the desktop app ask to unlock
// (opening the popup never unlocks). The button says what it does: "Unlock
// and fill login" (fill_current); the other actions stay usable while locked. Offline / setup: check the app again.
gateActionNode.addEventListener("click", event => {
  if (gateActionNode.dataset.action === "unlock_app") return unlockApp(event?.isTrusted === true);
  if (gateActionNode.dataset.action === "unlock") return sendCommand("fill_current", {}, gateActionNode);
  if (gateActionNode.dataset.action === "get_app") {
    return Promise.resolve().then(() => api.tabs.create({ url: ON_MAC ? MAC_APP_URL : APP_STORE_URL })).then(() => window.close(), () => {});
  }
  return refreshConnection({ announce: true });
});
// Enter fills: the same as the Fill button (fills the only match, or opens this
// page's login chooser), unless focus is on another control.
document.addEventListener("keydown", event => {
  if (event.key !== "Enter" || event.defaultPrevented || event.isComposing) return;
  const target = event.target;
  if (target && target !== document.body && target !== document.documentElement && /^(BUTTON|INPUT|SELECT|TEXTAREA|SUMMARY|A)$/.test(target.tagName || "")) return;
  // Locked: Enter is the Unlock button.
  if (!loginsGateNode.hidden && gateActionNode.dataset.action === "unlock_app" && !gateActionNode.hidden) {
    event.preventDefault();
    if (!gateActionNode.disabled) void unlockApp(event.isTrusted === true);
    return;
  }
  if (fillNode.disabled || loginsReadyNode.hidden) return;
  event.preventDefault();
  fillNode.click();
});
automaticNode.addEventListener("click", toggleAutomatic);
initialize();
