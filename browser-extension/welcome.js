"use strict";
// First-run page, opened once by background.js on a fresh install: three
// steps and a connection check. The check uses the same unauthenticated ping
// as the popup (version and locked state only, never vault data).

const APP_STORE_URL = "https://apps.microsoft.com/detail/9PNWCNLQ6597";
const MAC_APP_URL = "https://apps.apple.com/app/id6825488435";
// On a Mac the app is the Mac App Store app. It answers this extension in Chrome,
// Edge and Firefox; Safari is only explained when the app is not installed.
const ON_MAC = /mac/i.test(globalThis.navigator?.userAgentData?.platform || globalThis.navigator?.platform || "");
const resultNode = document.getElementById("result");
const checkNode = document.getElementById("check");

for (const el of document.querySelectorAll("[data-i18n]")) {
  const macKey = ON_MAC && el.dataset.i18nMac;
  el.textContent = tr(macKey || el.dataset.i18n);
}
document.documentElement.lang = api.i18n?.getUILanguage?.() || "en";
document.title = tr("welcome_title");
document.getElementById("get-app").href = ON_MAC ? MAC_APP_URL : APP_STORE_URL;

function showResult(text, kind) {
  resultNode.textContent = text;
  resultNode.dataset.kind = kind;
  resultNode.hidden = !text;
}

async function checkConnection() {
  checkNode.disabled = true;
  showResult(tr("welcome_checking"), "info");
  let response = null;
  try { response = await api.runtime.sendMessage({ type: "diagnostics" }); } catch { /* shown below */ }
  checkNode.disabled = false;
  if (response?.ok && response.locked === false) return showResult(tr("welcome_connected"), "success");
  if (response?.ok && response.locked === true) return showResult(tr("welcome_locked"), "warning");
  if (response?.ok) return showResult(tr("popup_setup_desc"), "warning");
  if (response?.error === "app_not_installed") return showResult(ON_MAC ? tr("bg_host_not_registered_mac") : tr("bg_host_not_registered"), "warning");
  // The app is simply not running (or no vault is open): not a fault.
  const closed = ["agent_offline", "agent_state_missing", "agent_unavailable"].includes(response?.error);
  showResult(response?.message || tr("bg_err_restart"), closed ? "warning" : "error");
}

checkNode.addEventListener("click", () => void checkConnection());
