"use strict";
// Generator panel of the popup. Works offline and without the desktop app:
// values are made locally (generator.js) and never sent anywhere except the
// current page, and only when you press Fill on page (or Generate password).
(() => {
  const G = globalThis.LGKGenerator;
  const $ = id => document.getElementById(id);
  if (!G || typeof document.querySelector !== "function" || !$("generator")) return;
  const KEY = "generator_options";
  // The last generated value is kept in session storage (memory only, gone when
  // the browser closes) so reopening the popup shows the same password until
  // you press refresh or change the settings.
  const LAST_KEY = "generator_last";
  const session = api.storage && api.storage.session;
  const panel = $("generator"), valueNode = $("gen-value");
  const checks = { lowercase: "gen-lowercase", uppercase: "gen-uppercase", digits: "gen-digits", symbols: "gen-symbols",
    avoidAmbiguous: "gen-ambiguous", capitalize: "gen-capitalize", appendNumber: "gen-number" };
  let options = G.normalize(G.DEFAULTS);
  let wordsPromise = null;
  let current = "";

  function loadWords() {
    if (!wordsPromise) {
      wordsPromise = fetch(api.runtime.getURL("wordlist.txt")).then(r => r.text()).then(G.parseWords)
        .catch(() => { wordsPromise = null; return []; });
    }
    return wordsPromise;
  }

  function render() {
    panel.dataset.genMode = options.mode;
    $("gen-mode-password").setAttribute("aria-pressed", String(options.mode === "password"));
    $("gen-mode-passphrase").setAttribute("aria-pressed", String(options.mode === "passphrase"));
    $("gen-length").value = String(options.length); $("gen-length-value").textContent = String(options.length);
    $("gen-words").value = String(options.words); $("gen-words-value").textContent = String(options.words);
    $("gen-separator").value = options.separator;
    for (const [key, id] of Object.entries(checks)) $(id).checked = options[key];
  }

  async function make(opts = options) {
    if (opts.mode === "passphrase") return G.passphrase(opts, await loadWords());
    return G.password(opts);
  }

  async function regenerate() {
    try {
      current = await make();
      valueNode.textContent = current;
    } catch {
      current = "";
      valueNode.textContent = tr("gen_pick_group");
    }
    $("gen-copy").disabled = $("gen-fill").disabled = !current;
    try { if (session) await session.set({ [LAST_KEY]: current }); } catch { /* popup only */ }
  }

  async function restore() {
    try {
      const last = session ? (await session.get({ [LAST_KEY]: "" }))[LAST_KEY] : "";
      if (typeof last !== "string" || !last) return false;
      current = last;
      valueNode.textContent = current;
      $("gen-copy").disabled = $("gen-fill").disabled = false;
      return true;
    } catch { return false; }
  }

  async function save() {
    try { await api.storage.local.set({ [KEY]: options }); } catch { /* settings stay for this popup only */ }
  }

  function update(patch) {
    const next = G.normalize({ ...options, ...patch });
    // At least one character group stays on: unticking the last one keeps it
    // ticked and says why.
    if (!next.lowercase && !next.uppercase && !next.digits && !next.symbols) {
      render();
      setStatus(tr("gen_pick_group"), "info");
      return;
    }
    options = next;
    render(); void save(); void regenerate();
  }

  $("gen-mode-password").addEventListener("click", () => update({ mode: "password" }));
  $("gen-mode-passphrase").addEventListener("click", () => update({ mode: "passphrase" }));
  $("gen-length").addEventListener("input", e => update({ length: Number(e.target.value) }));
  $("gen-words").addEventListener("input", e => update({ words: Number(e.target.value) }));
  $("gen-separator").addEventListener("change", e => update({ separator: e.target.value }));
  for (const [key, id] of Object.entries(checks)) $(id).addEventListener("change", e => update({ [key]: e.target.checked }));
  $("gen-refresh").addEventListener("click", () => void regenerate());
  // Copy goes through the desktop app when it is open and unlocked: the app
  // keeps the password in its "Recently generated" list, writes the clipboard
  // itself and clears it after its own timeout, even once this popup closes.
  // Otherwise (no app, locked, older app, no answer within APP_COPY_WAIT_MS)
  // the popup writes the clipboard as before. Only one of the two writes.
  const APP_COPY_WAIT_MS = 1500;
  function askWorker(message, ms) {
    let timer = null;
    return Promise.race([
      Promise.resolve().then(() => api.runtime.sendMessage(message)).catch(() => null),
      new Promise(resolve => { timer = setTimeout(() => resolve({ timeout: true }), ms); }),
    ]).finally(() => clearTimeout(timer));
  }
  // The line said after a copy the popup made itself.
  function keptNote(reply) {
    if (!reply || reply.timeout) return "";
    if (reply.kept === "memory") return tr("popup_gen_kept_later");
    if (reply.kept === false) return reply.old_app === true ? tr("popup_gen_old_app") : tr("popup_gen_not_kept");
    return "";
  }
  $("gen-copy").addEventListener("click", async () => {
    if (!current) return;
    const value = current;
    const reply = await askWorker({ type: "record_generated", value, via: "copy", clear: true }, APP_COPY_WAIT_MS);
    if (reply && !reply.timeout && reply.ok === true && reply.copied === true) {
      clearTimeout(clearTimer); clearTimer = null;
      const seconds = reply.clear_seconds;
      setStatus(Number.isInteger(seconds) && seconds > 0 ? tr("popup_gen_copied_app_clears", String(seconds)) : tr("popup_gen_copied_app"), "success");
      return;
    }
    try { await navigator.clipboard.writeText(value); } catch { setStatus(tr("gen_copy_failed"), "error"); return; }
    startClearCountdown(keptNote(reply));
  });
  // While the popup stays open the copied value is cleared from the clipboard
  // after CLEAR_SECONDS. The status line says so once (no per-second updates,
  // which a screen reader would read out every second), then says "cleared". A closed popup cannot clear
  // it: Chrome/Edge would need the offscreen permission and Firefox has no
  // offscreen documents, and without clipboardRead (a user-facing warning) a
  // later copy by the user could not be told apart and would be wiped. The
  // status text therefore says plainly that closing the popup keeps it copied.
  const CLEAR_SECONDS = 30;
  let clearTimer = null;
  function startClearCountdown(note = "") {
    clearTimeout(clearTimer);
    setStatus(note ? `${tr("popup_clipboard_clears", String(CLEAR_SECONDS))} ${note}` : tr("popup_clipboard_clears", String(CLEAR_SECONDS)), "success");
    clearTimer = setTimeout(async () => {
      clearTimer = null;
      try { await navigator.clipboard.writeText(""); setStatus(tr("popup_clipboard_cleared"), "info"); } catch { setStatus("", "info"); }
    }, CLEAR_SECONDS * 1000);
  }
  // A value the page's content script fills as given (8..256 printable
  // characters, its own rule); anything else it refuses, so it is not recorded.
  const fillsAsGiven = v => typeof v === "string" && v.length >= 8 && v.length <= 256 && !/[\u0000-\u001f\u007f]/.test(v);
  $("gen-fill").addEventListener("click", async () => {
    if (!current) return;
    const value = current;
    const filled = await sendCommand("generate_new", { value });
    if (filled === true && fillsAsGiven(value)) {
      try { void Promise.resolve(api.runtime.sendMessage({ type: "record_generated", value, via: "fill", clear: false })).catch(() => {}); } catch { /* popup closing */ }
    }
  });
  panel.addEventListener("toggle", () => { if (panel.open && !current) void regenerate(); });

  // The quick "Generate password" action fills a fresh value with these settings.
  globalThis.lgkGeneratedValue = async () => { try { return await make(); } catch { return null; } };

  (async () => {
    try { options = G.normalize((await api.storage.local.get({ [KEY]: G.DEFAULTS }))[KEY]); } catch { /* defaults */ }
    render();
    const restored = await restore();
    if (panel.open && !restored) void regenerate();
  })();
})();
