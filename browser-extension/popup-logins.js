"use strict";
// The popup's list of this site's logins (with a search box when there are
// many, and a Copy username button per row), the per-site "Show LocalGateKeys
// on this site's pages" switch and the "Why no icon?" note. The popup is browser UI a page
// cannot cover or click, so listing titles and usernames here is safe; no
// password ever comes here. A login is filled by the page's content script
// through the usual checks (fill_current with the chosen login's id).
(() => {
  const $ = id => document.getElementById(id);
  if (typeof document.querySelector !== "function" || !$("site-logins")) return;
  const list = $("site-logins"), empty = $("site-logins-empty"), note = $("logins-note"), toggle = $("popup-only");
  const filter = $("login-filter"), more = $("site-logins-more");
  // Stored as the sites where nothing is drawn on the page ("popup only"); the
  // switch shows the opposite (on = LocalGateKeys may show on the page), so
  // existing settings keep their meaning.
  const KEY = "popup_only_origins";
  const MAX_POPUP_ONLY = 1000;
  // Rows drawn at once; the search box finds the rest.
  const MAX_ROWS = 20, FILTER_FROM = 6;
  let logins = [];
  let pageOrigin = null;

  async function activeOrigin() {
    try {
      const [tab] = await api.tabs.query({ active: true, currentWindow: true });
      const url = new URL(tab?.url || "");
      return ["https:", "http:"].includes(url.protocol) ? { tab, origin: url.origin } : null;
    } catch { return null; }
  }

  // Older apps answer unsupported: the list stays hidden and the Fill button
  // works as before. A locked vault shows the existing "unlock" state.
  async function loadLogins() {
    let reply = null;
    try { reply = await api.runtime.sendMessage({ type: "site_logins" }); } catch { reply = null; }
    if (!reply || reply.ok !== true || !Array.isArray(reply.logins)) return;
    logins = reply.logins.filter(login => login && typeof login.entry_id === "string").map(login => ({
      entry_id: login.entry_id,
      title: (typeof login.title === "string" && login.title) || (typeof login.username === "string" ? login.username : ""),
      username: typeof login.username === "string" ? login.username : "",
    }));
    if (filter) filter.hidden = logins.length < FILTER_FROM;
    renderLogins();
  }

  async function copyUsername(username) {
    try { await navigator.clipboard.writeText(username); setStatus(tr("popup_username_copied"), "success"); }
    catch { setStatus(tr("gen_copy_failed"), "error"); }
  }

  // Two overlapping pages, drawn with DOM calls (never innerHTML).
  function copyIcon() {
    const NS = "http://www.w3.org/2000/svg", svg = document.createElementNS(NS, "svg");
    for (const [k, v] of [["viewBox", "0 0 24 24"], ["width", "16"], ["height", "16"], ["fill", "none"], ["stroke", "currentColor"], ["stroke-width", "1.8"], ["aria-hidden", "true"]]) svg.setAttribute(k, v);
    for (const [x, y] of [[8, 8], [4, 4]]) {
      const r = document.createElementNS(NS, "rect");
      for (const [k, v] of [["x", x], ["y", y], ["width", "12"], ["height", "12"], ["rx", "2"]]) r.setAttribute(k, String(v));
      svg.append(r);
    }
    return svg;
  }

  function renderLogins() {
    const query = filter && !filter.hidden ? filter.value.trim().toLowerCase() : "";
    const matching = query ? logins.filter(l => l.title.toLowerCase().includes(query) || l.username.toLowerCase().includes(query)) : logins;
    list.replaceChildren();
    for (const login of matching.slice(0, MAX_ROWS)) {
      const item = document.createElement("li"), button = document.createElement("button");
      item.className = "site-login-item";
      button.type = "button"; button.className = "site-login";
      const title = document.createElement("span"), user = document.createElement("span");
      title.className = "login-title"; user.className = "login-user";
      title.textContent = login.title;
      user.textContent = login.username;
      button.append(title, user);
      button.title = tr("popup_fill_button");
      button.addEventListener("click", () => sendCommand("fill_current", { entry_id: login.entry_id }, button));
      item.append(button);
      // The username is already shown in the row, so copying it exposes nothing new.
      if (login.username) {
        const copy = document.createElement("button");
        copy.type = "button"; copy.className = "copy-user";
        copy.title = tr("popup_copy_username");
        copy.setAttribute("aria-label", `${tr("popup_copy_username")}: ${login.username}`);
        copy.append(copyIcon());
        copy.addEventListener("click", () => void copyUsername(login.username));
        item.append(copy);
      }
      list.append(item);
    }
    const hiddenCount = Math.max(0, matching.length - MAX_ROWS);
    if (more) {
      more.textContent = hiddenCount ? tr("popup_more_logins", String(hiddenCount)) : "";
      more.hidden = !hiddenCount;
    }
    const anyLogins = logins.length > 0;
    list.hidden = list.children.length === 0;
    empty.hidden = anyLogins;
    if (anyLogins) note.textContent = tr("popup_site_logins_note");
  }
  if (filter) filter.addEventListener("input", renderLogins);
  // The popup's Unlock button unlocked the app: the list loads now, without reopening the popup.
  document.addEventListener("lgk-unlocked", () => { if (pageOrigin) void loadLogins(); });

  // popupOnly: this site is in the stored list (nothing on its pages).
  function paintToggle(popupOnly) {
    toggle.setAttribute("aria-checked", String(!popupOnly));
    $("popup-only-hint").textContent = popupOnly ? tr("popup_popup_only_on_hint") : tr("popup_popup_only_off_hint");
  }
  async function popupOnlyOrigins() {
    const stored = await api.storage.local.get({ [KEY]: [] });
    return Array.isArray(stored[KEY]) ? stored[KEY].filter(v => typeof v === "string") : [];
  }
  toggle.addEventListener("click", async () => {
    if (!pageOrigin) return;
    toggle.disabled = true;
    try {
      const origins = await popupOnlyOrigins();
      const on = !origins.includes(pageOrigin);
      const added = [...origins, pageOrigin];
      // The list keeps the newest MAX_POPUP_ONLY sites; say so when the oldest drops out.
      const trimmed = on && added.length > MAX_POPUP_ONLY;
      await api.storage.local.set({ [KEY]: on ? added.slice(-MAX_POPUP_ONLY) : origins.filter(v => v !== pageOrigin) });
      paintToggle(on);
      const done = on ? tr("popup_popup_only_now_hidden") : tr("popup_popup_only_now_shown");
      setStatus(trimmed ? `${done} ${tr("popup_popup_only_trimmed")}` : done, "success");
    } catch { setStatus(tr("popup_popup_only_failed"), "error"); }
    finally { toggle.disabled = !pageOrigin; }
  });

  // Login frames from another site get no icon (the frame-chain rule). Name
  // their origins so the user knows where the form comes from: only frames
  // whose own content script reports a password field (not every ad or embed
  // the page holds), and with no advice to open them (final review L7).
  const FRAME_ASK_MS = 800, MAX_FRAMES_ASKED = 10;
  async function hasPasswordField(tabId, frameId) {
    let timer;
    try {
      const reply = await Promise.race([
        api.tabs.sendMessage(tabId, { command: "has_password_field" }, { frameId }),
        new Promise(resolve => { timer = setTimeout(() => resolve(null), FRAME_ASK_MS); }),
      ]);
      return reply?.ok === true && reply.password === true;
    } catch { return false; } finally { clearTimeout(timer); }
  }
  async function frameOrigins(tab, origin) {
    let frames = [];
    try { frames = (await api.webNavigation.getAllFrames({ tabId: tab.id })) || []; } catch { return; }
    const candidates = [];
    for (const frame of frames) {
      try {
        const url = new URL(frame.url);
        if (Number.isInteger(frame.frameId) && frame.frameId > 0 && !frame.errorOccurred && ["https:", "http:"].includes(url.protocol) && url.origin !== origin) candidates.push({ frameId: frame.frameId, origin: url.origin });
      } catch { /* opaque frame URL */ }
    }
    const asked = candidates.slice(0, MAX_FRAMES_ASKED);
    const found = await Promise.all(asked.map(c => hasPasswordField(tab.id, c.frameId)));
    const others = new Set(asked.filter((_, i) => found[i]).map(c => c.origin));
    if (!others.size) return;
    const line = $("frame-origin");
    line.textContent = tr("popup_frame_origin", [...others].slice(0, 3).join(", "));
    line.hidden = false;
  }

  (async () => {
    const page = await activeOrigin();
    if (!page) return;
    pageOrigin = page.origin;
    try { paintToggle((await popupOnlyOrigins()).includes(pageOrigin)); toggle.disabled = false; } catch { /* stays off */ }
    await Promise.all([loadLogins(), frameOrigins(page.tab, page.origin)]);
  })();
})();
