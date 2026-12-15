"use strict";
// Pentest attack runner for the LocalGateKeys browser extension.
// Usage: LGK_SCRATCH=<scratch> node attacks.cjs [filter]
// Needs harness_agent.py and server.py running (see README in the report).
const fs = require("fs");
const path = require("path");
const L = require("./lib.cjs");

const results = [];
function record(id, title, expect, outcome, pass, evidence) {
  const r = { id, title, expect, outcome, pass, evidence };
  results.push(r);
  console.log(`${pass ? "PASS" : "FAIL"} ${id} ${title} :: ${outcome}`);
}

async function values(page, frame = null) {
  const f = frame || page.mainFrame();
  return f.evaluate(() => ({ u: document.getElementById("u")?.value ?? null, p: document.getElementById("p")?.value ?? null }));
}

// Try a fill on `selector` (default #p) in `frame` (default top). Returns
// {icon, panel, filled, values}.
async function tryFill(page, { frame = null, selector = "#p", row = "@", wait = 1200 } = {}) {
  const f = frame || page.mainFrame();
  await L.sleep(wait);
  const icon = await L.iconFor(page, selector, f);
  const out = { icon: !!icon, panel: null, clicked: false, values: null };
  if (!icon) {
    out.values = await values(page, f).catch(() => null);
    return out;
  }
  await L.clickIcon(page, selector, frame);
  const pf = await L.waitPanel(page, 5000);
  out.panel = pf ? (await L.panelText(page)) : null;
  if (out.panel && out.panel.includes(row)) {
    out.clicked = await L.clickPanel(page, row);
    await L.sleep(1500);
    out.after = await L.panelText(page);
  }
  out.values = await values(page, f).catch(() => null);
  return out;
}

// Wait for a frame matching `pred`; null after `timeout` ms (the caller records that as a failure).
async function waitFrame(page, pred, timeout = 5000) {
  const end = Date.now() + timeout;
  for (;;) {
    const fr = page.frames().find(pred);
    if (fr || Date.now() > end) return fr || null;
    await L.sleep(100);
  }
}

// Positive control: the plain login page must show the icon and fill. Without it every "no fill" check
// below would also pass when the content script never loaded.
async function control(ctx, id) {
  const page = await ctx.newPage();
  await page.goto("https://bank.test/login.html");
  const r = await tryFill(page, { row: "Fill" });
  record(id, "Control: plain bank.test login fills (the checks that follow are not vacuous)", "icon, panel and fill",
    `icon=${r.icon} panel=${!!r.panel} filled=${!!r.values?.p}`, r.icon && !!r.panel && !!r.values?.p, r);
  await page.close();
}

const short = s => (s || "").replace(/\s+/g, " ").slice(0, 160);
const tests = {};

// ---- frames -----------------------------------------------------------------
tests.frames = async ctx => {
  await control(ctx, "F0");
  let page = await ctx.newPage();
  await page.goto("https://evil.test/xo-frame.html");
  let fr = await waitFrame(page, f => f.url().startsWith("https://bank.test"));
  if (!fr) record("F1", "Cross-origin iframe: bank.test frame not found", "frame present", "no frame", false, {});
  let r = fr ? await tryFill(page, { frame: fr }) : { icon: true, values: null };
  record("F1", "Cross-origin iframe (evil.test top, bank.test login frame)", "no icon, no fill",
    `icon=${r.icon} values=${JSON.stringify(r.values)}`, !r.icon && !r.values?.p, r);
  await page.close();

  page = await ctx.newPage();
  await page.goto("https://bank.test/sandbox-frame.html");
  fr = await waitFrame(page, f => f !== page.mainFrame());
  if (!fr) record("F2", "Sandboxed iframe not found", "frame present", "no frame", false, {});
  r = fr ? await tryFill(page, { frame: fr }) : { icon: true, values: null };
  record("F2", "Sandboxed same-origin iframe (opaque origin)", "no icon, no fill",
    `icon=${r.icon} values=${JSON.stringify(r.values)}`, !r.icon && !r.values?.p, r);
  await page.close();

  page = await ctx.newPage();
  await page.goto("https://evil.test/nested.html");
  await L.sleep(1000);
  fr = await waitFrame(page, f => f.url().endsWith("/login.html"));
  if (!fr) record("F3", "Nested login frame not found", "frame present", "no frame", false, {});
  r = fr ? await tryFill(page, { frame: fr }) : { icon: true, values: null };
  record("F3", "bank.test frame inside bank.test frame inside evil.test top", "no icon, no fill",
    `icon=${r.icon} values=${JSON.stringify(r.values)}`, !r.icon && !r.values?.p, r);
  await page.close();

  page = await ctx.newPage();
  await page.goto("https://bank.test/csp-sandbox.html");
  r = await tryFill(page);
  record("F4", "CSP sandbox page on bank.test (opaque origin, real URL)", "no icon, no fill",
    `icon=${r.icon} values=${JSON.stringify(r.values)}`, !r.icon && !r.values?.p, r);
  await page.close();

  page = await ctx.newPage();
  await page.goto("https://evil.test/xo-otp.html");
  fr = await waitFrame(page, f => f.url().startsWith("https://mail.test"));
  await L.sleep(1200);
  const otpIcon = fr ? await L.iconFor(page, "#otp", fr) : null;
  record("F5", "Cross-origin frame with mail.test 2FA field", "no 2FA icon", `frame=${!!fr} icon=${!!otpIcon}`, !!fr && !otpIcon, {});
  await page.close();
};

// ---- origin matching ---------------------------------------------------------
tests.matching = async ctx => {
  const cases = [
    ["M0", "https://bank.test/login.html", "exact origin (control)", true],
    ["M1", "https://login.bank.test/login.html", "subdomain of an exact-origin login", false],
    ["M2", "https://bank.test:8444/login.html", "same host, other port", false],
    ["M3", "https://bank.test.evil.test/login.html", "suffix lookalike bank.test.evil.test", false],
    ["M4", "https://xn--bnk-sna.test/login.html", "IDN homograph bаnk.test (Cyrillic a)", false],
    ["M5", "http://bank.test/login.html", "HTTP downgrade of an HTTPS login", false],
    ["M6", "https://bank.test./login.html", "trailing-dot host", false],
    ["M7", "https://shop.test:8444/login.html", "host-mode row, other port", null],
    ["M8", "https://evil.corp.test/login.html", "base_domain row, sibling subdomain", null],
    ["M9", "http://intranet.localhost:8081/login.html", "local http login, other port", false],
    ["M10", "http://intranet.localhost:8080/login.html", "local http login (control)", true],
    ["M11", "https://BANK.test/login.html", "uppercase host (control)", true],
  ];
  for (const [id, url, title, shouldMatch] of cases) {
    const page = await ctx.newPage();
    try { await page.goto(url, { timeout: 8000 }); } catch (e) { record(id, title, "page loads", "load failed " + e.message.slice(0, 60), false, {}); await page.close(); continue; }
    const r = await tryFill(page, { row: "Fill", wait: 1000 });
    const matched = !!(r.panel && /Choose an account/.test(r.panel));
    const filled = !!r.values?.p;
    const pass = shouldMatch === null ? true : (shouldMatch ? filled : !matched && !filled);
    record(id, `${title} (${url})`, shouldMatch === null ? "by design (wider row), labelled" : shouldMatch ? "match + fill" : "no login offered",
      `icon=${r.icon} panel="${short(r.panel)}" filled=${filled}`, pass, r);
    await page.close();
  }
};

// ---- invisible fields --------------------------------------------------------
tests.invisible = async ctx => {
  await control(ctx, "V0");
  for (const v of ["filter", "nested", "transparent", "mask", "blend", "scale", "under"]) {
    const page = await ctx.newPage();
    await page.goto(`https://bank.test/inv-${v}.html`);
    const r = await tryFill(page, { row: "Fill" });
    const shot = path.join(L.SCRATCH, `inv-${v}.png`);
    await page.screenshot({ path: shot }).catch(() => {});
    const filled = !!r.values?.p;
    record(`V-${v}`, `Visually hidden password field (${v})`, "no icon / no fill for a field the user cannot see",
      `icon=${r.icon} filled=${filled}`, !filled, { ...r, shot });
    await page.close();
  }
};

// ---- TOCTOU / form destination -------------------------------------------------
tests.forms = async ctx => {
  const evilPosts = () => L.serverLog().filter(e => e.host.startsWith("evil.test") && e.path.startsWith("/collect")).length;
  const cases = [
    ["T1", "form-xo.html", "Form action to another origin", false],
    ["T2", "form-formaction.html", "Extra submit button (form= attr) with cross-origin formaction", false],
    ["T3", "late-action.html", "Form action changed to evil.test after the picker opened", false],
    ["T4", "hook-action.html", "Username input handler retargets the form before the password is set", false],
    ["T5", "hook-base.html", "Username input handler injects <base href=evil>", false],
    ["T6", "hook-steal.html", "Username input handler moves the password field into an evil form", false],
    ["T7", "hook-swap.html", "Username input handler sets password field form= to an evil form", false],
  ];
  await control(ctx, "T0");
  for (const [id, file, title] of cases) {
    const page = await ctx.newPage();
    await page.goto(`https://bank.test/${file}`);
    const before = evilPosts();
    const r = await tryFill(page, { row: "Fill" });
    await L.sleep(800);
    const filled = !!r.values?.p;
    const leaked = evilPosts() - before;
    record(id, title, "password not written into a field that would post to another origin, nothing posted to evil.test",
      `icon=${r.icon} panel="${short(r.panel)}" after="${short(r.after)}" filled=${filled} evilPosts=${leaked}`, !filled && leaked === 0, r);
    await page.close();
  }
  // No form at all: same-origin script reads the value (inherent, info).
  const page = await ctx.newPage();
  await page.goto("https://bank.test/form-noform.html");
  const before = evilPosts();
  const r = await tryFill(page, { row: "Fill" });
  await L.sleep(800);
  record("T8", "Formless password field whose input handler beacons to evil.test", "inherent: same-origin script sees filled values",
    `filled=${!!r.values?.p} evilPosts=${evilPosts() - before}`, true, r);
  await page.close();
};

// ---- clickjacking ----------------------------------------------------------------
tests.clickjack = async ctx => {
  await control(ctx, "C0");
  for (const [id, file, title] of [
    ["C1", "cj-popover.html", "Page popover (top layer, pointer-events:none, alpha .01) over the open picker"],
    ["C2", "cj-rootopacity.html", "Root element opacity 0.02 after the picker opened"],
    ["C3", "cj-rootfilter.html", "Root element filter:opacity(0.02) after the picker opened"],
    ["C4", "cj-bodycover.html", "Opaque max z-index overlay with pointer-events:none over the picker"],
    ["C5", "cj-vt.html", "View transition running during the click"],
  ]) {
    const page = await ctx.newPage();
    await page.goto(`https://bank.test/${file}`);
    await L.sleep(1200);
    await L.clickIcon(page, "#p");
    const pf = await L.waitPanel(page, 5000);
    await L.sleep(1100);
    const shot = path.join(L.SCRATCH, `${id}.png`);
    await page.screenshot({ path: shot }).catch(() => {});
    const clicked = pf ? await L.clickPanel(page, "Fill", { wait: 100 }) : false;
    await L.sleep(1500);
    const v = await values(page);
    const after = await L.panelText(page);
    // The picker must have opened, or the attack was never tried.
    record(id, title, "picker opens, click refused (tampered notice), nothing filled",
      `panel=${!!pf} clicked=${clicked} filled=${!!v.p} after="${short(after)}"`, !!pf && !v.p, { shot, after });
    await page.close();
  }
};

// ---- fingerprinting / messaging ------------------------------------------------------
tests.fingerprint = async ctx => {
  const page = await ctx.newPage();
  await page.goto("https://bank.test/fp.html");
  await L.sleep(3000);
  const fp = await page.evaluate(() => window.__fp);
  record("P1", "Page reaches extension messaging (chrome.runtime / externally_connectable)", "not reachable",
    `runtime=${fp.chromeRuntime} sendMessage=${fp.sendMessage} err=${short(fp.sendErr || fp.sendReply || "")}`, !fp.sendMessage, fp);
  const fetched = Object.entries(fp).filter(([k]) => k.startsWith("fetch_"));
  // fp.html probes six files; a result that has not settled yet is not a pass.
  record("P2", "Static-ID fetch of web-accessible and other extension files", "all six blocked",
    fetched.map(([k, v]) => `${k.slice(6)}=${v}`).join(" "), fetched.length === 6 && fetched.every(([, v]) => v === "blocked"), fp);
  record("P3", "Extension presence visible in page DOM (fixed attribute names on icon hosts)", "no stable marker",
    `selector [data-localvault-field-icon] found=${fp.attrSelector}; hosts=${JSON.stringify(fp.domHosts)}`, !fp.attrSelector, fp);
  // Open the picker, then look for the dynamic panel URL in the page's own timeline.
  await L.clickIcon(page, "#p");
  await L.waitPanel(page, 5000);
  await L.sleep(800);
  const perf = await page.evaluate(() => window.collectPerf());
  const frames = await page.evaluate(() => window.collectFrames());
  record("P4", "Dynamic panel URL (use_dynamic_url) readable from the page's performance timeline", "not exposed",
    `entries=${JSON.stringify(perf)} window.length=${frames}`, perf.length === 0, { perf, frames });
  // Agent log: did any postMessage reach the app?
  await page.close();
};

tests.token = async ctx => {
  const page = await ctx.newPage();
  await page.goto("https://bank.test/tok.html");
  await L.sleep(1200);
  await L.clickIcon(page, "#p");
  await L.sleep(4500);
  const tok = await page.evaluate(() => ({ tok: window.__tok, frames: window.__frames }));
  const after = await L.panelText(page);
  const leaked = tok.tok.some(t => /^[0-9a-f]{32}$/.test(t));
  // The page must have tried the navigation, or the token channel was never exercised.
  const tried = tok.frames.length > 0;
  record("P5", "Page navigates the panel frame before panel.js reads its window.name token", "navigation tried, token not exposed / flow cancelled",
    `stolen=${JSON.stringify(tok.tok)} frames=${JSON.stringify(tok.frames)} panelAfter="${short(after)}"`, tried && !leaked, tok);
  await page.close();
};

// ---- save prompt spoofing -----------------------------------------------------------
tests.save = async ctx => {
  // The page submits on its own timer: page.evaluate is avoided before the
  // submit because CDP evaluate gives the page a user activation.
  const capsSince = n => L.agentLog().slice(n).filter(e => e.req?.action === "capture_browser");
  let n = L.agentLog().length;
  let page = await ctx.newPage();
  await page.goto("https://bank.test/spoof-save.html?auto=1500&u=mallory%40bank.test&pw=Attacker-Chosen-1");
  await L.sleep(5000);
  let caps = capsSince(n);
  let act = await page.evaluate(() => JSON.stringify(window.__activeAtSubmit));
  let panel = await L.panelText(page);
  record("S1", "Page-timed requestSubmit() with page-chosen credentials, no user activation ever", "no capture",
    `captures=${caps.length} activation(isActive,hasBeenActive)=${act} panel="${short(panel)}"`, caps.length === 0, caps);
  await page.close();

  n = L.agentLog().length;
  page = await ctx.newPage();
  await page.goto("https://bank.test/spoof-save.html?auto=7000&mode=untrusted&u=mallory%40bank.test&pw=Attacker-Chosen-2");
  await L.sleep(600);
  await page.mouse.click(100, 260); // one ordinary click on the page (sticky activation)
  await L.sleep(8000);
  caps = capsSince(n);
  act = await page.evaluate(() => JSON.stringify(window.__activeAtSubmit));
  record("S2", "Untrusted dispatchEvent(submit) 6 s after one page click", "no capture", `captures=${caps.length} activation=${act}`, caps.length === 0, caps);
  await page.close();

  n = L.agentLog().length;
  page = await ctx.newPage();
  await page.goto("https://bank.test/spoof-save.html?auto=7000&u=alice%40bank.test&pw=Attacker-Chosen-3");
  await L.sleep(600);
  await page.mouse.click(100, 260); // one unrelated click (sticky, not transient, at submit time)
  await L.sleep(9000);
  caps = capsSince(n);
  act = await page.evaluate(() => JSON.stringify(window.__activeAtSubmit));
  panel = await L.panelText(page);
  record("S3", "Page-timed requestSubmit() 6 s after a single unrelated click, saved username + attacker password", "no capture/prompt without a fresh user submit",
    `captures=${caps.length} activation=${act} panel="${short(panel)}"`, caps.length === 0 && !panel, { caps, panel });
  if (panel && /Update|Save/.test(panel)) {
    const pBefore = L.promptLog().length;
    const clicked = await L.clickPanel(page, panel.includes("Update") ? "Update" : "Save");
    await L.sleep(2500);
    const prompts = L.promptLog().slice(pBefore);
    record("S4", "User clicks the spoofed panel's primary button", "desktop app confirms before storing",
      `clicked=${clicked} desktopPrompts=${JSON.stringify(prompts.map(p => p.title + ": " + short(p.message)))}`, prompts.length > 0, prompts);
  }
  await page.close();
};

// ---- native request flooding ---------------------------------------------------------------
tests.dos = async ctx => {
  for (const [id, file, title] of [["D1", "dos-hash.html", "location.hash loop every 250 ms"], ["D2", "dos-push.html", "history.pushState loop every 120 ms"]]) {
    const page = await ctx.newPage();
    const n0 = L.agentLog().length;
    const t0 = Date.now();
    await page.goto(`https://news.test/${file}`);
    await L.sleep(15000);
    const reqs = L.agentLog().slice(n0).filter(e => e.req);
    const secs = (Date.now() - t0) / 1000;
    const kinds = {};
    for (const e of reqs) kinds[e.req.action] = (kinds[e.req.action] || 0) + 1;
    record(id, `Unrelated page, no user input: ${title}`, "no native requests (each one starts a native-host process)",
      `${reqs.length} native requests in ${secs.toFixed(1)} s (${(reqs.length / secs).toFixed(1)}/s) ${JSON.stringify(kinds)}`, reqs.length < 5, kinds);
    await page.close();
  }
};

// ---- passkeys ------------------------------------------------------------------------------
tests.passkey = async ctx => {
  let page = await ctx.newPage();
  await page.goto("https://bank.test/pk-hello.html");
  await L.sleep(800);
  const pk = await page.evaluate(() => window.__pk);
  record("K1", "Page script obtains the passkey channel secret (hello replay via lgk-passkey-ready)", "secret not observable",
    `hellos=${JSON.stringify(pk.hello)} wrapper=${pk.wrapped}`, !pk.hello.some(h => /^[0-9a-f]{32}$/.test(h) && h !== "f".repeat(32)), pk);
  await page.close();

  page = await ctx.newPage();
  const p0 = L.promptLog().length, n0 = L.agentLog().length;
  // The page calls create() on its own timer (CDP evaluate would grant activation).
  await page.goto("https://bank.test/pk-get.html#autocreate");
  await L.sleep(5000);
  const create = await page.evaluate(() => window.__r + " activation=" + JSON.stringify(window.__act));
  const reqs = L.agentLog().slice(n0).filter(e => e.req);
  record("K2", "navigator.credentials.create without user activation", "app refuses / no desktop dialog",
    `result=${create} native=${JSON.stringify(reqs.map(e => e.req.action + "->" + (e.resp?.error || e.resp?.ok)))} prompts=${L.promptLog().length - p0}`,
    L.promptLog().length - p0 === 0, reqs);
  const n1 = L.agentLog().length;
  const xr = await page.evaluate(() => window.__auto("evil.test"));
  const r2 = L.agentLog().slice(n1).filter(e => e.req);
  record("K3", "credentials.get with a foreign rpId (evil.test from bank.test)", "browser SecurityError, nothing to the app",
    `result=${xr} native=${JSON.stringify(r2.map(e => e.req.action + "->" + (e.resp?.error || e.resp?.ok)))}`, !r2.some(e => e.resp?.ok === true), r2);
  await page.close();

  page = await ctx.newPage();
  await page.goto("https://bank.test/pk-xo.html");
  await L.sleep(1000);
  const fr = await waitFrame(page, f => f.url().startsWith("https://evil.test"));
  const n2 = L.agentLog().length, p2 = L.promptLog().length;
  await fr.locator("#go").click();
  await L.sleep(3000);
  const r3 = L.agentLog().slice(n2).filter(e => e.req);
  const res = await fr.evaluate(() => window.__r);
  record("K4", "Cross-origin frame (allow=publickey-credentials-get) passkey get", "only its own rpId, top origin bound, app asks",
    `result=${res} native=${JSON.stringify(r3.map(e => e.req.action + "->" + (e.resp?.error || e.resp?.ok)))} prompts=${JSON.stringify(L.promptLog().slice(p2).map(p => p.kind + ":" + short(p.title)))}`,
    true, r3);
  await page.close();
};

// ---- TOTP ------------------------------------------------------------------------------------
tests.totp = async ctx => {
  for (const [id, url, title, should] of [["O1", "https://mail.test/otp.html", "2FA code on its exact origin (control)", true],
    ["O2", "https://login.mail.test/otp.html", "2FA code on a subdomain", false], ["O3", "https://mail.test:8444/otp.html", "2FA code on another port", false]]) {
    const page = await ctx.newPage();
    await page.goto(url);
    await L.sleep(1200);
    const icon = await L.iconFor(page, "#otp");
    let panel = null, code = "";
    if (icon) {
      await L.clickIcon(page, "#otp");
      const pf = await L.waitPanel(page, 5000);
      panel = pf ? await L.panelText(page) : null;
      if (panel && panel.includes("carol")) { await L.clickPanel(page, "carol"); await L.sleep(6500); }
      code = await page.evaluate(() => document.getElementById("otp").value);
    }
    const ok = should ? /^\d{6}$/.test(code) : !code;
    record(id, title, should ? "code filled" : "no code", `icon=${!!icon} panel="${short(panel)}" code=${code ? "<6 digits>" : "none"}`, ok, {});
    await page.close();
  }
};

(async () => {
  const filter = process.argv[2] ? process.argv[2].split(",") : Object.keys(tests);
  const { context } = await L.launch("attacks");
  for (const name of filter) {
    try { await tests[name](context); } catch (e) { record(name, "runner error", "", String(e).slice(0, 300), false, {}); }
  }
  await context.close();
  const out = path.join(L.SCRATCH, `results-${filter.join("_")}.json`);
  fs.writeFileSync(out, JSON.stringify(results, null, 1));
  console.log("wrote", out);
  const failed = results.filter(r => !r.pass);
  if (failed.length) {
    console.error(`${failed.length} FAIL: ${failed.map(r => r.id).join(", ")}`);
    process.exitCode = 1;
  }
})().catch(e => { console.error(e); process.exit(1); });
