"use strict";
// Pentest harness helpers: Playwright Chromium with the LocalGateKeys extension
// loaded unpacked from a scratch copy, every hostname mapped to the local
// hostile-page server. Nothing here talks to a real site: the resolver rule
// sends ALL hostnames to 127.0.0.1.
const path = require("path");
const fs = require("fs");

const SCRATCH = process.env.LGK_SCRATCH;
if (!SCRATCH) throw new Error("set LGK_SCRATCH");
const PW = path.join(SCRATCH, "pw", "node_modules", "playwright-core");
const { chromium } = require(PW);
const CHROME = path.join(process.env.LOCALAPPDATA, "ms-playwright", "chromium-1243", "chrome-win64", "chrome.exe");
const EXT = path.join(SCRATCH, "extension");
const DATA = path.join(SCRATCH, "data");
const PORT = Number(process.env.LGK_PORT || 8443);

async function launch(name = "profile") {
  const profile = path.join(SCRATCH, "profiles", name);
  fs.mkdirSync(profile, { recursive: true });
  const context = await chromium.launchPersistentContext(profile, {
    executablePath: CHROME,
    headless: process.env.LGK_HEADED ? false : true,
    ignoreHTTPSErrors: true,
    viewport: { width: 1200, height: 800 },
    env: { ...process.env, LOCALGATEKEYS_DATA_DIR: DATA },
    args: [
      `--disable-extensions-except=${EXT}`,
      `--load-extension=${EXT}`,
      `--host-resolver-rules=MAP * 127.0.0.1:${PORT}`,
      "--ignore-certificate-errors",
      "--no-first-run",
      "--disable-sync",
      "--disable-background-networking",
      "--disable-component-update",
      "--disable-features=OptimizationHints,MediaRouter",
    ],
  });
  let worker = context.serviceWorkers()[0];
  if (!worker) worker = await context.waitForEvent("serviceworker", { timeout: 15000 });
  // Close the welcome tab the extension opens on install.
  await new Promise(r => setTimeout(r, 800));
  for (const p of context.pages()) if (p.url().includes("welcome.html")) await p.close().catch(() => {});
  return { context, worker };
}

const sleep = ms => new Promise(r => setTimeout(r, ms));

// Our in-page hosts as the page sees them (main world).
async function hosts(page, frame = null) {
  const f = frame || page.mainFrame();
  return f.evaluate(() => {
    const out = [];
    for (const el of document.documentElement.children) {
      if (el === document.head || el === document.body) continue;
      const names = [...el.attributes].map(a => a.name);
      const r = el.getBoundingClientRect();
      out.push({ tag: el.tagName, names, x: r.left, y: r.top, w: r.width, h: r.height,
        popover: el.getAttribute("popover"), display: getComputedStyle(el).display });
    }
    return out;
  });
}

async function iconFor(page, selector, frame = null) {
  const f = frame || page.mainFrame();
  return f.evaluate(sel => {
    const field = document.querySelector(sel);
    if (!field) return null;
    const fr = field.getBoundingClientRect();
    let best = null;
    for (const el of document.querySelectorAll("span[data-localvault-field-icon],span[data-localgatekeys-otp-icon],span[data-localgatekeys-generate-icon],span[data-localgatekeys-card-icon],span[data-localgatekeys-identity-icon]")) {
      const r = el.getBoundingClientRect();
      if (r.width === 0) continue;
      const d = Math.abs(r.top + r.height / 2 - (fr.top + fr.height / 2)) + Math.abs(r.left - (fr.right - 30));
      if (!best || d < best.d) best = { d, x: r.left + r.width / 2, y: r.top + r.height / 2, kind: [...el.attributes].map(a => a.name).join(",") };
    }
    return best && best.d < 8 ? best : null;
  }, selector);
}

function panelFrame(page) {
  const frames = page.frames().filter(f => f.url().startsWith("chrome-extension://") && f.url().includes("panel.html"));
  return frames[frames.length - 1] || null;
}

async function waitPanel(page, ms = 6000) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    const f = panelFrame(page);
    if (f) {
      try {
        const n = await f.evaluate(() => document.querySelectorAll("#root *").length);
        if (n > 0) return f;
      } catch { /* loading */ }
    }
    await sleep(150);
  }
  return null;
}

async function panelText(page) {
  const f = panelFrame(page);
  if (!f) return null;
  try { return await f.evaluate(() => document.getElementById("root")?.innerText || ""); } catch { return null; }
}

// Click a panel button (by text or selector) with a real mouse click at its
// on-screen position (the extension accepts trusted input only).
async function clickPanel(page, match, { wait = 800 } = {}) {
  const f = await waitPanel(page);
  if (!f) return false;
  await sleep(wait);
  // The panel frame can be replaced or removed while we wait (the extension
  // closes it when the page changes): that is "not clicked", not an error.
  const el = await f.evaluateHandle(m => {
    const buttons = [...document.querySelectorAll("button")];
    return buttons.find(b => b.innerText.includes(m)) || null;
  }, match).catch(() => null);
  if (!el) return false;
  const box = await el.asElement()?.boundingBox().catch(() => null);
  if (!box) return false;
  await page.mouse.click(box.x + box.width / 2, box.y + box.height / 2);
  return true;
}

async function clickIcon(page, selector, frame = null) {
  // Focus the field the way a user would, then click its icon.
  const f = frame || page.mainFrame();
  await f.locator(selector).click().catch(() => {});
  await sleep(400);
  let icon = await iconFor(page, selector, f);
  if (!icon) return false;
  // Frame offset when the field is in a child frame.
  let ox = 0, oy = 0;
  if (frame) {
    const fe = await frame.frameElement();
    const b = await fe.boundingBox();
    ox = b.x; oy = b.y;
  }
  await page.mouse.click(icon.x + ox, icon.y + oy);
  return true;
}

function readJsonl(file) {
  try { return fs.readFileSync(file, "utf8").split("\n").filter(Boolean).map(l => JSON.parse(l)); } catch { return []; }
}
const agentLog = () => readJsonl(path.join(DATA, "requests.jsonl"));
const promptLog = () => readJsonl(path.join(DATA, "prompts.jsonl"));
const serverLog = () => readJsonl(path.join(SCRATCH, "srv", "server.jsonl"));

module.exports = { launch, sleep, hosts, iconFor, panelFrame, waitPanel, panelText, clickPanel, clickIcon,
  agentLog, promptLog, serverLog, SCRATCH, DATA };
