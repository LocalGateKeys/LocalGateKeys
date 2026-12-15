"use strict";
// Smoke test: the harness works end to end (icon -> picker -> fill) on https://bank.test.
const L = require("./lib.cjs");

(async () => {
  const { context, worker } = await L.launch("smoke");
  const page = await context.newPage();
  await page.goto("https://bank.test/login.html");
  await L.sleep(1500);
  console.log("hosts", JSON.stringify(await L.hosts(page)));
  const diag = await worker.evaluate(() => new Promise(r => chrome.runtime.sendNativeMessage("com.localgatekeys.app", {action: "ping", protocol: 2, extension_version: "0.4.13"}, x => r(x || chrome.runtime.lastError?.message))));
  console.log("ping", JSON.stringify(diag));
  console.log("icon", await L.clickIcon(page, "#p"));
  const f = await L.waitPanel(page);
  const panel = f ? await L.panelText(page) : null;
  console.log("panel", panel);
  console.log("clicked", await L.clickPanel(page, "alice"));
  await L.sleep(2500);
  const values = await page.evaluate(() => [document.getElementById("u").value, document.getElementById("p").value]);
  console.log("values", values);
  console.log("panel after", await L.panelText(page));
  await context.close();
  // The attack runner relies on this path working; fail loudly when it does not.
  const problems = [];
  if (!diag || diag.ok !== true) problems.push("ping not ok");
  if (!panel || !panel.includes("alice")) problems.push("panel does not list alice");
  if (values[0] !== "alice@bank.test" || values[1] !== "Bank-Secret-1!") problems.push("fields not filled");
  if (problems.length) {
    console.error("SMOKE FAIL:", problems.join("; "));
    process.exitCode = 1;
  } else {
    console.log("SMOKE PASS");
  }
})().catch(e => { console.error(e); process.exit(1); });
