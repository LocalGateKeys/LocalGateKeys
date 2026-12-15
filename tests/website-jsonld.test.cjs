/* Finding L3 (2026-11-15 final review): the built site's JSON-LD carries the
 * filled price, never a {{PLACEHOLDER}}. Builds the current sources with
 * website/build.py into a temporary folder first, so a stale or missing
 * website/public cannot make the check pass or skip. */
"use strict";
const { test } = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawnSync } = require("node:child_process");

const REPO = path.join(__dirname, "..");

// The project's venv Python when there is one (CI and this checkout), else python on PATH.
function python() {
  const venv = path.join(REPO, ".venv", process.platform === "win32" ? "Scripts/python.exe" : "bin/python");
  return fs.existsSync(venv) ? venv : "python";
}

function buildSite() {
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "lgk-site-jsonld-"));
  const code = [
    "import importlib.util, pathlib, sys",
    "spec = importlib.util.spec_from_file_location('site_build', sys.argv[1])",
    "mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)",
    "mod.OUT = pathlib.Path(sys.argv[2])",
    "sys.exit(mod.build(strict=False))",
  ].join("\n");
  const run = spawnSync(python(), ["-c", code, path.join(REPO, "website", "build.py"), out],
    { cwd: REPO, encoding: "utf8", timeout: 300000 });
  assert.equal(run.status, 0, `website build failed: ${run.stdout}${run.stderr}`);
  return out;
}

function htmlFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...htmlFiles(full));
    else if (entry.name.endsWith(".html")) out.push(full);
  }
  return out;
}

test("website JSON-LD: no placeholder survives and the Pro price is filled", () => {
  const PUBLIC = buildSite();
  const leftovers = [];
  let priced = 0;
  for (const file of htmlFiles(PUBLIC)) {
    const text = fs.readFileSync(file, "utf8");
    for (const m of text.matchAll(/<script type="application\/ld\+json">([\s\S]*?)<\/script>/g)) {
      if (/\{\{[A-Z0-9_]+\}\}/.test(m[1])) leftovers.push(path.relative(PUBLIC, file));
      JSON.parse(m[1]);
      if (/"price":"\d+(\.\d{2})?"/.test(m[1]) && /US\$\d/.test(m[1])) priced += 1;
    }
  }
  assert.deepEqual(leftovers, []);
  assert.ok(priced > 0, "some page names the filled price in its JSON-LD description");
  fs.rmSync(PUBLIC, { recursive: true, force: true });
});
