// The production Apple root pin must refuse a chain that is not Apple's, even a
// structurally perfect one with Apple's marker OIDs. Usage: node pin-check.mjs <scratch dir>
import fs from "node:fs";
import path from "node:path";
import { pathToFileURL } from "node:url";

import { signAppleJws } from "./lib.mjs";

const S = path.resolve(process.argv[2] ?? "");
const { ca } = JSON.parse(fs.readFileSync(path.join(S, "harness-state.json"), "utf8"));
const mod = await import(pathToFileURL(path.join(S, "license-issuer/src/appstore.js")).href);
const jws = await signAppleJws(ca, { originalTransactionId: "1", bundleId: "app.localgatekeys.app", productId: "pro_unlimited", environment: "Production", signedDate: Date.now() });
let prod = "accepted";
try {
  await mod.verifyAppleJws(jws, { rootSha256: mod.APPLE_ROOT_G3_SHA256 });
} catch (e) {
  prod = `refused (${e.code})`;
}
let harness = "accepted";
try {
  await mod.verifyAppleJws(jws, { rootSha256: ca.rootSha256 });
} catch (e) {
  harness = `refused (${e.code})`;
}
console.log(`production pin: ${prod}; harness pin: ${harness}`);
process.exit(prod.startsWith("refused") && harness === "accepted" ? 0 : 1);
