// Copies the Workers into a scratch folder, writes local-only wrangler configs
// (no routes, placeholder ids, no remote bindings) and throwaway secrets.
// Usage: node security-tests/workers/setup.mjs <scratch dir>
// Nothing here reads a real secret: every key is generated now.
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { makeAppleLikeCa } from "./lib.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, "..", "..");
const S = path.resolve(process.argv[2] ?? "");
if (!process.argv[2]) throw new Error("usage: setup.mjs <scratch dir>");
if (S.startsWith(repo)) throw new Error("scratch dir must be outside the repo");

const cp = (from, to) => fs.cpSync(path.join(repo, from), path.join(S, to), { recursive: true });
const write = (rel, text) => {
  fs.mkdirSync(path.dirname(path.join(S, rel)), { recursive: true });
  fs.writeFileSync(path.join(S, rel), text);
};
// Single-quoted: dotenv keeps the text literal (JSON values carry their own quotes).
export const devVars = (obj) =>
  Object.entries(obj)
    .map(([k, v]) => {
      const text = String(v);
      if (/['\r\n]/.test(text)) throw new Error(`${k}: value cannot be single-quoted`);
      return `${k}='${text}'`;
    })
    .join("\n") + "\n";

fs.rmSync(path.join(S, "license-issuer"), { recursive: true, force: true });
fs.rmSync(path.join(S, "update-feed"), { recursive: true, force: true });
fs.rmSync(path.join(S, "website"), { recursive: true, force: true });
fs.rmSync(path.join(S, "holding-page"), { recursive: true, force: true });

// --- licence issuer ---
cp("cloudflare/license-issuer/src", "license-issuer/src");
cp("cloudflare/license-issuer/migrations", "license-issuer/migrations");
fs.copyFileSync(path.join(here, "license-entry.js"), path.join(S, "license-issuer/harness-entry.js"));

const ed = crypto.generateKeyPairSync("ed25519");
const pkcs8 = ed.privateKey.export({ type: "pkcs8", format: "der" }).toString("base64");
const rawPub = ed.publicKey.export({ type: "spki", format: "der" }).subarray(-32);
const keyId = crypto.createHash("sha256").update(rawPub).digest().subarray(0, 8).toString("hex");

const sa = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const oidc = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
const oidcJwk = oidc.publicKey.export({ format: "jwk" });
const ca = await makeAppleLikeCa();

const secrets = {
  LICENSE_PRIVATE_KEY: pkcs8,
  LICENSE_KEY_ID_OVERRIDE: keyId,
  WEBHOOK_SECRET: crypto.randomBytes(24).toString("hex"),
  ALERT_TEST_TOKEN: crypto.randomBytes(24).toString("hex"),
  SALES_NTFY_TOPIC: "harness-topic",
  SALES_NTFY_SERVER: "https://ntfy.harness.invalid",
  PLAY_SERVICE_ACCOUNT_JSON: JSON.stringify({
    type: "service_account", // nosemgrep: generic.secrets.security.detected-google-gcm-service-account.detected-google-gcm-service-account -- Ephemeral harness credentials.
    client_email: "harness-sa@harness.iam.gserviceaccount.com",
    private_key: sa.privateKey.export({ type: "pkcs8", format: "pem" }),
  }),
  PLAY_PUSH_SERVICE_ACCOUNT: "push@harness.iam.gserviceaccount.com",
  PLAY_PUSH_AUDIENCE: "https://licenses.harness.invalid/webhooks/play",
  HARNESS_JWKS: JSON.stringify({ keys: [{ ...oidcJwk, kid: "harness-kid", alg: "RS256", use: "sig" }] }),
  HARNESS_APPLE_ROOT_SHA256: ca.rootSha256,
};
write("license-issuer/.dev.vars", devVars(secrets));
write(
  "license-issuer/wrangler.jsonc",
  JSON.stringify(
    {
      name: "lgk-license-issuer-harness",
      main: "harness-entry.js",
      compatibility_date: "2026-10-01",
      workers_dev: false,
      kv_namespaces: [{ binding: "LICENSES", id: "harness0000000000000000000000kv1" }],
      d1_databases: [{ binding: "CLAIMS", database_name: "harness-claims", database_id: "00000000-0000-4000-8000-000000000001", migrations_dir: "migrations" }],
      vars: {
        PROVIDER: "paddle",
        PRODUCT_IDS: "pro_harness",
        SUPPORT_EMAIL: "support@example.test",
        APPSTORE_BUNDLE_IDS: "app.localgatekeys.app",
        APPSTORE_ALLOW_SANDBOX: "",
        PLAY_ALLOW_TEST: "",
      },
      triggers: { crons: ["0 4 * * *"] },
    },
    null,
    2,
  ),
);

// --- update feed ---
cp("cloudflare/update-feed/src", "update-feed/src");
write(
  "update-feed/wrangler.jsonc",
  JSON.stringify(
    {
      name: "lgk-updates-harness",
      main: "src/index.js",
      compatibility_date: "2026-10-01",
      workers_dev: false,
      r2_buckets: [{ binding: "RELEASES", bucket_name: "harness-releases" }],
      vars: { MIN_RELEASE: "0.4.12", LAST_INSTALLER_RELEASE: "0.4.11" },
    },
    null,
    2,
  ),
);
write("fixtures/stable.json", JSON.stringify({ harness: true, version: "0.4.11", note: "fake signed bundle" }));
write("fixtures/revocations.json", JSON.stringify({ harness: true, revoked: [] }));
write("fixtures/big.json", "x".repeat(70 * 1024));
write("fixtures/release.bin", "0123456789abcdefghijklmnopqrstuvwxyz");
write("fixtures/secret.txt", "harness private object, must never be served");

// --- website (Pages + Functions) ---
cp("website/functions", "website/functions");
cp("website/public", "website/public");
cp("website/clicks-schema.sql", "website/clicks-schema.sql");
write(
  "website/wrangler.toml",
  [
    'name = "localgatekeys-site-harness"',
    'compatibility_date = "2026-10-15"',
    'pages_build_output_dir = "public"',
    "",
    "[[d1_databases]]",
    'binding = "CLICKS"',
    'database_name = "harness-clicks"',
    'database_id = "00000000-0000-4000-8000-000000000002"',
    "",
  ].join("\n"),
);
const statsKey = crypto.randomBytes(24).toString("hex");
write("website/.dev.vars", devVars({ STATS_KEY: statsKey }));

// --- holding page ---
cp("cloudflare/holding-page/public", "holding-page/public");

write(
  "harness-state.json",
  JSON.stringify({ secrets, ca, oidcPrivatePem: oidc.privateKey.export({ type: "pkcs8", format: "pem" }), statsKey, keyId }, null, 2),
);
console.log(`setup done in ${S}; licence key id ${keyId}`);
