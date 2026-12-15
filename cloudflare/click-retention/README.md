# Website click retention

This scheduled Worker enforces the retention periods disclosed in the website privacy policy. Cloudflare
Pages Functions do not support Cron Triggers, and this Worker has no HTTP route or public Workers.dev URL.

- Every hour it deletes click rows older than 396 days (13 months).
- It clears `gclid` from remaining rows older than 90 days.
- Cleanup uses the website's existing `lgk-clicks` D1 database and runs even when the site receives no clicks.
- A failed D1 batch emits only a generic error message; it does not log database details or row contents.

## Deploy

Use the Wrangler version pinned by `cloudflare/license-issuer/package-lock.json`:

```powershell
cd cloudflare/license-issuer
npm ci
npx wrangler login                  # only if this machine is not already authenticated
npx wrangler deploy --config ../click-retention/wrangler.jsonc
```

Deploy and confirm this Worker **before** publishing the Pages Function update that removes per-click cleanup.
If the Worker deployment or verification fails, hold the Pages update. Deploy again after every change under
this directory. The deployment does not change Pages routes or the license issuer. In Cloudflare Workers &
Pages, confirm `lgk-click-retention` has the `0 * * * *` Cron Trigger. No D1 migration is needed; it uses the
`clicks` table created for Pages.

## Local checks

From the repository root:

```powershell
node --test cloudflare/click-retention/test/retention.test.mjs
```

To validate Wrangler can bundle the Worker without deploying it, run from `cloudflare/license-issuer`:

```powershell
npx wrangler deploy --dry-run --config ../click-retention/wrangler.jsonc
```
