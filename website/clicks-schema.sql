-- D1 database lgk-clicks: one row per download-button click. No IP, no cookie, no user ID; a Google Ads click ID
-- only for visitors who came from an ad, erased after 90 days.
-- Apply with: npx wrangler d1 execute lgk-clicks --remote --file clicks-schema.sql
CREATE TABLE IF NOT EXISTS clicks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts INTEGER NOT NULL,          -- unix seconds
  store TEXT NOT NULL,          -- microsoft_store, app_store, ...
  label TEXT NOT NULL DEFAULT '', -- button text (tells Mac and iPhone apart)
  page TEXT NOT NULL DEFAULT '',  -- page path the button was on
  country TEXT NOT NULL DEFAULT '', -- two-letter country from Cloudflare
  gclid TEXT NOT NULL DEFAULT ''     -- Google Ads click ID (ad visitors only), blanked after 90 days
);
-- Existing database (before gclid): npx wrangler d1 execute lgk-clicks --remote --command
--   "ALTER TABLE clicks ADD COLUMN gclid TEXT NOT NULL DEFAULT ''"
CREATE INDEX IF NOT EXISTS clicks_ts ON clicks (ts);
