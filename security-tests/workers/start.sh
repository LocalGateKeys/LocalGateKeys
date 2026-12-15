#!/usr/bin/env bash
# Prepares local state and starts every Worker / Pages project with wrangler in
# local mode only. Usage: start.sh <scratch dir>. Logs: <scratch>/logs/*.log,
# PIDs: <scratch>/pids. Stop with stop.sh. Never uses --remote.
set -euo pipefail
S="$1"
HERE="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
WR="node $REPO/cloudflare/license-issuer/node_modules/wrangler/bin/wrangler.js"
export WRANGLER_SEND_METRICS=false
export CLOUDFLARE_CF_FETCH_ENABLED=false
export WRANGLER_LOG=warn
mkdir -p "$S/logs" "$S/state"
: > "$S/pids"

node "$HERE/setup.mjs" "$S"

cd "$S/license-issuer"
$WR d1 migrations apply harness-claims --local --persist-to "$S/state/license" > "$S/logs/migrate.log" 2>&1 <<< "y"
cd "$S/update-feed"
for pair in "stable.json:stable.json" "revocations.json:revocations.json" \
  "releases/0.4.11/LocalGateKeys-Setup-0.4.11.exe:release.bin" \
  "releases/0.4.12/LocalGateKeys-0.4.12.msix:release.bin" \
  "releases/0.4.13/LocalGateKeys-Setup-0.4.13.exe:release.bin" \
  "releases/0.4.11/notes.txt:release.bin" \
  "private/secret.txt:secret.txt"; do
  key="${pair%%:*}"; file="${pair##*:}"
  $WR r2 object put "harness-releases/$key" --file "$S/fixtures/$file" --local --persist-to "$S/state/feed" >> "$S/logs/r2.log" 2>&1
done
# A copy for the second feed instance: two local servers on one persist folder lock its SQLite files.
rm -rf "$S/state/feed-open" && cp -r "$S/state/feed" "$S/state/feed-open"
cd "$S/website"
$WR d1 execute harness-clicks --local --file clicks-schema.sql --persist-to "$S/state/web" > "$S/logs/clicks-schema.log" 2>&1

start() { # name dir args...
  local name="$1" dir="$2"; shift 2
  (cd "$dir" && nohup $WR "$@" > "$S/logs/$name.log" 2>&1 & echo "$name $!" >> "$S/pids")
}
start license "$S/license-issuer" dev --local --ip 127.0.0.1 --port 8801 --inspector-port 9301 --test-scheduled --persist-to "$S/state/license" --show-interactive-dev-session=false
start feed "$S/update-feed" dev --local --ip 127.0.0.1 --port 8802 --inspector-port 9302 --persist-to "$S/state/feed" --show-interactive-dev-session=false
# The same feed with a permissive release window, to exercise the range / conditional code.
start feed-open "$S/update-feed" dev --local --ip 127.0.0.1 --port 8805 --inspector-port 9305 --persist-to "$S/state/feed-open" --var MIN_RELEASE:0.4.0 --var LAST_INSTALLER_RELEASE:9.9.9 --show-interactive-dev-session=false
# pages dev with a directory argument ignores wrangler.toml bindings, so D1 is passed explicitly.
start web "$S/website" pages dev public --d1 CLICKS=00000000-0000-4000-8000-000000000002 --ip 127.0.0.1 --port 8803 --inspector-port 9303 --persist-to "$S/state/web" --show-interactive-dev-session=false
start holding "$S/holding-page" pages dev public --ip 127.0.0.1 --port 8804 --inspector-port 9304 --persist-to "$S/state/holding" --show-interactive-dev-session=false
echo "started:"; cat "$S/pids"
