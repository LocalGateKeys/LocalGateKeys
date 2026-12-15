#!/usr/bin/env bash
# Mac AI-agent UI checks (MacPendingAgentsUITests) with the MCP driver (scripts/mac_mcp_driver.py): the driver follows
# the test log for "MAC-CHECK flag ..." lines and runs the built app's `lgk mcp`. Does not run `claude mcp add`.
# Usage: scripts/mac_agents_checks.sh [MacPendingAgentsUITests/<test> ...]
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="$(mktemp -d)"; DD="${LGK_MAC_UI_DD:-$OUT/dd}"
LGK="$DD/Build/Products/Debug/LocalGateKeys.app/Contents/MacOS/lgk"
python3 -I "$HERE/mac_mcp_driver.py" "$OUT/test.log" "$LGK" "$OUT/mcp" >"$OUT/driver.log" 2>&1 &
DRIVER=$!
cd "$HERE/../ios"
ONLY=(); for t in "${@:-MacPendingAgentsUITests}"; do ONLY+=("-only-testing:LocalGateKeysMacUITests/$t"); done
TEST_RUNNER_LGK_MAC_UI_CHECKS=1 TEST_RUNNER_LGK_MCP_DRIVER=1 TEST_RUNNER_LGK_MCP_OUT="$OUT/mcp" \
xcodebuild test -project LocalGateKeys.xcodeproj -scheme LocalGateKeysMacUITests -destination 'platform=macOS' \
  -derivedDataPath "$DD" -resultBundlePath "$OUT/result.xcresult" BUNDLE_PREFIX=app.localgatekeys.uitest -allowProvisioningUpdates \
  'LGK_APP_GROUP=$(TeamIdentifierPrefix)$(BUNDLE_PREFIX).localgatekeys' \
  'LGK_SAFARI_APP_GROUP=$(TeamIdentifierPrefix)$(BUNDLE_PREFIX).localgatekeys.safari' \
  "${ONLY[@]}" >"$OUT/test.log" 2>&1
kill $DRIVER 2>/dev/null
grep -E "Test Case .* (passed|failed|skipped)|error:" "$OUT/test.log" | sed 's/^/  /'
echo "Driver log: $OUT/driver.log"; echo "Log: $OUT/test.log"
grep -q "TEST SUCCEEDED" "$OUT/test.log" && echo PASSED || { echo FAILED; exit 1; }
