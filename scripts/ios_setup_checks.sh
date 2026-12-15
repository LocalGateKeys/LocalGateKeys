#!/usr/bin/env bash
# New-install master password checks (MasterPasswordSetupUITests) on a dedicated iPhone simulator that this script
# erases before each test, so no other simulator loses its data. Face ID is enrolled and matched in a loop.
#   A: switch on, next launch opens with Face ID     B: switch off, password only, Settings shows it off
#   C: after A, the app is deleted and installed again: setup starts at once, empty vault, no pairing
#   D: quitting on the phrase page starts setup again
# Usage: scripts/ios_setup_checks.sh [A B C D]   Environment: LGK_DERIVED_DATA to reuse a build.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
cd "$HERE/../ios"
NAME="LGK Setup iPhone"
UDID="$(xcrun simctl list devices | grep -m1 "$NAME (" | grep -oE '[0-9A-F-]{36}' || true)"
if [ -z "$UDID" ]; then
  TYPE="$(xcrun simctl list devicetypes | grep -m1 'iPhone 18 Pro Max' | grep -oE 'com\.apple[^)]+')"
  UDID="$(xcrun simctl create "$NAME" "$TYPE")"
fi
OUT="$(mktemp -d)"; DD="${LGK_DERIVED_DATA:-$OUT/dd}"
echo "Simulator: $NAME ($UDID); logs and screenshots: $OUT"
xcodebuild build-for-testing -project LocalGateKeys.xcodeproj -scheme LocalGateKeysUITests \
  -destination "id=$UDID" -derivedDataPath "$DD" >"$OUT/build.log" 2>&1 || { tail -20 "$OUT/build.log"; exit 1; }
APP="$(find "$DD/Build/Products" -maxdepth 2 -name LocalGateKeys.app -path '*iphonesimulator*' | head -1)"

fresh() {
  xcrun simctl shutdown "$UDID" >/dev/null 2>&1 || true
  xcrun simctl erase "$UDID"
  xcrun simctl boot "$UDID"; xcrun simctl bootstatus "$UDID" >/dev/null
  xcrun simctl spawn "$UDID" defaults write -g AppleLanguages -array en
  xcrun simctl spawn "$UDID" defaults write -g AppleLocale en_US
  xcrun simctl spawn "$UDID" notifyutil -s com.apple.BiometricKit.enrollmentChanged 1
  xcrun simctl spawn "$UDID" notifyutil -p com.apple.BiometricKit.enrollmentChanged
}
run() {   # run <test> : one test method, Face ID matched every 2 s while it runs
  ( while true; do xcrun simctl spawn "$UDID" notifyutil -p com.apple.BiometricKit_Sim.pearl.match >/dev/null 2>&1; sleep 2; done ) &
  local loop=$!
  local ok=0
  rm -rf "$OUT/$1.xcresult"   # C runs A again first: the earlier result bundle would make xcodebuild refuse
  TEST_RUNNER_LGK_FACEID_LOOP=1 TEST_RUNNER_LGK_FIRST_RUN=1 xcodebuild test-without-building -project LocalGateKeys.xcodeproj \
    -scheme LocalGateKeysUITests -destination "id=$UDID" -derivedDataPath "$DD" -resultBundlePath "$OUT/$1.xcresult" \
    "-only-testing:LocalGateKeysUITests/MasterPasswordSetupUITests/$1" >"$OUT/$1.log" 2>&1 &
  local run=$!
  # xcodebuild sometimes hangs after the run: stop it once the summary is written.
  while kill -0 $run 2>/dev/null; do
    if grep -q "Test Suite 'Selected tests' \(passed\|failed\)" "$OUT/$1.log"; then sleep 8; kill $run 2>/dev/null; break; fi
    sleep 5
  done
  wait $run 2>/dev/null || true
  kill $loop 2>/dev/null || true
  if [ $ok = 0 ] && grep -q "Executed 1 test, with 0 failures" "$OUT/$1.log"; then echo "PASSED: $1"
  else grep -E "error:|skipped" "$OUT/$1.log" | head -5; echo "FAILED: $1 (log: $OUT/$1.log)"; STATUS=1; fi
}
STATUS=0
for t in ${@:-A B C D}; do
  case $t in
    A) fresh; run testA_NewInstallWithFaceIDOn ;;
    B) fresh; run testB_NewInstallWithFaceIDOff ;;
    C) fresh; run testA_NewInstallWithFaceIDOn
       xcrun simctl uninstall "$UDID" app.localgatekeys.app; xcrun simctl install "$UDID" "$APP"
       run testC_ReinstallStartsFresh ;;
    D) fresh; run testD_QuitBeforeWordsConfirmedStartsAgain ;;
  esac
done
xcrun simctl shutdown "$UDID" >/dev/null 2>&1 || true
exit $STATUS
