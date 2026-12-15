#!/usr/bin/env bash
# The CI "swift" job (.github/workflows/ci.yml) on the Mac: the LGKCore package
# tests, then the iOS, macOS and watchOS test schemes.
# Usage: scripts/ci_local_mac.sh [--core-only]
set -euo pipefail
cd "$(dirname "$0")/.."

echo "=== swift test (LGKCore)"
swift test --package-path ios/LGKCore

[ "${1:-}" = "--core-only" ] && exit 0

echo "=== xcodegen"
# The same XcodeGen release as CI: version and sha256 are read from ci.yml, the zip is cached
# under ~/Library/Caches/lgk-tools and checked against that sha256 before every use.
xg_version="$(sed -n 's/^ *XCODEGEN_VERSION: *"\([0-9.]*\)".*/\1/p' .github/workflows/ci.yml | head -n 1)"
xg_sha256="$(sed -n 's/^ *XCODEGEN_SHA256: *"\([0-9a-f]\{64\}\)".*/\1/p' .github/workflows/ci.yml | head -n 1)"
[ -n "$xg_version" ] && [ -n "$xg_sha256" ] || { echo "XCODEGEN_VERSION / XCODEGEN_SHA256 not found in ci.yml"; exit 1; }
xg_dir="$HOME/Library/Caches/lgk-tools/xcodegen-$xg_version"
xg_zip="$xg_dir/xcodegen.zip"
mkdir -p "$xg_dir"
if [ ! -f "$xg_zip" ]; then
  curl -fsSL --retry 3 -o "$xg_zip.part" \
    "https://github.com/yonaskolb/XcodeGen/releases/download/${xg_version}/xcodegen.zip"
  mv "$xg_zip.part" "$xg_zip"
fi
echo "${xg_sha256}  $xg_zip" | shasum -a 256 -c - || { rm -f "$xg_zip"; echo "xcodegen.zip does not match the sha256 in ci.yml"; exit 1; }
rm -rf "$xg_dir/xcodegen"
unzip -q "$xg_zip" -d "$xg_dir"
xcodegen="$xg_dir/xcodegen/bin/xcodegen"
"$xcodegen" --version
(cd ios && "$xcodegen" generate)

pick_simulator() {
  xcrun simctl list devices available -j | python3 -c '
import json, re, sys
devices = json.load(sys.stdin)["devices"]
def version(runtime):
    m = re.search(re.escape(sys.argv[1]) + r"-(\d+)-(\d+)(?:-(\d+))?", runtime)
    return tuple(int(n or 0) for n in m.groups()) if m else None
for runtime in sorted((r for r in devices if version(r)), key=version, reverse=True):
    matches = [d for d in devices[runtime] if d.get("isAvailable") and d["name"].startswith(sys.argv[2])]
    if matches:
        print(matches[0]["udid"]); print(runtime, matches[0]["name"], file=sys.stderr); break
' "$1" "$2"
}

require_simulator() {
  local runtime="$1" device="$2" udid
  if ! udid="$(pick_simulator "$runtime" "$device")"; then
    echo "Could not list $runtime simulators. Check Xcode selection with xcode-select -p." >&2
    return 1
  fi
  if [ -z "$udid" ]; then
    echo "No available $device simulator for $runtime. Install its runtime in Xcode Settings > Platforms and create a simulator in Devices and Simulators." >&2
    return 1
  fi
  printf '%s\n' "$udid"
}

udid="$(require_simulator iOS iPhone)"

echo "=== xcodebuild test (LocalGateKeys scheme)"
set -o pipefail
xcodebuild test -project ios/LocalGateKeys.xcodeproj -scheme LocalGateKeys \
  -destination "id=$udid" CODE_SIGNING_ALLOWED=NO

echo "=== xcodebuild test (LocalGateKeysMac scheme)"
xcodebuild test -project ios/LocalGateKeys.xcodeproj -scheme LocalGateKeysMac \
  -destination "platform=macOS" CODE_SIGNING_ALLOWED=NO

watch_udid="$(require_simulator watchOS 'Apple Watch')"
echo "=== xcodebuild test (LocalGateKeysWatch scheme)"
xcodebuild test -project ios/LocalGateKeys.xcodeproj -scheme LocalGateKeysWatch \
  -destination "platform=watchOS Simulator,id=$watch_udid" CODE_SIGNING_ALLOWED=NO
