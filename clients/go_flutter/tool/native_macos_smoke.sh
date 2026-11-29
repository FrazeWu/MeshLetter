#!/bin/sh
# Run the real signed sandboxed Flutter runner with a separate bundle ID
# and disposable accounts. Never run against the production profile path.
set -eu
export PATH="/opt/homebrew/bin:$PATH" GOPROXY="${GOPROXY:-off}"
unset P2PCHAT_GO_BIN
[ "$(uname -s)" = Darwin ] || { echo "Native macOS host required" >&2; exit 1; }
cd "$(dirname "$0")/.."
client=$(pwd)
root=$(cd ../.. && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/p2pchat-native-runner.XXXXXX")
echo "NATIVE_FIXTURE_DIR=$work"
# Copy source only, never the installed app, user profiles, build caches or
# ignored files. Overlay the current working versions of the test sources.
git -C "$root" archive HEAD go-core clients/go_flutter | tar -xf - -C "$work"
cp "$client/pubspec.yaml" "$client/pubspec.lock" "$work/clients/go_flutter/"
mkdir -p "$work/clients/go_flutter/integration_test"
cp "$client/integration_test/native_desktop_test.dart" "$work/clients/go_flutter/integration_test/"
cp "$client/lib/"*.dart "$work/clients/go_flutter/lib/"
cd "$work/clients/go_flutter"
case "$(uname -m)" in
 arm64) native=arm64; exclude=x86_64; arch=arm64;;
 x86_64) native=x86_64; exclude=arm64; arch=amd64;;
 *) exit 1;;
esac
# Distinct bundle identity prevents sandbox sharing with the real app.
printf 'ARCHS = %s\nEXCLUDED_ARCHS = %s\nPRODUCT_BUNDLE_IDENTIFIER = org.p2pchat.nativefixture\n' "$native" "$exclude" > "$work/native.xcconfig"
flutter pub get --offline
XCODE_XCCONFIG_FILE="$work/native.xcconfig" flutter build macos --debug --no-pub --target integration_test/native_desktop_test.dart --dart-define=P2PCHAT_STANDALONE_NATIVE_TEST=true
app="$work/clients/go_flutter/build/macos/Build/Products/Debug/p2pchat_go_client.app"
test -d "$app"
[ "$( /usr/libexec/PlistBuddy -c 'Print CFBundleIdentifier' "$app/Contents/Info.plist")" = org.p2pchat.nativefixture ]
(cd "$work/go-core"; GOOS=darwin GOARCH="$arch" go build -trimpath -o "$app/Contents/MacOS/p2pchat-go-core" .)
codesign --force --sign - --entitlements macos/Runner/Helper.entitlements "$app/Contents/MacOS/p2pchat-go-core"
codesign --force --sign - --entitlements macos/Runner/DebugProfile.entitlements "$app"
codesign --verify --deep --strict "$app"
# The fixture application exits with the integration binding's result.
# Use a bounded child lifetime and check both exit status and pass marker.
python3 -u - "$app/Contents/MacOS/p2pchat_go_client" "$work/native-smoke.log" <<'PY'
import subprocess,sys,pathlib
p=pathlib.Path(sys.argv[2])
with p.open("wb") as out:
    result=subprocess.run([sys.argv[1]],stdout=out,stderr=subprocess.STDOUT,timeout=270)
log=p.read_text(errors="replace")
print(log[-16000:])
if result.returncode or "P2PCHAT_NATIVE_GUI_PASS" not in log:
    raise SystemExit("native sandbox fixture failed")
print("NATIVE_MACOS_RUNNER_ACCEPTANCE_PASS")
PY
