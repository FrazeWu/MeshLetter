#!/bin/sh
set -eu
export PATH="/opt/homebrew/bin:$PATH"
cd "$(dirname "$0")/.."
client=$(pwd)
root=$(cd ../.. && pwd)
mode=${1:-debug}
case "$mode" in debug|release) ;; *) echo "usage: $0 [debug|release]" >&2; exit 1;; esac
flutter pub get --offline
# The bundled Go executable is native to the build host. Build the Flutter
# application for the same architecture instead of an unusable mixed bundle.
case "$(uname -m)" in
  arm64) native_arch=arm64; excluded_arch=x86_64; goarch=arm64 ;;
  x86_64) native_arch=x86_64; excluded_arch=arm64; goarch=amd64 ;;
  *) echo "Unsupported macOS architecture" >&2; exit 1 ;;
esac
native_config=$(mktemp /tmp/p2pchat-macos-arch.XXXXXX)
trap 'rm -f "$native_config"' EXIT HUP INT TERM
printf 'ARCHS = %s\nEXCLUDED_ARCHS = %s\n' "$native_arch" "$excluded_arch" > "$native_config"
XCODE_XCCONFIG_FILE="$native_config" flutter build macos "--$mode" --no-pub
if [ "$mode" = debug ]; then config=Debug; entitlements=DebugProfile; else config=Release; entitlements=Release; fi
app="$client/build/macos/Build/Products/$config/p2pchat_go_client.app"
test -d "$app/Contents/MacOS"
(cd "$root/go-core"; GOOS=darwin GOARCH="$goarch" go build -trimpath -o "$app/Contents/MacOS/p2pchat-go-core" .)
codesign --force --sign - --entitlements "$client/macos/Runner/Helper.entitlements" "$app/Contents/MacOS/p2pchat-go-core"
codesign --force --sign - --entitlements "$client/macos/Runner/$entitlements.entitlements" "$app"
lipo -verify_arch "$native_arch" "$app/Contents/MacOS/p2pchat_go_client"
lipo -verify_arch "$native_arch" "$app/Contents/MacOS/p2pchat-go-core"
codesign --verify --deep --strict "$app"
printf 'GO_DESKTOP_APP=%s\n' "$app"
