#!/bin/sh
set -eu
[ "$(uname -s)" = Linux ] || { echo "Run on a native Linux desktop build host" >&2; exit 1; }
cd "$(dirname "$0")/.."
client=$(pwd)
root=$(cd ../.. && pwd)
mode=${1:-release}
case "$mode" in debug|release) ;; *) echo "usage: $0 [debug|release]" >&2; exit 1;; esac
command -v flutter >/dev/null
command -v go >/dev/null
flutter pub get
flutter build linux "--$mode" --no-pub
case "$(uname -m)" in x86_64) arch=x64;; aarch64) arch=arm64;; *) echo "Unsupported desktop architecture" >&2;exit 1;; esac
bundle="$client/build/linux/$arch/$mode/bundle"
test -x "$bundle/p2pchat_go_client"
(cd "$root/go-core"; CGO_ENABLED=0 go build -trimpath -o "$bundle/p2pchat-go-core" .)
chmod 755 "$bundle/p2pchat-go-core"
echo "EXPERIMENTAL_LINUX_BUNDLE=$bundle"
echo "Native GUI, profile security, and WAN acceptance must pass before distribution."
