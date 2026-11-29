#!/bin/sh
# Local developer release candidate only. No upload or notarization.
set -eu
export PATH="/opt/homebrew/bin:$PATH"
cd "$(dirname "$0")/.."
client=$(pwd)
root=$(cd ../.. && pwd)
[ "$(uname -s)" = Darwin ] || exit 1
commit=$(git -C "$root" rev-parse --short=12 HEAD)
[ -z "$(git -C "$root" status --porcelain)" ] || { echo "Commit and verify the worktree before packaging" >&2;exit 1; }
out="$root/release-candidates/rc-$commit"
mkdir -p "$out"
./tool/build_macos.sh release
app="$client/build/macos/Build/Products/Release/p2pchat_go_client.app"
codesign --verify --deep --strict "$app"
zip="$out/P2PChat-Go-macOS-$commit.zip"
[ ! -e "$zip" ] || { echo "Candidate already exists: $zip" >&2;exit 1; }
ditto -c -k --sequesterRsrc --keepParent "$app" "$zip"
unzip -tq "$zip"
go version -m "$app/Contents/MacOS/p2pchat-go-core" > "$out/go-build-info.txt"
cp pubspec.lock "$out/flutter-pubspec.lock"
git -C "$root" rev-parse HEAD > "$out/source-commit.txt"
printf '%s\n' 'Experimental local macOS candidate. Ad hoc signed, not notarized. See docs/RELEASE_READINESS.md. Do not distribute as a production secure messenger.' > "$out/NOTICE.txt"
(cd "$out"; shasum -a 256 ./*.zip ./go-build-info.txt ./flutter-pubspec.lock ./source-commit.txt ./NOTICE.txt > SHA256SUMS; shasum -c SHA256SUMS)
echo "LOCAL_RELEASE_CANDIDATE=$zip"
