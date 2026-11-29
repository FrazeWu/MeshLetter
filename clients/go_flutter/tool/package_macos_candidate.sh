#!/bin/sh
# Reproducible local/candidate artifacts. Does not publish or notarize.
set -eu
export PATH="/opt/homebrew/bin:$PATH"
cd "$(dirname "$0")/.."
client=$(pwd)
root=$(cd ../.. && pwd)
[ "$(uname -s)" = Darwin ] || exit 1
commit=$(git -C "$root" rev-parse --short=12 HEAD)
full=$(git -C "$root" rev-parse HEAD)
[ -z "$(git -C "$root" status --porcelain)" ] || { echo "Commit and verify the worktree before packaging" >&2;exit 1; }
version=$(sed -n "s/^const meshLetterVersion = '\([^']*\)';/v\1/p" lib/release_version.dart)
case "$version" in v[0-9]*.[0-9]*.[0-9]*) ;; *) echo "Invalid version";exit 1;; esac
arch=$(uname -m)
out="$root/release-candidates/rc-$commit"
[ ! -e "$out" ] || { echo "Candidate directory already exists: $out" >&2;exit 1; }
mkdir -p "$out"
stage=$(mktemp -d "${TMPDIR:-/tmp}/meshletter-package.XXXXXX")
mount=""
cleanup() {
  if [ -n "$mount" ]; then hdiutil detach "$mount" -quiet || true; fi
  rm -rf "$stage"
}
trap cleanup EXIT HUP INT TERM
./tool/build_macos.sh release
app="$client/build/macos/Build/Products/Release/p2pchat_go_client.app"
codesign --verify --deep --strict "$app"
test "$("$app/Contents/MacOS/p2pchat-go-core" --version)" = "$version"
prefix="MeshLetter-$version-macOS-$arch"
cp "$app/Contents/MacOS/p2pchat-go-core" "$out/meshletter"
chmod 755 "$out/meshletter"
python3 tool/collect_release_notices.py --app "$app" --output "$out/ThirdParty"
git -C "$root" archive --format=tar.gz --prefix="MeshLetter-$version/" -o "$out/MeshLetter-$version-source.tar.gz" "$full"
printf '%s\n' "$full" > "$out/source-commit.txt"
printf '%s\n' "Experimental local candidate; ad hoc signed, not notarized." "Drag MeshLetter.app to Applications to install; the existing local account data is not bundled." "No public distribution approval. Review ThirdParty/REVIEW-REQUIRED.txt and docs/RELEASE_READINESS.md." > "$out/INSTALL.txt"
ditto "$app" "$out/MeshLetter.app"
ditto "$out/MeshLetter.app" "$stage/MeshLetter.app"
ditto "$out/ThirdParty" "$stage/ThirdParty"
cp "$out/INSTALL.txt" "$stage/INSTALL.txt"
cp "$out/source-commit.txt" "$stage/source-commit.txt"
ln -s /Applications "$stage/Applications"
ditto -c -k --sequesterRsrc --keepParent "$stage/MeshLetter.app" "$out/$prefix.zip"
unzip -tq "$out/$prefix.zip"
hdiutil create -volname MeshLetter -srcfolder "$stage" -format UDZO -ov "$out/$prefix.dmg" >/dev/null
hdiutil verify "$out/$prefix.dmg"
mountpoint=$(mktemp -d "${TMPDIR:-/tmp}/meshletter-dmg-check.XXXXXX")
hdiutil attach "$out/$prefix.dmg" -readonly -nobrowse -mountpoint "$mountpoint" -quiet
mount="$mountpoint"
codesign --verify --deep --strict "$mount/MeshLetter.app"
test -L "$mount/Applications"
test "$("$mount/MeshLetter.app/Contents/MacOS/p2pchat-go-core" --version)" = "$version"
hdiutil detach "$mount" -quiet
mount=""
rmdir "$mountpoint" 2>/dev/null || true
(cd "$out"; shasum -a 256 ./*.zip ./*.dmg ./*.tar.gz ./meshletter ./source-commit.txt ./INSTALL.txt ./ThirdParty/DEPENDENCIES.json > SHA256SUMS; shasum -c SHA256SUMS)
echo "LOCAL_INSTALLER_CANDIDATE=$out/$prefix.dmg"
