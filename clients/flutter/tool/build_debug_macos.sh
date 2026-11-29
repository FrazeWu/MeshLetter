#!/bin/sh
# Local debug build only. Never use this ad-hoc signing step for distribution.
set -eu
cd "$(dirname "$0")/.."
if test -f macos/Runner/Configs/LocalSigning.xcconfig; then
  exec sh tool/build_native_auth_macos.sh
fi
flutter build macos --debug --no-pub --target lib/main.dart
APP=build/macos/Build/Products/Debug/P2PChat.app
if ! codesign --verify --deep --strict "$APP"; then
  for framework in "$APP"/Contents/Frameworks/*.framework; do
    codesign --verify --strict "$framework"
  done
  codesign --force --sign - --timestamp=none --preserve-metadata=entitlements,requirements,flags "$APP"
fi
codesign --verify --deep --strict "$APP"
printf '%s\n' "$PWD/$APP"
