#!/bin/sh
# Build using the current Mac's authorized Apple Development team.
# Keep the old ad-hoc build separate; never re-sign this app ad-hoc.
set -eu
cd "$(dirname "$0")/.."
test -f macos/Runner/Configs/LocalSigning.xcconfig || {
  echo "Configure an Apple Development team in LocalSigning.xcconfig first." >&2
  exit 1
}
export PATH="$HOME/.cargo/bin:/opt/homebrew/bin:$PATH"
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"
DERIVED_DATA="${P2PCHAT_NATIVE_DERIVED_DATA:-$PWD/build/macos-native-auth}"
xcodebuild -workspace macos/Runner.xcworkspace -scheme Runner -configuration Debug \
  -destination 'platform=macOS,arch=arm64' \
  -derivedDataPath "$DERIVED_DATA" \
  -allowProvisioningUpdates -allowProvisioningDeviceRegistration build
APP="$DERIVED_DATA/Build/Products/Debug/P2PChat.app"
codesign --verify --deep --strict "$APP"
python3 - "$APP" <<'PY'
import datetime, pathlib, plistlib, subprocess, sys
app=pathlib.Path(sys.argv[1])
profile=plistlib.loads(subprocess.check_output(['security','cms','-D','-i',str(app/'Contents/embedded.provisionprofile')]))
signed=plistlib.loads(subprocess.run(['codesign','-d','--entitlements','-','--xml',str(app)],capture_output=True,check=True).stdout)
group=signed['com.apple.application-identifier']
assert signed['com.apple.security.app-sandbox']
assert group in signed['keychain-access-groups']
assert signed['com.apple.developer.team-identifier']==profile['TeamIdentifier'][0]
assert profile['ExpirationDate']>datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
assert any(group==g or (g.endswith('*') and group.startswith(g[:-1])) for g in profile['Entitlements']['keychain-access-groups'])
print('Verified Apple-authorized keychain group and app sandbox. Profile expires:',profile['ExpirationDate'],'UTC')
PY
printf '%s\n' "$APP"
