# MeshLetter Flutter desktop

This client uses the single Go networking core through a private child
process with JSON-lines pipes. Build the Go helper together with the
Flutter runner using the provided platform scripts.

```sh
flutter pub get
./tool/build_macos.sh release
open build/macos/Build/Products/Release/p2pchat_go_client.app
```

The macOS bundle is ad hoc signed, not notarized. Linux and Windows
require native acceptance and Windows secure-storage review. Mobile
requires an in-process bridge rather than the current desktop transport.

Register normally to create the account and first device. Login opens
an existing local unified profile. Link another device through signed
approval; pairing never transfers the account signing key. Explicit
offline roots sign grants but cannot run a chat listener.

Exchange signed invitations and verify full fingerprints. Open My account
card to copy the identity link or export a QR PNG. Import links and local
QR images in the invitation dialog. Cards identify a target only; signed
grant exchange and explicit approval are still required. The compact
link contains the existing signed invitation; it is not fetched over
the network. Images are limited to PNG/JPEG with bounded size and
dimensions, decoded locally. Oversized invitations use links/files.
Camera scanning and OS deep-link activation are not yet available. Configure
network routes, review the preflight and start the local node. Quick
network setup provides a private IPv4 mDNS LAN preset and a reviewed
trusted-relay/mailbox import. It can opt in to starting saved settings
on login. LAN advertisements expose the device ID and local addresses;
node import must be independently verified. LAN interface changes need a
restart. Auto-start failure leaves local history available.
Optional trusted mailboxes, scoped discovery, relay and NAT are explicit
choices. Do not run two network runtimes on the same device.

The desktop supports conversations, aliases/pins, unread filters,
history search, quotas, file acceptance and verified export. Current
file hard caps are 32 MiB per file and 16 active files, subject to lower
local and operator limits.

At startup and every 24 hours, automatic checks query public GitHub
Releases. A banner announces a newer applicable release even before
login. Users can review release notes, check manually or disable
automatic checks. No account data is sent and no update is automatically
downloaded or installed. Keep release_version.dart, pubspec.yaml and
go-core/cli_updates.go aligned with the public tag.

```sh
flutter analyze --no-pub
P2PCHAT_GO_BIN=/absolute/path/to/meshletter flutter test --no-pub
```

Only the unified account architecture is supported. Former standalone
registration, invitation protocols and migration have been removed.


## Multiple accounts

Use Settings > Account management. All profiles keep separate vaults,
network settings, notifications, files and histories. Only one Go
child is unlocked at a time; switching waits for the old child to exit.
The local chooser records metadata and last successful login, with
private POSIX permissions; no credentials are saved. Existing default
profile directories are discovered. External directory access depends
on platform permissions and may require re-selection. The chooser is
not an account recovery mechanism or a migration from the deleted
standalone architecture. The CLI continues to select profiles using
--dir.
