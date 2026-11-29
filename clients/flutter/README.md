# P2PChat macOS lab client

Flutter UI with the existing Rust core via FRB 2.13.0 Native Assets.
This is a local/private-network development build, not an audited release.

## Build

From the repository root:
```sh
cargo build --locked
cd clients/flutter
flutter pub get
sh tool/build_debug_macos.sh
open build/macos/Build/Products/Debug/P2PChat.app
```

Verified Apple Silicon arm64, macOS deployment target 13.0,
Flutter 3.44.7, Dart 3.12.2, Rust 1.100.0 and Xcode 27.2.
Regenerate bindings with flutter_rust_bridge_codegen 2.13.0.

## Use

1. Copy the local PeerID in the identity menu.
2. Provision recipient-authorized CLI mailbox nodes; use their exact
   private multiaddrs. Configure explicit lab IPs and optional DHT
   seeds. Empty IP list permits loopback only.
3. Create a signed personal descriptor listing authorized sender IDs
   and mailboxes. Exchange descriptor and verified PeerID out of band.
4. Add a contact by pasting the expected PeerID and signed descriptor.
5. Send messages. The state distinguishes a mailbox storage receipt
   from a recipient-signed durable commit.
6. Use the sync toolbar button to receive pending messages, and the
   conversation receipt button to refresh sender status.

The native client uses its own sandbox application-data directory.
It does not automatically run a receiver or background poll in this
checkpoint. It has no central login or push service.

## Test

```sh
flutter analyze
flutter test test/presentation_test.dart
flutter test integration_test/simple_test.dart -d macos
```

After a native build, run the real dual-mailbox transport smoke test
from this directory (choose the actual built dynamic library path):
```sh
P2PCHAT_BRIDGE_LIB=/absolute/path/to/libp2pchat_bridge.dylib \
P2PCHAT_CLI="$(cd ../.. && pwd)/target/debug/p2pchat" \
dart --packages=.dart_tool/package_config.json tool/native_transport_smoke.dart
```

The script uses temporary fixture identities and bounded loopback services;
it terminates its own child processes and removes fixture data.
See ../../docs/M51_MACOS_CLIENT.md for the tested scope and limitations.
