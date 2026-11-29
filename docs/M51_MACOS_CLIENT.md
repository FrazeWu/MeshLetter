# M5.1 macOS Flutter client — first integration checkpoint

Baseline: ADR-0001 and M3.3 (57da0c5). macOS is the first client
target. No production release or public node deployment is made.

## Stack and build decisions

- Flutter 3.44.7 / Dart 3.12.2, Rust 1.100.0, FRB runtime/codegen/hooks
  exactly 2.13.0, Riverpod 3.4.3 and path_provider 2.1.6.
- Native Assets build integration (official FRB template); a small
  adapter crate at clients/flutter/rust depends on the existing core
  via a local path. Dart and adapter Rust lockfiles are committed.
- Apple Silicon arm64 is the verified first target. Set Xcode deployment
  target to macOS 13.0 to align with the native-assets toolchain.
  Intel macOS and other platforms remain unverified. The default 10.15
  target and a missing/uninstalled Rust target caused early build
  failures; both were corrected without disabling app sandboxing.
- FRB codegen is installed in the private project tooling directory.
  Codegen installed cargo-expand in the local Cargo tool directory.
  Native library is bundled as p2pchat_bridge.framework.

## Core and UI

src/client.rs exposes a reusable local Client facade: private scoped
data directory, durable PeerID, signed contact creation/import/export,
conversation discovery, encrypted message preparation, dispatch, receipt
refresh, explicit mailbox sync, and recent conversation history (100
messages). The adapter exports typed DTOs and asynchronous operations.

The macOS client uses sandbox Application Support/P2PChatLab-v1, not
the CLI's existing identity. The UI offers verified contact management,
chat composer/history, delivery state, retries, receipt queries, and
network configuration. Default no push or central account. A contact
descriptor is exchanged out of band and the expected PeerID verified
explicitly. User-provided trusted mailbox addresses and optional DHT
seeds are required. The default lab scope is loopback.

An additive outbox_previews table stores device-local encrypted previews,
atomically with the outbox packet. A separate local X25519 key and
domain-separated HPKE context bind the preview to the packet digest.
Message bodies are encrypted in the inspected databases; database
metadata and keys stored in private files are not SQLCipher/OS keychain.
Existing CLI messages lack a local preview and are not falsely shown
as recoverable sender text.

## Evidence

- 13 core Rust unit tests, doc-tests, Clippy -D warnings, and M0 through
  M3.3 Python smoke suites: all pass on Mac.
- flutter analyze: no issues.
- flutter test test/presentation_test.dart: pass.
- flutter build macos --debug: produces P2PChat.app.
- flutter test integration_test/simple_test.dart -d macos: pass.
  Bundled native FRB calls create separate temporary identities, verify
  and import a contact, prepare and reopen encrypted local history, and
  render the UI with a test-only root. Runner reported an inability to
  foreground the app, but completed the assertions successfully.
- tool/native_transport_smoke.dart uses the actual Rust dynamic library,
  two temporary authorized CLI mailbox processes and separate sender and
  recipient roots. It obtained 2/2 storage receipts, one unique recipient
  commit plus one duplicate, then a valid signed delivery proof, and an
  empty subsequent sync. Both histories contained the original message;
  the fixture plaintext was absent from all four inspected SQLite files.
  Temporary processes and fixture data cleaned up.
- The preceding M3.3 Linux VPS regression was subsequently verified:
  exit 0, M33_LINUX_PASS. The present macOS client work is local to Mac;
  Linux nodes were not modified in this checkpoint.

## Limitations and next gates

This is an interactive private-network prototype, not a production
chat application. The UI currently sends via existing DHT/direct/relay
or mailbox fallback, and receives by explicit mailbox synchronization.
It does not yet host the persistent online receiver, automatically
poll in the foreground, or implement a persistent sender scheduler,
event stream, multi-device or system notifications. The existing
HPKE prototype is not forward-secret after static-key compromise and
not independently audited. SQLCipher, Keychain/Keystore, production
ratchet, revocation, independent security review, real WAN/NAT tests
and signed release packaging are pending. No public firewall changes,
public listeners, or persistent experimental nodes were created.

## Final local debug packaging

The normal main.dart entry was rebuilt after the integration test.
The nested frameworks individually verified but Xcode's enclosing
ad-hoc debug signature was stale (App.framework seal mismatch).
Refreshed only the outer signature while preserving entitlements;
codesign --verify --deep --strict passed. App sandbox and network
client entitlement remain enabled. tool/build_debug_macos.sh records
this reproducible debug-only packaging step. No Developer ID signing
or notarization is claimed.
