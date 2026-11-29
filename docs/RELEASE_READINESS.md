# MeshLetter release readiness — experimental local candidate

This is a developer acceptance checklist, not an independent security
certification. A successful compile or local smoke test is not a public
network, native GUI or production-security acceptance result.

## Candidate build

- macOS: clients/go_flutter/tool/build_macos.sh debug or release. The
  bundled helper is a standalone Go executable, with the inherited app
  sandbox. The local candidate script builds release, checks the ad hoc
  signature, archives using ditto, tests the archive and writes SHA256SUMS,
  the source commit, Go module build information and Flutter dependency lock.
- Linux: tool/build_linux.sh on a native GTK/Flutter/Go build host.
  Package the complete runner bundle, not only the executable. Native
  GUI/permission/file picker acceptance must follow.
- Windows: tool/build_windows.ps1 builds an x64 runner and helper on a
  Windows Flutter/Visual Studio host. Build-only: current private-directory
  checks are POSIX-style and intentionally fail closed where Windows
  cannot establish equivalent permission semantics. A reviewed Windows
  ACL/reparse-point and durable-write implementation plus native tests are
  mandatory before usable distribution. Do not disable the checks.
- Mobile: desktop LocalEngine is an abstraction, but its current transport
  starts a child process. Android and especially iOS need a reviewed
  in-process Go bridge, platform-specific encrypted app storage,
  permission/lifecycle/network constraints and mobile builds. Do not
  ship placeholder apps or falsely claim parity. Android SDK and iOS
  simulator runtime were missing on the available Mac.

## Required WAN acceptance on disposable identities

Use explicitly authorized endpoints under the operator's control. Keep
real user identities and production services out of the experiment.

1. Register two independent fixture profiles on separate physical networks
   and exchange the signed targeted invitations through an approved channel.
   Verify full fingerprints out of band. Use a separate, allowlisted relay
   and mailbox whose port permissions have been authorized by the owner.
2. Test TCP and QUIC direct connections, then explicit Circuit Relay v2
   without direct routes. Verify message history plus recipient signature
   receipts, not merely a connected transport or stored status.
3. Enable NAT only after explicit confirmation. Observe genuine successful
   EndHolePunch/DCUtR events and actual direct connection paths. Include
   failure under restrictive NAT; verify fallback, relay restart,
   re-reservation and delivery retry.
4. With endpoints never simultaneously online, verify mailbox delivery,
   file consent and chunk resume, SHA-256 and signed receipt propagation.
   Test new device registry/revocation and known cancellation.
5. Record separate networks, transports, timestamps, redacted diagnostics
   and test exit status. Stop all temporary listeners. Do not edit production
   firewall or upload diagnostics without explicit permission.

Previously observed Mac-to-VPS QUIC reservation and relay restart/refresh
are valuable infrastructure results but do not establish these complete
payload or NAT cases. Remote execution restrictions prevented the prior
cross-host exchange; no alternative bypass was attempted.

## Security review checklist

Implemented controls: isolated password vault (Argon2id and XChaCha20),
domain-separated signed messages and local seals, explicit trust and root
approval, per-device signed registry monotonicity, authenticated HPKE
envelopes, signed recipient receipts, bounded queues/frames/file storage,
private local RPC pipes, and no default public nodes. Preserve hard
protocol limits and reject untrusted dial targets. This pass rechecks the
approved account mode under the runtime lock,
enforces local file admission limits in the durable transaction, and
keeps cleanup separate from historical delivery evidence.

Unresolved: HPKE per-message encryption is not a forward-secure ratchet;
endpoint compromise can expose data and current keys; relay/mailbox/DHT
operators observe IP/identity/relationship/timing metadata. Known
revocations propagate when signed newer snapshots reach peers; network
partitions delay cancellation and revocation. Local SQLite indexes and
transfer metadata are not all encrypted
although message bodies, file payloads, vault,
and desktop network settings are sealed. File export/staging uses plaintext
temporary files by explicit user selection; OS-level crashes and local
malicious processes are outside the current threat model. Hard limits
bound admission, not all physical disk overhead. Independent crypto
review, adversarial network/load testing, vulnerability findings review,
OS keychain/ACL hardening, backup/recovery and platform sandbox tests
remain required. No assurance of zero vulnerabilities.

## Distribution decision

Do not publish as a production secure messenger until all required
security, platform, GUI and WAN gates pass. No automatic deployment,
Git push or App Store upload is authorized by this
build recipe. A checksum is an integrity aid, not a trusted release
signature. Developer signing is not Apple notarization.

## 2026-11-29 dependency triage and compile evidence

Go module integrity verification passed. govulncheck (Go vulnerability
database updated 2026-11-24) initially reported GO-2026-6278 in
gorilla/websocket v1.5.3 and GO-2024-3218 in libp2p-kad-dht v0.43.1.
WebSocket was upgraded to the database's fixed version
v1.5.4-0.20240701034025-d67f41855da4; a new scan reported only
GO-2024-3218, with no fixed version listed. Scoped opt-in peer discovery
does not eliminate the availability/censorship class of risk; keep
discovery disabled unless needed. This remains a release gate.
The final source compiled for Linux, Windows and macOS, each amd64 and
arm64, and all six generated binary checksums verified. Cross-compilation
is not evidence of native Windows/Linux client functionality.

## Desktop UI native acceptance — 2026-11-29

The UI redesign at 95ddb3f was tested in a real signed macOS Debug
Runner with a separate fixture bundle identifier and disposable profiles.
The native test previously timed out on the send button with the old
workspace; the redesigned layout and actionable-control waits passed.
The fixture completed registration, explicit signed contact invitation
approval, network preflight and saved configuration, real loopback QUIC
message transmission and recipient receipt displayed in the GUI, explicit
file acceptance, verified non-overwriting export through the bundled Go
helper, and lock/reopen with saved network configuration and no auto-start.
It is not a manual visual review or an OS-native file-picker interaction
test. The helper export path was exercised directly after GUI acceptance.
Screen sharing was disabled.

All 15 Flutter tests, Go race tests, vet and module integrity checks passed.
The separate Apple Silicon Release app and ZIP were built from 95ddb3f
and passed ad hoc code-signature verification and checksum verification:
release-candidates/rc-95ddb3fb9ab3/. This is not notarized or a production
release. All external network, mobile, Windows storage/runtime and
independent security review gates remain unchanged. No production profiles
were used or modified by the test.


## Alpha 7 desktop attention acceptance — 2026-11-29

Source 4dd5532 includes opt-in native macOS notifications, generic
privacy-preserving content, sealed per-account-device notification
policy, local mute, DND, Dock badge and menu-bar background mode.
The first native fixture completed real chat and file tests but AppKit
terminated on hiding the last window. After lifecycle correction the
independent signed native runner passed real chat/receipt, file
consent/export, actual menu-bar item and Dock badge, close-to-background
and reopen, disabled notification posting and stale-session rejection.
All 36 Flutter tests, full Go race suite, vet, module verification and
interactive CLI regression (including mute/DND persistence) passed.

The local corrected candidate is
release-candidates/v0.1.0-alpha.7-4dd5532/; its Apple Silicon Debug app
and bundled core pass ad hoc signature verification. The earlier
alpha.7 candidate is superseded and should not be used. Actual system
notification banners and clicking in Notification Center need explicit
OS permission and a manual test; the activation path was exercised
with an injected native bridge. No notification permission was
requested by the fixture. Windows/Linux native notifications and tray,
notarization, license-compliant public binaries, real cross-network
acceptance and independent security review remain open. No production
profile was modified.


## Alpha 8 account manager and local installer — 2026-11-29

Functional commit 9441a81 and packaging commit c873638. All 39 Flutter
tests, full Go race suite, vet, module verification and CLI regression
passed. The separately signed native Mac fixture passed real chat,
file consent/export, tray and background handling and A-to-B-to-A
switching of two independently encrypted real accounts, with separate
network/notification policies and verified old-child termination.
Widget tests covered draft/history isolation, cancellation, waiting
for old process shutdown and remembered identity mismatch.

Local Apple Silicon Release candidate:
release-candidates/rc-c873638e6e62/. The DMG, ZIP, source archive and
standalone CLI were built, signed ad hoc and checksummed. The image
passed hdiutil verify, read-only mount, application deep signature and
bundled helper hash checks. The embedded sandbox-inheriting helper is
not a standalone executable; the independent CLI version was tested.
The notice inventory includes 116 Go modules, 64 Dart runtime packages
and SDK/bundled Flutter notices, with no missing notices in the inventory.
This is not a legal redistribution clearance. Third-party source/license
obligations and asset notices still require review. No Developer ID
Application identity was available; no notarization, public installer
or production profile modifications were performed. CI configuration
was added with pinned tools and review candidates; remote CI acceptance
is not yet established. Public release remains source-only.
