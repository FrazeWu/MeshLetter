# ADR-0001: Long-term technology stack and client strategy

- Status: Accepted
- Decision date: 2026-11-26
- Scope: Core architecture, client platforms, notification policy and project licensing
- Baseline: M3 prototype, commit c030498
- Owner approval: Explicitly confirmed by the project owner

## 已确认决策 / Confirmed decisions

| Decision | Accepted choice |
| --- | --- |
| 客户端框架 / Client framework | Flutter (Dart) + Rust |
| 移动端通知 / Mobile notifications | Decentralized delivery by default; optional system push |
| 开源模式 / Open-source model | GNU AGPL v3.0 |
| 客户端开发顺序 / Client development order | macOS -> Android -> Windows -> iOS |

These four decisions are binding for subsequent architecture and implementation.
A material change requires a new ADR that supersedes this one. The order refers
to implementation priority, not a promise of release dates or production readiness.

## Context

M0-M3 have validated direct encrypted messaging, scoped DHT, relay routing,
signed route metadata and persistent encrypted offline mailboxes in a controlled
lab. Online and offline delivery still need to be unified. The project must not
require an operator-owned central account, message database, bootstrap, relay,
mailbox or notification server.

## 1. Client and core boundary

Adopt Flutter/Dart for cross-platform presentation and native integration.
Retain Rust as the authoritative core for identity, contact verification,
cryptographic operations, protocol validation, routing, message scheduling,
persistence, synchronization and node services.

Use a shared Rust library and a typed Flutter Rust Bridge (FRB) API. The
candidate bridge and Flutter versions will be pinned after a macOS integration
spike. Rust owns its Tokio runtime and exposes asynchronous commands and a
bounded, typed event stream. Dart does not duplicate protocol logic, query
internal database tables or directly handle raw private keys. The core should
remain usable by CLI, headless nodes and tests without Flutter.

Riverpod is the preferred UI state-management candidate, subject to the client
spike. Tauri/Electron and separate per-platform native UIs are not the default
architecture. Native platform adapters remain appropriate for secure key storage,
system notifications and lifecycle handling.

## 2. Core and infrastructure stack

| Layer | Choice | Status |
| --- | --- | --- |
| Core | Rust + Tokio | Retain the validated implementation |
| P2P | rust-libp2p; Kademlia, Identify, Relay v2, AutoNAT, DCUtR | Retain; public network validation pending |
| Transport | TCP/Noise/Yamux; QUIC/TLS | Retain; validate cross-network QUIC |
| Protocol encoding | Versioned CBOR; signed JSON metadata where already implemented | Retain; compatibility tests required |
| Local storage | SQLite + rusqlite | Existing implementation |
| Encrypted database | SQLCipher or compatible reviewed encrypted SQLite build | Target; dependency and platform validation pending |
| Key storage | OS Keychain/Keystore and equivalent platform facilities | Target; platform adapters pending |
| Offline encryption | Existing HPKE lab envelope | Prototype only; not production ratchet |
| Production direct-message E2EE | Reviewed asynchronous prekey/ratchet protocol (Signal-family direction) | Exact protocol/library not selected |
| Production group E2EE | MLS (RFC 9420); OpenMLS candidate | Pending security and license review |
| Node packaging | Standalone Rust binary; optional OCI/Docker image | Target |
| Client state | Riverpod | Preferred candidate; not yet installed |
| Audio/video | WebRTC | Deferred |
| Testing | Rust unit/integration, Python lab scripts, Flutter tests | Existing plus planned client tests |

Do not invent a new cryptographic primitive. The static-key HPKE prototype lacks
forward secrecy against later compromise of the recipient key and is not an
audited production E2EE system. SQLCipher is a target, not a claim that the
current SQLite database is fully encrypted. Select dependencies only after
security, maintenance, license compatibility and cross-platform build checks.
No mandatory central SQL/Redis service, blockchain or token is introduced.

## 3. Decentralized notification policy

The default mode has no third-party push registration and uses peer discovery,
direct/relay delivery and recipient-authorized encrypted mailboxes. Foreground
sync and any permitted OS background execution must work without push.
The default mode may receive messages only on app resume when the operating
system suspends network activity; no guarantee of instant background delivery
is made.

An optional, explicit opt-in system push adapter may use APNs/FCM (or another
platform-supported mechanism) as a wake-up hint. Push is not a chat transport,
identity authority or delivery receipt. No message plaintext, private keys
or contact lists may be sent to a push service; minimize wake metadata and
document remaining privacy leakage. Provider tokens and any gateway are
isolated from the core and revocable. Disabling push must unregister where
supported, stop using the adapter and preserve normal decentralized sync.
An optional gateway cannot be a network-wide requirement; document deployment
and replacement options. iOS/Android background limits and provider-specific
behavior must be verified on real devices.

Acceptance: with all project-operated push infrastructure disabled, supported
foreground messaging and offline mailbox sync continue to work. The UI explains
background limitations before opt-in.

## 4. License and contribution policy

Adopt GNU Affero General Public License version 3 for the project (AGPL-3.0).
The intent is to preserve users' access to corresponding source code when
covered modified software is used to provide remote network interaction,
subject to the actual license terms. This is not a requirement that unrelated
services or every interoperating application be open source.

The accepted license choice does not by itself publish the repository, grant
rights over third-party material or complete licensing compliance. Before
public distribution, add the canonical AGPLv3 license text, copyright and
appropriate SPDX notices, decide explicitly whether later versions are
permitted (AGPL-3.0-only vs AGPL-3.0-or-later), inventory all direct/transitive
dependencies and assets, and verify compatible distribution terms. Document
corresponding-source availability for covered network deployments. Do not
assume official libsignal or any other E2EE library is suitable merely because
its license appears compatible: review API support and maintenance as well.

Canonical license: https://www.gnu.org/licenses/agpl-3.0.html

## 5. Client development sequence

1. macOS: establish Flutter/Rust bridge, UI shell, identity and contacts,
   unified one-to-one messaging, message history/status, encrypted local data,
   foreground synchronization and packaging.
2. Android: reuse the core and UI; validate lifecycle, background execution,
   Keystore, optional notifications and device/network transitions.
3. Windows: reuse shared UI/core; validate native builds, key storage,
   filesystem behavior, installation and update packaging.
4. iOS: validate Keychain, suspension, foreground resume, optional APNs and
   signing/distribution requirements.

Linux remains a supported headless-node/test target; Linux GUI is not in the
first four-client sequence. Web is not a first-wave target because of browser
network and storage limitations. Neither is excluded from a later ADR.

## 6. Immediate implementation gates

Before UI work, complete the unified delivery engine (M3.3): stable envelope IDs
for online and offline delivery, durable recipient commit, consistent dedup,
direct/relay/mailbox routing, retry/backoff and recipient delivery receipts.
Keep mailbox storage receipts distinct from actual recipient delivery.

Next, extract stable core APIs and create a macOS Flutter/FRB proof of integration.
Do not rewrite validated network code merely to fit the UI. Keep existing CLI
tests and run regression suites on macOS/Linux. Performance and failure testing
remain mandatory; public deployment requires independent security review,
real Internet/NAT tests, explicit operator controls and resource bounds.

## References

- Flutter supported platforms: https://docs.flutter.dev/reference/supported-platforms
- Flutter Rust Bridge: https://cjycode.com/flutter_rust_bridge/
- rust-libp2p: https://github.com/libp2p/rust-libp2p
- MLS: https://www.rfc-editor.org/rfc/rfc9420
- GNU AGPLv3: https://www.gnu.org/licenses/agpl-3.0.html
- Existing evidence: ../M3_TEST_RESULTS.md and ../OFFLINE_MAILBOX_DESIGN.md
