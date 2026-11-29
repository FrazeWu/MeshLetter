# P2PChat product roadmap — shared CLI and Flutter clients

Status: accepted direction, incremental engineering backlog.
Architecture remains ADR-0001 (Rust + Flutter, decentralized by default,
optional system push, AGPL v3). CLI is a real interoperable client, not a
network diagnostic frontend. All message semantics, authorization and
persistence live in Rust; frontends adapt presentation and platform UX.

## Product behavior

- Terminal interaction inspired by interactive slash commands: Tab completes
  command names and @ paths; @ followed by Enter lists visible files in the
  current directory, @N or @path stages a file, /confirm sends it, /cancel
  cancels. /chat lists conversations, /chat N/name/qualified handle selects
  one. Plain text sends to the selected peer. Escape literal leading @ or /
  with @@ or //. Default no maintenance logs; explicit --debug only.
- Identity is an Ed25519 PeerID. A name is 3–24 lowercase letters/digits/_/-,
  beginning with a letter. The full name username#PeerID is self-certifying;
  a bare name is not a globally unique registration. A signed friend card
  binds the name, identity and existing authorized contact descriptor. Import
  requires the expected full handle or PeerID, verified out of band. Bare
  name matching works only among unambiguous existing local friends. The
  signed name is cached until the contact exchanges a new card. No global
  nickname directory or name reservation exists.
- Both clients render the same versioned attachment payload inside the
  existing sealed message. Inline file size 1–2048 bytes, explicit sender
  confirmation and recipient save, no automatic execution or overwrite.
  Attachment bytes are in authenticated encrypted packets and local previews.
  This is not the final file-transfer protocol.
- Flutter foreground receive lifecycle and terminal share the same sender
  scheduling logic. Flutter exposes session start/stop/wake through FRB,
  with bounded local polling of actual changes. Relay-enabled sessions
  publish online routes and auto-sync mailboxes. No-relay GUI sessions
  can still poll authorized offline mailboxes.
- Friends currently require reciprocal authorization and signed descriptor
  exchange. The private lab relay and mailbox operator must separately
  authorize a new identity; arbitrary network friend discovery/request
  approval and revocation are future work.

## Feature backlog (all are product requirements, not completion claims)

| Milestone | Feature scope | Acceptance gate |
| --- | --- | --- |
| P0: Interoperable clients | Identity, names, signed cards, conversation selector, UTF-8 text, durable send/receive, receipts, file picker and inline attachment | CLI and GUI exchange authenticated text and byte-identical attachment |
| P1: Friends and conversations | Search friends, signed discovery/invitations, accept/reject/withdraw, remove/block, display name/avatar/bio, presence/privacy, unread count, pins/mute/archive, conversation search | No unsolicited chat or spoofed names; preserve consistent state across both frontends |
| P2: Media and large files | Chunked authenticated streaming, resumable transfers, progress, cancellation, size quotas, file manifests, images/video/audio/documents, explicit preview/save | Large file hash matches; restart and failed replica recovery; bounded memory/storage; no automatic execution |
| P3: Rich messages | Reply/quote, reactions, edit/delete policy, copy/forward, message search, read receipt opt-in, delivery/read separation, message export, accessibility | Shared versioned event semantics with deterministic dedup/order; explain limits of remote deletion |
| P4: Groups and devices | Group creation/invitation, permissions, member removal, MLS reviewed group security, device enrollment, identity backup/recovery, multi-device conversation sync | Membership/key changes and device authorization verified across clients |
| P5: Voice/video | Encrypted voice notes, voice/video calls, WebRTC signaling over authorized channels, relay fallback and permissions | Real device call, network transitions, resource bounds, no default recording |
| P6: Production security | Reviewed asynchronous ratchet, key rotation/revocation, secure OS key stores, encrypted database, safe media parsers, abuse controls, resource limits, independent audit | Independent assessment and regression; no claim static HPKE is production E2EE |
| P7: Network reliability | Autonomous bootstrap/relay/mailbox selection, geographic and operator independence, real WAN/NAT/CGNAT, QUIC/DCUtR on sealed protocol, load and fault tests | No mandatory centrally operated node; reproducible measured capacity |
| P8: Product polish/platforms | Full-screen accessible terminal UI, real-time event stream, local account/profile settings, themes, optional mobile push, macOS then Android/Windows/iOS, signed releases, license compliance | Tested installs and migration; background constraints documented; no mandatory push |

Prioritize P1/P2 and foundational P6/P7 work before group calls or additional
platforms. Build user-facing CLI and Flutter features together against one
core API and cross-client acceptance tests. Do not require a centralized
identity or messaging server to simplify product UX.

## P0 checkpoint verification (2026-11-26)

- 15 Rust unit tests pass on Mac and Linux, strict Clippy on Mac.
- Unix PTY regression proves idle quietness, Chinese draft preservation
  during a received message, delivery and clean quit.
- Flutter static analysis passed. macOS arm64 app build and local debug
  signature verification passed. file_selector 1.1.0 uses user-selected
  read-write sandbox permission. The platform file picker UI itself has
  not been manually exercised in this checkpoint.
- tool/cli_interop_smoke.dart loads the native library bundled in the app,
  launches a real CLI process and scoped temporary DHT, relay and mailboxes.
  Verified signed usernames, selection, two-way text, signed receipt,
  CLI @ selection/confirmation to FRB 2048-byte attachment, FRB binary
  attachment to CLI save, byte equality, overwrite rejection and no
  routine logs.
- Physical-device acceptance: dasp Linux 199 terminal and Mac bundled
  FRB library using the configured GUI profile exchanged two Chinese
  fixture messages and verified receipt. Both temporary client sessions
  stopped. This tests the exact GUI native communication layer, not a
  manual interaction through the visible window.
- The private three-client lab uses new terminal profiles with temporary
  names mac-cli, linux-test, mac-gui. The previously unused GUI profile
  keeps its existing identity; old CLI lab identities/history are not
  overwritten. All three signed cards are exchanged and verified. New
  helper ports 39191–39195 run under dasp on 199, separate from old
  39181–39185. Helper lifetime is four hours; no firewall or public
  listener changes. All helpers on one machine, not physically redundant.

## Manual interop test

Mac: cd ~/projects/P2PChat && ./terminal-chat-v2.sh
Linux: cd ~/P2PChat && ./terminal-chat-v2.sh
GUI: quit the old P2PChat app and open the newly built debug app at
clients/flutter/build/macos/Build/Products/Debug/P2PChat.app.
Choose a friend by name in the GUI or /chat linux-test, /chat mac-gui,
 /chat mac-cli on the terminal. The original terminal-chat.sh still opens
the original two-party profile.

If the new helpers have expired, run ./start-social-lab.sh on 199 in a
separate terminal. Keep one running client per profile. The GUI and CLI
have separate identities, not duplicated private keys. Unified device
identity/sync is future work. Re-exchange contact cards after name changes.

This remains a private lab prototype: small inline files only, static HPKE
not independently audited or forward-secret on key compromise, local
encrypted bodies but not full database encryption, no production-scale
global name directory or automatic permissionless friend admission.

## P1/P2 incremental checkpoint (2026-11-26)

[Signed approval and chunked-file checkpoint](P1_P2_CHECKPOINT.md):
signed request, accept/reject and decision journals in both frontends,
plus bounded 64 KiB chunked files with stable IDs, grouped progress and
whole-file integrity verification. Tested CLI/FRB interop and restart
recovery. Requests still require an out-of-band signed event exchange;
network admission/search, revocation and production streaming remain
open. This checkpoint does not mark all P1/P2 requirements complete.

## P1 network friends checkpoint

[Network friend workflow](NETWORK_FRIENDS_CHECKPOINT.md) adds optional
signed user-profile search and encrypted replicated control-event delivery,
with automatic approval synchronization in both frontends. Explicit
private-lab admission and bounded quotas remain mandatory; global name
registry and block/revoke/withdraw are not complete. The next independent
file protocol is specified in [FILE_TRANSFER_DESIGN.md](FILE_TRANSFER_DESIGN.md);
the verified existing file limit remains 64 KiB.

## P1 revocation and P2 independent file checkpoint

[Revocation and independent file checkpoint](REVOCATION_FILE_CHECKPOINT.md):
persistent local remove/block/reopen fences, recipient-signed mailbox ACL
updates and discard without false delivery, independent encrypted file
spools, explicit acceptance, durable restart recovery and signed completion
and cancellation. The verified bounded file limit is 1 MiB with 64 KiB
chunks; no production streaming, global atomic revocation, or WAN
capacity claim. P1/P2 remain incomplete as product milestones.

## Local identity protection checkpoint (v0.6)

[Local authentication](LOCAL_ACCOUNT_AUTH.md) introduces encrypted
per-profile key vaults, explicit migration, terminal password unlock,
native macOS user-presence Keychain interface, GUI creation/unlock and
encrypted key backup/recovery. Existing peer identities and wire protocols
are unchanged. No claim of actual Passkey enrollment, signed production
Keychain access, root/device certificate separation or multi-device sync.
Prioritize verified native unlock and root/device certificate architecture
before expanding synchronized chat features.

## Independent device identity checkpoint

[Device authorization checkpoint](DEVICE_IDENTITY_CHECKPOINT.md) keeps the
existing account identity and introduces separate protected device keys,
fingerprint-verified pairing, root-signed sequence-numbered registries,
revocation/expiry and a verifier-owned proof-of-possession primitive.
CLI and experimental root GUI administration are available. The current
single-device chat transport is intentionally not changed, and actual
multi-device login, QR pairing, distribution and history sync remain
unfinished.

## Online device link checkpoint

[Online authenticated device link](DEVICE_LINK_CHECKPOINT.md) builds
on independent device authorization. A signed private-scope route,
Noise identity binding, fresh registry import and single-use proof
enable opt-in profile/contacts/recent-text reads from an online root.
CLI and experimental Mac device management can start the bounded link.
This is not yet multi-device send/receive, durable history replication,
offline delivery or QR pairing.

## Paired device text submission and incremental cache

[Paired-device chat checkpoint](DEVICE_CHAT_CHECKPOINT.md): opt-in root
submission with atomic device-operation deduplication, local encrypted
send journal, retry, recent-window delta synchronization and offline
cached text viewing. This is still an online-root architecture; autonomous
offline-root devices, full replication, files, QR and a complete secondary
chat UI remain next steps.

## Root-offline independent text transport

[Independent direct-device checkpoint](DIRECT_DEVICE_CHECKPOINT.md)
adds reciprocal root-signed friendship grants, pinned independent
device routes, Noise transport and durable signed direct delivery,
with an encrypted per-device store and monotonic remote registry floor.
Both root processes can be offline. This is one explicitly selected
device pair over private direct TCP; automated registry dissemination,
account-wide offline fanout, unified history, QR and interactive
secondary client UI are still required.

## Full-duplex independent workspace

[Workspace checkpoint](WORKSPACE_CHECKPOINT.md) consolidates independent
devices into a persistent multi-peer encrypted book, full-duplex session,
durable retry queue, live signed route import and optional signed DHT
discovery. Flutter exposes a separate protected device login and
workspace plus root grant administration. [Remaining requirements](REMAINING_REQUIREMENTS.md) defines the account transport, everyday
conversation/media, groups/calls and production release gates.

## Account fanout and registry distribution

[Account fanout checkpoint](ACCOUNT_FANOUT_CHECKPOINT.md) adds
reciprocal account-signed full active-device bundles, atomic logical
message fanout with per-device receipts, aggregated history and opt-in
signed registry publication/polling via replicated private DHT caches.
Existing root protocol remains separate. Private automatic grant
distribution, durable offline device mailboxes, account history
replication, QR and root-device migration remain open.

## Independent-device offline mailbox fanout

[Device mailbox checkpoint](DEVICE_MAILBOX_CHECKPOINT.md) extends the
account workspace with optional per-device HPKE store-and-forward
through the existing authenticated mailbox protocol, stable ciphertext
and signed receipt recovery across disjoint sender/recipient uptime.
Device mailbox descriptors and explicit helper admission remain
required; same-account history synchronization and private automatic
authorization distribution are not complete.

## Unified account completion checkpoint

[Account completion checkpoint](ACCOUNT_COMPLETION_CHECKPOINT.md) adds bounded
same-account history/config sync, private reciprocal offer exchange, independent
root migration and authority-only mode, multiple isolated local profiles,
macOS QR-image pairing, and encrypted whole-profile backup/recovery. These
close the main experimental account workflows; the checkpoint records remaining
limits on history durability, archive size, discovery and production readiness.
