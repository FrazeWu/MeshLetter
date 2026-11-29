# Go migration checkpoint — 2026-11-29 (consolidated desktop candidate)

Branch: migration/go. Original Rust implementation and data are retained.
Experimental migration, not a production release or complete Rust parity.

## Accepted on Apple Silicon macOS (local process fixtures)

- Registration, password vault, signed contacts, local block policy, encrypted
  previews and durable direct chat.
- Independent two-replica text mailboxes, disjoint endpoint online sessions,
  node failure/restart, deduplication and signed delivery receipts.
- Single-PeerID encrypted 64 KiB file chunks, up to 1 MiB. Direct and independent
  replicated offline transfers, explicit accept, resume, SHA-256, signed
  completion and cancellation propagation to reachable replicas. No overwrite;
  replicas retain tombstones, not plaintext, filename or file key.
- Independent device identities and root-signed monotonic registries. Real
  two-account/four-device messaging with roots offline, partial/full receipt
  counts, late sibling history/proof sync, duplicate/restart handling, registry
  convergence and revoked-device refusal/rollback rejection.
- Automatic verified friend grant/registry configuration sync between active
  siblings. A fresh authorized sibling receives config and history without
  manually importing grants. Local block rules are not overridden.
- Account-mode text through two independent mailbox replicas. Signed recipient
  device cards, domain-separated HPKE, fully disjoint endpoint online periods,
  node restart and lost replica, per-device durable signed proofs, duplicate
  suppression, and no new deposit to a known revoked device. Mailbox card
  imports or opt-in directory discovery are supported; routes are explicit,
  and storage reports are not delivery proofs.
- Account-mode file offers and per-recipient-device encrypted chunk replicas.
  Two recipient devices, two independent nodes, disjoint endpoint online
  periods, one-node outage/restart, explicit acceptance, interrupted download
  resume, exact SHA-256, no overwrite, per-device signed payload receipts,
  known revocation exclusion and cancellation of reachable copies. Filename
  and file key remain in encrypted account history. Direct account files
  work without mailbox cards or routes. Sender siblings can opt into direct
  encrypted payload caching and serve complete files or re-upload them to
  recipient mailboxes with relay-specific signed tickets. The original
  author may be offline after caching. With signed opt-in sibling file
  capability and automatic directory synchronization, the original author
  can also seed a sibling-only encrypted replica via an explicit mailbox.
  The sibling receives and verifies the cache in a later online session
  and can forward the complete file independently. Cache-only receipts
  cannot be counted as recipient delivery. The mailbox rejects retrieval
  after observed consent withdrawal or device revocation. Streaming
  two-pass encryption checks source mutation; account maximum is 32 MiB,
  legacy maximum remains 1 MiB. Expired outgoing/incomplete chunks are
  removed without deleting completed received content or history.
- Opt-in signed mailbox directory across two independent nodes, automatic
  friend/sibling card exchange, encrypted offline sibling configuration,
  seven deduplicated live history entries and recipient proofs across
  disjoint sessions. Newer signed registry propagation, revoked-device
  exclusion, rollback refusal and card rotation with immutable in-flight
  envelopes. Directory exposes signed account/device relationship metadata;
  root enrollment, mutual grants and node admission remain explicit.
- Scoped Kademlia discovery and Circuit Relay. Literal IP TCP and QUIC-v1
  service routes, automatic allowlisted circuit fallback, bounded local
  diagnostics and relay reservation health refresh. The QUIC loopback
  regression exercises automatic circuit delivery, relay restart, stale
  reservation suppression, re-reservation and deduplication.
  Opt-in NAT mapping/hole punching is not WAN-validated.
- Actual Rust single-account vault/contact/text migration; separate actual
  Rust root/independent-device migration including direct signed message
  archive and verified receipt, immutable identities, latest registry,
  preserved revocation, source hashes unchanged. No migrated message requeue.
  Migrated root is authority-only. Manual reissue of account friendship grants.
- Flutter desktop with private child-process Go RPC and account/device UI.
  Guided local profile discovery and explicit standalone/offline-root/new
  device registration. Newly created roots have an authority-only marker
  before the Go profile is published. Versioned copy/file invitations
  wrap existing signed pairing requests, registries, targeted contacts
  and mutual root grants; read-only signature preview and explicit
  fingerprint/digest confirmation, device overview, revocation update
  import and compatibility JSON actions. Real child-process invitation
  tests include cross-account chat and rejection of wrong target,
  tampered, stale or replayed authorization.
- Visual network form and advanced JSON round-trip, read-only Go preflight
  with an explicit review step, stopped-session save without automatic
  startup, active reconfiguration and attempted rollback on start failure.
  Runtime diagnostic panel shows observed direct/circuit paths, explicit
  authorized/untrusted dial states, relay reservations, NAT/DCUtR enablement
  and actual punch events separately. No automatic upload or persistence
  of diagnostic logs. Network settings now persist per profile, encrypted and loaded on unlock,
  with no automatic network startup. Widget tests and a real Go child-process QUIC
  diagnostic/occupied-port fixture verify the workflow. Native GUI
  interaction and public-network payload acceptance remain separate gates.
- Conversation index, local durable unread watermarks, search and history
  paging. File management filters/progress, per-profile admission limits,
  operator-configurable replica capacity and explicit confirmed-payload
  cleanup; no auto-deletion of complete incoming content.
- Legacy attachment archive migration (inline, multipart and signed
  encrypted spool), incomplete-file marking, encrypted local storage,
  explicit verified export and source integrity. Original-device placeholder
  archives still require the original root to recover attachment bytes.
- Native desktop build recipes and local macOS developer candidate
  packaging with checksums and source/dependency metadata. See release
  readiness for the distinction between compile and native runtime gates.

## Limited actual WAN acceptance (2026-11-28)

The disposable Mac ARM64 profile connected to a temporary Linux amd64 VPS
Circuit Relay v2 service over the already permitted, unused UDP 8443 port.
The observed connection was direct QUIC to the authenticated relay and a
valid reservation was reported. After stopping the relay process and
restarting with the same test identity, the client stopped advertising its
old circuit address, reconnected and acquired a new reservation without a
client restart. The final client also refreshed its reservation successfully
while the relay remained online (the two successful verification timestamps
were about 35 seconds apart). These are observed infrastructure results, not a complete
cross-host payload or NAT test. No production service, firewall, DNS, router
or real account was modified. The relay and clients were explicitly stopped
after testing. The cross-machine authorization exchange was blocked by
remote execution safety checks; cross-host friend payloads, TCP WAN,
actual DCUtR and CGNAT behavior remain unverified.

## Verification

See go-core/README.md and clients/go_flutter/README.md. Go race and vet,
profile/mailbox/file/device/account_chat/account_mailbox/file_replica/account_file/account_autosync/account_file_direct/account_file_offline_cache process smoke tests,
additional QUIC variants of mailbox and file tests; migration and migration_device fixtures using original Rust executable.
Flutter analyzer, widget and child-process RPC tests (including guided registration and invitation confirmation); macOS development
bundle signed ad hoc. Use disposable profiles only.

## Remaining release gates

1. Cross-host authenticated friend payloads, TCP WAN and actual NAT/CGNAT
   DCUtR acceptance. The earlier remote tool restriction on cross-host
   authorization exchange was not bypassed.
2. Real macOS GUI/sandbox interaction and signed/notarized distribution.
   Linux/Windows native Flutter runtime and packaging tests; Windows
   private profile ACL and directory durability support, not a relaxed
   POSIX permission check. Android/iOS in-process Go bridge and mobile
   lifecycle/security testing.
3. Independent threat-model/cryptographic review, dependency vulnerability
   findings triage and remediation. HPKE is not a forward-secure ratchet.
   Revocation/cancellation converge only when fresh signed observations
   arrive. Trusted nodes observe relationship/routing metadata.
4. Full legacy link-cache/workflow parity and recovery of content only if
   the original source still contains it. No group/call production claim.
   Existing hard protocol payload bounds remain deliberate.

No existing user data migrated, overwritten or deleted. Never run old and
new copies of the same identity simultaneously. No permanent deployment,
public distribution or Git push.
