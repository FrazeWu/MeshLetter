# Product completion gates (2026-11-26)

Scope: full chat application with a decentralized trust and data plane.
This is a requirements inventory, not an assertion of completed
implementation or a time estimate. Existing root communication remains
usable during migration. A short-lived private experiment is not a
production service.

## Gate A — unified account transport (highest priority)

- Root is an account authority; represent the original root client as
  an independently certified device rather than using the root signing
  key for daily network traffic.
- Account-scoped signed device directory and permission grants; bounded
  replicated distribution by independent optional peers, verifiable
  monotonic revocation, explicit freshness/failure handling; no global
  central username registry. Privacy: avoid publishing friend graph.
- Logical account message ID, immutable content event, per-authorized-
  device encryption and receipt; bounded offline spools with device ACL,
  tombstones, quota, expiration and cancellation. Distinguish queued,
  stored, delivered to one/all devices and human read.
- End-to-end migration of existing contacts and messages. Gap-free
  durable event sync, per-device cursors, deduplication and conflict
  resolution; key rotation and recovery preserve registry floor. Old
  backups must not silently resurrect revoked devices.
- Enrollment/login: QR or authenticated in-band transfer, explicit
  fingerprint and device consent, multi-account and multi-device UI,
  backup including signed state and protected history.
Acceptance: two accounts each with several independent devices, roots
offline, recipient offline/restarted, replica failure and distributed
revocation; cross-platform reproducible test, no private key copying.

## Gate B — everyday conversation and media

- Avatar, bio, presence opt-in, unread/read state, pin/mute/archive,
  notification settings, consistent search/export and accessibility.
- Versioned reply/quote, reaction, edit, recall/delete policy and
  forwarding events; authorization and immutable event ancestry.
  Remote recall is best effort, not guaranteed erasure.
- Stream files with bounded memory, resilient encrypted chunks, quotas
  and explicit accept/preview/save. Media thumbnails and voice notes
  use safe decoders, with no default executable handling.
Acceptance: same event semantics across Rust CLI/Flutter; mixed old
and new endpoints fail safely; no duplicate events or file corruption.

## Gate C — group and calling protocols

- Group identity, invitations, membership, admins, removal, metadata
  consent, key update and reviewed MLS-style group encryption.
- Encrypted voice/video signaling and media, WebRTC interoperability,
  ICE/STUN/TURN opt-in with decentralized alternatives, device permission
  and resource limits, network transitions.
Acceptance: real multi-device group/call tests; removed participants
cannot decrypt future events, and no default recording.

## Gate D — internet and release readiness

- Replace private-lab allowlist assumptions with explicit public network
  policies, bootstrap/relay/mailbox discovery, independently operated
  redundancy, NAT/CGNAT and QUIC; protect from denial of service and abuse.
- Reviewed asynchronous forward-secure ratchet, replay resistance,
  secure OS credential stores, full data-at-rest encryption, backups,
  threat model, fault injection and independent review. Avoid claims of
  production E2EE before verification.
- Signed Mac, Windows, Android and iOS releases, tested installs, mobile
  background and optional push, license notices/AGPL compliance,
  migration/recovery and reproducible CI tests.
Acceptance: WAN tests across different operators and networks, capacity
and fault measurements, independent security review and installation
tests for each supported platform.

Implementation status: [account completion checkpoint](ACCOUNT_COMPLETION_CHECKPOINT.md)
implements the principal experimental Gate A workflows together with the account
fanout and independent mailbox checkpoints. Bounded history replication, private
network deployment, finite backup/archive limits, QR-image rather than live camera
pairing, and independently obtained registry freshness evidence remain explicit
constraints; do not interpret the checkpoint as unbounded production-grade Gate A
acceptance. Gates B through D remain separate requirements.
