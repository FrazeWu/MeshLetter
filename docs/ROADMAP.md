# Roadmap and acceptance gates

- M0: stable identities, direct encrypted transport, positive and negative
  ACK checks, TCP and QUIC loopback tests; cross-host direct test.
- M1: private DHT namespace, peer discovery, multiple bootstrap operators,
  restart and bootstrap-loss tests.
- M2: relay/NAT traversal and failover; verify no mandatory vendor node.
- M3: audited asynchronous E2EE, durable outbox and inbox, retry and
  deduplication; mailbox replication and retention quotas.
- M4: load and failure testing. Initial targets: 100, then 1,000 simulated
  clients; report P50/P95/P99 and delivery failures; no untested capacity claims.
- M5: UI, groups, mobile constraints, independent security review.

## Accepted client strategy (ADR-0001)

This refines the existing milestone numbering rather than declaring
unfinished features complete.

- M3.3: unify direct, relay and offline mailbox delivery under stable
  encrypted message IDs; durable recipient commits and deduplication,
  retries, automatic synchronization and distinct storage/delivery receipts.
- M4: preserve the load, independent-node failure and real network validation
  gates above. Begin measurements alongside core/client integration.
- M5.1: macOS Flutter + Rust core integration and one-to-one client.
- M5.2: Android lifecycle, secure key storage and optional system push.
- M5.3: Windows integration, secure key storage and packaging.
- M5.4: iOS lifecycle, Keychain, resume synchronization and optional APNs.
- Groups and multi-device support: separate post-core feature work; production
  E2EE and device authorization require reviewed protocol decisions.
- Public release: dependency/license inventory, canonical AGPLv3 license
  materials, independent security assessment, reproducible builds and
  validated Internet operation.

All platforms default to decentralized delivery; disabling optional push
must not disable foreground messaging or mailbox synchronization.
See [ADR-0001](adr/0001-technology-stack.md).

### M3.3 lab checkpoint

Unified encrypted dispatch, receipt verification, automatic receiver mailbox
polling, retryable persistent outbox and a first public Rust delivery facade
are implemented. See [M3.3 report](M33_TEST_RESULTS.md).
Next: complete lifecycle/inbox/contact/event APIs, integrate secure-session
reuse and a persistent sender scheduler, validate production encryption and
key storage, then run the macOS Flutter/FRB integration spike. The existing
lab prototype is not a release-ready security or connectivity implementation.

### M5.1 first macOS integration checkpoint

Flutter/Riverpod and FRB Native Assets are integrated. The arm64 macOS
app builds, local identity/contact/history operations and real dual
mailbox delivery pass native bridge tests. See M51_MACOS_CLIENT.md.
Next, expose a controlled receiver lifecycle and typed event stream,
foreground automatic sync, durable sender scheduling and secure key
storage; then validate real two-client operation before the Android port.

### Shared client product roadmap

See [PRODUCT_ROADMAP.md](PRODUCT_ROADMAP.md). P0 introduces signed friend
cards, self-certifying qualified names, selection and confirmed inline
attachments in both clients, shared foreground scheduling and actual
Mac/Linux CLI/FRB interoperability. Prioritize friend lifecycle and
large-file protocol next; production security and real Internet gates
remain mandatory. The original CLI profile is preserved; use the separate
social lab for three-client testing.
