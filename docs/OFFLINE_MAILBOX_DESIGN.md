# M3 — durable encrypted offline mailboxes (design, not yet implemented)

M2.1 signed route records describe currently reachable listeners; they
expire quickly and are unsuitable for offline delivery. Do not extend
their TTL or store chat messages in the DHT.

## Separate durable contact descriptor

An out-of-band verified recipient identity signs a versioned contact
descriptor containing an independent encryption public key (key ID,
algorithm suite, validity and rotation metadata), recipient-authorized
mailbox PeerIds and addresses, and a bounded sender authorization policy.
The recipient keeps the corresponding decryption key locally. The
descriptor can be cached by existing contacts before the recipient goes
offline. Initially exchange it by file or QR; do not use a central
directory. Do not derive an X25519 key by treating Ed25519 bytes as a
private encryption key. Future publication must not expose contact
graphs or bearer capabilities through a public DHT.

## Encryption boundary

Use an established implementation of RFC 9180 HPKE for the first scoped
offline-envelope experiment, with an explicitly fixed suite and
domain-separated protocol context. A sender signature binds version,
message ID, sender, recipient, recipient key ID, timestamps,
encapsulation and ciphertext. Authenticate the non-secret envelope
header as associated data; never encrypt or sign with homemade
primitives. Verify recipient descriptors, sender authorization,
signature, lifetime and ciphertext bounds before storage. Authenticate
and decrypt again at the recipient. Relays and mailboxes never receive
the recipient's decryption key or plaintext. HPKE using a long-lived
recipient key is NOT a ratcheted messaging protocol and does not give
forward secrecy against later compromise of that key. Production
asynchronous E2EE requires reviewed prekey/ratchet integration, key
rotation, recovery and independent security assessment.

## Protocol and state

Use a separate versioned authenticated libp2p request-response protocol
with explicit request and response limits. Operations:

- Register/renew: owner authorizes a mailbox and named senders (or scoped
  tokens in a later design); no arbitrary open relay.
- Put: store an immutable signed encrypted envelope using
  (recipient, sender, stable message UUID) as the unique key. Duplicate
  bytes are idempotent; conflicting bytes for the same key are rejected.
- List/fetch: only the authenticated recipient can read its mailbox;
  bounded pagination; no destructive reads.
- Ack/delete: only recipient-authenticated acknowledgement, after
  decryption and committed local inbox write; not a mere transport ACK.
  Keep bounded tombstones so an old sender retry cannot recreate an
  acknowledged envelope within its retention period.

Sender persists one encrypted envelope and stable ID before any network
attempt. If the direct delivery result is uncertain, do not mint a new
ID; reuse the same envelope when the online/offline protocols are
integrated. Track mailbox storage receipts separately from recipient
delivery receipts. Never report a mailbox receipt as read or delivered.

## Storage and replication

Local SQLite databases for sender outbox, receiver inbox, and each
independent mailbox. Commit before acknowledging; transactions, unique
constraints, bounded pages, file permissions and crash recovery tests.
Do not log bodies or secrets. Mailboxes store opaque envelopes only.
Initial lab caps: 4 KiB plaintext, 16 KiB envelope, 100 envelopes/recipient
and 1 MiB/recipient, 30-day maximum retention; smaller configurable TTL
for tests. Apply global byte/count quotas, expiry pruning, rate limits,
owner revocation, and per-sender fairness. Cap tombstone lifetime and
storage too. Do not promise physical erasure of all remote copies.

Replicate the exact same signed ciphertext to 2 explicitly selected
mailboxes. Keep partial replica status; retry the missing replica using
the same stable ID. Receiver fetches from both, deduplicates durably and
only acknowledges after its transaction commits. Test physical failure
separately from multiple processes on one host. Sender/receiver must
not rely on one vendor's infrastructure. Both mailboxes unavailable
means pending/failed, not success.

## Implementation order and acceptance

M3.0: signed contact descriptor, HPKE envelope + signed metadata, unit
tests for tampering, wrong recipient/key, expiry and size limits.
M3.1: SQLite store, authorization, commit-before-ACK, persistent
deduplication, quota and expiry; restart/crash and conflict tests.
M3.2: authenticated mailbox network commands, two replicas, recipient
offline during submission, delivery after restart, lost replica and
duplicate-fetch tests. Only then combine with live discovery.
M3.3: persistent outbox/inbox state, direct-to-mailbox fallback with
stable identity, auto-sync, end-to-end receipts, production protocol
review and real multi-host testing.

No public mailbox exposure, no production security claim, no UI yet.
