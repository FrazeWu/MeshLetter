# M3.3 — unified encrypted delivery engine (lab)

Baseline: accepted ADR-0001, commit 6307788. This milestone integrates
the existing controlled-network components; it is not a production release.

## Implementation

- The outbox durably prepares one immutable HPKE-encrypted, sender-signed packet
  and UUID before network I/O. The unified engine resolves the recipient's
  signed route through the DHT, attempts direct TCP before relay routes, and
  falls back to the explicitly authorized mailbox replicas if no verified
  recipient commit receipt is returned. Retries reuse the original packet.
- New online protocol /p2pchat/sealed-delivery/0.1.0. The unified receiver
  does not enable the earlier plaintext-at-endpoint chat protocol. It checks
  transport sender identity, packet signature, authorization, expiry and
  decryptability, then durably commits the encrypted packet to the same SQLite
  inbox used by mailbox synchronization before signing a receipt.
- The recipient signs a domain-separated proof binding its identity, the
  sender, UUID and packet SHA-256. The sender verifies this proof before
  marking the message delivered. Mailbox storage acknowledgements are not
  delivery or read receipts.
- Mailbox protocol is bumped to /p2pchat/mailbox/0.2.0. A recipient acknowledgement
  now includes the signed commit proof. The mailbox atomically stores the proof
  and removes the pending packet, with bounded tombstones and expiry. An
  authenticated sender can retrieve only the proof matching its own message.
  Existing databases gain additive receipt tables; older mailbox protocol
  peers are not wire-compatible with the new mailbox protocol. Older
  tombstones do not retroactively become signed delivery receipts.
- While the unified receive process runs, an independent bounded sync task
  polls authorized mailboxes, with a 5-second interval after success and
  exponential failure backoff capped at 60 seconds. It reuses the same inbox
  and is cancelled when the receiver stops. This is not mobile background
  execution or system push.
- Dispatch attempts are bounded (1–5), with exponential retry delays
  (1, 2, 4, 8 seconds). Pending message IDs remain in the outbox across
  process restart. The caller can enumerate outstanding messages and dispatch
  them again; there is not yet a continuously running durable sender scheduler.
- Five distinct persisted/derived states: pending, partial_storage,
  stored_awaiting_receipt, delivered, expired. A storage receipt records an
  earlier mailbox response, not proof of current remote availability.
  A verified receipt proves recipient commit, not that the user read a message.

## Rust library extraction

The Cargo package now has a library entry (src/lib.rs), a thin executable
(src/main.rs), and CLI adapter (src/cli.rs). The public Rust facade
p2pchat::delivery::DeliveryEngine offers open, peer_id, prepare, status,
refresh_status, outstanding and async dispatch. DeliveryStatus and
DeliveryState are typed and serializable. No Flutter or FRB dependency
has been installed. Receiver lifecycle, contact management, event streams,
key-store adapters and inbox APIs still need stable library interfaces.
Existing diagnostic CLI paths are retained only for scoped testing.

## Mac verification

- Locked build, 12 Rust unit tests, doc-tests and Clippy with warnings denied.
- Full M0/M1/M2/M2.1/M3 regression scripts passed.
- tests/delivery_smoke.py: direct commit and signed receipt; same protocol via
  relay; stale online route falls back to two mailboxes; automatic receiver
  sync; recipient-signed offline receipt retrieval; no false delivery from
  storage ACK; sender proof loss modeled by restoring a pre-dispatch outbox
  snapshot; online/offline duplicate delivery results in exactly 3 unique
  committed inbox messages; decrypted test content matches all three originals;
  tested fixture plaintext absent from database files and node logs.
- With all routes/mailboxes stopped, two dispatch attempts leave a durable
  pending message which a new CLI process enumerates. Temporary test processes
  are terminated by the script.

## Remaining limitations

Tests use controlled private/loopback addresses and existing lab authorization.
They are not Internet NAT, throughput or production availability tests.
Unified sealed delivery currently uses TCP/Noise and relays; the previous
experimental DCUtR and QUIC paths still pass their own tests but are not yet
integrated into this new sealed protocol. Live sessions are per dispatch,
not a persistent production session pool. The recipient-signed proof is
available from a mailbox until its message expires, or from the local sender
outbox if already recorded. Automatic polling does not imply the sender
receives a spontaneous delivery receipt; refresh/dispatch retrieves it.
The existing static recipient HPKE key lacks forward secrecy after key
compromise; production ratcheting, key rotation/revocation, SQLCipher,
OS secure key storage and independent security review are outstanding.
The SQLite stores encrypt message bodies, not all metadata.
