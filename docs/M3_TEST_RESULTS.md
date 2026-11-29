# M3 offline mailbox prototype

## Implementation

- New offline cryptographic format: separate X25519 encryption key, recipient-signed contact descriptor, sender-signed immutable envelope. RFC 9180 HPKE (X25519/HKDF-SHA256/ChaCha20Poly1305); header and full signed contact digest bound to the signature and HPKE associated data.
- SQLite outbox, inbox and mailbox roles are bound to an identity; private files; FULL synchronous transactions, commit before receipt, durable UUID deduplication, bounded tombstones and expiry.
- Mailbox admission checks the authenticated transport identity against explicit operator authorization and recipient-signed sender/mailbox authorization. A mailbox stores ciphertext only.
- Bounded lab TCP/Noise/Yamux protocol /p2pchat/mailbox/0.1.0. Two independent mailbox addresses in a contact descriptor; same encrypted packet replicated to both. Partial replica state remains in sender's outbox; retry preserves the original UUID and ciphertext.
- Fetch verifies signature, recipient, encryption key and decryptability; commits encrypted inbox packet before recipient-authenticated deletion acknowledgement. Inbox history is encrypted at rest, although identities and routing metadata are visible.
- Maximum plaintext 4096 bytes, packet 16 KiB, page eight envelopes, 100 pending messages and 1 MiB per recipient, 50 pending messages per sender, 30-day maximum contact/message lifetime. Local and global storage and connection bounds.

## Mac loopback test

11 Rust unit tests pass; offline end-to-end smoke test passes.
Two independent persistent mailbox processes, receiver offline while messages are prepared and pushed.
10/10 messages recovered from a surviving replica; restarted replica subsequently yields 0 new and 10 duplicates.
Tests include partial storage retry, identical ciphertext, restart, wrong decryption key, lost sender receipts, tombstones, unauthorized identities, expiry, contact substitution, tampering, 4 KiB bound, quotas, identity binding and conflicting UUID detection. Fixture plaintext absent from the inspected database files and mailbox logs. Clippy passes with warnings denied.

## Limitations

This is a scoped, unaudited lab prototype, not production-ready messaging.
The hpke crate itself warns it has not been audited; HPKE with a static recipient key lacks forward secrecy after compromise of that key. No ratchet, revocation protocol, autonomous mailbox discovery, public Internet deployment, automatic background polling or integrated direct-to-offline fallback yet. Contacts are exchanged out of band, and push/fetch are explicit commands. Storage receipts are not recipient-delivery receipts. No cryptographic proof that a remote mailbox will retain data. Expiry is logical removal, not secure physical erasure. The sender and recipient maintain local bounded history; there is no key recovery. Physical network partition, WAN/NAT, independent security assessment and production-load testing remain open.
## Cross-device verification (Mac + 199)

A fresh sender and recipient identity, separate X25519 recipient key and two
mailboxes were created in private lab directories. The two mailbox nodes
ran on different physical machines: Mac loopback and 199 private routed
network. The recipient had no running receive process during submission.
All three messages received storage receipts from both replicas. The three
stored packet SHA256 hashes matched byte-for-byte across machines, and
the tested plaintext marker was absent from both database files.

| Metric | Result |
| --- | ---: |
| Offline messages submitted | 3 |
| Durable replica storage receipts | 6/6 |
| Wall time per dual-replica push | 1591.7 / 1232.8 / 1187.4 ms |
| Messages restored from 199 after Mac mailbox stopped | 3/3 |
| Fetch wall time with failed primary | 7765.0 ms |
| After Mac mailbox restart: newly inserted | 0 |
| After Mac mailbox restart: deduplicated | 3 |
| Restarted dual-replica fetch wall time | 1370.0 ms |
| Final recipient inbox rows | 3 |
| Final pending messages in both mailboxes | 0 |

Each recovered message was decrypted and compared against the original
fixture, and the recipient inbox file was checked for the plaintext marker.
Both mailbox test jobs, including the Mac restart, exited with code 0.
No public listener or firewall change. This is evidence for independent
physical-device storage and process-failure recovery over a private routed
network, not measured Internet availability or load capacity.

## Linux regression

199 and VPS both completed the locked build, all 11 unit tests and the
M0/M1/M2/M2.1/M3 smoke suites, with exit code 0 and M3_LINUX_PASS.
