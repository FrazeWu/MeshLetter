# Security design and threat model

MeshLetter is an experimental developer preview, not an audited secure
messenger. Verify complete account fingerprints out of band, keep local
signing vaults private and configure only authorized infrastructure.

Argon2id wraps a random vault key; XChaCha20-Poly1305 protects its key
bundle and sealed local records. Domain-separated signatures bind
account and author identity, recipient, protocol purpose, expiration
and immutable digests. New devices need explicit approval, and known
newer signed registry snapshots cannot roll back.

Offline account envelopes use HPKE. This is not a forward-secure
messaging ratchet. Authenticated peer transport uses libp2p. Recipient
device receipts establish persisted delivery rather than human reading.
File chunks bind the manifest and position; export verifies the full
hash and must not overwrite existing files.

Operators may observe IP, identity, routing and timing metadata. Opt-in
LAN discovery also exposes the device identity and private listener
addresses to other devices on selected multicast-capable LANs. mDNS
records are untrusted location hints; authenticated libp2p identity and
current account message authorization remain required. A malicious LAN
participant can send misleading discovery hints or cause availability
problems. LAN discovery does not guarantee anonymity.
Endpoint compromise, weak passwords, device loss and network partitions
remain risks. Local indexes and explicitly chosen exports may be
plaintext. File quotas are admission limits, not physical disk bounds.

Only unified account devices, pending enrollment and explicit signing
roots are supported. Former standalone protocols and migration paths
are not available. No account data is silently deleted.

See RELEASE_READINESS.md for outstanding security and platform gates.
