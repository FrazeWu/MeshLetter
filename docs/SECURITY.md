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

Contact cards identify an account but do not prove the holder's real-world
identity or confer trust. Compact invitation links are local encodings
of signed envelopes, with bounded compressed and decompressed sizes and
strict parsing. Preview and apply use the same verified digest and
recipient, expiry and monotonic state checks. QR image decoding runs
locally on bounded images; never fetch a URL or dial an address from
scanned data. Links and QR images can expose signed account relationships
to their holder; share them only with intended recipients. Existing
signed grants are not one-time bearer tokens.

Desktop notification settings are sealed by the local account device.
macOS notifications carry generic content and random session-scoped
activation handles only. No message preview, sender or account ID is
passed to the system notification service. Background mode is opt-in
and deliberately leaves the account unlocked while the process runs;
it is not a lock-screen credential or a guarantee of delivery during
sleep. Logout, observed invalid device state and application exit clear
the active notification state; stale activation tokens cannot select a
different account. Counts and alert timing may still be observable.

Only unified account devices, pending enrollment and explicit signing
roots are supported. Former standalone protocols and migration paths
are not available. No account data is silently deleted.

See RELEASE_READINESS.md for outstanding security and platform gates.


The desktop account chooser is a local, non-authoritative index of
profile paths, display names, usernames and device fingerprints. It is
not encrypted but written with private POSIX permissions; it does not
store passwords, keys or messages. A remembered identity mismatch
requires re-selection. Actual unlocking always verifies the vault.
Switching clears session presentation state and waits for the old Go
child to terminate before unlocking another profile.
