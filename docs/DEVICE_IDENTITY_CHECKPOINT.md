# Multi-device identity checkpoint

This is the first independent-device authorization layer, not a complete
multi-device chat login or a replacement for the current single-peer protocol.

## Decision and trust model

Preserve the current account PeerID and its protected Ed25519 key as
the account root. The existing client still uses that key for the
single-device chat protocol. A newly paired device creates a distinct
Ed25519 identity and its own password-protected vault. It receives no
account-root key, prior communication private keys, or chat history.
A paired-device profile is rejected by the legacy Client::open path.
Only an unlocked root with completed key migration can sign grants.
The root profile is not yet represented as a separately certified device.

Pairing request: canonical JSON, protocol version, expected account
PeerID, independently generated device PeerID/public key, device
label, random UUID nonce, issue/expiry, device signature. A request
expires after 10 minutes. The account holder compares the full SHA-256
fingerprint out of band against the newly pairing device, not merely
the label. The same request, key or nonce cannot be granted twice;
revoked keys cannot be reactivated. Approval is an explicit local
action. All exported files contain only public signed metadata.

The root signs a complete registry of device grants and revocations.
Each grant embeds the signed request, approval time and optional
revocation time. A manifest is a root-signed authorization snapshot,
not an X.509 certificate. Sequence increases transactionally in
private SQLite, with FULL synchronous commit. Device-side import is
pinned to its original root account and signed request; monotonic
sequence and exact hash checks reject rollback and same-version forks.
Previously seen grants/tombstones cannot be erased or rewritten.
There is a 32-lifetime-device cap (including revoked entries) and a
32 KiB serialized manifest cap in this lab. Authorization snapshots
expire after 24 hours; the root can manually issue a fresh snapshot.

An additional proof-of-possession primitive signs a fresh verifier
challenge (32 random bytes, two-minute lifetime, account/device/verifier
binding) and the exact signed registry digest. The verifier-owned
ChallengeSession is consumed once and requires the independently
trusted current registry and the authenticated device peer. This is
unit-tested, not yet integrated with network sessions. Future network
code must supply bounded decoding, nonce lifecycle, authenticated
transport peer, and a durable trusted registry state. Merely copying
a signed authorization file cannot prove possession of its device key.

## Usage

Root requires an already protected and unlocked account. A CLI password
or recovery code is entered only in the controlling terminal. For a
Mac account protected by system authentication, the signed GUI is the
preferred root management entry (no need to use its recovery code in CLI).
Use a distinct new directory for the secondary profile:

    p2pchat terminal devices request --dir NEW_DEVICE --account ACCOUNT_PEERID --label "Linux" --output request.json
    p2pchat terminal devices authorize --root ROOT_PROFILE --request request.json --output registry.json
    p2pchat terminal devices import --dir NEW_DEVICE --registry registry.json
    p2pchat terminal devices status --dir NEW_DEVICE
    p2pchat terminal devices list --root ROOT_PROFILE
    p2pchat terminal devices revoke --root ROOT_PROFILE --device DEVICE_PEERID --output revoked.json
    p2pchat terminal devices import --dir NEW_DEVICE --registry revoked.json

Files can be copied via a trusted channel. Confirm the request
fingerprint on the new device before authorization. Exported registry
includes all device metadata; do not publish it indiscriminately.
Export/refresh, export-request and renew-request commands are available.
Renew only an expired request which has no locally imported state. If
the root previously authorized an abandoned request, use a new device
identity and revoke the abandoned one. Record export never overwrites
an existing file. If an authorization was committed but export failed,
export the existing registry again. An interrupted new-device enrollment
may leave a guarded pending directory; use a separate new directory.

Mac root UI: account menu -> Device management (experimental). Copy
account ID, inspect/import request, type fingerprint from new device,
approve, export/refresh, list, revoke. The main account stays unchanged.
The new-device workflow currently uses CLI or bridge methods, not a
native login screen. QR encoding/scanning and secure online transfer
are not yet implemented.

## Security limits and next gates

A verifier which has not yet received a revocation can still accept an
older unexpired snapshot; 24h freshness bounds this only when clocks
and trusted local storage work. No instant global logout, remote wipe,
online distribution or mandatory registry service. Root database backup
and root-key recovery need special care: key-only vault backup omits
the registry, and restoring/deleting local state can lose sequence and
revocation knowledge. Do not reset or operate two root copies in
parallel. The root registry database and its latest signed snapshot
must be retained with the profile; a secure root recovery protocol
and rollback-resistant state synchronization remain future work.

The existing chat wire formats, friend relations, mailbox admission,
routing and static HPKE key model remain unchanged. Secondary devices
cannot yet send/receive under the same account. No transport switch,
automatic device admission, replicated message sync, or production
cryptographic security claim. Next: versioned account-to-device
routing/contact records, Noise device session proof, signed state
distribution and revocation, then per-device message encryption and
history synchronization with explicit user consent. Add secure pairing
UI/QR after those gates. Keep old real profiles untouched by lab tests.
