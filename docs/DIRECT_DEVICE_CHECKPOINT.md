# Independent device communication checkpoint

This is the first root-offline direct transport, separate from
the existing legacy friend protocol and the online-root device link.
It preserves account PeerIDs while authenticating each network connection
with an independent device PeerID. Neither root needs to be running
during the text exchange. No mandatory registration, routing or mailbox
server participates in this private direct path.

## Trust and authorization

An existing password/system-protected root signs a short-lived
independent friendship grant for one of its authorized devices and
one existing friend account. Issuance requires a verified current
contact in both directions and a local friendship-policy check.
The signed grant binds account, device, friend account, exact signed
device registry digest and issue/expiry; its expiry cannot exceed the
registry's original 24-hour validity. A newly paired device has
no automatic permission to use this protocol.

Both roots issue reciprocal grants. The device owner explicitly
selects these signed records; each device verifies its own grant,
matching the locally retained pairing request and current registry,
and the other account's grant. The remote account is pinned by
the local root's grant. The remote device is pinned by the selected
remote grant and Noise transport authentication. A durable local
per-account registry floor rejects rollback, same-version conflicts,
and removal or rewriting of known revocation tombstones.

The device that listens signs a temporary route with its independent
device key. The route binds the device, account, friend and exact
grant digest, one explicitly allowed private IPv4/TCP endpoint, issue
and expiry. Route validity is no longer than four hours or the
grant expiry, whichever comes first. No public wildcard, DNS, IPv6,
relay or NAT traversal is introduced by this checkpoint.

The /p2pchat/direct-device/1.0.0 request-response stream uses Noise/Yamux,
an exact device allowlist, bounded decoding, connection limits,
and rate limits. Every incoming request verifies current local
authorization, the remote registry floor, both root grants, authenticated
transport peer, and the independent device signature. Signed messages
bind UUID, sender/recipient account and device identities, text,
issue/expiry. New messages and retries are valid for at most 24 hours
from their creation, and also require both currently valid grants.
Maximum text is 4096 UTF-8 bytes; attachment encodings are rejected.

## Delivery and storage

The sender commits its signed operation to an encrypted local store
before dialing, then prints its UUID. A lost response is retried with
the same UUID and exact message. The recipient commits its message and
signed receipt together before returning the receipt; repeating the
same message returns the retained receipt. Conflicting reuse of a
message ID fails closed. The sender validates the exact message digest,
recipient account/device and signature before recording delivered.
Delivered means that one chosen recipient device durably committed the
message, not that a human read it or that all of that account's devices
received it.

The store is a separate authenticated encrypted file,
direct-device-v1.sealed, using XChaCha20-Poly1305, a fresh random nonce
per write, a domain-separated key from the device vault's random preview
secret, and account/device-bound associated data. Atomic rename and
directory sync precede acknowledgment. CLI sessions hold the profile
lock; a direct listener stops if a verified write fails so it cannot
continue with an uncertain in-memory state. Store limits: 4 MiB
serialized data, 512 total messages (including pending/committed
operations), 32 pinned remote registries. No automatic eviction or
silent plaintext fallback. Storage rollback by an adversary controlling
the local unlocked device, secure erase, key-only backup recovery and
quota management remain future work. Direct history is not automatically
merged into legacy or online-root history.

## CLI trial

Use two distinct root accounts with existing mutual verified contacts.
Pair one independent protected device with each root using the earlier
request/authorize workflow. On each root (stop another terminal using
its profile first) issue an explicit grant:
    p2pchat terminal devices direct-grant --root ROOT_A --device DEVICE_A_PEERID --friend ACCOUNT_B_PEERID --output a-grant.json
    p2pchat terminal devices direct-grant --root ROOT_B --device DEVICE_B_PEERID --friend ACCOUNT_A_PEERID --output b-grant.json

Copy both public signed grant files to both devices via a trusted
channel. These records contain account/friend/registry metadata but no
private keys. Protect their privacy. A grant also carries the local
registry, so a separate initial registry import is not required.
The two roots can now exit. On B:
    p2pchat terminal devices direct-serve --dir DEVICE_B --grant b-grant.json --remote-grant a-grant.json --route-output b-route.json

Copy the signed route to A. On A:
    p2pchat terminal devices direct-send --dir DEVICE_A --grant a-grant.json --remote-grant b-grant.json --route b-route.json

The sender enters the text locally; never pass a password or recovery
code as an argument. If uncertain, retry the printed DIRECT_OPERATION
UUID using the same command with --retry UUID. Do not retype it as
a new operation. DIRECT_DELIVERED confirms the selected device's
signed durable receipt. To reply, stop the listener, swap sender and
receiver roles, and export the new receiver's route. Current commands
are single-pair/single-role experiments, not a full duplex chat screen.

Each device can read its own independently encrypted history:
    p2pchat terminal devices direct-history --dir DEVICE_A --friend ACCOUNT_B_PEERID

For private cross-host communication, specify the actual receiver's
approved RFC1918 address using --listen /ip4/PRIVATE_IP/tcp/0 and
--lab-ip PRIVATE_IP; the sending side also includes that approved IP.
Default 127.0.0.1 is only for same-host testing. Use additional approved
lab IPs in direct-grant to validate existing contact records.
Ctrl+C stops a listener; default 1800 seconds, maximum 14400.

## Revocation and limitations

A device can operate without its root only while its cached signed
authorization is fresh. A newer root-signed registry (including
revocations) can be imported for a previously pinned remote account:
    p2pchat terminal devices direct-update --dir DEVICE_B --account ACCOUNT_A_PEERID --registry new-a-registry.json

Stop the independent listener first. The old grant is then rejected;
any registry change requires a new grant and receiver route. Local
device revocation is imported through the existing devices import
command. The existing profile lock serializes this import with direct
sessions. There is no automatic registry dissemination or instantaneous
global revocation: a peer that has not received the newer signed
registry can accept an old unexpired grant for up to its remaining
24-hour validity. Friend removal at the root likewise requires
grant expiry or a fresh registry distributed to counterpart devices.
Already delivered data cannot be recalled. Do not interpret the
offline-root capability as indefinite offline authorization.

Only a selected authorized secondary device communicates with one
mutually authorized secondary device. The current single-device root
client cannot receive these new messages via the old protocol. No
account-wide multi-device fanout, delivery to a disconnected recipient,
WAN discovery, mailbox spooling for this protocol, QR exchange, full
duplex interactive UI, or audited production E2EE/ratchet is implemented.
These are the next migration gates. Existing account/legacy chat data
and helpers remain untouched.

## Acceptance

Disposable actual PTY tests verify two protected root accounts and two
independent secondary devices, root processes exited, no running
helper for the experiment, new operation persisted before a failed dial,
successful retry, receiver restart deduplication, reverse direction,
signed durable receipt, encrypted history, and unchanged root vaults.
Also reject nonfriend grant issuance, tampered grant, stale registry
after remote revocation, registry rollback and local revoked access.
