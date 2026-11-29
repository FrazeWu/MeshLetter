# Paired-device text submission and incremental cache

This checkpoint extends the opt-in direct device link. It is a migration
step, not the final autonomous multi-device transport. The root must be
online and running its normal sending/receiving runtime; a secondary
device does not possess the root's keys or directly send root-signed
messages when the root is offline. No new mandatory third-party server.

## Permissions and protocol

The root separately consents to read/history access and send access for
the duration of the foreground link. Both default off. Only previously
approved devices can connect. Every request checks Noise transport
identity, the current root registry and a consumed fresh challenge.
Revoked or expired devices cannot submit messages. The root retains
friend authorization and only sends to existing verified contacts.
Text is limited to 4096 UTF-8 bytes; reserved file encodings are rejected.
The original friend-message and mailbox wire formats are unchanged.
The device-link stream has additive Send/Queued and Delta variants;
update both link endpoints before using the new operations.

The secondary device commits a locally generated UUID and the intended
recipient/text in its encrypted operation journal before requesting
transmission. The root atomically commits an immutable encrypted packet,
encrypted local preview and (device PeerID, operation UUID) -> message ID
mapping in the existing SQLite outbox. Replay of an identical operation
returns that same ID, including across process restart; different content
or recipient under the same operation ID is rejected. A replay checks
the encrypted preview after decryption, not a public plaintext hash.
A queued acknowledgment is not a recipient delivery receipt. The root's
existing sender worker obtains the normal signed recipient receipt.
Previously committed messages may still dispatch after device revocation;
revocation prevents new submissions, not recall of data already committed.

## Incremental cache

The secondary's local encrypted cache includes bounded text history and
the operation journal. It uses XChaCha20-Poly1305, a fresh random nonce on
each atomic write, a domain-separated key derived from the device's
vault-protected random preview secret, and account/device-bound associated
data. No cache plaintext or raw key is written to disk. This is an
authenticated encrypted file, not a fully encrypted database; file size
and existence remain visible. Unlock is required; local history read
also requires a locally fresh, nonrevoked authorization. Offline local
state cannot know an undistributed revocation. Already copied plaintext
cannot be recalled and this is not remote wipe.

Delta requests compare (message ID, direction, digest of the message
including delivery state) with the root's bounded recent history.
They return new or changed text entries, up to 16 per page; repeat until
complete or eight bounded requests. This includes delivery-state updates
and avoids assuming that sender timestamps are monotonically received.
This is recent-window synchronization, not a gap-free event log or full
history transfer. The root's existing history limit is 100 recent
messages. Cache is bounded to 100 recent text entries per conversation,
32 conversations, 128 send operation records and 4 MiB serialized data.
On quota failure use explicit cache management, not silent plaintext
fallback. Acknowledged operation records can be cleared without removing
the root's deduplication index. Local history clearing does not delete
root messages. Local file rollback/tampering by an attacker controlling
the unlocked device is not covered by a hardware-backed monotonic counter.

## CLI workflow

Use the earlier pairing request and root approval workflow. For a Mac
root choose "Start device link" in the device management panel and
enable send and/or history sharing as desired. The Mac root needs its
normal chat session running for send permission. Export the signed route.
For a terminal root, exit other terminal chat using the same profile
before starting the link. CLI serve-link starts its normal foreground
runtime when sending is enabled; optionally pass approved --bootstrap
and --relay addresses. Without a bootstrap the existing offline mailbox
path is used. An already configured signed local contact is required.

    p2pchat terminal devices serve-link --root ROOT_PROFILE --route-output route.json --share-history --allow-send
    p2pchat terminal devices connect --dir NEW_DEVICE --route route.json --contacts
    p2pchat terminal devices send --dir NEW_DEVICE --route route.json --peer FRIEND_PEERID
    p2pchat terminal devices operations --dir NEW_DEVICE
    p2pchat terminal devices retry --dir NEW_DEVICE --route route.json --operation OP_UUID
    p2pchat terminal devices sync --dir NEW_DEVICE --route route.json --peer FRIEND_PEERID
    p2pchat terminal devices cached-history --dir NEW_DEVICE --peer FRIEND_PEERID
    p2pchat terminal devices clear-cache --dir NEW_DEVICE
    p2pchat terminal devices clear-cache --dir NEW_DEVICE --acknowledged-operations

For a cross-host private interface add the appropriate --lab-ip to
each networking command, and specify the actual root's private --listen
address. The send command prompts for text in the controlling terminal.
It prints a durable operation UUID before contacting the root. Retry
that operation after a failure or an ambiguous acknowledgment; do not
type the message again as a new send. DEVICE_QUEUED confirms root
outbox commit only. DEVICE_SYNC reports changed count and whether the
bounded recent window was exhausted. Cached history prints JSON; avoid
redirecting sensitive content to unprotected logs.

Tests use disposable profiles. No existing user identity, keys, messages
or helper nodes are migrated. The secondary command-based workflow is
not a full interactive multi-device chat UI yet. Next gates: autonomous
account-to-device routing and revocation, per-device encryption, offline
fanout, durable gap-free event sync and QR-based login.
