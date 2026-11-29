# Independent-device encrypted offline mailboxes

Account fanout now supports optional store-and-forward for each selected
recipient device. It reuses the existing authenticated mailbox protocol
and HPKE encryption; it does not transfer or copy root private keys.
The direct and offline paths carry the same signed independent-device
Message and deduplicate at the same sender/device/UUID/destination index.

## Setup and trust

A recipient with current signed grants explicitly configures one or two
private mailbox replicas and exports a device-signed descriptor. The
descriptor binds its device PeerID, HPKE public key, approved mailbox
addresses, sender device IDs and expiry (no later than its current local
registry expiry). Import the descriptor privately on each authorized
sender. It does not replace either root grant. The recipient's currently
configured peers and fresh registry floors are checked before every
message commit. The mailbox operator must explicitly admit the independent
device identities as senders/recipients; legacy root-only lab admissions
do not automatically admit new devices.

The sender creates and persists one stable HPKE packet before network
upload, bound to the exact signed Message and target. Mailbox transport
acknowledgements indicate temporary ciphertext storage, not delivery.
A recipient may fetch after the sender exits. It verifies the packet,
decrypts locally, checks the current reciprocal root authorization and
signed Message, durably commits to the encrypted device store, and only
then creates a recipient-signed packet receipt. Repeated direct/mailbox
arrivals deduplicate. The sender can retrieve and validate the receipt
after the recipient exits. Both root accounts may be offline while the
signed authorizations remain current.

Up to two admitted replicas can hold each packet. Either surviving
replica can deliver and provide the signed recipient proof. Per-device
storage state means at least one mailbox acknowledged storage before
expiry, not that all replicas remain available. Account-level state
distinguishes partial/all-device storage and partial/all-device delivery.
Human read status is not implemented. The original recipient roster at
queue time remains the denominator.

## CLI

After importing reciprocal account bundles, stop the device workspace
and configure each receiving device:
    p2pchat terminal devices mailbox-export --dir DEVICE_B --mailbox MAILBOX_1 --mailbox MAILBOX_2 --output b-mailbox.json

Import on each sending device:
    p2pchat terminal devices mailbox-import --dir DEVICE_A --descriptor b-mailbox.json

Include approved --lab-ip arguments for private addresses. Mailbox
nodes must admit the actual independent device PeerIDs; use the existing
mailbox-serve command with --allow and --recipient for the intended
devices, separate persistent identity and database per replica. Do not
grant arbitrary public identities access. Restart the independent
workspace and select /account ACCOUNT_B. Both direct and mailbox paths
are automatic when configured. The Mac secondary workspace offers the
same descriptor export/import operations.

## Limits and revocation

The existing mailbox wire format limits the entire serialized signed
Message payload to 4096 UTF-8 bytes. Larger direct texts remain
direct-only and are labelled accordingly. This checkpoint supports text,
not attachments. Bounded store quotas and grant/packet expiry remain.
Storage is HPKE encrypted for the recipient; metadata (sender and
recipient identifiers, expiry, mailbox policy) is visible to the
mailbox service. It is not a reviewed asynchronous ratchet. A malicious
or unreachable mailbox can omit messages or receipts. If the sender
exits before any storage acknowledgement or direct delivery, the local
queue cannot make progress until it runs again.

A newer signed registry invalidates stale grants, including for
previously uploaded ciphertext. A recipient with a known revoked sender
does not commit or acknowledge its message. Stale/unrecognized payloads
can remain unacknowledged until expiry rather than earn a false receipt.
Offline nodes cannot prove the newest global registry; discovery remains
eventual. Renew grants and mailbox descriptors after relevant changes.
Already committed content cannot be recalled.

Tests use disposable profiles and actual processes: two recipient
devices and a sender with non-overlapping uptime, two replicas, one
replica stopped before recipient startup, durable signed receipt
readback, duplicate-free history, no plaintext in mailbox or device
storage, and revocation after storage before recipient acceptance.

Still open: gap-free same-account history replication, automatic
private grant/descriptor distribution, QR enrollment, root-device
migration and full account backup. No production WAN or security
certification is claimed.
