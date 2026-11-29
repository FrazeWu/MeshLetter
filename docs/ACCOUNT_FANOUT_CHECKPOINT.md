# Account-level fanout and signed registry discovery

This extends the root-offline workspace. The account authority signs a
compact reciprocal friend bundle covering ALL currently active
independent devices (1..16). Existing mutual verified contacts and
explicit root-owner consent are required. The bundle contains one
registry, a signed grant for each device and an outer root signature
binding the complete roster and friend account. Missing, substituted,
duplicate or expired grants fail closed. No private key is copied.

Each secondary imports its own account's bundle and the friend's bundle.
The local device must be included; all remote devices are configured
atomically in the encrypted device book, within the global 16-peer
workspace limit. A manual single-device edit invalidates account mode
for that account rather than presenting a subset as a full roster.
Registry floors and existing message history remain intact.
Renewed registries invalidate old grants until the current bundle is
imported. Bundles expire with the 24-hour signed registry.

Account sends queue a separate destination-bound device-signed message
for every recipient device in a single encrypted store transaction, with
the same logical UUID, text and issued time. Device IDs distinguish
packet and receipt claims. The existing v1 wire protocol and Noise
transport remain unchanged. The sender's account history groups by
sender device, logical UUID, direction and account. It reports each
device's actual signed delivery state and aggregates partial/all/expired.
The denominator is the roster at send time, not a subsequently modified
roster. A revoked recipient is not silently counted as delivered.
No human-read claim. The sender-local queue retries when the receiver
becomes available, provided the sender workspace is running and grants
remain valid. The account messages on different sender devices are not
yet a gap-free shared history.

The encrypted direct store accepts old keys (sender device + UUID) and
normalizes them to sender + UUID + destination after AEAD verification.
Old binaries do not understand this expanded index/book; do not
downgrade a migrated profile or run two clients against one profile.

## Optional registry distribution

The root may explicitly publish its signed device registry to upgraded
private DHT nodes. This is independent of private friend-bundle exchange.
Nodes cache root-signed records under an account-specific namespace and
require publication by the Noise-authenticated root, enforce signature,
size, expiry, per-node quota (32 registries) and monotonic successor.
The root verifies publication by signed-record readback rather than a
transport acknowledgement alone. DHT nodes are in-memory caches; node
restart can lose data, and they are not authoritative or mandatory.
The account ID, device IDs/labels, authorization times and revocation
status are visible to discovery peers. Friend graph, bundles, private
keys and messages are not published as records. Queries may reveal
which account IDs a device looks up. Opt in explicitly.

A secondary can retrieve the latest available signed record for its
own or an already-pinned remote account; --registry-discovery enables
bounded periodic queries in a running workspace. Persistent local
sequence floors reject rollback, same-sequence conflicts and rewritten
revocations. A discovered newer registry invalidates old grants; a
local revoked device loses access and its workspace stops. If no fresh
record is available, the existing authorization expires normally.
This is eventual discovery, not instantaneous global revocation or
proof of the latest state. Root refresh/revoke must be published again
if distribution is desired; friend bundles remain exchanged privately.
At least one replica must retain the update. The cache is not a durable
distributed log and both replicas on one host share its failure domain.

## CLI

Issue from each protected root, with the existing friend account ID:
    p2pchat terminal devices account-bundle --root ROOT_A --friend ACCOUNT_B --output a-bundle.json

Exchange reciprocal bundles privately. Each A device imports:
    p2pchat terminal devices configure-account --dir DEVICE_A --own a-bundle.json --remote b-bundle.json

Start the normal independent workspace (with approved private IPs):
    p2pchat terminal devices direct-chat --dir DEVICE_A --bootstrap DHT_MULTIADDR --registry-discovery

Use /account ACCOUNT_B to select account fanout, /chat N to select
one device. Plain text sends to the selection. /history displays
aggregate or per-device messages. /status lists the roster and states.
/route and /import-route remain per-device operations.
For local aggregate history:
    p2pchat terminal devices account-history --dir DEVICE_A --friend ACCOUNT_B

Optional root publication after approval, refresh or revocation:
    p2pchat terminal devices publish-registry --root ROOT_A --bootstrap DHT_MULTIADDR
Manual device sync (stop workspace first):
    p2pchat terminal devices sync-registry --dir DEVICE_A --bootstrap DHT_MULTIADDR
    p2pchat terminal devices sync-registry --dir DEVICE_A --account ACCOUNT_B --bootstrap DHT_MULTIADDR

Repeat --bootstrap to use multiple nodes, --lab-ip for actual approved
private addresses. Updated DHT nodes are needed for registry storage.
Legacy route lookup remains compatible. After a new registry, sign and
privately exchange new bundles, then restart affected workspaces.

Mac device management: issue account friend bundle, explicitly publish
registry (or opt in to automatic publication of changes during that
management window). Secondary workspace imports both bundles, exposes
account selection and per-device selections, aggregate delivery and
optional DHT registry lookup. The root/legacy chat profile is unchanged.

## Tests and boundaries

Process-level acceptance: four independently protected secondary
profiles, two account roots offline during sends, one recipient offline
until later, partial then complete receipt, reciprocal fanout, signed
roster truncation rejection, one DHT replica down, automatic live
revocation floor, stale bundle rejection, renewed single-device fanout.
Native bridge account-send, encrypted cache, live route import and lock.
No production WAN, third-party device-mailbox spooling, private automatic
bundle distribution, root-as-device migration, shared same-account event
history or QR login is claimed by this checkpoint.
