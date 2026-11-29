# P2PChat Go core — messaging and desktop migration

This branch is an experimental migration, not a production release. Profile commands operate on new or explicitly migrated Go profiles. They never overwrite an existing account or silently convert a Rust profile. The original Rust worktree and Flutter bridge remain intact until migration acceptance.

## Build and verify

```sh
cd go-core
go build -o p2pchat-go .
go test -race ./...
go vet ./...
python3 tests/profile_smoke.py ./p2pchat-go
```

## Interactive MeshLetter client (current)

Build with `go build -o meshletter .`, then run `./meshletter chat`.
Both `/h` and `/help` list the interactive commands. Ordinary registration
uses `/register USERNAME DISPLAY NAME` (unified account, eight-character
password minimum). `/login` opens a local profile; `/join` creates a
pending device. See [Terminal guide](../docs/TERMINAL_GO.md).

The low-level commands below intentionally retain their previous behavior:
`profile register` is legacy standalone registration. Use
`profile register-account --name NAME --display DISPLAY` for the new
account type, `profile register-join --account ROOT_ID --name NAME
--display DISPLAY` for a pending device, and `profile login` for an
interactive session that prompts for the existing profile password.

## Two local accounts (legacy standalone example)

Use separate, previously nonexistent profile directories (their parent must exist). Passwords are prompted without echo on a terminal. Do not put passwords on the command line. The commands below return account Peer IDs in JSON; replace ALICE_ID and BOB_ID with the verified IDs.

```sh
./p2pchat-go profile --dir ./alice register --name alice --display Alice
./p2pchat-go profile --dir ./bob register --name bob --display Bob
./p2pchat-go profile --dir ./alice contact --peer BOB_ID > alice-contact.json
./p2pchat-go profile --dir ./bob contact --peer ALICE_ID > bob-contact.json
./p2pchat-go profile --dir ./alice add --peer BOB_ID --file bob-contact.json
./p2pchat-go profile --dir ./bob add --peer ALICE_ID --file alice-contact.json
./p2pchat-go profile --dir ./alice queue --peer BOB_ID
```

Run Bob's node in one terminal and Alice's in another, using Bob's printed full multiaddr for BOB_ADDR:

```sh
./p2pchat-go profile --dir ./bob run
./p2pchat-go profile --dir ./alice run --connect BOB_ADDR
```

Other terminals can query or queue messages while the node runs. The network node holds an exclusive runtime lock for its profile, but the local database supports independent CLI commands.

```sh
./p2pchat-go profile --dir ./alice contacts
./p2pchat-go profile --dir ./alice status --peer BOB_ID
./p2pchat-go profile --dir ./bob history --peer ALICE_ID
./p2pchat-go profile --dir ./alice block --peer BOB_ID
```

## Optional independent services

Start each service in a separate private directory. Substitute verified Peer IDs
and complete printed multiaddrs; addresses and admission lists must be explicit.

```sh
./p2pchat-go mailbox --dir ./mailbox --allow ALICE_ID --allow BOB_ID
./p2pchat-go relay --dir ./relay --allow ALICE_ID --allow BOB_ID
./p2pchat-go discovery --dir ./discovery --allow ALICE_ID --allow BOB_ID
```

Export contacts with `--mailbox MAILBOX_ADDR` (up to two signed routes).
Run clients with matching explicit `--mailbox MAILBOX_ADDR` options. The sender
can disconnect before the recipient connects; the mailbox persists ciphertext
and later a signed recipient receipt. Stored does not mean delivered.
Use `--relay RELAY_ADDR` and optionally `--connect CIRCUIT_ADDR`.
When a pending authorized target (or an authorized account device) has no
connection, the client also tries the explicitly configured relay routes.
A reservation is refreshed after disconnect, connection replacement,
near expiry, or approximately every 30 seconds. A stale health observation
does not advertise a circuit address. No public relay list is discovered.

TCP and QUIC-v1 are supported as literal IP operator routes:
```sh
# Example laboratory endpoints, substitute your own authorized Peer IDs.
./p2pchat-go relay --dir ./relay --listen /ip4/127.0.0.1/udp/39001/quic-v1 --allow ALICE_ID --allow BOB_ID
./p2pchat-go profile --dir ./alice run --listen /ip4/127.0.0.1/udp/0/quic-v1 --relay /ip4/127.0.0.1/udp/39001/quic-v1/p2p/RELAY_ID --network-report
```
The mailbox accepts the same literal TCP or QUIC-v1 address syntax; plain
UDP, DNS, nested circuits and unsafe destination addresses remain rejected.
Older builds accepting only TCP routes must be upgraded before exchanging
QUIC mailbox cards or configuring QUIC relay routes.
`--network-report` prints runtime-only JSON on state changes, including
direct versus circuit paths, connected peers, reservation state and expiry,
last successful verification, explicit target dial-attempt states, NAT/DCUtR
enablement, and bounded hole-punch events. These
diagnostics include local network metadata; do not publish raw logs.
The corresponding private RPC runtime state includes the same fields.
The desktop RPC also provides read-only network_validate with normalized
Config and Warnings. It validates TCP/QUIC literal-IP listening, route
syntax, scope and local account prerequisites without dialing, binding
ports or changing authorization. Existing CLI options remain supported.
An untrusted explicit target stays blocked until valid authorization is
present; a successful target dial state need not mean the configured
address was the path used. Actual connection paths are separate.
`--nat` is opt-in and enables NAT port mapping; with a configured relay it
also enables DCUtR. No successful hole punch should be inferred from a
successful QUIC handshake or a relay reservation.
For scoped DHT lookup, use `--bootstrap DISCOVERY_ADDR` and optionally
`--discover-cidr CIDR`. Loopback is the default; no public DHT is contacted.

## Files and devices

```sh
./p2pchat-go profile --dir ./alice file-send --peer BOB_ID --file ./example.txt
./p2pchat-go profile --dir ./bob file-accept --peer ALICE_ID --message MESSAGE_ID
./p2pchat-go profile --dir ./bob files
./p2pchat-go profile --dir ./bob file-save --peer ALICE_ID --transfer TRANSFER_ID --file ./new-file.txt
./p2pchat-go profile --dir ./bob file-cancel --peer ALICE_ID --transfer TRANSFER_ID
```

Offers and file payloads can travel through up to two independent explicitly
configured mailbox replicas in single-PeerID mode. The nodes store ciphertext
chunks, signed tickets and receipts, not filename, file key or plaintext hash.
The receiver must explicitly accept before downloading. Completed or cancelled
replicas retain tombstones to prevent resurrection; offline replicas receive
updates when reachable, and expired transfers are subject to pruning. Files are capped at 1 MiB and 16 transfer records per
profile. Chunks are encrypted, resumable, and validated before explicit save.
Existing destination files are never overwritten.

Device registration and registry CLI: `device-request --account ROOT --label NAME`,
`device-approve --peer DEVICE --file REQUEST`, `device-import --account ROOT --file REGISTRY`,
`device-check`, `device-list`, `device-revoke --peer DEVICE`, `device-refresh`.
## Account-level independent devices

The root profile signs device registries and mutual friendship grants; it does
not have to be online for chats. Register each device as a separate new Go
profile (never copy the root vault). Create a request on the device, approve its
verified Peer ID on the root, and import the resulting registry on the device.

```sh
./p2pchat-go profile --dir ./device device-request --account ROOT --label Laptop > request.json
./p2pchat-go profile --dir ./root device-approve --peer DEVICE --file request.json > registry.json
./p2pchat-go profile --dir ./device device-import --account ROOT --file registry.json
./p2pchat-go profile --dir ./device account-enable --account ROOT
./p2pchat-go profile --dir ./root account-grant --peer FRIEND_ROOT > own-grant.json
./p2pchat-go profile --dir ./device account-import --peer FRIEND_ROOT --own-file own-grant.json --file friend-grant.json
./p2pchat-go profile --dir ./device run --connect VERIFIED_FRIEND_DEVICE_ADDR
./p2pchat-go profile --dir ./device queue --peer FRIEND_ROOT
./p2pchat-go profile --dir ./device history --peer FRIEND_ROOT
```

Use both root-signed grant bundles and verify account/device identifiers out of
band. Enroll all sibling devices; import reciprocal grants on one authorized
device and connect it to siblings to synchronize verified grants and registries. A
fresh device profile is required; existing standalone history is not silently
converted. Once enabled, account mode exchanges signed logical messages,
registry snapshots and recipient proofs over authenticated libp2p streams;
active siblings can synchronize persisted history, receipts and friend configuration.
Local block rules are never reopened by a sibling sync. Run account-resync on
a source device to resend verified configuration after a sibling restores an
old backup. Message counts
reflect currently authorized recipient devices, not read receipts.

Registries expire after 24 hours; friendship grants after 30 days. Refresh and
distribute signed registries manually, e.g.:

```sh
./p2pchat-go profile --dir ./root device-revoke --peer DEVICE > latest.json
./p2pchat-go profile --dir ./device account-registry --account ROOT --file latest.json
./p2pchat-go profile --dir ./device account-registry-export --account ROOT
```

Connected devices converge on valid newer registries and reject rollback.
An isolated peer cannot learn a revocation until it receives a new snapshot;
a revoked device's earlier local history cannot be recalled.

### Account-mode offline text

Each independent receiving device can issue its own signed mailbox card to a
friend account. The card contains that device's HPKE public key, explicit
mailbox identities, and the currently authorized sender device IDs. Verify the
recipient device fingerprint and import the card on sending devices. Mailbox
operators must explicitly admit each device ID (not just the root accounts).

```sh
./p2pchat-go mailbox --dir ./mail1 --allow SENDER_DEVICE --allow RECEIVER_DEVICE
# Add each additional authorized sender/recipient device via --allow.
./p2pchat-go profile --dir ./receiver account-mail-card --peer SENDER_ROOT --mailbox MAIL1_ADDR --mailbox MAIL2_ADDR > receiver-card.json
./p2pchat-go profile --dir ./sender account-mail-import --peer RECEIVER_DEVICE --file receiver-card.json
./p2pchat-go profile --dir ./sender account-mail-list
./p2pchat-go profile --dir ./sender run --mailbox MAIL1_ADDR --mailbox MAIL2_ADDR
# Later, even while sender and both roots are offline:
./p2pchat-go profile --dir ./receiver run --mailbox MAIL1_ADDR --mailbox MAIL2_ADDR
```

Import a separate receiving-device card for every desired recipient; both
senders and recipients configure their trusted mailbox addresses explicitly.
A card never causes an automatic dial to an unapproved address. Issue fresh
cards after changing mailbox routes or adding sender devices. Cards expire
after 30 days; each envelope is valid at most 24 hours and no later than the
observed sender and recipient registry expiration. Stale registries must be
refreshed before delivery. An expired envelope can be recreated from the local
queue under current authorization. The logical message ID is deduplicated.

The mailbox protocol is separate from legacy single-PeerID messages. It
stores signed device-addressed HPKE ciphertext, bounded to 64 KiB per
envelope, and returns a device-signed proof after durable receipt. Node-reported
storage is not independently proven storage, and is never treated as delivery.
Mailbox operators can observe device/account routing metadata, sizes and
timing. Revocation is enforced using the latest observed signed registries;
there is no instant recall during partition or of already decrypted messages.
### Account-mode files

Use current Go clients and updated mailbox nodes on both sides. The existing
file-send, file-accept, file-save, file-cancel and files commands also work
in account mode. Direct account file transfer needs neither mailbox nodes nor delivery cards.
For offline transfer, the sender or relay needs a valid receiving-device
mailbox card, imported explicitly or discovered through opt-in automatic
synchronization; both endpoints configure explicit trusted mailbox routes. The file offer is a signed version-2 account event, delivered by
direct account messaging or encrypted account mail. Older account clients do
not understand version-2 events; upgrade all devices before sending files.

```sh
./p2pchat-go profile --dir ./sender file-send --peer RECEIVER_ROOT --file /path/to/file
./p2pchat-go profile --dir ./receiver history --peer SENDER_ROOT
./p2pchat-go profile --dir ./receiver file-accept --peer SENDER_ROOT --message MESSAGE_ID
./p2pchat-go profile --dir ./receiver files
./p2pchat-go profile --dir ./receiver file-save --peer SENDER_ROOT --transfer TRANSFER_ID --file /path/to/new-file
```

The original author device encrypts the file once; the manifest (including
the filename, key and plaintext hash) is stored only in the encrypted
account message. Each recipient device gets a separate signed ticket to
its configured mailbox replicas. The same ciphertext chunks can be
replicated for each device. Downloads require explicit acceptance on each
recipient device, resume from persisted chunks and verify the entire SHA-256
before generating a signed completion receipt. Sender status distinguishes
invitation delivery from actual file delivery and counts authorized devices.
Direct authenticated streams pull ciphertext chunks from an authorized
sending device after receiver consent. A same-account sending device can
optionally cache outgoing file ciphertext and serve it directly or deposit
it to a configured recipient mailbox, even when the original author is
offline. Direct caching works when both devices are online. With auto-sync
enabled, an opted-in sibling publishes a signed, short-lived file-relay
capability in its own-account card. The original author can then deposit
a version-4, sibling-only encrypted replica to a trusted mailbox before
going offline. The sibling later receives the signed offer, resumes the
encrypted chunks from the mailbox, verifies the full file, and can serve
or forward it independently. The mailbox verifies current directory
consent and the latest observed root-signed registry on each cache
deposit and retrieval. Disabling relay consent and publishing the updated
card denies further retrieval; an offline device cannot publish an update
until it reconnects. Cache-only receipts do not count as delivery to the
friend. Offline seeding is restricted to the original author to bound
replication and avoid cycles. A relay-specific signed ticket binds the original author's immutable
offer to the actual depositing device. The recipient validates both against
the observed account registries. Same-account devices exchange signed payload
receipts and cancellation notices directly or using opt-in encrypted offline
sibling sync. A relayed copy never changes the original message ID or author.

```sh
# Direct-only (use known authorized device address):
./p2pchat-go profile --dir ./receiver run --connect SENDER_DEVICE_ADDR
# Opt in on a same-account device that may hold and forward file payloads:
./p2pchat-go profile --dir ./sender-laptop run --file-relay --connect SOURCE_DEVICE_ADDR
# Combine with independently configured mailbox and directory:
./p2pchat-go profile --dir ./sender-laptop run --file-relay --auto-sync --mailbox MAIL_ADDR
```

Account-mode file size is capped at 32 MiB, 64 KiB chunks, 16 active local
file records and 256 metadata records (at most 512 MiB of active plaintext
equivalent, plus ciphertext/database overhead). Sending uses two bounded
streaming passes with a second SHA-256 check before committing the file.
Legacy single-device files remain limited to 1 MiB. The mailbox reserves
up to 64 MiB of file payload per recipient, 256 MiB globally; SQLite free
pages are reusable, not necessarily returned to the OS. File offers expire after seven days; tickets
expire within 24 hours or at observed registry/card expiry, whichever comes
first. Expired outgoing/cache and incomplete receiving payloads are pruned
during account runtime or before new allocation; completed incoming files
and historical records are retained. Signed cancellation disables further
delivery at devices that observe it and cleans their reachable replicas;
offline caches may not have observed the cancellation. Already downloaded
content cannot be recalled. A mailbox sees file size, device routing metadata
and ciphertext digests, not the manifest plaintext. Upgrade all participants
before using the new relay/cache tickets or larger files.

### Opt-in automatic account directory and offline sibling synchronization

After enrolling a device and establishing mutual root-signed friendship
grants on at least one device, configure one or two explicitly trusted
mailbox nodes and enable automatic synchronization:

```sh
./p2pchat-go profile --dir ./device run --auto-sync --mailbox MAIL1_ADDR --mailbox MAIL2_ADDR
```

Each participating device must be admitted by the mailbox operator. Newly
enrolled siblings initially register their own signed delivery card and
subsequently receive encrypted configurations, live signed account history
and recipient-device delivery proofs, file payload receipts and file
cancellation notices from authorized siblings, including
when their online sessions do not overlap. A source must upload the
synchronization items before going offline. The device automatically publishes
and obtains friend-specific cards for known mutually authorized accounts;
manual card import remains available. Original root friendship approval and
device enrollment are still explicit. Local blocks are never overwritten.

Directory exchanges reveal signed device registries, mutual friendship
grants, device routing cards and account relationships to the chosen
mailbox operator. History and sibling synchronization payloads are separately
HPKE-encrypted to the destination device. Directory records are verified
against local registry sequence floors; known revoked devices receive their
own updated registry, not active cards. Registries are still root-signed,
expire after 24 hours and require root refresh. Reachable nodes can propagate
newer signed snapshots; a disconnected device cannot learn a new revocation
instantaneously. Mailbox nodes do not mint authorization or automatically
admit devices. Only explicitly configured routes are dialed.

Automatic sync is off by default. All participating nodes should be upgraded;
the desktop network configuration exposes an opt-in switch. Archive-only
legacy history and file payload bytes are not copied by sibling history sync;
file payload caching uses the separate opt-in direct or mailbox relay path.
Existing message quotas, envelope expiration and registry freshness limits
continue to apply.

## Legacy Rust profile migration

Stop every Rust client using the source profile; make a backup first.
Use a previously nonexistent destination outside the source. Enter the existing
password interactively, never in command arguments.

```sh
./p2pchat-go profile --dir ./go-profile migrate --source /path/to/rust-profile --source-stopped
```

Migrates the encrypted vault, account identity, signed contacts, policy rules,
and up to 4096 incoming plus 4096 outgoing archived message records. Expired
contacts must be refreshed. Outgoing messages are archived, never requeued.
Only a cryptographically verified old delivery proof is shown as archived
delivered. Missing previews are explicitly labeled. Legacy attachment content,
friend requests and routes are not imported; the original source remains
necessary. For root and independent-device profiles use the dedicated paths
below with a current root-signed registry independently obtained through a
trusted channel. Do not present an old snapshot as current:

```sh
./p2pchat-go profile --dir ./go-root migrate-root --source /path/to/rust-root --source-stopped --latest-registry latest.json
./p2pchat-go profile --dir ./go-device migrate-device --source /path/to/rust-device --source-stopped --latest-registry latest.json
```

Both preserve identity and the registry rollback floor. Migrated roots are
authority-only (no network runtime or messaging); devices retain verified
direct signed text history and receipts as encrypted archival rows, not live
messages. Root-signed legacy archive rows are imported when present. Devices
without current authorization cannot send/receive; old configurations, old
relay/link caches and attachment content remain in the source. Reissue mutual
friendship grants. For unregistered root profiles and independent devices,
optional --name and --display select local display labels; default labels
do not alter identity. A failed migration leaves an incomplete destination
without a Go completion marker; use a new destination for retry.
Never run the Rust and Go copies of the same identity at once. The
source-stopped flag is an operator assertion, not an automatic GUI lock.

## Verification

```sh
go test -race ./...
go vet ./...
go build -o p2pchat-go .
for test in profile mailbox file device account_chat account_mailbox file_replica account_file account_autosync account_file_direct account_file_offline_cache; do
  python3 tests/${test}_smoke.py ./p2pchat-go
done
python3 tests/mailbox_smoke.py ./p2pchat-go --quic
python3 tests/file_smoke.py ./p2pchat-go --quic
python3 tests/migration_smoke.py ./p2pchat-go /path/to/rust/p2pchat
python3 tests/migration_device_smoke.py ./p2pchat-go /path/to/rust/p2pchat
```

The desktop client is in `../clients/go_flutter`. Its private child-process
JSON-lines API uses stdin/stdout rather than an HTTP listener.

## Security and limits

- Password-wrapped vault: Argon2id, XChaCha20-Poly1305, distinct identity,
  HPKE and preview keys. Native credential-store integration is not implemented.
- Verified peer/contact exchange and signed monotonic registry; no global
  username lookup. The current HPKE protocol is not a forward-secure ratchet.
- Durable receipt means recipient storage, not a read receipt. Mailbox
  operators can observe metadata; ciphertext is end-to-end protected.
- Bounded local queues and mailbox quotas. No unlimited history, automated
  garbage collection for all completed file records, or full archive export.
- A temporary ACL-restricted Linux VPS QUIC relay was actually reached
  from a Mac client across the WAN, including removal of stale reservation
  addresses and re-reservation after restarting the same relay identity.
  This is a limited infrastructure test, not full cross-host chat or
  CGNAT/hole-punch acceptance. Local QUIC circuit fallback, mailbox and
  file transfer tests complement but do not replace WAN payload tests.
  macOS development builds are ad hoc signed; native Linux client,
  Windows and mobile acceptance remain open.
- Remaining work includes larger streaming transfer limits and configurable
  quotas, manual cleanup of completed incoming files,
  full legacy attachment/link-cache import, friend workflow/UI parity, and
  independent security review.


### Guided desktop invitations (local RPC)

The private child-process RPC now accepts register_root (authority-only
profile), invite_create (pair/registry/friend/contact), invite_preview,
invite_apply, and device_overview. A p2pchat:v1: code encodes a bounded
versioned envelope containing existing signed protocol records, not
private keys, passwords or a new authorization primitive. Preview validates
the intended parties, signature, time and relevant local registry floor
without authorizing anything. Apply repeats verification, checks the exact
confirmed peer and envelope digest, and invokes the existing account or
contact operations. A root that approves a targeted friend invitation
returns both independently signed root grants and registries in a mutual
invitation; approved devices on either side can import it. Known revoked
devices can import their own root's newer signed registry, but cannot
import friendship or communicate as active devices. The core rejects
root authority networking, standalone data conversion through guided
pairing, stale registries, wrong recipients and replayed pairing requests.
Legacy RPC and CLI records remain supported. Full independent fingerprint
verification is a user responsibility; signed codes are not human identity
proof and can expose account relationship metadata.


### Local preferences, storage and attachment migration

The desktop private RPC supports network_load/network_save (read-only
preflight before encrypted per-profile persistence), conversation_index
and conversation_read (local row-boundary unread tracking), file_settings
(local admission limits) and file_purge (confirmed incoming ciphertext
only). A saved network configuration never starts automatically. Account
binding clears standalone preferences in the same database transaction.
File limits cap new sends, explicit accepts and opt-in sibling caching;
lowering them does not destroy existing data. The hard protocol limits
remain 1 MiB standalone and 32 MiB account; active payload capacity is
separate from metadata tombstones, archives and actual SQLite disk usage.
Mailbox operators may specify --file-global-mib (1..256, default 256) and
--file-recipient-mib (1..64, default 64, no more than global) to bound new
reserved replicas; count/ACL/signature limits remain enforced.

The stopped legacy standalone/root profile migrator now restores actual
Rust inline attachments, multipart groups and complete encrypted spool
payloads. Archive validation checks the original authenticated message,
part indexes, manifest/hash, signed spool ticket, participant binding,
ciphertext hashes, AEAD and whole-file hash; incoming spool completion
also requires a valid recipient signature. Incomplete or unavailable
payloads remain marked missing. Archive data/name metadata are sealed
under domain-separated local AAD and may be explicitly exported via
profile files and profile file-save using the returned legacy: ID.
The original source remains untouched, and archive rows cannot be queued.
The archive limit is 32 MiB of restored payload and 4096 items; the
original profile is still needed for incomplete or unsupported content.
Device archives that only contain placeholder messages do not contain
recoverable attachment bytes. Run tests/migration_files_smoke.py using the
actual Rust executable for the three-format acceptance fixture.
