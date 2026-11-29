# MeshLetter architecture

The sole networking and storage core is Go. The interactive terminal
and Flutter desktop UI share the same operations; the desktop uses a
private child process with JSON-lines pipes, not a local TCP RPC server.

Ordinary registration creates an independent encrypted account signing
vault and the first approved device. Additional devices use independent
keys and signed root approval. Pending devices cannot chat; explicit
offline signing roots cannot host a chat node. Signed registries have
monotonic sequences and expiry. Revocation is enforced once observed.

Argon2id/XChaCha20-Poly1305 protect local vaults; sensitive history and
preferences are sealed in private SQLite stores. Public identities,
routing information and local indexes are not uniformly encrypted.

Authenticated TCP/QUIC libp2p links carry signed account messages, device
snapshots, mutual friend grants and receipts. Optional allowlisted relays
and scoped discovery aid reachability. An opt-in LAN-only preset binds
private IPv4 listeners selected at startup and uses interface-scoped mDNS
location hints. Device IDs and private routes are advertised to the LAN;
no trust is inferred from those advertisements. Both address scope and
known signed authorization are checked before automatic dials. The LAN
preset cannot enable public services or NAT. Explicit route retries are
bounded and back off; interface changes currently require restart. Explicit trusted mailboxes spool
HPKE-encrypted device envelopes. Account directory and sibling sync are
opt-in. Files require receiver acceptance, authenticated resumable chunks
and full-content SHA-256 verification before export. Same-account file
relay caching requires opt-in consent.

No central account, discovery or messaging service is required.
Delivery receipts are not read receipts. Partitions delay cancellation
and revocation convergence. See SECURITY.md and RELEASE_READINESS.md.

Only go-core and clients/go_flutter are supported. Former standalone
protocols, alternate clients and compatibility migration are removed.
