# P1 network friends checkpoint

Status: private-network prototype, not permissionless public identity
directory. The optional social protocol /p2pchat/social/1.0.0 is separate
from DHT, relay and message mailbox protocols. Existing helpers and chat
packets do not need a wire-format upgrade.

Each configured social node admits only operator-allowed PeerIDs over
Noise/Yamux on scoped private TCP. It stores owner-signed 24-hour profiles
(name, PeerID, separate social HPKE public key) and up to seven-day signed
HPKE-encrypted friend control envelopes in its own SQLite database.
Publication, search, put, fetch and recipient ACK are bounded by connection
and request limits, 32 admitted identities, four events per page, 12
event rows per sender/recipient pair, 128 per recipient and 1024 globally
(including tombstones), and 180 requests/minute/peer. Profiles are searchable
only on configured nodes. Nodes learn public profile and sender/recipient,
timing and size metadata, not request/decision plaintext or private keys.

The client verifies signatures and exact identity/name matches, merges
matching profiles by owner across available configured nodes, and returns
all matching distinct identities. A bare username is not globally unique.
Only a full handle or PeerID can be used to initiate a request. Both
request and approval are signed and recipient-bound inside the encrypted
outer envelope. An explicit request or decision is durably queued;
first-sealed envelope ID/bytes are persisted before sending. Each node
storage ACK is checked and recorded; receiving nodes retain tombstones
until expiry. On fetch, only a valid durably applied local event is
acknowledged. One unreachable node does not prevent retry at another.
The recipient's current ACL changes only on explicit approval or verified
approval response; the live receiver reloads changed authorization.
A secure recipient descriptor can now start with zero senders.
One process per profile. Existing card and JSON workflows remain supported.

CLI v0.4: /find name, /add full-handle, /requests, /accept ID, /reject ID.
Legacy file-based forms remain available. Flutter has search result
selection, pending request badge, approvals and background social sync.
Set the optional social nodes list; publication is enabled only when
configured. Profiles expire when offline for 24h; already queued events
remain until request expiry (up to seven days).

## Tested evidence (Mac)

- 19 Rust tests, strict Clippy, existing full communication regression
  including PTY Chinese input passed.
- Flutter analyze clean, arm64 debug app built and locally verified;
  presentation test passed.
- tool/network_friends_smoke.dart uses the real bundled FRB native library
  and CLI process with two independent temporary social nodes and two
  ordinary mailboxes. Two same-name identities returned separately and
  exact PeerID lookup verified. Starting with zero authorized senders,
  applicant queued request, restarted, both social nodes stored ciphertext,
  recipient offline; one social node stopped; recipient returned and
  rejected automatically; second request approved with the surviving
  node; reciprocal verified friends and bidirectional Chinese chat
  without manual client restart. Control plaintext absent in inspected
  node DBs. Legacy signed-request and 64 KiB chunked-file tests pass.
  These are loopback interop tests, not manual GUI clicks or public-WAN
  benchmarks.

## Manual lab

Use the existing three-client profiles. In addition to the five helpers
on 39191–39195, run two optional social helpers on 39196/39197 under dasp.
The helper script start-friend-nodes.sh plan creates independent keys and
a configuration once from the existing peer admission list;
start-friend-nodes.sh runs both for four hours by default. They do not
replace the ordinary helpers. No public ports, firewall rules, or
system services are modified. Existing three profiles are already friends;
the fresh-identity automated test covers actual approvals. A new participant
must still be admitted by the lab helper operators; no arbitrary network
enrollment. Do not run two frontends against the same profile.

## Limitations

Static HPKE is not forward-secret after static-key compromise, and the
prototype is not independently security audited. Directory servers may omit
or serve stale valid profiles until expiration. Discovery is a federated
query across explicitly configured nodes, not a global DHT name index.
Quotas and explicit allowlists mitigate lab abuse, not public Sybil attacks.
Queued control journals are locally private but not full-disk encrypted;
the social nodes' payloads are ciphertext. No transport receipt proves
approval; pending state remains until a valid decision. Invalid/unapplied
events may stay until expiry and consume quota; journal retention,
revocation/block/remove, withdrawal and dynamic helper admission remain
open. All user lab helpers on 199 are not physical fault tolerance.

File transport remains bounded at 64 KiB; see FILE_TRANSFER_DESIGN.md for
the independent spool/streaming protocol design and test gates. No larger
file implementation or performance measurement claimed.
