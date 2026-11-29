# P1 revocation / P2 independent file checkpoint (v0.5)

Status: bounded private-lab implementation, not production completion.

## Local authorization and mailbox revocation

Removed and blocked identities have persistent timestamped deny fences.
Both operations retain encrypted chat history and archive the previous
contact descriptor. Reopening allows a fresh explicit relationship but
does not restore the previous ACL or reactivate earlier queued requests,
decisions, messages or files. Removal and blocking both require explicit
reopening in this checkpoint. The same process serializes revocation with
final live/offline inbox commits. Current authorization is rechecked at
commit, rather than relying on an old connection's allowlist. Outbound
queued packets preceding the fence are not retried. Already in-flight
sends may have left the device; remote copies cannot be recalled.

The mailbox protocol adds signed recipient ACL publication and recipient-
authenticated discard. A mailbox validates the owner, mailbox membership
and monotonically newer signed descriptor, and rejects new writes from
senders outside the current ACL. On fetch, revoked packets are discarded
with digest tombstones, without generating a delivery receipt. The node
may retain tombstones until expiry. Current ACL metadata is visible to
the authorized mailbox operator. The legacy mailbox protocol still works
for basic traffic, but legacy servers cannot enforce the new policy or
discard operation; upgrade helpers before relying on node-side revocation.
Nodes that are offline or malicious cannot be forced to remove data.
Revocation is local, not a globally atomic distributed operation.
No automatic remote contact removal is claimed.

Terminal: /remove <friend>, /block <friend|PeerID>, /blocked,
/unblock <PeerID>. Flutter offers confirmation dialogs and a local list.

## Separate encrypted file protocol

/p2pchat/file/1.0.0 uses optional authenticated spools, not the chat
mailboxes. A compact encrypted file offer carries the file name, random
per-file XChaCha20-Poly1305 key, nonce prefix, whole-file plaintext hash,
signed ticket and configured spool addresses. The spool only sees the
signed ticket, size, sender/recipient, ciphertext hashes and chunks.
The ticket binds the endpoints, transfer UUID, size and seven-day expiry.
Each 64 KiB chunk uses a distinct nonce and authenticated header/index.
The receiver must explicitly accept before local disk allocation/fetch,
verify each chunk's ciphertext hash and AEAD tag, and verify complete
plaintext SHA-256 before durably recording a recipient-signed completion.
A storage ACK or message-offer receipt is not a file completion receipt.
Signed cancellation by either endpoint is verified before stopping or
deleting queued node chunks; cancellation is not guaranteed recall of an
already exported copy.

Client spool and encrypted local preview/inbox preserve stable ticket,
chunks, per-replica upload bitmap and receive chunks across restart.
No plaintext file payload or key is stored at an intermediary. Local
encrypted chunks and message preview are retained for saved history,
except explicit local cancellation deletes owned temporary chunks.
One frontend per profile. Local transfer journal cap 16 (including
terminal states; retention/cleanup UI still needed), 1 MiB per file,
at most two queued transfers worked on per cycle and two chunks per
node/transfer/cycle. Spool reserves per-recipient 8 MiB and global 32 MiB
plus bounded transfer rows; tombstones and reserved quota expire after
seven days. Initial encryption and final assembly currently load the
bounded whole file in memory; this is chunked transport, not unbounded
streaming or production media capacity. Independent node availability
is optional/configured, no mandatory centrally operated storage service.
Direct peer transfer and real WAN/NAT validation remain future work.

CLI @ selection with explicit /confirm, /files, /accept-file ID,
/cancel-file ID, /save ID path. Flutter selects, accepts, cancels and saves
with grouped progress. Legacy <=64 KiB attachments are preserved; the
independent file route currently handles larger files up to 1 MiB.
Configure one or two explicitly admitted spool addresses via CLI config
"files" or GUI settings "fileNodes". Nodes must be within the approved
lab IP scope. Clients that do not implement the file offer format must
be upgraded before sending it.

## Evidence (Mac)

22 Rust tests (including persistent fences, old decision replay,
XChaCha20-Poly1305 and hash verification, endpoint admission and signed
cancellation/tombstones), strict Clippy, full original protocol smoke
suite and PTY regression passed. Flutter analyze clean, macOS arm64
debug build and presentation test passed. Actual bundled FRB and real
CLI process test tool/revocation_file_smoke.dart passed: 1 MiB (16 chunks)
sender restart at 2/16, recipient explicitly accepts then restarts at
4/16, one of two spools stopped, exact bytes and signed completion.
Reverse 131073-byte file saved byte-identically; separate file offer
cancelled by recipient, signed result observed by sender. Offline revoked
packet discarded with no delivery proof, unrelated friend's packet received,
new writes using stale signed card rejected by both updated mailboxes.
Reopening does not restore friendship. Existing network friends and
64 KiB multipart FRB integration tests pass. This is scoped loopback
interop, not manual visible GUI interaction or a WAN throughput benchmark.

## Deployment and next gates

start-file-nodes.sh plan derives two independently keyed nodes from the
existing three-client lab admission list; start-file-nodes.sh starts
private ports 39198/39199 for four hours. Existing helpers use unchanged
identities and databases; restart the ordinary helpers with the new
binary for policy extensions. No firewall/public listener changes.
The seven existing helper processes and two spools share 199 in the
manual lab, not nine physically independent machines. Use fresh
identities for automated security tests, not the user's existing contacts.

Next: message search/unread/pins/mute, revocation UX and retention, true
streaming/direct path, multi-MiB and WAN throughput/resource benchmarks,
production ratchet/audit, groups and devices.
