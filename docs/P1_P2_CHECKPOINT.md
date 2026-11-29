# P1/P2 checkpoint: signed friend approvals and bounded chunked attachments

Status: tested private-network prototype, not P1/P2 production completion.
Baseline 63b00fd. Existing identities, contacts, messages, helper configuration
and wire protocols are preserved. New local SQLite tables are additive.

## Friend lifecycle

Request and decision are domain-separated Ed25519-signed objects, bound to
applicant/target PeerIDs, random request UUID, and (for the decision) exact
request digest. A request has a seven-day lifetime. It carries the applicant's
explicit targeted offer, not a grant from the recipient. Creating or importing
a request does not change either local friend list or current recipient ACL.
An explicit accept journals the signed decision, authorizes the requester,
and imports the verified targeted contact. The applicant must verify and apply
the matching signed acceptance to add the recipient and update its own ACL.
Rejecting does not add a friend or disclose a recipient authorization card.
Conflicting decisions fail; duplicate imports are idempotent. A decision
interrupted during local application is journaled for explicit retry.
The offline receiver additionally checks its current authorized sender set
before durable commit. A pending unauthorized packet cannot get a delivery
receipt; stale unapproved packets may consume mailbox quota and block later
fetches until approval or expiry. A separate rejection/discard and revocation
protocol is required.

This checkpoint exchanges signed request/decision JSON out of band, not via
a network friend-search or unsolicited request channel. Share only the
signed event through a trusted channel; it exposes identity and scoped
contact metadata. The helper operator must still admit both identities.
Existing explicit verified-card import remains available for lab setup.
No global bare-username registry, remove/block, invite-token network admission,
automatic discovery, or revocation of previously issued capabilities is
claimed. A profile is used by one frontend process at a time.

Terminal v0.3 commands:
- /request <verified-handle> <new-request.json>
- /receive-request <verified-applicant-handle> <request.json>
- /requests
- /accept <request-id> <new-response.json> or /reject <request-id> <new-response.json>
- /receive-decision <response.json>
- /export-event <request-id> <new-file.json> to re-export a pending outgoing
  request or a completed incoming decision.

The GUI identity menu exposes the corresponding operations with paste/copy
dialogs and an approval list. A receiver restarts on changed authorization.
Existing established contacts continue to work without the new workflow.

## File protocol

Inline attachments (1–2048 bytes) retain their existing format. Files from
2049–65536 bytes use a versioned encrypted part payload: transfer UUID,
filename, size, SHA-256, index and bytes. Parts are individually encrypted and
signed using the existing packet format, at most 32 pieces of 2048 bytes.
All encrypted packets, encrypted local previews, and transfer index rows
commit in one outbox transaction. Retries recover the same packet IDs.
Recipients durably commit each part and index it by recipient/sender/transfer
and index, deduplicating identical packets; a conflicting part is rejected.
Grouping is by transfer and sender, not filename. The full manifest and hash
must match before saving; incomplete or corrupt files are not saved.
The sender's delivered state aggregates all per-packet signed commit receipts
(not a separate file-level receipt). GUI displays the number of verified
recipient parts or delivered parts. Terminal renders one grouped file message,
and /history displays current progress. /save never overwrites a file.
64 KiB is an intentional lab quota, not production large-file capacity.
The existing message/mailbox quotas remain, including 50 pending packets
per sender and 200 rows per recipient including tombstones. A dedicated
streaming transfer protocol, negotiation, cancellation and larger quotas are
future work. Upgrade all clients before sending multipart files; legacy
clients do not understand the new application-level part payload. No changes
to DHT/relay/mailbox wire protocols or service deployment are needed.

## Evidence on Mac

- 18 Rust unit tests, Clippy warnings denied; original M0-M3.3 smoke scripts
  plus PTY Chinese draft/quiet terminal regression all pass.
- Partial transfer commits out of order, duplicates, receiver restart,
  incomplete-save rejection, full 32-part reconstruction and corrupt
  manifest/hash/index rejection tested in Rust.
- Flutter analyze clean, macOS arm64 debug bundle built and verified after
  refreshing the outer local ad-hoc seal; presentation test passes.
- Actual native library bundled in the app + real CLI and temporary
  scoped nodes, tool/cli_interop_smoke.dart and
  tool/requests_files_smoke.dart: rejection then re-request and acceptance;
  reciprocal verified friends; send 65536 bytes as 32 packets, stop/reopen
  sender, 64/64 mailbox storage receipts without falsely marking delivered;
  receiver auto-sync, exact reconstructed bytes and 32 signed commit receipts;
  reply with 8193 bytes (five parts) in reverse direction, explicit CLI save
  and equality check. Prior direct/relay inline text and file checks pass.
  No routine diagnostic output. This is an FRB native integration test, not
  manual GUI interaction or a WAN/large media performance benchmark.

## Next product gates

1. Authenticated invitation-based network request discovery/delivery,
   bounded unsolicited request handling, revocation and block/remove.
2. Dedicated streaming files, resumable manifests, transfer cancellation,
   quotas independent of the message mailbox, and cross-host size/throughput
   tests.
3. Production E2EE, secure key storage, physical redundancy and public NAT
   validation remain mandatory.
