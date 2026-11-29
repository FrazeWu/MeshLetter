# P2 next gate: independent streaming file protocol

Status: design only, not implemented. The existing 64 KiB inline multipart
mechanism remains supported. Do not raise mailbox limits as a substitute
for streaming.

## Separation

Use the normal authenticated encrypted chat envelope only for a compact
file-offer manifest. Store payloads separately, under an explicit file
spool quota. The offer names a random transfer UUID, sender, recipient,
filename, total bytes, chunk size/count, whole-file SHA-256, ciphertext
chunk integrity metadata, expiry, supported protocol version and an
authenticated recipient-bound transfer capability. The recipient must
explicitly accept before allocating disk or fetching untrusted content.
No automatic opening, unpacking, execution, or path traversal.

Use a dedicated /p2pchat/file/1.0.0 request-response/streaming protocol.
Verify endpoint PeerIDs using the existing authenticated transport,
and verify recipient-bound authorization against current local policy.
Payload encryption uses a separate file key and reviewed AEAD construction,
with unique per-chunk nonces, authenticated manifest hash and chunk index.
Do not invent cryptography; use audited libraries and a reviewed format.
Keep file keys in the encrypted offer, never publish them to DHT/relay/spool.
Use ciphertext integrity verification before storing and plaintext whole-file
hash after decrypting. Treat metadata, sizes and disk quotas as untrusted.

## Recovery and limits

Persist sender spool, verified manifest, received chunk bitmap, and
transfer state independently of message inbox/outbox. Commit verified
chunks atomically; restart resumes only missing chunks. Acknowledgments
identify the exact transfer and chunk. The receiver signs a final durable
completion proof only after verified assembly. A chunk storage ACK is not
a file-delivery receipt. Cancel stops future sends and releases owned
temporary resources without deleting an existing exported file. Keep
sender/recipient cancel and expiry semantics distinct; remote deletion
cannot be guaranteed against a malicious node.

Initial lab target: 1 MiB files, 64 KiB chunks, max two simultaneous
transfers per device, bounded receive buffer and independently configured
per-recipient/global disk quotas. These are proposed settings, not measured
capacity. The current relay circuit byte/time quotas may require renewal
and careful bounded transfers; direct path preferred. Optional independent
offline file spools may hold ciphertext and enforce recipient authorization,
separate from the message mailbox. No mandatory official storage server.

## Gates

1. Validate manifest, explicit acceptance, chunk indices and disk quota.
2. Verify independent protocol transfer, exact bytes and final receipt.
3. Restart sender and receiver mid-transfer, duplicate/corrupt chunk
   rejection, lost ACK recovery, cancel and expiry.
4. Real Mac/Linux tests over direct and relay paths with measured throughput,
   memory, disk and message-latency isolation; then raise caps based on data.
5. Connect the same Rust API to terminal and Flutter file progress;
   preserve the legacy inline file format for compatibility.
6. Add optional replicated offline file spool, fault testing, revocation
   and independent security review before production deployment.

## Implementation checkpoint

The first independent spool implementation is now available; see
[REVOCATION_FILE_CHECKPOINT.md](REVOCATION_FILE_CHECKPOINT.md) for verified
1 MiB interop and limits. The original design above describes future
direct streaming and production-capacity gates, not all implemented.
