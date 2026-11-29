# Direct 0.1 experimental protocol

Protocol ID: /p2pchat/direct/0.1.0. CBOR request: UUID, UTF-8 text (1–4096
bytes). Response: same UUID and accepted boolean. Peer identity comes from
the authenticated transport, not an untrusted message field. Receiver
requires an explicit sender PeerId allowlist. Sender requires recipient
PeerId in the multiaddr. ACK means accepted by this process, not durable
storage or user read receipt. Deduplication is bounded, in-memory and
nonpersistent. No cross-version compatibility promise.
