# Full-duplex independent device workspace

This checkpoint consolidates the previous root-offline direct protocol
into a persistent, interactive client. It preserves the existing
root/legacy chat transport, and does not silently replace it.

## What is implemented

- A bounded encrypted device book retains up to 16 explicitly selected
  reciprocal grant pairs and their optional signed routes. Existing
  direct stores can be opened without a device book. Import of fresh
  grants retains the monotonic remote registry floor. Forgetting a
  peer removes its active configuration, not message history or known
  revocation state.
- One full-duplex Noise/Yamux swarm listens and sends simultaneously.
  The transport allowlist consists only of configured devices. Each
  operation rechecks both root grants, the current local signed
  registry and the retained remote registry. No unregistered peer or
  legacy plaintext fallback. Up to one pending request per peer.
- A submitted message is signed and atomically committed before
  transmission, so it remains pending if no valid address is available
  or the recipient is offline. A bounded retry loop uses the immutable
  ID, never creates duplicate sends. The selected recipient's signed
  receipt is verified before marking delivered. An offline sender
  cannot transmit until its own workspace runs again. Pending messages
  expire after 24h and both authorization grants must be current.
- Optional configured DHT bootstrap nodes reuse the existing
  owner-signed 45-second routing records. A bounded background publisher
  and at most two concurrent lookups discover a configured device's
  current private IPv4 endpoint and recover from a changed port.
  DHT records authorize no devices; they reveal the device PeerID and
  private listening address to configured discovery nodes. No friend
  grant, registry, conversation or message text is published. All
  dials stay within explicit operator-approved private IP scope.
  Manual signed route import/export remains an alternative and can
  occur while the workspace runs.
- CLI and Flutter use the same Rust workspace engine. The runtime owns
  the profile lock and encrypted store; explicit stop ends the worker
  and locks the local device vault. The Flutter workspace has separate
  enrollment/password unlock, request fingerprint/export, registry
  import, reciprocal grant import, route exchange, optional DHT
  configuration, selected friend-device chat, local history search and
  send status. Root GUI device management can issue a grant for an
  explicitly selected authorized device and existing verified friend.
  The separate GUI profile is P2PChatDevice-v1; the existing root profile
  P2PChatLab-v1 is not migrated or overwritten.

The existing file format gained an optional peers field; downgrade
to a binary that rejects unknown fields is unsupported. The old
single-operation direct commands remain wire-compatible in the new
binary. Do not run two clients against the same profile.

## CLI workflow

Pair one independent device per root account and obtain reciprocal
signed friendship grants as described in DIRECT_DEVICE_CHECKPOINT.md.
One-time import on each secondary device (swap grant roles for B):

    ./target/debug/p2pchat terminal devices configure-peer --dir DEVICE_A --grant a-grant.json --remote-grant b-grant.json
    ./target/debug/p2pchat terminal devices direct-chat --dir DEVICE_A --listen /ip4/127.0.0.1/tcp/39210

With both workspaces running, /route NEW_FILE exports a signed route
for the selected peer. Exchange the files, then /import-route FILE on
each workspace. Use /chat to list devices, /chat N or /chat full-device
PeerID to select one, plain text to send, /history for local history,
/status for device state, /lock or /quit to stop and lock. For a
literal leading slash use //. Messages are escaped in terminal output.

Optional private DHT discovery eliminates repeated route file exchange:

    ./target/debug/p2pchat terminal devices direct-chat --dir DEVICE_A --listen /ip4/PRIVATE_IP/tcp/39210 --lab-ip PRIVATE_IP --lab-ip FRIEND_IP --lab-ip DHT_IP --bootstrap /ip4/DHT_IP/tcp/PORT/p2p/BOOTSTRAP_PEER_ID

The scope must explicitly include every dialed/selected private IP;
repeat --lab-ip and --bootstrap as needed (bounded to eight each).
Use an actual local interface IP. Loopback is same-host testing only.
A known friend must be online or eventually come online with a valid
grant; a DHT node does not store messages. Existing configured route
is a fallback. New grants, peer additions/removal and registry imports
require stopping the workspace first. The remote registry update
command is still explicit.

## Remaining gates

This is independent selected-device communication, not yet account-wide
multi-device fanout. A conventional root client still uses the existing
wire protocol. Recipient-offline delivery is a sender-local queue and
retry, not a third-party replicated mailbox for independent devices.
No globally instantaneous revocation, automatic friend authorization,
QR scanner, group messaging, files in this transport, or complete
history replication across same-account devices. DHT discovers only
already-authorized device identities, not arbitrary devices by account.
Both roots can be offline but grants expire at their retained registry's
expiry (at most 24 hours). Do not imply infinite offline authorization.
Production WAN, independently operated node redundancy, ratchet, secure
database migration and security review remain required.
