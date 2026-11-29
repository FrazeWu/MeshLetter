# Milestone M0 test results (2026-11-26)

macOS ARM64; Rust 1.100.0; libp2p 0.56.0; debug build.

- Build successful; unit tests 2/2; TCP and QUIC smoke tests pass.
- Explicit sender allowlist rejects unauthorized sender; valid ACK accepted.
- Clippy all targets with -D warnings passed.
- Fresh connection benchmark: 8 independent sender identities, 500 sends per transport, loopback only.

| Metric | TCP | QUIC |
| --- | ---: | ---: |
| ACK count | 500/500 | 500/500 |
| ACK/s | 541.9 | 548.2 |
| P50 ms | 13.0 | 14.1 |
| P95 ms | 20.5 | 17.2 |
| P99 ms | 44.1 | 19.4 |

The benchmark measures process startup, connection establishment, message and ACK.
No conclusions on sustained connections, WAN, mobile, offline delivery or capacity.
Linux builds initiated on two separate owned hosts; cross-host results pending.

Linux Cargo.lock SHA256 matches the Mac baseline (same resolved dependencies).

## Cross-platform and cross-host verification

Both Linux hosts (199 and VPS) compiled M0 and passed the 2 unit tests,
TCP and QUIC loopback smoke tests. All three Cargo.lock SHA256 values match.

Private-network Mac -> 199 (routing via utun4):
- TCP fresh connections: 20/20 ACK; P50 851.0 ms, P95 2427.1 ms.
- QUIC: first request timed out after a 5 s test deadline; subsequent
  requests were not attempted. UDP path diagnosis required.
- TCP reused connection: 20/20 ACK, one connection setup 427.1 ms,
  message-ACK RTT P50 385.45 ms, P95 425.9 ms, total 8462.6 ms.
  Reused-connection measurements exclude initial handshake and process startup.
No claim of raw physical LAN latency: route traversed a virtual interface.
No public listeners or firewall changes were made. Public WAN and
failure recovery remain unverified.
All three machines passed updated one-connection regression tests (TCP and QUIC, 20 ACKs per connection). Linux source copies and Cargo.lock match; Mac Clippy passed. Cross-host TCP verified; public WAN and cross-host QUIC remain open issues. Temporary private receivers use hard deadlines, not persistent services.
