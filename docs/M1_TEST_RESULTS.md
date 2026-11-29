# M1 — DHT peer discovery (2026-11-26)

- Kademlia 0.48, isolated protocol /p2pchat/kad/0.1.0; Identify 0.47.
- No central identity server; operator-supplied bootstrap nodes.
- Discovery requires exact recipient PeerId and an authenticated Noise
  connection to that peer. The sender then opens a direct chat connection.
- Routing and content are separate. Provider and value records are filtered
  and never stored. Bootstrap-only nodes have no chat sender allowlist.
- Scope: default 127.0.0.1; explicit, exact RFC1918 addresses via --lab-ip.
  Transport-level address restriction covers DHT-generated dials; no public IP,
  wildcard, DNS or QUIC in this experimental DHT. This is NOT complete
  protection against malicious peers targeting other ports on approved IPs.
- Limits: 8 bootstrap peers, 8 configured IPs, 8 advertised addresses per
  Identify event, 64 established connections, 2 per peer, 16 pending inbound
  and outbound connections, 16 KiB Kademlia packets. 8s query timeout; 15s
  overall discovery deadline; 10s bootstrap reconnection interval.
- No long-lived address persistence, complete expiry/pruning policy, NAT
  traversal, encrypted offline mailbox, or production adversarial audit.
- Scoped lint exception for upstream NetworkBehaviour derive with Infallible
  connection-limits behaviour; all other code checked with -D warnings.

Mac test run: 5/5 unit tests, M0 TCP/QUIC regressions, all DHT smoke checks,
including cold join after primary outage and re-registration after bootstrap
restart. Initial lookup 16.2 ms and alternate-bootstrap lookup 8.2 ms in
this local run. Results are loopback, not Internet latency.
## Linux and real cross-host verification

Both Linux hosts (199 and VPS) built with the identical Cargo.lock SHA256
b308cc797b50c3fa406a438395656d044a3416debedcab8264f06836642eccac.
Both passed the M0 and M1 regression suites (including bootstrap restart).

Mac -> 199 private routed path (utun4), sender only supplied target PeerId
and bootstrap address(es); 199 hosted two separate routing processes and
one recipient process. All 4/4 messages received; no public listener,
firewall change or persistent service. Both routing processes were on
the same physical host, so this proves process failure recovery, not
physical host or WAN outage tolerance.

| Metric | Primary available | Primary stopped, alternate available |
| --- | ---: | ---: |
| DHT lookup (ms) | 1676.7 | 3067.5 |
| Direct connection setup (ms) | 460.0 | 1142.3 |
| Message ACK RTT #1 (ms) | 422.4 | 985.6 |
| Message ACK RTT #2 (ms) | 392.2 | 994.5 |
| Delivered | 2/2 | 2/2 |

The private DHT test job exited successfully and stopped all three
temporary test processes. Internet DHT and physically independent
bootstrap failover remain untested.
