# M2 — controlled relay, reachability and direct upgrade

Implemented with libp2p Relay v2 0.21.1, DCUtR 0.14.1, AutoNAT 0.15.0 (v1).
M2 uses a separate scoped TCP swarm; M1 DHT does not yet discover relay
routes. Operators supply authenticated relay multiaddrs, or a known
recipient direct address. Receiver can reserve multiple relays with no
direct listener. Retry reservation listeners every 5s if closed.

Security boundary: exact loopback/RFC1918 lab IPs, authenticated allowlists
on both endpoints and relays (max 32 peers), bounded pending/established
connections, request deadlines, reservation/circuit caps and rate limits.
Each relay circuit limited to 60s and 256 KiB; max 16 reservations and
16 circuits. Noise authentication/encryption is applied again over the
circuit. Relay does not enable the chat behaviour. No public exposure.
Relays can observe connection metadata. The receiver log prints lab text;
do not use real private data. Scope restricts IPs, not ports, and the
trusted lab is not a production adversarial security boundary.

Path selection: explicit direct address first, then configured relays
in order, seven-second connect deadline per candidate. Optional DCUtR
negotiates before sending, closes the original circuit if a new direct
connection is established; otherwise continues with relay if available.
AutoNAT is opt-in and permits private test addresses: a lab Public state
means only that the lab peer could dial back, not Internet reachability.
The sender's opt-in DCUtR listener is currently loopback only when in
scope. Neither real NAT/CGNAT traversal nor public AutoNAT is validated.

Failure semantics: retry alternate routes only before application sends.
If ACK is missing after a send, delivery is uncertain; no automatic
cross-route replay. Durable outbox, stable retry IDs, persistent dedup,
DHT publication of relay routes, and production connectivity remain work.

Mac loopback: relay-only 2/2 delivered with no direct listener; both
relay reservations; unauthorized connection refused; fresh session
failover after primary stop; reservation restored after primary restart;
direct preferred; failed direct fallback; both down fails correctly.
In one repeat circuit establishment 7.6 ms, ACK RTT 2.1 and 0.8 ms.
AutoNAT dial-back succeeded; DCUtR succeeded and chat used a direct path
after closing the original relay connection. These are local results only.
## Linux regression and cross-host test

199 and VPS both built with the same Cargo.lock SHA256
8d4e4176191ceea7f26041712fc9a3363413f05d65b20e0c6590bdbe8c9f6bc7.
All unit, M0/M1, relay, AutoNAT and DCUtR lab tests passed on both hosts.

Mac -> 199 private routed network (utun4). Two independent relay processes
and one recipient process ran on 199. Recipient had no TCP listener and
reserved both relays. The Mac sent 3 messages via the primary, primary
process stopped, then Mac attempted primary and failed over to alternate.
Both relay circuit acceptances were observed and the receiver counted
all 6/6 messages.

| Metric | Primary available | Primary stopped, alternate available |
| --- | ---: | ---: |
| Established relay route (ms, excludes failed first route) | 1228.1 | 1080.9 |
| ACK RTT #1 (ms) | 505.9 | 503.5 |
| ACK RTT #2 (ms) | 433.1 | 469.1 |
| ACK RTT #3 (ms) | 439.6 | 496.8 |
| Delivered | 3/3 | 3/3 |
| Full CLI wall duration (ms) | 2655 | 3019 |

These are a small controlled sample, not production latency, throughput or
availability estimates. Relay and recipient were on the same physical
machine; physically independent relay failover and genuine Internet NAT
traversal remain unverified. No public listening or firewall modifications.
Cross-host lab exited successfully and all temporary child processes stopped.

Next: integrate discovered relay routes with M1, then application-layer
encrypted asynchronous messages, persistent outbox/inbox, stable message IDs,
deduplication and recipient-authorized redundant mailboxes. Do not call
transport-only encryption an audited offline E2EE system.
