# M2.1 — signed route discovery and relay integration

The receiver publishes only ready direct listeners and accepted relay
reservations to each configured DHT bootstrap using explicit Kademlia
PUT queries. No chat bodies, mailbox contents or sender contact lists
are stored in DHT. Sender uses recipient PeerId + seed addresses and
automatically selects direct then relay routes. Routing is not anonymous.

Record format: domain-separated version-1 JSON body, owner PeerId,
issued/expiry epoch milliseconds, optional direct address and up to
8 relay multiaddrs, encoded public key and identity signature.
DHT key binds the owner PeerId. Both storage and lookup validate the
signature, owner/key/publisher binding, 45-second lifetime, 5-second
clock-skew bound and exact lab IP scope. Bootstrap storage additionally
requires the authenticated source to be the record owner. Only newer
records replace existing valid records. Store maximum 256 records,
each <4096 bytes; no provider records. No third-party replication or
automatic caching. Publisher refreshes every 10s and on listener changes,
including signed empty-route withdrawals. Explicit PUT transport ACKs
do not prove record validation; acceptance logs and actual lookup do.
The lookup chooses the newest valid result; equal-timestamp conflicting
routes fail closed. No globally persisted anti-rollback state; a malicious
seed can suppress a fresher record or return an older still-valid signed
record. Final direct or relay connection separately authenticates the
recipient. No automatic send retry after uncertain ACK.

Mac: 9 unit tests including route signature, expiry, identity, scope
and withdrawal; discovered_smoke passes independent local processes:
replication, relay-only delivery with no direct listener, removal of dead
relay, simultaneous seed/relay process failure, unknown peer and unauthorized
sender rejection, signed withdrawal, bootstrap/relay restart and direct
preference. One run: initial lookup 6.1ms, alternate lookup 5.8ms.
Local loopback, not public Internet. Lab IP restrictions and all M2
allowlists remain in force. A sender must already be authorized at receiver
and relay; this is not a public discovery or relay admission system.
## Linux and cross-host verification

199 and VPS compiled against the same lockfile and passed the full
regression suite (9 unit tests, M0, M1, M2 and M2.1).
Mac -> 199 private routed network (utun4): two DHT processes, two
relay processes, and a recipient with no direct TCP listener ran on 199.
Mac received only the recipient PeerId and DHT seed addresses. After
three messages, the primary DHT and relay processes were stopped, and
the remaining DHT stored the updated one-relay signed route. A fresh
Mac sender discovered that route and delivered three further messages.

| Metric | Primary healthy | Primary DHT and relay stopped |
| --- | ---: | ---: |
| DHT route lookup (ms) | 1196.0 | 1152.6 |
| Relay establishment (ms) | 1506.2 | 2697.2 |
| ACK RTT #1 (ms) | 678.2 | 1095.6 |
| ACK RTT #2 (ms) | 448.5 | 996.0 |
| ACK RTT #3 (ms) | 446.4 | 911.1 |
| Full CLI wall duration (ms) | 4322 | 6901 |
| Delivered | 3/3 | 3/3 |

Receiver counted all six messages; one circuit at each relay observed.
The job exited zero and stopped all temporary processes. This verifies
two-device communication and process failover, not independent physical
relay/DHT host failure or general Internet reachability.
M3 protocol and storage design: docs/OFFLINE_MAILBOX_DESIGN.md.
