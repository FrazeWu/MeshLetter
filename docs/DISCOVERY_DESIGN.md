# M1 discovery design

Goal: locate an already-authorized recipient without a fixed vendor-operated
endpoint. A PeerId is not a public username or searchable global account.

## Discovery paths

1. Existing authenticated connections and stored contact addresses.
2. Local mDNS (opt-in: LAN visibility).
3. Explicit bootstrap peers supplied by user or independently maintained lists.
4. Kademlia with dedicated protocol namespace, signed short-lived address
   announcements or standard peer routing; never store chat contents or public
   contact lists in the DHT.

Contact authorization remains separate from transport discovery. Only send
messages to locally authorized PeerIds. Validate address records, expiry
and reachable address types; cap addresses, routing entries, retries and
concurrent dials. Do not automatically dial private addresses advertised
by untrusted public peers. Bootstrap peers are replaceable and do not
have identity or moderation authority. The initial node still needs at
least one working entry path, by design.

## M1 test matrix

- Three nodes, at least two independent bootstrap candidates.
- A learns C's route through B, then contacts C without message traffic
  passing through B where direct reachability permits.
- B is removed; A and C still communicate with cached routes and another
  available bootstrap. Restart and cold-join separately.
- Invalid, expired and duplicate records rejected; record sizes and timeouts
  bounded; messages and contact graphs not published to DHT.
- Separate measurements: connection setup, steady-state delivery, retries,
  network partition, reconnect, and bootstrap outage.
- M2 adds Relay v2 and AutoNAT/DCUtR. Public exposure requires resource
  controls, abuse handling and an explicit test window.

## M1 implementation boundary

Implemented a separate lab TCP transport, exact recipient authentication,
multiple explicitly supplied seeds, automatic seed reconnect and direct chat.
Loopback by default; optional exact RFC1918 addresses. Scope restricts IPs,
not all ports within an approved IP. Only use trusted lab nodes. Standard
Kademlia peer routing is used rather than publishing signed contact records.
The routing store is in-memory and query/connection limits are intentionally
small. Persistent address records, expiry policy, public routing security,
mDNS and NAT/relay belong to subsequent milestones.
