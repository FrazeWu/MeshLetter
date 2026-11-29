# ADR-0002: Self-certifying account names

Status: Accepted, 2026-11-26.

## Decision

P2PChat has no mandatory registration authority, blockchain or global
consensus-based namespace. Creating an account must remain possible
without a directory node or an Internet connection.

Separate the public profile from the authenticated account identity:

- Display name: a human-readable Unicode label, 1-32 scalar values and
  at most 96 UTF-8 bytes; duplicates are allowed.
- Username: 3-24 lowercase ASCII characters, starting with a letter,
  with letters, digits, underscores and hyphens; duplicates are allowed.
- Account identity: the complete cryptographically derived PeerID in
  the current protocol. The unique qualified name is username#PeerID.
  Changing a username or display name never replaces the underlying
  identity, contacts, message history or keys.

The current PeerID is a stable identity, not a claim that the later
root/device certificate architecture is implemented. Recovery of the
same key recovers the same identity. Future multi-device authorization
must preserve a stable account identity separately from device keys.

## Search and verification

Optional independently operated directory nodes index owner-signed
expiring profiles. A short username or display name is a search label,
not a network address or an ownership assertion. Return all verified
distinct matching identities in the bounded result set. Never
automatically choose one of several matching accounts. Explicit friend
selection, routing and authorization use the full verified PeerID.
Signatures prove control of the key, not a person's real-world identity.

An abbreviated identity fingerprint may be used for presentation. It
must never become the sole lookup or authentication credential because
truncation admits collisions. Copy/share the complete qualified handle
or PeerID. The existing full handle is authoritative; a new shortened
lookup protocol is not part of this decision.

An empty result only indicates the queried directory nodes had no
matching current verified records. It cannot prove a name is unclaimed
everywhere. Directory records expire; nodes may be unreachable or
untrustworthy. Offline and concurrent registrations may share names.
Names are not reserved globally.

## Consequences

No central account availability check is necessary. No registry fee,
chain or token is introduced. Duplicate names and visual impersonation
remain possible, so friend verification and distinct identity display
are essential. All user-facing clients must distinguish display name,
username and verified identity.

The v2 signed profile and friend-card extensions carry display names;
new implementations accept old v1 records. Old implementations do not
understand v2. Upgrade communicating clients and configured social
nodes together. Cached friend cards are snapshots; automatic propagation
of profile edits to all existing friends remains a separate feature.
