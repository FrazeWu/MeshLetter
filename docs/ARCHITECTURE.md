# Architecture

Core invariants: no central identity authority; no required vendor address;
independent bootstrap and relay operators; encrypted content stored only
locally or in recipient-authorized mailboxes; no global message broadcast.

0.1: explicit PeerId + multiaddr, direct request-response transport.
0.2: identify, bounded routing table, mDNS and isolated Kademlia namespace.
0.3: relay v2, AutoNAT, DCUtR, multiple independently operated bootstraps.
0.4: application-level audited asynchronous E2EE, delivery state, encrypted
SQLite and replicated recipient-authorized mailboxes.
0.5: mobile/desktop UI and device authorization. iOS background push is optional.

Production protocol, persistence, quotas and adversarial tests are required
before deploying publicly. Separate the identity, network, protocol and
storage modules; split workspace crates when real interfaces stabilize.

## Accepted long-term technology stack

See [ADR-0001](adr/0001-technology-stack.md) for the binding decisions:
Flutter/Dart clients backed by a shared Rust/Tokio core, decentralized
delivery by default with optional system push, GNU AGPL v3.0, and initial
client development in the order macOS, Android, Windows, iOS.

Flutter is a presentation and platform-adapter layer. The Rust core owns
identity, cryptography, libp2p networking, delivery, persistence and
synchronization. Expose typed asynchronous APIs/events through Flutter
Rust Bridge, after a macOS integration spike. Headless nodes and the CLI
must continue to run without Flutter. Production cryptography and
encrypted SQLite choices require validation; see ADR-0001 for the
prototype/target distinction.
