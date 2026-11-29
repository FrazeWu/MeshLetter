# Security boundaries

Direct transport uses existing libp2p Noise (TCP) or TLS (QUIC). It does
not yet provide asynchronous application E2EE, forward-secrecy ratcheting
across sessions, secure device recovery, metadata anonymity or encrypted
history. Identity key is a local private file with Unix mode 0600. No
custom encryption primitive. Verify PeerIds through an independent trusted
channel. Console output contains plaintext test messages. Do not use real
private messages or expose the prototype publicly. Default loopback bind,
explicit allowlist; resource abuse protections and durable receipt handling
are future work.
