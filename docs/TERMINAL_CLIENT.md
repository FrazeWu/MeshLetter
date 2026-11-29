# Terminal client acceptance (macOS + Linux)

The interactive terminal uses the shared Rust Client facade and existing
sealed delivery protocol. A foreground receiver publishes signed routes and
polls mailboxes; a separate sequential sender task recovers outstanding IDs
and retries with bounded exponential backoff, polling signed receipts.
The interface escapes remote message control characters. It is intentionally
a diagnostic terminal, not a full-screen TUI.

## Laboratory setup (historical)

The test used separate disposable identities on macOS and Linux,
two discovery processes, one relay and two mailbox processes on an
explicitly authorized private network. The five helper processes were
hosted on one machine, so this was not a physical redundancy test.
Host-specific paths, addresses, identifiers and live-job information
are intentionally omitted. The Rust implementation is retained for
migration and historical reference; it is not the current desktop runtime.

## Verified cross-host evidence

- Mac and Linux built successfully from matching core source files; all
  13 Rust unit tests pass on both.
- Mac to Linux: DHT lookup 1560.8 ms, direct connection 440.0 ms, recipient
  signed durable commit. Linux to Mac: lookup 38.7 ms, relay connection
  1144.1 ms, recipient signed durable commit. These are individual lab
  samples, not end-to-end latency benchmarks.
- Linux exited; Mac sent a third message. The stale direct route and relay
  failed, then both mailbox replicas acknowledged storage. On Linux restart,
  automatic sync committed one new message and deduplicated the second
  copy; Mac automatically verified the recipient proof and showed delivered.
- Acceptance drivers on both hosts exited with status 0. Only disposable test profiles were used; no profile data is distributed.

Private network, explicit node authorization and experimental static-key
HPKE limitations remain in force. Not a public or production-secure IM
system. Terminal displays diagnostic network logs. Automatic queue handling
runs only while the terminal client is open; receipt queries and retries
are sequential and the outstanding scan is bounded to 100 per pass.

## Quiet interactive mode

The terminal client hides routine network diagnostics by default and uses
Rustyline with an external printer on a supported interactive TTY, so an
incoming message redraws rather than overwrites the unfinished input line.
Enter submits a message; Ctrl-C or /quit exits. The launcher accepts
`--debug` for plain-input protocol diagnostic output. Message bodies remain
in the existing encrypted stores; no extra terminal history file is saved.
The Unix PTY smoke test verifies idle quietness, incoming notification during
an unfinished Chinese draft, delivery receipt, and normal exit on both
Mac and Linux. Existing running clients must be restarted to use the fix.
Host-specific setup details are not distributed.
