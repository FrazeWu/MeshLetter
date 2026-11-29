# Online authenticated device link checkpoint

This adds a bounded, opt-in direct link to the existing account root.
It does not introduce a mandatory central server, alter the legacy
friend/message protocol, or copy an account root key to a second device.
An authorized independent device can refresh its grant online and read
a scoped snapshot from the online root. Actual secondary-device message
sending, offline sync, full replicated history, QR transfer and root
device separation remain future work.

## Protocol and authorization

The root publishes a signed JSON route containing its account PeerID,
one explicitly approved IPv4/TCP multiaddress, issue/expiry and
signature. The requesting device pins the original account root from
its signed pairing request, verifies the route signature and expiry,
and verifies the address belongs to the explicitly configured private
lab scope. Routes expire after four hours; this is not a promise the
foreground listener is still online. No DHT publication, NAT traversal,
relay fallback, DNS, wildcard/public binding or port forwarding.

The /p2pchat/device-link/1.0.0 stream uses Noise/Yamux with a bounded
request-response codec and connection limits. Transport peer identity
is checked against the original account root and the device registry.
The initial allowlist includes known device identities, including
revoked ones so they can obtain the latest signed revocation state.
Newly added devices require a listener restart. Registry fetch returns
only a fresh root-signed registry to a known device. The device commits
it through its existing monotonic registry import path. Revoked state
stops the client before any snapshot request.

An active device then requests a verifier-owned random challenge.
The verifier binds account, target device, verifier and nonce to the
proof and consumes the challenge before processing the read. The root
validates the exact latest registry in a SQLite transaction that
serializes the authorization decision/read against revocation commits.
A stale proof or changed registry is rejected; reconnect for a fresh
challenge. Challenges expire after two minutes and are removed on
disconnect. A read authorized before a revocation may already be in
flight; previously exported data cannot be recalled.

Default access is the account username/display name and identity.
Contacts and recent text are separately enabled by explicit local
root consent for this listener's lifetime. Contacts are limited to 64;
history requires an exact currently visible contact PeerID and a limit
of 1–16 recent text entries from the existing bounded local history.
No file contents, arbitrary file access or sending on behalf of the
account. The response is protected by the authenticated Noise stream,
not a separately signed or persisted history replica. The CLI prints
JSON snapshots to its terminal; do not redirect sensitive history into
unprotected logs. All device private keys remain in separate encrypted
vaults.

## Try it

1. Create a device request on the new machine using its own profile
   directory and the root account's full PeerID:
   `p2pchat terminal devices request --dir NEW_DEVICE --account ROOT_PEERID --label Linux --output request.json`
2. Transfer that public signed request to the root. Verify the full
   request fingerprint shown by the new device and authorize it through
   Mac Device Management or the existing terminal devices authorize
   command. A separate registry file import is no longer required for
   an online connect.
3. Mac account menu -> Device management -> Start device link. Enter
   an IPv4 address that actually belongs to this Mac and is reachable
   by the new device. Default 127.0.0.1 is local testing only. The
   checkbox for contacts/recent history is off by default. The GUI
   starts the foreground listener for 30 minutes and shows its actual
   bound address. Export connection address to a new JSON file.
   Stop the link explicitly or log out/close the application. Do not
   start a separate CLI root against the same profile concurrently.
4. Transfer the public signed route file to the new device:
   `p2pchat terminal devices connect --dir NEW_DEVICE --route route.json --lab-ip ROOT_PRIVATE_IP`
   Add `--contacts` or `--history FRIEND_PEERID --limit 8` only if
   history sharing was enabled. The device unlocks with its own local
   password; no root password/secret is sent.
5. Revoke the device on the root to test that the next connection
   imports revoked state and refuses data.

Alternatively, start the root link from a terminal (exit any other
terminal chat using that profile first):
```
p2pchat terminal devices serve-link --root ROOT_PROFILE \
  --listen /ip4/127.0.0.1/tcp/0 --route-output route.json
```
For an explicitly chosen private interface include its IP in
`--lab-ip` and in `--listen`. Add existing approved scope IPs if
needed for contact/history operations. `--share-history` requires
explicit interactive confirmation. Default duration 1800 seconds,
maximum 14400 seconds; Ctrl+C stops the foreground CLI listener.

## Verification

Rust network tests exercise signed route expiry, wrong account,
tampering, actual loopback Noise transport, authorization refresh,
unknown device rejection, default-deny contacts/history, opt-in
recent text, revocation and rollback. The PTY test verifies the
interactive cross-process route/registry workflow and independent
vault preservation. The native bridge test checks foreground
listener startup, signed route metadata, duplicate startup rejection,
actual listening port, and stop. Tests use disposable fixture accounts
and loopback, not any real account data. Cross-host reachability must
still be tested on the user's actual chosen private interfaces.
