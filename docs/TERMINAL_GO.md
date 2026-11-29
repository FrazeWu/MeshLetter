# MeshLetter Go terminal client

The Go terminal and Flutter desktop use the same account, authorization,
history, file and network operations. Only the unified signed account
architecture is supported. Use `meshletter account --help` for account
automation; the superseded `profile` command is not supported.

## Start

From the repository's go-core directory:

```sh
go build -o meshletter .
./meshletter chat
```

The default CLI directory is ~/.meshletter/profiles/default. Registration
creates the directory; use a distinct nonexistent path to register a
second account, and the same path to log back in. For an existing Go
profile, specify its exact path using `chat --dir PATH`. Desktop app
sandbox profiles and CLI default profiles are separate by default.
Never run two network runtimes for the same device.

```text
/h
/help
/register alice Alice
/id
/logout
/login
```

Enter and confirm your new password when prompted (minimum eight
Unicode code points; maximum 512 UTF-8 bytes). Existing passwords are
unchanged. Login opens the local vault. Networking does not start unless explicitly enabled in the saved per-account policy.
Passwords are hidden when using a real terminal.

## Contact and device association

- /my-card prints your shareable identity card (meshletter:contact:v1:...).
- /import CARD or /invite CARD requests explicit fingerprint confirmation
  before creating the targeted friend invitation.
- /invite ACCOUNT_ID remains available.
- /import accepts a compact meshletter:invite:v1:... link or the complete
  signed invitation code. The terminal prints both representations of new
  invitations and replies when possible.
- The compressed link is a local transport encoding of the original signed
  envelope, not a network URL or authority credential. Decoding is strictly
  bounded; existing recipient, signature, expiry and confirmation checks
  apply. No automatic grant or dial is triggered by reading a card.
- The desktop can create and read QR PNG/JPEG images; the terminal accepts
  text links. Share invitation payloads only with intended recipients.


Exchange complete account IDs over a trusted independent channel.
From the original signing device, run `/invite ACCOUNT_ID`, confirm
the local password and share the signed invitation with the intended
friend. The friend uses `/import CODE` (or `/import` and paste at
the prompt). Inspect the verified full peer ID, then type YES only
after verification. A friend invitation generates a mutual signed
reply that must be imported by the original sender. The code is
contained in the JSON reply's Code field.

On a new device, use `/join ACCOUNT_ID USERNAME DEVICE_NAME`, then
`/pair ACCOUNT_ID DEVICE_NAME`. Have the original signing device
import the pairing request and approve it; import its signed reply
on the new device. Pending devices cannot start networking. Device
counts come from signed grants. The signing vault stays on the
original signing device; it is not copied by pairing.

## Quick network setup

Use /network-lan to confirm replacing saved routes with private IPv4
LAN-only discovery, start the node and opt in to future login auto-start.
Stop an existing node first. The mode binds private addresses on selected
multicast-capable interfaces and advertises the device ID and those
addresses through mDNS. It connects only known signed account devices,
does not automatically trust strangers, and disallows NAT, relay,
mailbox, DHT and explicit connect routes in this preset. Restart the
network after an interface change. Local-network permissions, multicast
filtering or isolated Wi-Fi clients can prevent discovery.

Use /autostart on or /autostart off for the saved policy and /autostart
to inspect it. Turning it on requires confirmation. A failed auto-start
does not close the unlocked account. /stop stops this session's node;
future logins follow the saved policy. For scriptable opt-in LAN use
meshletter account --dir PATH run --lan-discovery.

For Internet nodes, the desktop quick import accepts only relays and
mailboxes arrays. CLI users may use /network-config JSON with verified
node routes, and /autostart on. There are no preconfigured public nodes.
Neither the import nor a discovered address confers authorization.

## Network and chat

`/network` shows the saved config. `/network-config JSON` validates and
saves it. Example for a disposable loopback listener:

```text
/network-config {"listen":"/ip4/127.0.0.1/tcp/0"}
/start
/status
```

Use a verified peer's full multiaddr in the connect array to connect
two different authorized devices. Other fields are mailboxes, relays,
nat, autoSync, fileRelay, bootstrap and discoverCidrs. Use explicit
trusted infrastructure only. Stop the node before changing config.
No public node is built in.

```text
/contacts
/use ACCOUNT_ID
Hello
/send /literal-text
/history
/watch 30
/read
```

Plain input queues a message for the selected contact. Slash-prefixed
text requires /send. /watch polls the selected history for a bounded
1..120 seconds and prints a fresh snapshot on change; it is not a
full-screen TUI or a remote typing/read/presence indicator.
Use /alias, /pin and /unpin for local presentation. /read marks
the selected conversation through the last displayed history snapshot.

File commands are /file PATH, /accept MESSAGE_ID, /files,
/save TRANSFER_ID PATH, /cancel TRANSFER_ID and /purge TRANSFER_ID.
Use /quota for local storage limits. File acceptance remains explicit,
exports verify content and never overwrite an existing file. The
core's existing size and offline-spool limits apply.

## Local notification preferences

Use /notifications to inspect the sealed local desktop settings.
/dnd on and /dnd off toggle the local desktop do-not-disturb policy.
Select a friend with /use ACCOUNT_ID, then use /mute or /unmute.
These commands change notification presentation only, not contact trust
or delivery. The GUI loads these settings at login. The CLI itself
does not post operating-system notifications or create a tray item.

## Updates

`meshletter --version` displays the installed SemVer tag;
`meshletter update` checks the fixed public GitHub release sources.
The interactive client checks in the background at startup and every
24 hours while running, reporting confirmed newer releases even while waiting at the main
command prompt (not during password entry). Use /update for a manual check, /update status to see the
policy, and /update off or /update on to persist a CLI-wide choice
in ~/.meshletter/update-preferences.json. Start with --no-update to
disable automatic checks for that session. The desktop preference
is separate. No account or message data is sent, no code is downloaded
or installed, and preview clients may fall back to the official Atom
feed when anonymous API requests are rate-limited.

## Verification

Run `go test -race ./...`, `go vet ./...` and
`python3 tests/terminal_smoke.py ./meshletter` from go-core. The
interactive smoke test uses only disposable local accounts. Refer to
the release readiness document for uncompleted native-platform,
security and WAN gates.
