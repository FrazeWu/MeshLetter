# MeshLetter Go core

Build with Go 1.27.4 or a compatible newer toolchain:

```sh
go build -o meshletter .
go test -race ./...
go vet ./...
./meshletter --help
./meshletter chat
```

Type /h or /help for all commands. /register USERNAME DISPLAY NAME
creates a unified account with its first device. /login opens a local
account; /join ACCOUNT_ID USERNAME DEVICE_NAME creates a pending device.
New passwords require at least eight characters. The default directory
is ~/.meshletter/profiles/default; --dir selects another directory.

Non-interactive account operations:

```sh
./meshletter account --help
./meshletter account --dir ./alice register --name alice --display Alice
./meshletter account --dir ./alice account-mode
./meshletter account --dir ./alice contacts
./meshletter account --dir ./alice run --listen /ip4/127.0.0.1/udp/0/quic-v1
```

Use /network-lan to explicitly enable the private IPv4 LAN preset or
account --dir PATH run --lan-discovery for automation. /autostart on/off
controls whether saved settings start on interactive login. See the
terminal guide for privacy, network and interface limitations.

Use /my-card to export your account identity, /invite CARD or /import CARD
to verify a target and generate a friend invitation, and /import LINK to
verify and apply a signed invitation. Local links contain bounded gzip
representations of the existing signed envelope, not an additional
authorization mechanism.

One runtime per device directory. Exchange signed friend invitations and
verify account fingerprints. Explicit offline signing roots and pending
joins cannot run chat nodes. Configure only explicitly trusted operators.

```sh
./meshletter mailbox --help
./meshletter relay --help
./meshletter discovery --help
```

The account_*_smoke.py scripts cover multi-device delivery, mailboxes,
file transfer, automatic sibling sync and offline cache relay using
disposable profiles. terminal_smoke.py covers interactive CLI commands.
Pass the built executable as the sole argument. See ../docs/TERMINAL_GO.md
and ../docs/RELEASE_READINESS.md for workflows and limitations.

Only the current unified account architecture is supported. The old
command namespace, standalone protocols and migration are removed.
