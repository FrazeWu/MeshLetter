# MeshLetter

**Private conversations. Your own network.**

[简体中文](README.zh-CN.md) · [Architecture](docs/ARCHITECTURE.md) · [Go core](go-core/README.md) · [Security and release readiness](docs/RELEASE_READINESS.md)

MeshLetter is an experimental, open-source, decentralized messaging application. It uses a Go networking core and a Flutter desktop client. No centrally hosted account, directory or message service is required. Optional, explicitly configured peer-operated relays and encrypted mailboxes help when direct communication is unavailable.

> Developer preview, not a production-secure messenger. Do not use it for sensitive communications or expose infrastructure publicly without review.

## Multiple local accounts

Settings > Account management lists local accounts and lets you switch,
register a new account or add an existing profile directory. Switching
locks the current session, stops its network and clears notifications
and in-memory drafts before unlocking the next account with its password.
Separate account directories and encrypted settings are preserved. The
last successfully unlocked account is selected on restart. The chooser
stores local names, paths and device identifiers, not credentials or
message content; these are display hints, not authentication. A remembered
device mismatch prevents automatic selection. Re-select an external
profile directory if its OS access permission is no longer available.

## Desktop notifications

On macOS, Settings > Message notifications provides opt-in system
alerts, per-device do-not-disturb and close-to-background operation.
Alerts contain only generic text, never the sender or message content.
Clicking a valid current-session notification opens its conversation.
Per-contact mute preserves incoming messages and local unread state.
Dock/menu-bar badges count unmuted unread messages. Closing the window
keeps the unlocked account running only after explicit opt-in; open or
quit from the menu bar. Locking the account clears notifications, tokens,
badges and the status item. Existing unread history does not generate a
fresh notification storm on login. System permission is required.
Native Linux/Windows notification integration is not yet implemented.

## Share an account card or invitation

Open My account card, copy its local MeshLetter link or save a QR PNG.
Import a card or QR image inside the app, independently verify the full
account ID and generate a targeted signed friend invitation. The recipient
verifies and approves it, then returns a signed mutual invitation to the
sender. A card is an identity hint, not authorization. QR rendering and
image recognition are local. Long invitations use copied links or files.
The current desktop build imports PNG/JPEG images; camera scanning and
operating-system link activation are not implemented. Paste links inside
MeshLetter rather than sending them to web services.

## Features

- Local encrypted accounts; ordinary registration creates an account identity and the first independently keyed device.
- Explicitly approved additional devices, signed device registries and revocation.
- Signed contact invitations, one-to-one text messages and recipient-signed delivery receipts.
- Authenticated peer connections using libp2p TCP or QUIC; optional private-IPv4 LAN discovery, trusted relay, scoped discovery and NAT traversal.
- Quick network setup and per-account opt-in login auto-start; bounded retries of authorized routes.
- Encrypted offline message and file spooling through explicitly trusted nodes.
- File invitations, explicit acceptance, chunk resume and verified file export.
- Desktop conversations, local nicknames, pinning, unread filters, history search, light/dark themes and responsive layouts.

Offline storage is not a delivery receipt. Delivery is not a remote read receipt. Device approvals and revocations propagate when signed updates reach peers.

## Terminal client

The current Go core also provides an interactive terminal client, using
the same local RPC operations and profile format as the desktop client.

```sh
cd go-core
go build -o meshletter .
./meshletter chat
```

Type `/h` or `/help` for the complete command list. Use `/register alice Alice`
to create a unified account, or `/login` for an existing local profile.
Passwords are prompted rather than passed as command arguments. By default
the CLI uses `~/.meshletter/profiles/default`; use `chat --dir PATH` to
select another profile, including an explicitly chosen existing Go
desktop profile. Do not start a second network runtime on the same device.

See [Terminal guide](docs/TERMINAL_GO.md) for signed invitations, device
association, network configuration, history, file transfers and updates.
Use `meshletter account --help` for non-interactive account operations. Only unified account devices, pending joins and explicit signing roots are supported. The superseded standalone registration, protocol and migration interface are removed.

## Updates

The desktop client checks GitHub Releases on startup and every 24 hours while running. A prominent new-version banner appears even before login and opens the release notes; automatic checks can be disabled in Software updates. No account data is sent, and no automatic download or installation is performed. Preview clients also support the public Releases Atom feed when anonymous API access is rate-limited.

## Platform status

| Platform | Status |
| --- | --- |
| macOS (Apple Silicon) | Native desktop registration, invitations, loopback QUIC messaging, file acceptance/export and login tested |
| Linux | Core cross-compiled; native desktop and WAN acceptance incomplete |
| Windows | Core cross-compiled; private storage and native client acceptance incomplete |
| Android / iOS | In-process mobile bridge and native client acceptance planned |

## Build locally

Install Go 1.27.4 or compatible newer toolchain, Flutter with Dart 3.12.2 or compatible, Xcode and its macOS build tools. Fetch the pinned dependencies once, then build using the checked-in script:

```sh
git clone https://github.com/FrazeWu/MeshLetter.git
cd MeshLetter
cd go-core
go mod download
go test -race ./...
go vet ./...
cd ../clients/go_flutter
flutter pub get
./tool/build_macos.sh release
open build/macos/Build/Products/Release/p2pchat_go_client.app
```

The app is locally ad hoc signed, not notarized. Internal identifiers are unchanged for existing unified MeshLetter accounts. Old standalone account data is not supported.

### First conversation

1. Register on each device. New accounts require at least eight password characters; use a long, unique passphrase in practice.
2. Exchange account IDs through an independently trusted channel.
3. Create a signed friend invitation and confirm the full account ID on import.
4. Select Quick network setup. On a shared private IPv4 LAN, confirm LAN discovery on both devices. Alternatively import the relay/mailbox configuration obtained from a verified node operator who has already authorized your device. Review the full node IDs. Advanced settings still allow explicit routes. You can opt in to starting the saved configuration on future logins.
5. Open the conversation and send a message. Offline delivery requires configured and authorized mailbox infrastructure. LAN discovery broadcasts the device ID and private addresses on selected multicast interfaces; it does not discover or authorize strangers. If the interface changes, restart the network node. Both endpoints must have current signed authorizations.

On the first device, the independently encrypted account signing vault remains local. To link a new device, use the existing-account association flow and explicitly approve its signed pairing request on the signing device. Pairing does not transfer the signing key. Back up the encrypted account directory securely; loss of the signing vault can prevent new authorizations.

## Repository layout

| Directory | Purpose |
| --- | --- |
| `go-core/` | Current Go networking, identity, encryption, local storage and tests |
| `clients/go_flutter/` | Current Flutter desktop client, local RPC and build tooling |
| `docs/` | Current architecture, terminal guide and release gates |

## Security limitations

Read [SECURITY.md](SECURITY.md) and the [release readiness checklist](docs/RELEASE_READINESS.md). Independent security review, broader WAN testing, mobile support, and Windows secure storage remain incomplete. HPKE message encryption is not a forward-secure ratchet. Relay/mailbox/discovery operators can observe network metadata. Endpoint compromise and delayed revocation remain risks. Some local metadata is not encrypted.

No production infrastructure or real user profiles are included in this repository.

## License

MeshLetter project-owned source is licensed under **AGPL-3.0-only**. See [LICENSE](LICENSE) and [THIRD_PARTY.md](THIRD_PARTY.md). Dependencies and third-party components retain their own license terms. This public preview is source-only; redistribution of compiled bundles awaits dependency/asset compliance review.
