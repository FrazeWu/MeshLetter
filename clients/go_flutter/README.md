# P2PChat Go desktop client

Independent Flutter desktop UI backed by the Go core via a private
JSON-lines child-process channel. It does not load the legacy Rust bridge.

On macOS with Flutter and Go installed:

```sh
./tool/build_macos.sh debug
```

The script builds and ad hoc signs the app and bundled Go helper; it does not
install or publish it. Open the path printed as GO_DESKTOP_APP. macOS 12+
deployment target; real GUI/sandbox acceptance remains a separate test.
Native Linux/Windows build recipes are provided in tool/build_linux.sh and
tool/build_windows.ps1. They bundle the same Go executable beside the
Flutter runner. Linux/Windows core cross-compilation is not native runtime
acceptance. Windows builds are experimental and must not be distributed
until private directory ACL/durability behavior is validated. Mobile
platforms require an in-process engine bridge and lifecycle integration;
the desktop process-spawning implementation is not portable to iOS.

### Guided local account and invitation workflows

The login page discovers completed Go profiles in the application's local
profiles directory and supports selecting an external Go profile directory.
Registration separates three explicit choices: standalone chat, new offline
root, and a new independent device joining an existing root. A new profile
gets a unique local directory, validated username/display name and password
confirmation. Old Rust profiles still require CLI migration; nothing is
automatically migrated or overwritten.

- **New multi-device account:** create the offline root, copy its full Peer
  ID, lock it, then create a separate device using "join existing account".
  Share the signed pairing invitation with the root within ten minutes.
  The root authorization center verifies and approves it, returning a
  registry invitation. Import that on the new device and confirm its root
  identity. The root's Go profile is marked authority-only at creation,
  and its runtime rejects networking.
- **Account friendship:** one root creates a targeted friend invitation;
  the other root verifies it and explicitly approves, producing a mutual
  invitation containing both existing signed grants and registries. Both
  accounts' approved chat devices import the same invitation. No device
  signs a root grant. One device per account is sufficient for later
  sibling config sync. Standalone contacts still exchange individually
  targeted signed invitations in both directions.
- **Device management:** the offline root lists signed device names, full
  fingerprints, active/expired/revoked state and registry expiry. Refresh
  or explicitly revoke a selected device, then distribute the signed
  registry invitation. Bound devices can import fresh own-root updates,
  including a signed revocation of themselves; prior history is retained.
- **Transport:** copy the entire versioned invitation or save/open a
  .p2pchat text file. Invitations carry existing public signed records;
  they are not secret keys or bearer authentication tokens. Import
  previews are cryptographically checked without mutation; explicit
  out-of-band full Peer ID verification is still required. Confirming
  repeats verification with the preview's peer and envelope digest.
  Pair requests expire after ten minutes; registries after 24 hours;
  friendship grants after 30 days. A mutual invitation also requires
  current embedded registry snapshots. Refresh and reissue expired
  invitations. No automatic public directory or stranger approval.

Existing JSON workflows remain under advanced account/device operations.
Root profiles created in the previous standalone workflow with a signed
root registry can use guided authority actions while networking is stopped;
only newly created offline roots and migrated authority-only roots are
permanently restricted from networking. Each profile stores its own network
configuration encrypted with a domain-separated key derived from the vault
preview key. Unlock restores that profile's settings but never starts the
network. A first device binding clears standalone routes and local quotas
in the binding transaction. No trust decisions carry across identities.

### Visual network settings and live diagnostics

The gear button opens a visual form with TCP/QUIC listen presets, editable
literal IP listen addresses, one-per-line peer multiaddrs, relay and mailbox
routes, NAT mapping/DCUtR, and opt-in account sync and file relay. Scoped
discovery has its own advanced section. The JSON editor can round-trip the
same supported fields and rejects unknown fields or incorrect types locally.
There are no preselected public relays or mailbox operators.

The "check configuration" step invokes read-only core validation, normalizes
the draft and reviews address, local authorization and metadata/port-mapping
warnings without starting or stopping a node. This is not a remote reachability
or port-availability test. Confirmation saves the encrypted per-profile settings if stopped;
if running, it restarts only after confirmation. If the new node fails to
start, the client retains and attempts to restart the preceding configuration;
an unsuccessful rollback is reported explicitly. The start button remains
an explicit operation, and settings are loaded only after unlocking the selected account (no automatic startup).

The network status icon displays the actual runtime snapshot, refreshed
approximately every two seconds: direct/circuit connection paths, TCP/QUIC,
known service roles, explicit target dial attempts (including untrusted
targets), relay reservation/expiry/last verification, NAT/DCUtR enablement
and bounded punch events, plus local addresses. Stale snapshots are marked
on refresh errors. Direct dial success is not claimed as a DCUtR success;
only a successful EndHolePunch event is labeled as such. A service connection
does not prove service readiness, friend presence or message delivery.
Diagnostic JSON can be copied explicitly to the clipboard and is not
automatically uploaded or saved; it contains network metadata.


Account-mode devices can export,
import and list signed offline mailbox cards through the device menu.
Configure one or two explicit trusted mailbox routes for those cards.
Sibling friend configuration syncs over authenticated direct connections.
An opt-in automatic synchronization switch also enables the signed mailbox
directory and encrypted offline sibling history/configuration/receipt sync
when one or two trusted nodes are configured. Upgraded nodes are required.
The user is warned that the directory exposes signed account relationships
and device routing metadata to those nodes. The switch defaults to off.
Root approval, admission to a mailbox, and initial mutual friendship
authorization remain explicit; manual card exchange remains available.
A migrated root has its networking and message composer disabled. Standalone and account-mode file transfers support explicit offline replicas.
Account-mode file sending supports direct transfer without mailbox cards,
and files up to 32 MiB (legacy single-device: 1 MiB). The separate opt-in
file relay switch lets a sending-account device cache and forward its
siblings' encrypted outbound files. With automatic synchronization and
relay both enabled on the destination sibling, initial caching can also
occur via a trusted mailbox without any simultaneous online sessions.
The original author seeds the cache while online; a completed cache can
later forward to friends via direct streams or valid recipient mailbox
cards. The file tab separately reports sibling cache storage/receipts and
friend delivery. Consent changes require publication to reachable nodes.
The file tab shows chunk progress, relay caches and signed payload receipt
counts separately from chat invitation receipts. Offline sibling sync also
carries signed file cancellation notices and payload receipts. Cancellation
is not instantaneous for disconnected devices.
Upgrade all participating clients and mailbox nodes to this version.

### Conversations, storage and migration archives

The conversation list sorts by recent activity and supports Peer ID search,
local unread counts and older-page loading. Read watermarks are persisted
per local conversation and are not sent to other devices. Reading a
conversation marks only the observed incoming row boundary. This is not a
read receipt to friends, and unread state does not sync across devices.
The file tab offers receive/send/completed filtering, progress, local quota
configuration and explicit local deletion of confirmed incoming ciphertext
while retaining transfer metadata and receipts. User-set limits reserve
whole file sizes at admission, within the existing wire limits (1 MiB
standalone, 32 MiB account, up to 16 active files). Existing transfers are
not automatically removed when limits are lowered. Metadata caps remain
bounded; deleted SQLite pages can remain allocated for reuse.

The legacy file archive restores verified inline, multipart and completed
Rust spool attachments from the stopped source profile into encrypted local
metadata and data. Export verifies content again and does not overwrite an
existing target. Missing parts/cancelled or absent spool content are marked
incomplete. A migrated offline root can export its archived files without
networking. Historical records are never requeued. Old independent-device
archives with only attachment placeholders cannot reconstruct the payload
without the original source root; migrate that root separately. Archive
migration has a separate 32 MiB payload and 4096-item limit. There is no
claim that arbitrary old caches or corrupted/incomplete histories can be
reconstructed.


```sh
flutter pub get --offline
flutter analyze
P2PCHAT_GO_BIN=/absolute/path/to/p2pchat-go flutter test --no-pub
```


## Desktop conversation UI refresh (2026-11-29)

The desktop client uses a navigation rail, compact conversation list and
message workspace, with a peer-details panel on wide windows. Smaller
windows use a single conversation or contact list and bottom navigation.
The macOS window now starts at a comfortable desktop size, constrained
by available screen size. Light/dark themes follow system preferences by
default, and the grouped settings dialog offers a session-only override.

Conversation previews come from locally decrypted, already-redacted
history, refreshed in bounded batches. Contacts can be filtered by unread
count or searched by fingerprint and local nickname. Pinning and local
nicknames are stored with the existing vault-derived authenticated
encryption in the profile database, scoped to the account mode. They
never imply verified identity, affect trust, or synchronize remotely.
Switching between conversations preserves separate in-memory drafts;
locking or quitting clears those drafts. The message composer uses
Cmd/Ctrl+Enter to send and plain Enter for multiline input. IME
composition is not treated as an explicit send command.

Day separators, delivery icons and file cards distinguish a stored
message from an authenticated recipient receipt; neither the receipt nor
the contact authorization is a remote read/presence indicator. Local
history search covers loaded pages, with older-page loading retained.
The file workspace supports searching filenames and contact identifiers,
receive/send/completed filters, and a contact-specific shared-file view.
Files require explicit acceptance; verified exports remain under the
existing Go and desktop export checks. Relationship blocking requires
confirmation; existing authorization and revocation semantics are unchanged.
Network diagnostics are compact in the bottom toolbar and are also
available from grouped settings.

UI-only preferences use private RPC conversation_presentation and
conversation_present. The protocol and existing user identity formats
are unchanged. Widget coverage includes two-conversation draft isolation,
preview, unread filter, nickname, pin, history search, exact send
recipient, 420-pixel compact layout, file search and dark-theme switching.

## Unified account registration

Ordinary registration no longer asks the user to select standalone versus
multi-device mode. The private register_account operation creates a
distinct account signing identity and a first approved chat-device
identity. The first device retains the independent password-encrypted
signing vault in .account-authority. The profile marker is published
only after successful binding. Login opens the existing local vault; it
does not authenticate with a central service or automatically start a
network listener. New passwords require at least eight Unicode code
points and at most 512 UTF-8 bytes. Existing vaults keep their original
password and KDF parameters.

A separate link-existing-account entry creates a pending device bound to
the supplied target account ID. It cannot use the standalone chat
protocol or start networking until a matching signed approval is
imported. Device count is derived from non-revoked signed grants, not
from online presence. New devices require explicit verified approval;
the signing vault is never copied or sent by pairing. The original
signing device can create friend invitations, approve incoming requests,
refresh authorizations and revoke another device after confirming its
local password. Other paired devices can inspect the signed roster and
use existing account synchronization, but do not acquire account
signing authority. The signing key is on the original device, not on a
server; preserve its encrypted profile directory and backups.

Managed login attempts renewal of a registry nearing expiry. Extended
sessions still need explicit renewal and registry propagation. Friendship
grants, delivery routes and sync remain subject to existing protocol
limits and opt-in configuration. Existing standalone identities and
separate offline authorities remain compatible, without automatic
identity-changing migration. Offline root creation is an advanced option.

## Update checks

The normal desktop app checks the public MeshLetter release listing on
startup and every 24 hours while running. Login and messaging do not
depend on this check. The update button is accessible before login and
from the chat workspace; Settings > About > Software updates also
provides manual checking. The app-wide auto-check switch defaults to on
and persists in update-preferences.json in the application support
directory (outside the account profiles). Disable it for offline-only
operation. An already-started request may finish after switching it off.

The checker compares semantic release versions, not publication dates.
Preview clients can detect newer previews and stable releases; stable
clients ignore explicitly marked prereleases and prerelease tags.
Anonymous GitHub REST requests are bounded and unauthenticated. If the
API is rate-limited or unreachable, preview clients may fall back to the
same repository's public Releases Atom feed. The feed lacks an explicit
prerelease flag, so stable clients never use that fallback. Only the
latest 50 release records (or the entries in the bounded feed) are
considered. Checks never send account IDs, passwords, contacts or message
content. GitHub and the network provider can observe ordinary connection
metadata such as IP address and request timing.

The update checker never downloads, executes or installs code. It opens
only the fixed repository's canonical release page after a user action.
This alpha is a source preview: build the selected tag locally. Neither
an update notice nor a checksum establishes a trusted signed installer.

For each release, update lib/release_version.dart with the exact public
SemVer tag (without v) and pubspec.yaml with its numeric platform version
and a monotonically increasing build number. The current release is
v0.1.0-alpha.3, platform version 0.1.0+3. Keep the Go CLI version
in go-core/cli_updates.go equal to the public tag. Run the update tests and the
optional live diagnostic before tagging:

    flutter test --no-pub test/update_checker_test.dart
    dart run tool/check_updates.dart

The live diagnostic reads only the public release sources. GitHub
availability and anonymous rate limits are outside application control.
