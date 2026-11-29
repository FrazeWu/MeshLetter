# v0.6 local authentication checkpoint

This checkpoint implements local account protection. It does not introduce
a central authentication service, global username registration, WebAuthn
Passkeys or multi-device account certificates. Existing PeerIDs are still
the network identities, and existing signed packet protocols are unchanged.

## Key vault and local login

An explicitly enrolled client profile uses a versioned vault.json (0600)
instead of individual plaintext identity.key, encryption.key, preview.key
and social.key files. The four secrets are bundled and authenticated with
XChaCha20-Poly1305 under a random 256-bit data key. Password/recovery
unlock wraps that data key using Argon2id v0x13, 64 MiB memory, 3 iterations,
1 lane, random 16-byte salt, and distinct domain-separated AEAD associated
data. Optional native unlock is a second AEAD wrapping slot for an
independent random 256-bit OS credential. All nonce generation uses OsRng.
The file stores version, vault UUID, public PeerID, salt, wrapped data key(s)
and ciphertext, not a password or plaintext private keys.

Protected profiles fail closed on ordinary key reads until the credential
unlocks the vault in that process. Legacy paths remain supported for lab
helpers and explicitly unprotected clients. Do not run two frontends on one
profile. The running process caches zeroizing key bytes but necessarily
holds signing/decryption keys in memory while active; application lock
means stop the runtime and exit, not a cosmetic screen over active sockets.
No full-memory, swap, forensic deletion or full SQLite encryption guarantee.
The current packet protocol remains the existing experimental static HPKE;
independent security review and production ratchet remain required.

Migration is explicit and interactive: preserve any existing four keys,
generate only unused missing auxiliary keys, verify both wrapping slots
and identity before committing vault.json without overwriting. Remove only
verified matching legacy key files after user confirms migration. An
interrupted cleanup is reported and can be retried after unlock. No
automatic migration of a real user account is performed by deployment.
Previous copies, filesystem snapshots and backups containing legacy raw
keys are not erased by this operation. Keep encrypted backups and do not
run older binaries against an enrolled profile.

## macOS native authentication

The Flutter runner uses a native MethodChannel and Apple's Security +
LocalAuthentication frameworks. It creates a device-local, non-synchronizing
generic-password Keychain item with SecAccessControl userPresence and
AccessibleWhenUnlockedThisDeviceOnly in the data-protection keychain.
Its value is a randomly generated wrapping credential, not a password
or P2PChat private key. Creation verifies a fresh authenticated read before
Rust enrollment. Reading uses a new LAContext; cancellation, unsupported
hardware/signing, unavailable credentials or denied entitlement fail
closed. No weaker keychain fallback. The user may independently choose
password-only protection. The recovery code is 32 cryptographically random
bytes encoded as base64url (not BIP39 or a deterministic account seed).
It must be saved along with an encrypted vault backup.

The app is currently an arm64 ad-hoc debug build, and security find-identity
reports zero valid code-signing identities on the development machine.
The native interface compiles, but actual creation and user-presence
retrieval must be validated by the user on their Mac. Touch ID availability
is not proof that the app has a usable data-protection keychain entitlement.
The CLI, including macOS CLI, uses the portable local password/recovery
unlock instead of a separate native Keychain integration. Apple Passkeys,
iCloud sync and Secure Enclave-backed P-256 wrapping are not implemented.

## Use

Existing Mac GUI: exit old app, reopen the new build. Choose system
authentication (save/verify generated recovery code) or password protection.
Existing users can explicitly choose to continue legacy mode for this
launch, without claiming key protection. Fresh GUI profiles require setup.
New accounts choose username and local credentials. Locked protected
profiles do not start the chat runtime before a successful unlock.
Account menu: back up encrypted vault; lock and exit.

Linux or Mac terminal, existing social lab profile:
  ./terminal-account-v2.sh status
  ./terminal-account-v2.sh protect
  ./terminal-chat-v2.sh
  /lock
  ./terminal-account-v2.sh backup /path/to/new-vault-backup.json

Type YES only after reading the migration warning and closing other
frontends using the profile. Set/enter the password in the controlling
terminal (no echo, never arguments or environment variables). Cleanup
after interrupted enrollment: ./terminal-account-v2.sh cleanup.
Encrypted backup is key material only; contacts, messages, username and
network settings are separate profile data. The GUI new-account screen
can restore from an encrypted backup; CLI terminal restore-vault
--data-dir NEW_PROFILE --backup FILE verifies the password before committing
a new vault. Recovery preserves old PeerID and strips the old device-local
native slot. Never run the recovered identity concurrently with the
original; real device certificates and synchronized account state are
future work. Do not recover over a live profile.

## Verification

- 25 Rust unit tests cover all prior protocol tests plus protected identity,
  wrong password and wrong simulated native key, locked read rejection,
  verified legacy cleanup, preview history/contacts preserved, new account
  no plaintext keys, encrypted backup recovery and no-overwrite.
- Strict Clippy and original M0–M3.3 communication + PTY regression passed.
- Real Unix PTY test tests/vault_terminal_smoke.py verifies interactive
  migration, no password echo, stable identity, wrong password rejected
  before CHAT_READY, successful protected chat, /lock exit and backup.
- Flutter static analysis and arm64 debug app build/presentation test pass.
  Native system authentication must still be manually accepted and tested.
- GUI integration test integration_test/simple_test.dart passed with actual
  password registration and the bundled FRB library; normal app rebuilt.
  The test runner reported a foregrounding warning but assertions passed.
- Final migration hardening: fsync the profile directory, verify committed
  vault readback, and bind the unlocked in-memory keys to the ciphertext
  fingerprint. Refuse legacy cleanup or key reads after vault modification.

## Apple Development signing checkpoint (2026-11-26)

Personal Team automatic signing succeeded after the developer signed into
Xcode. A valid Apple Development identity and a Mac Team provisioning
profile were created. The signed Debug app was built separately at
clients/flutter/build/macos-native-auth/Build/Products/Debug/P2PChat.app.
Strict signature verification, matching embedded profile, app identifier,
authorized keychain access group, expiration and enabled app sandbox all
passed. The original ad-hoc build was retained. The existing GUI account
still had its original identity file and no vault.json before the signed
app was opened. Actual user-presence keychain enrollment/retrieval needs
interactive verification; signing is not proof of Touch ID success.

The Debug target reads the machine-local, git-ignored
macos/Runner/Configs/LocalSigning.xcconfig. Personal Team ID is not part of
the tracked project. tool/build_native_auth_macos.sh uses Xcode automatic
provisioning and verifies the signed app and profile; the existing debug
builder delegates to this path if the local configuration exists instead
of ad-hoc resigning it. The Personal Team profile currently expires on
2026-12-03; rebuild with Xcode signed in to renew it as needed. The signed
app's bundle identifier is unchanged. No keys or chat records were migrated
by the signing repair.

## Username-first GUI registration

The first-launch GUI now requires a valid 3–24-character username before
showing the choice of system authentication or local password. The name
starts with a lowercase ASCII letter and may contain lowercase letters,
digits, underscore or hyphen. Short usernames may collide; the full
username#PeerID is the unique account identifier. No network-wide name
reservation is claimed. Legacy profiles preserve their old keys and may
prefill the existing username, but may no longer skip registration in
the GUI. Protected profiles unlock first; profiles created before this
change confirm their existing or chosen name once. Recovery follows the
same name confirmation step. The public registration-v1.json marker is
bound to the local PeerID and is written after the username is committed;
it is only a UI completion marker, never a credential. The chat runtime
is not started until authentication and registration are complete.

Flutter analysis, five UI/presentation assertions and two actual native
bridge registration tests passed. The latter verify empty-name rejection
before vault creation and that the earlier protected account retains its
identity, byte-identical vault and existing encrypted message after
name confirmation. The updated full macOS integration test is retained,
but was not rerun while the user's previous app was active. CLI account
behavior and wire protocols are unchanged in this GUI checkpoint.
The signed build is staged separately in build/macos-registration so
the running signed app is not overwritten or force-quit.

## Display names and decentralized naming

GUI registration now requires both a username and display name before
choosing an unlock credential. The username is 3–24 ASCII characters;
the display name is 1–32 Unicode scalar values and at most 96 UTF-8
bytes. Control characters and bidi direction overrides are rejected.
The public registration marker has version 2 so existing protected
accounts confirm their names once, without replacing any keys.
Profile settings permit editing both names, and the terminal core
supports /display-name. Search results and known friend cards present
display name separately from username and verified full PeerID.

The stable PeerID is authoritative; neither short username nor display
name is globally reserved. The unique qualified handle remains the
full username#PeerID, not a truncated hash. Offline registration and
lack of a globally coordinated registry preclude exclusive bare names.
No distributed name registry, blockchain, or short-fingerprint lookup
protocol has been implemented. Directory records are signed, expiring
and independently replicated; incomplete directory search never proves
that a name is globally available.

Optional signed display_name fields use version-2 profile/card records.
New parsers retain v1 compatibility (absence of the optional field
preserves the exact legacy serialization). Older parsers cannot accept
v2 records; update directory helpers and communicating clients together
before using v2 on the shared lab. Existing contacts show the display
name in their last verified card; immediate automatic remote updates
to all stored friend cards are not implemented. This change is staged
on Mac and not yet deployed to the older Linux helper installation.

Verification: 27 Rust tests, strict Clippy, Flutter analysis, five UI
and two bundled native bridge tests passed. Actual loopback CLI/FRB
social test used two accounts with identical usernames and Unicode
display names; search returned both full identities, signed friend cards
carried display names, offline application/rejection/approval and
bidirectional messaging passed. Apple Development signed app built and
verified separately in build/macos-display-name. No actual user account
names, keys or history were changed in these tests.

## Terminal registration parity (v0.7)

The normal terminal chat entry now performs the same registration
sequence as the GUI: validate explicit username and Unicode display
name first, ask for consent, set/confirm a local password, enroll the
encrypted vault, verify legacy key cleanup, and commit the public
version-2 registration-v1.json marker bound to the unchanged PeerID.
Old profiles prefill their existing names and preserve contacts,
history, network settings and all existing keys. Already protected
profiles unlock first, finish interrupted cleanup only with explicit
consent, and complete missing names once. Wrong passwords or cancelled
registration never start the network runtime. On subsequent launches,
only local password/recovery unlock is needed. CLI /lock and /logout
exit the process; no remote password verification.

Normal usage (existing private lab):
  ./terminal-chat-v2.sh
  ./terminal-account-v2.sh status
  ./terminal-account-v2.sh register

The explicit low-level protect and cleanup commands remain available
for migration/recovery. A fresh profile can register offline without
a network configuration or signed self.contact, but network chat still
requires appropriate admitted helper configuration. It reports
NETWORK_SETUP_REQUIRED instead of falsely claiming chat is ready.
A new terminal session holds an OS file lock through startup and chat;
standalone registration/protect/cleanup/restore also take it. Older
binaries and GUI processes do not participate in this CLI lock.

A hidden --lab-unregistered flag is solely for legacy disposable
protocol fixtures. It requires an existing legacy identity and rejects
protected or registered profiles; standard scripts do not pass it.
Low-level provisioning commands remain usable in lab fixtures and do
not imply registration. There is no central authentication server,
and multi-device chat login is not included in this checkpoint.

Mac: 29 Rust tests and strict Clippy pass. PTY tests verify invalid
names, password mismatch before vault creation, new registration,
wrong password rejection, repeated login without registration,
legacy migration preserving identity/contact files, simultaneous
terminal session rejection, /logout and /lock, and protected-profile
lab-mode bypass rejection. Real user data has not been migrated.
