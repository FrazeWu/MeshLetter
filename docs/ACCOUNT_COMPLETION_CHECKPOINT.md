# Unified account workspace checkpoint (2026-11-27)

The experimental private-network account path now combines independent device
keys, account fanout, offline mailboxes, signed registry distribution, and
same-account history/configuration synchronization. The original root account
and its legacy history remain intact. Root authority-only mode is explicit and
reversible; daily chat then uses separately certified device profiles.

## CLI

- `p2pchat terminal devices migrate-root --root ROOT --dir NEW_DEVICE --label LABEL --archive-history`
  creates an independent protected device, preserves the original root, archives
  bounded legacy visible text and attachment metadata, and issues own signed
  offers for existing mutual contacts. Both accounts need valid offers to chat.
- `p2pchat terminal devices root-mode --root ROOT --mode authority` suspends the root's
  normal daily message transport. `--mode legacy` explicitly enables it again.
- `p2pchat terminal devices import-own-offer --dir DEVICE --bundle FILE` imports a local
  root's signed authorization. With `direct-chat --account-sync`, authenticated
  peers can discover signed registries via configured private DHT bootstrap peers
  and exchange reciprocal signed offers privately. Same-account devices can
  exchange existing authorized bundles, descriptors and history.
- `p2pchat terminal backup-profile --data-dir PROFILE --output NEW_FILE` makes
  an authenticated encrypted archive of supported profile files. Stop writers
  first. The recovery password is entered interactively.
- `p2pchat terminal restore-profile --data-dir NEW_DIR --backup FILE
  --latest-registry FILE` restores the same identity to a nonexistent directory.
  A registered device requires an independently obtained current signed registry.
  Root recovery without that registry preserves identity/history but fences new
  registry signing until `terminal recover-registry`. Never run two copies of
  one device identity simultaneously.

Use `--help` for complete options. Existing data-dir based CLI profiles remain
isolated. The Mac client exposes root/secondary profile selection, independent
migration, explicit account synchronization, encrypted archive export/import,
and QR encoding/decoding of public signed pairing records with fingerprint
verification. QR image import uses macOS Vision, not live camera capture.

## Security and bounds

Only mutually authenticated, currently authorized same-account devices with
matching signed registry views may synchronize. Immutable direct records are
verified against historical signed device membership; history is merged by
message identity with stable paging cursors and no requeue of archived events.
Other-device reports are distinguished from locally verified delivery receipts.
Authorization exchange is private and constrained by root signatures, current
registry checks, and explicit forget policy. Cross-friend mailbox descriptors
are not automatically disclosed if their ACL includes unrelated accounts.
The DHT caches signed registries/addresses, not friend graphs or message text.

This is a bounded, private-lab implementation: 512 local direct records, 1024
synchronized records, up to 512 legacy archive entries, and a 12 MiB sealed
workspace. Legacy migration archives visible text and attachment metadata,
not every historical attachment into the new device; originals are retained.
Profile archive caps are 32 MiB raw, 48 MiB encoded, and 2048 allowed files.
Backups exclude arbitrary external files, OS credential material, and live
SQLite journals. Restored identities need current registry evidence; no local
archive can prove global freshness when all current authorities are unreachable.
History synchronization requires availability of the source or a retained
copy; it is not an unbounded globally durable replicated log. Grant expiry,
mailbox admission, private IP scope, and upgraded registry-aware DHT nodes
remain deployment requirements. Older running helper binaries are not upgraded
by replacing a client executable. A larger or externally stored history needs
future storage/replication work. No production security audit is claimed.

## Acceptance

`tests/account_sync_smoke.py`: real independent devices, signed config transfer,
10 messages across pages, restart/dedup, send by a newly synchronized sibling.

`tests/account_recovery_smoke.py`: real legacy history, root-offline migrated
conversation, private reciprocal offer exchange, encrypted profile restore,
wrong-password and no-overwrite rejection, registry recovery fence and
revocation preservation. Existing account fanout and mailbox tests remain
separate regression suites.
