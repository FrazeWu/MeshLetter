# Third-party components

Project-owned source is licensed under AGPL-3.0-only. Third-party software
is not relicensed by this repository.

The current runtime uses Go, Flutter/Dart, libp2p, CIRCL, golang.org/x/crypto,
libp2p/zeroconf (mDNS), miekg/dns,
modernc.org/sqlite, the Dart qr and zxing2 libraries, and other dependencies pinned in go-core/go.mod,
go-core/go.sum and clients/go_flutter/pubspec.lock. Resolve these dependencies from their upstream distributions and retain
their license and copyright notices.

Flutter-generated platform scaffolding and icons originate from Flutter
templates (Flutter BSD 3-Clause license; see licenses/flutter.txt).
This repository does not vendor the Go or Flutter dependency trees.
The local macOS candidate build collects notices from exact Go build
modules, Dart runtime packages, the SDKs and bundled Flutter notices,
with a versioned inventory and source archive. Collection is not a
legal redistribution determination. Review all applicable terms,
source availability obligations and bundled assets before publishing
compiled binaries; public previews remain source-only.
