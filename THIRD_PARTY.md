# Third-party components

Project-owned source is licensed under AGPL-3.0-only. Third-party software
is not relicensed by this repository.

The current runtime uses Go, Flutter/Dart, libp2p, CIRCL, golang.org/x/crypto,
modernc.org/sqlite and other dependencies pinned in go-core/go.mod,
go-core/go.sum and clients/go_flutter/pubspec.lock. The historical Rust
implementation uses dependencies pinned in Cargo.lock and
clients/flutter/rust/Cargo.lock. Resolve those dependencies from their
upstream distributions and retain their license and copyright notices.

Flutter-generated platform scaffolding and icons originate from Flutter
templates (Flutter BSD 3-Clause license; see licenses/flutter.txt).
Generated Flutter Rust Bridge bindings are retained for migration
compatibility and identify their generator in their source headers;
the generator is distributed by its upstream project under its own terms.

This repository does not vendor the Go, Rust or Flutter dependency trees.
A complete dependency and bundled-asset license review is still required
before publishing compiled binaries; this preview distributes source only.
