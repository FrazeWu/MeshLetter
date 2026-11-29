// Host integration test: real native Rust bridge and actual isolated CLI mailboxes.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';
import 'package:p2pchat_client/src/rust/api/simple.dart' as rust;
import 'package:p2pchat_client/src/rust/frb_generated.dart';

class Mailbox {
  Mailbox(this.process, this.address);
  final Process process;
  final String address;
  Future<void> stop() async {
    process.kill(ProcessSignal.sigterm);
    try {
      await process.exitCode.timeout(const Duration(seconds: 5));
    } on TimeoutException {
      process.kill(ProcessSignal.sigkill);
      await process.exitCode;
    }
  }
}

Future<Mailbox> startMailbox(
  String cli,
  String root,
  String recipient,
  String sender,
) async {
  final process = await Process.start(cli, [
    '--identity',
    '$root/identity.key',
    'mailbox-serve',
    '--db',
    '$root/mailbox.db',
    '--recipient',
    recipient,
    '--allow',
    sender,
  ]);
  final ready = Completer<String>();
  final logs = <String>[];
  process.stdout.transform(utf8.decoder).transform(const LineSplitter()).listen(
    (line) {
      logs.add(line);
      if (line.startsWith('MAILBOX_LISTEN ') && !ready.isCompleted) {
        ready.complete(line.substring('MAILBOX_LISTEN '.length));
      }
    },
  );
  process.stderr.transform(utf8.decoder).listen(logs.add);
  unawaited(
    process.exitCode.then((code) {
      if (!ready.isCompleted) {
        ready.completeError(StateError('Mailbox exited $code: $logs'));
      }
    }),
  );
  try {
    return Mailbox(
      process,
      await ready.future.timeout(const Duration(seconds: 10)),
    );
  } catch (_) {
    process.kill(ProcessSignal.sigkill);
    await process.exitCode;
    rethrow;
  }
}

void expect(Object? actual, Object? expected) {
  if (actual != expected) {
    throw StateError('Expected $expected, got $actual');
  }
}

Future<void> main() async {
  final library = Platform.environment['P2PCHAT_BRIDGE_LIB'];
  final cli = Platform.environment['P2PCHAT_CLI'];
  // This explicit host test is enabled only by the bounded lab harness.
  if (library == null || cli == null) {
    throw StateError(
      'Set P2PCHAT_BRIDGE_LIB and P2PCHAT_CLI to the verified local build paths',
    );
  }
  await RustLib.init(externalLibrary: ExternalLibrary.open(library));
  final temp = await Directory.systemTemp.createTemp('p2pchat-frb-network-');
  final mailboxes = <Mailbox>[];
  try {
    const ips = <String>[];
    final aliceRoot = '${temp.path}/alice';
    final bobRoot = '${temp.path}/bob';
    final alice = await rust.localPeer(root: aliceRoot, labIps: ips);
    final bob = await rust.localPeer(root: bobRoot, labIps: ips);
    for (var i = 0; i < 2; i++) {
      final root = '${temp.path}/mail$i';
      await rust.localPeer(root: root, labIps: ips);
      mailboxes.add(await startMailbox(cli, root, bob, alice));
    }
    final descriptor = await rust.createDescriptor(
      root: bobRoot,
      labIps: ips,
      mailboxes: mailboxes.map((m) => m.address).toList(),
      senders: [alice],
    );
    await rust.importDescriptor(
      root: aliceRoot,
      labIps: ips,
      expectedPeer: bob,
      descriptor: descriptor,
    );
    const text = 'dart-native-offline-fixture-53c7';
    final id = await rust.prepareMessage(
      root: aliceRoot,
      labIps: ips,
      peer: bob,
      text: text,
    );
    final stored = await rust.dispatchMessage(
      root: aliceRoot,
      labIps: ips,
      id: id,
      bootstrap: [],
    );
    expect(stored.state, 'stored_awaiting_receipt');
    expect(stored.storageReceipts, 2);
    expect(
      (await rust.history(root: bobRoot, labIps: ips, peer: alice)).length,
      0,
    );
    await rust.syncInbox(root: bobRoot, labIps: ips);
    final received = (await rust.history(
      root: bobRoot,
      labIps: ips,
      peer: alice,
    )).single;
    expect(received.text, text);
    expect(received.id, id);
    expect(received.outgoing, false);
    final delivered = await rust.refreshMessage(
      root: aliceRoot,
      labIps: ips,
      id: id,
    );
    expect(delivered.state, 'delivered');
    await rust.syncInbox(root: bobRoot, labIps: ips);
    expect(
      (await rust.history(root: bobRoot, labIps: ips, peer: alice)).length,
      1,
    );
    final history = (await rust.history(
      root: aliceRoot,
      labIps: ips,
      peer: bob,
    )).single;
    expect(history.text, text);
    expect(history.state, 'delivered');
    for (final path in [
      '$aliceRoot/outbox.db',
      '$bobRoot/inbox.db',
      '${temp.path}/mail0/mailbox.db',
      '${temp.path}/mail1/mailbox.db',
    ]) {
      expect(
        String.fromCharCodes(await File(path).readAsBytes()).contains(text),
        false,
      );
    }
    stdout.writeln(
      'PASS Dart -> native Rust -> two mailbox replicas -> recipient commit -> verified signed receipt; duplicate-free encrypted history',
    );
  } finally {
    for (final mailbox in mailboxes.reversed) {
      await mailbox.stop();
    }
    await temp.delete(recursive: true);
    RustLib.dispose();
  }
}
