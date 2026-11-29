// Real CLI + FRB acceptance: approval/rejection and restart-safe bounded
// chunk transfer. All nodes/identities are temporary scoped loopback fixtures.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';
import 'package:p2pchat_client/src/rust/api/simple.dart' as rust;
import 'package:p2pchat_client/src/rust/frb_generated.dart';
import 'cli_interop_smoke.dart' as test;

Future<void> main() async {
  final cli = Platform.environment['P2PCHAT_CLI']!;
  final library = Platform.environment['P2PCHAT_BRIDGE_LIB']!;
  await RustLib.init(externalLibrary: ExternalLibrary.open(library));
  final root = await Directory.systemTemp.createTemp('p2pchat-approval-file-');
  final children = <test.Child>[];
  final guiRoot = '${root.path}/gui';
  final cliRoot = '${root.path}/cli';
  const ips = <String>[];
  Future<test.Child> spawn(List<String> args) async {
    final c = test.Child(await Process.start(cli, args));
    children.add(c);
    return c;
  }

  Future<String> invoke(List<String> args) async {
    final p = await Process.run(cli, args);
    test.check(p.exitCode == 0, '${p.stderr}');
    return (p.stdout as String).trim();
  }

  Future<void> quit(test.Child child) async {
    child.line('/quit');
    test.check(
      await child.process.exitCode.timeout(const Duration(seconds: 10)) == 0,
      'CLI quit failed',
    );
  }

  try {
    final alice = await invoke(['terminal', 'id', '--data-dir', cliRoot]);
    final bob = await rust.localPeer(root: guiRoot, labIps: ips);
    final dummy = await rust.localPeer(root: '${root.path}/dummy', labIps: ips);
    final aliceHandle = await rust.setUsername(
      root: cliRoot,
      labIps: ips,
      username: 'alice-test',
    );
    final bobHandle = await rust.setUsername(
      root: guiRoot,
      labIps: ips,
      username: 'bob-test',
    );
    final mailboxes = <String>[];
    for (var i = 0; i < 2; i++) {
      final mb = await spawn([
        '--identity',
        '${root.path}/mb$i.key',
        'mailbox-serve',
        '--db',
        '${root.path}/mb$i.db',
        '--recipient',
        alice,
        '--recipient',
        bob,
        '--allow',
        alice,
        '--allow',
        bob,
      ]);
      mailboxes.add(
        (await mb.waitLine(
          (l) => l.startsWith('MAILBOX_LISTEN '),
        )).substring(15),
      );
    }
    // Both identities initially authorize a dummy, not each other.
    await invoke([
      'terminal',
      'share',
      '--data-dir',
      cliRoot,
      for (final m in mailboxes) ...['--mailbox', m],
      '--allow',
      dummy,
    ]);
    await rust.createDescriptor(
      root: guiRoot,
      labIps: ips,
      mailboxes: mailboxes,
      senders: [dummy],
    );
    final config = File('${root.path}/chat.json');
    // No DHT route: intentionally exercise real offline fallback and recovery.
    await config.writeAsString(jsonEncode({'listen': '/ip4/127.0.0.1/tcp/0'}));
    Future<test.Child> chat() async {
      final shell = await spawn([
        'terminal',
        'chat',
        '--lab-unregistered',
        '--data-dir',
        cliRoot,
        '--config',
        config.path,
      ]);
      await shell.waitLine((l) => l.contains('CHAT_READY'));
      return shell;
    }

    var shell = await chat();
    final first = File('${root.path}/request-1.json');
    shell.line('/request $bobHandle ${first.path}');
    await test.until(first.exists);
    final id1 = await rust.receiveFriendRequest(
      root: guiRoot,
      labIps: ips,
      expected: aliceHandle,
      event: await first.readAsString(),
    );
    test.check(
      (await rust.friendRequests(root: guiRoot, labIps: ips)).single.state ==
          'pending',
      'Request not pending',
    );
    test.check(
      (await rust.conversations(root: guiRoot, labIps: ips)).isEmpty,
      'Import must not add friend',
    );
    final reject = await rust.decideFriendRequest(
      root: guiRoot,
      labIps: ips,
      id: id1,
      accept: false,
    );
    final rejection = File('${root.path}/rejected.json');
    await rejection.writeAsString(reject);
    shell.line('/receive-decision ${rejection.path}');
    await shell.waitLine((l) => l.contains('DECISION_APPLIED $id1'));
    test.check(
      (await rust.friendRequests(root: cliRoot, labIps: ips)).single.state ==
          'rejected',
      'Rejection not recorded',
    );
    test.check(
      (await rust.conversations(root: cliRoot, labIps: ips)).isEmpty,
      'Rejected applicant has a friend',
    );
    test.check(
      (await rust.conversations(root: guiRoot, labIps: ips)).isEmpty,
      'Rejected recipient has a friend',
    );
    final second = File('${root.path}/request-2.json');
    shell.line('/request $bobHandle ${second.path}');
    await test.until(second.exists);
    final id2 = await rust.receiveFriendRequest(
      root: guiRoot,
      labIps: ips,
      expected: aliceHandle,
      event: await second.readAsString(),
    );
    final approve = await rust.decideFriendRequest(
      root: guiRoot,
      labIps: ips,
      id: id2,
      accept: true,
    );
    final approval = File('${root.path}/approved.json');
    await approval.writeAsString(approve);
    shell.line('/receive-decision ${approval.path}');
    await shell.waitLine((l) => l.contains('DECISION_APPLIED $id2'));
    test.check(
      (await rust.conversations(root: cliRoot, labIps: ips)).single.username ==
          'bob-test',
      'Applicant did not apply approval',
    );
    test.check(
      (await rust.conversations(root: guiRoot, labIps: ips)).single.username ==
          'alice-test',
      'Approver did not add applicant',
    );
    stdout.writeln(
      'PASS CLI/FRB signed request, reject, re-request, explicit approval and reciprocal verified friends',
    );
    shell.line('/chat bob-test');
    await shell.waitLine((l) => l.contains('SELECTED_PEER $bob'));
    final bytes = Uint8List.fromList(List<int>.generate(65536, (i) => i % 251));
    final fixture = File('${root.path}/full-64k.bin');
    await fixture.writeAsBytes(bytes);
    shell.line('@${fixture.path}');
    await shell.waitLine(
      (l) => l.contains('Selected') && l.contains('full-64k.bin'),
    );
    shell.line('/confirm');
    String? transfer;
    await test.until(() async {
      final files = (await rust.history(
        root: cliRoot,
        labIps: ips,
        peer: bob,
      )).where((m) => m.fileName == 'full-64k.bin').toList();
      if (files.length != 1) return false;
      transfer = files.single.id;
      return files.single.filePartsTotal == 32;
    });
    // Stop sender mid-queue (or after first storage if it completed very fast).
    await quit(shell);
    shell = await chat();
    await test.until(() async {
      final files = (await rust.history(
        root: cliRoot,
        labIps: ips,
        peer: bob,
      )).where((m) => m.id == transfer).toList();
      return files.length == 1 &&
          files.single.state == 'stored_awaiting_receipt' &&
          files.single.storageReceipts == 64 &&
          files.single.filePartsDone == 0;
    });
    test.check(
      (await rust.history(root: guiRoot, labIps: ips, peer: alice)).isEmpty,
      'Offline receiver unexpectedly committed',
    );
    stdout.writeln(
      'PASS 32 stable encrypted file parts recovered after sender restart; 64 replica storage receipts, not delivered',
    );
    await rust.startSession(
      root: guiRoot,
      labIps: ips,
      bootstrap: [],
      relays: [],
    );
    await test.until(() async {
      final files = (await rust.history(
        root: guiRoot,
        labIps: ips,
        peer: alice,
      )).where((m) => m.id == transfer).toList();
      return files.length == 1 &&
          files.single.state == 'received' &&
          files.single.filePartsDone == 32;
    });
    final incoming = await rust.attachmentBytes(
      root: guiRoot,
      labIps: ips,
      peer: alice,
      id: transfer!,
    );
    test.check(
      base64Encode(incoming) == base64Encode(bytes),
      '64 KiB reassembly mismatch',
    );
    await test.until(
      () async =>
          (await rust.history(root: cliRoot, labIps: ips, peer: bob)).any(
            (m) =>
                m.id == transfer &&
                m.state == 'delivered' &&
                m.filePartsDone == 32,
          ),
    );
    final reply = Uint8List.fromList(
      List<int>.generate(8193, (i) => (i * 19) % 256),
    );
    final replyId = await rust.prepareFile(
      root: guiRoot,
      labIps: ips,
      peer: alice,
      name: 'reply-8k.bin',
      bytes: reply,
    );
    await rust.wakeSession(root: guiRoot);
    await test.until(
      () async =>
          (await rust.history(root: cliRoot, labIps: ips, peer: bob)).any(
            (m) =>
                m.id == replyId &&
                m.state == 'received' &&
                m.filePartsDone == 5,
          ),
    );
    final saved = File('${root.path}/saved.bin');
    shell.line('/save $replyId ${saved.path}');
    await shell.waitLine((l) => l.contains('Attachment saved'));
    test.check(
      base64Encode(await saved.readAsBytes()) == base64Encode(reply),
      'Non-aligned final part mismatch',
    );
    await test.until(
      () async => (await rust.history(
        root: guiRoot,
        labIps: ips,
        peer: alice,
      )).any((m) => m.id == replyId && m.state == 'delivered'),
    );
    test.check(
      !shell.logs.any(
        (l) => l.contains('FETCH_COMPLETE') || l.contains('ROUTE_PUT_ACK'),
      ),
      'Idle logs leaked',
    );
    await quit(shell);
    stdout.writeln(
      'PASS offline 64 KiB CLI -> FRB, 8193-byte FRB -> CLI; verified exact bytes and all recipient receipts',
    );
  } finally {
    await rust.stopSession(root: guiRoot);
    for (final c in children.reversed) {
      await c.stop();
    }
    await root.delete(recursive: true);
    RustLib.dispose();
  }
}
