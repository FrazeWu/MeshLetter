// Real CLI and bundled native GUI bridge with independent mail and file nodes.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';
import 'package:p2pchat_client/src/rust/api/simple.dart' as rust;
import 'package:p2pchat_client/src/rust/frb_generated.dart';
import 'cli_interop_smoke.dart' as t;

Future<void> waitFor(
  Future<bool> Function() predicate, [
  int seconds = 90,
]) async {
  final sw = Stopwatch()..start();
  while (sw.elapsed.inSeconds < seconds) {
    if (await predicate()) return;
    await Future<void>.delayed(const Duration(milliseconds: 200));
  }
  throw StateError('Timed out after $seconds seconds');
}

Future<void> main() async {
  final cli = Platform.environment['P2PCHAT_CLI']!;
  final lib = Platform.environment['P2PCHAT_BRIDGE_LIB']!;
  await RustLib.init(externalLibrary: ExternalLibrary.open(lib));
  final dir = await Directory.systemTemp.createTemp('p2pchat-revoke-file-');
  final children = <t.Child>[];
  final aRoot = '${dir.path}/alice',
      bRoot = '${dir.path}/bob',
      cRoot = '${dir.path}/charlie';
  const ips = <String>[];
  Future<t.Child> spawn(List<String> args) async {
    final child = t.Child(await Process.start(cli, args));
    children.add(child);
    return child;
  }

  Future<String> invoke(List<String> args, {String? input}) async {
    final p = await Process.start(cli, args);
    if (input != null) p.stdin.write(input);
    await p.stdin.close();
    final out = p.stdout.transform(utf8.decoder).join(),
        err = p.stderr.transform(utf8.decoder).join();
    t.check(await p.exitCode == 0, await err);
    return (await out).trim();
  }

  Future<void> quit(t.Child shell) async {
    shell.line('/quit');
    t.check(
      await shell.process.exitCode.timeout(const Duration(seconds: 10)) == 0,
      'CLI quit failed',
    );
  }

  Future<rust.MessageDto?> msg(String root, String peer, String id) async {
    final rows = await rust.history(root: root, labIps: ips, peer: peer);
    for (final row in rows) {
      if (row.id == id) return row;
    }
    return null;
  }

  try {
    final a = await invoke(['terminal', 'id', '--data-dir', aRoot]);
    final b = await rust.localPeer(root: bRoot, labIps: ips);
    final c = await rust.localPeer(root: cRoot, labIps: ips);
    final aHandle = await rust.setUsername(
      root: aRoot,
      labIps: ips,
      username: 'alice-file',
    );
    final bHandle = await rust.setUsername(
      root: bRoot,
      labIps: ips,
      username: 'bob-file',
    );
    final mail = <String>[], spools = <String>[];
    final spoolChildren = <t.Child>[];
    for (var i = 0; i < 2; i++) {
      final m = await spawn([
        '--identity',
        '${dir.path}/mail$i.key',
        'mailbox-serve',
        '--db',
        '${dir.path}/mail$i.db',
        for (final peer in [a, b, c]) ...['--recipient', peer, '--allow', peer],
      ]);
      mail.add(
        (await m.waitLine(
          (l) => l.startsWith('MAILBOX_LISTEN '),
        )).substring(15),
      );
      final f = await spawn([
        '--identity',
        '${dir.path}/file$i.key',
        'file-serve',
        '--db',
        '${dir.path}/file$i.db',
        for (final peer in [a, b, c]) ...['--allow', peer],
      ]);
      spoolChildren.add(f);
      spools.add(
        (await f.waitLine((l) => l.startsWith('FILE_LISTEN '))).substring(12),
      );
    }
    await invoke([
      'terminal',
      'share',
      '--data-dir',
      aRoot,
      for (final m in mail) ...['--mailbox', m],
      '--allow',
      b,
    ]);
    await rust.createDescriptor(
      root: bRoot,
      labIps: ips,
      mailboxes: mail,
      senders: [a, c],
    );
    await rust.createDescriptor(
      root: cRoot,
      labIps: ips,
      mailboxes: mail,
      senders: [b],
    );
    final bobCard = await rust.friendCard(root: bRoot, labIps: ips);
    final aliceCard = await rust.friendCard(root: aRoot, labIps: ips);
    await invoke([
      'terminal',
      'add',
      '--data-dir',
      aRoot,
      '--peer',
      bHandle,
    ], input: bobCard);
    await rust.importDescriptor(
      root: bRoot,
      labIps: ips,
      expectedPeer: aHandle,
      descriptor: aliceCard,
    );
    await rust.importDescriptor(
      root: cRoot,
      labIps: ips,
      expectedPeer: bHandle,
      descriptor: bobCard,
    );
    await rust.importDescriptor(
      root: bRoot,
      labIps: ips,
      expectedPeer: c,
      descriptor: await rust.friendCard(root: cRoot, labIps: ips),
    );
    final cfg = File('${dir.path}/chat.json');
    await cfg.writeAsString(
      jsonEncode({
        'listen': '/ip4/127.0.0.1/tcp/0',
        'peer': b,
        'files': spools,
      }),
    );
    Future<t.Child> startAlice() async {
      final child = await spawn([
        'terminal',
        'chat',
        '--lab-unregistered',
        '--data-dir',
        aRoot,
        '--config',
        cfg.path,
      ]);
      await child.waitLine((l) => l.contains('CHAT_READY'));
      return child;
    }

    Future<void> startBob() async {
      await rust.startSessionFull(
        root: bRoot,
        labIps: ips,
        bootstrap: [],
        relays: [],
        socialNodes: [],
        fileNodes: spools,
      );
    }

    var shell = await startAlice();
    await startBob();
    final data = Uint8List.fromList(
      List<int>.generate(1048576, (i) => (i * 31 + i ~/ 4096) % 251),
    );
    final source = File('${dir.path}/one-mib.bin');
    await source.writeAsBytes(data);
    shell.line('@${source.path}');
    await shell.waitLine(
      (l) => l.contains('Selected') && l.contains('one-mib.bin'),
    );
    shell.line('/confirm');
    final id = (await shell.waitLine(
      (l) => l.contains('FILE_QUEUED '),
    )).split('FILE_QUEUED ').last.trim();
    await waitFor(() async {
      final row = await msg(aRoot, b, id);
      return row != null && row.filePartsDone > 0 && row.filePartsDone < 16;
    });
    final firstProgress = (await msg(aRoot, b, id))!.filePartsDone;
    await quit(shell);
    shell = await startAlice();
    await waitFor(() async {
      final files = await Directory(
        '$aRoot/files',
      ).list().where((e) => e is Directory).cast<Directory>().toList();
      if (files.length != 1) return false;
      final journal =
          jsonDecode(
                await File('${files.single.path}/meta.json').readAsString(),
              )
              as Map<String, dynamic>;
      final replicas = journal['replicas'] as Map<String, dynamic>;
      return replicas.length == 2 &&
          replicas.values.every((v) => (v as List).length == 16);
    });
    await waitFor(
      () async => (await msg(bRoot, a, id))?.state == 'file_offered',
    );
    var incompleteRejected = false;
    try {
      await rust.attachmentBytes(root: bRoot, labIps: ips, peer: a, id: id);
    } catch (_) {
      incompleteRejected = true;
    }
    t.check(incompleteRejected, 'Unaccepted file unexpectedly readable');
    final stored = await msg(aRoot, b, id);
    t.check(
      stored?.state == 'file_waiting_accept',
      'Storage confused with completion',
    );
    t.check(
      (await Directory('$bRoot/files').list().toList()).isEmpty,
      'Recipient allocated file before acceptance',
    );
    await rust.acceptLargeFile(
      root: bRoot,
      labIps: ips,
      peer: a,
      id: id,
      fileNodes: spools,
    );
    await waitFor(() async {
      final row = await msg(bRoot, a, id);
      return row != null && row.filePartsDone > 0 && row.filePartsDone < 16;
    });
    final receiveProgress = (await msg(bRoot, a, id))!.filePartsDone;
    await rust.stopSession(root: bRoot);
    await spoolChildren.first.stop();
    await startBob();
    await waitFor(
      () async => (await msg(bRoot, a, id))?.state == 'file_received',
    );
    final received = await rust.attachmentBytes(
      root: bRoot,
      labIps: ips,
      peer: a,
      id: id,
    );
    t.check(
      base64Encode(received) == base64Encode(data),
      '1 MiB file bytes differ',
    );
    await waitFor(
      () async => (await msg(aRoot, b, id))?.state == 'file_delivered',
    );
    stdout.writeln(
      'PASS 1 MiB CLI -> FRB; sender restart at $firstProgress/16, receiver restart at $receiveProgress/16, one file node lost, exact bytes, signed completion',
    );
    final reply = Uint8List.fromList(
      List<int>.generate(131073, (i) => (i * 13) % 256),
    );
    final replyId = await rust.prepareLargeFile(
      root: bRoot,
      labIps: ips,
      peer: a,
      name: 'reply.bin',
      bytes: reply,
      fileNodes: spools,
    );
    await rust.wakeSession(root: bRoot);
    await waitFor(
      () async => (await msg(aRoot, b, replyId))?.state == 'file_offered',
    );
    shell.line('/accept-file $replyId');
    await shell.waitLine((l) => l.contains('FILE_ACCEPTED'));
    await waitFor(
      () async => (await msg(aRoot, b, replyId))?.state == 'file_received',
    );
    final dest = File('${dir.path}/reply-saved.bin');
    shell.line('/save $replyId ${dest.path}');
    await shell.waitLine((l) => l.contains('Attachment saved'));
    t.check(
      base64Encode(await dest.readAsBytes()) == base64Encode(reply),
      'Reverse file mismatch',
    );
    await waitFor(
      () async => (await msg(bRoot, a, replyId))?.state == 'file_delivered',
    );
    final cancelId = await rust.prepareLargeFile(
      root: bRoot,
      labIps: ips,
      peer: a,
      name: 'cancel.bin',
      bytes: reply,
      fileNodes: spools,
    );
    await rust.wakeSession(root: bRoot);
    await waitFor(
      () async => (await msg(aRoot, b, cancelId))?.state == 'file_offered',
    );
    shell.line('/cancel-file $cancelId');
    await shell.waitLine((l) => l.contains('FILE_CANCELLED'));
    await waitFor(
      () async => (await msg(bRoot, a, cancelId))?.state == 'file_cancelled',
    );
    stdout.writeln(
      'PASS reverse 131073-byte file with exact save and signed recipient cancellation of separate offer',
    );

    // Old contact may still allow storing until recipient updates policy.
    // Queue while Bob is offline; remove Bob's local acceptance before sync.
    await rust.stopSession(root: bRoot);
    await quit(shell);
    final oldId = await rust.prepareMessage(
      root: aRoot,
      labIps: ips,
      peer: b,
      text: 'revoked-old-packet',
    );
    final oldStatus = await rust.dispatchMessage(
      root: aRoot,
      labIps: ips,
      id: oldId,
      bootstrap: [],
    );
    t.check(
      oldStatus.state == 'stored_awaiting_receipt',
      'Offline fixture not stored',
    );
    final charlieId = await rust.prepareMessage(
      root: cRoot,
      labIps: ips,
      peer: b,
      text: 'unrelated-friend-still-delivered',
    );
    await rust.dispatchMessage(
      root: cRoot,
      labIps: ips,
      id: charlieId,
      bootstrap: [],
    );
    await rust.revokeFriend(root: bRoot, labIps: ips, peer: a, block: true);
    await rust.syncInbox(root: bRoot, labIps: ips);
    t.check(
      (await rust.conversations(
        root: bRoot,
        labIps: ips,
      )).every((row) => row.peer != a),
      'Blocked peer still visible',
    );
    t.check(
      !(await rust.history(
        root: bRoot,
        labIps: ips,
        peer: a,
      )).any((m) => m.text == 'revoked-old-packet'),
      'Revoked packet committed',
    );
    t.check(
      (await msg(bRoot, c, charlieId))?.state == 'received',
      'Unrelated friend was blocked by old ciphertext',
    );
    final oldReceipt = await rust.refreshMessage(
      root: aRoot,
      labIps: ips,
      id: oldId,
    );
    t.check(oldReceipt.state != 'delivered', 'Discard falsely acknowledged');
    final staleId = await rust.prepareMessage(
      root: aRoot,
      labIps: ips,
      peer: b,
      text: 'revoked-new-packet-using-stale-card',
    );
    final staleStatus = await rust.dispatchMessage(
      root: aRoot,
      labIps: ips,
      id: staleId,
      bootstrap: [],
    );
    t.check(
      staleStatus.storageReceipts == 0 && staleStatus.state == 'pending',
      'Updated mailbox policy allowed stale authorization',
    );
    await rust.reopenFriend(root: bRoot, labIps: ips, peer: a);
    t.check(
      (await rust.conversations(
        root: bRoot,
        labIps: ips,
      )).every((row) => row.peer != a),
      'Reopen restored old friend',
    );
    stdout.writeln(
      'PASS revocation: old queued packet discarded without delivery proof, unrelated friend received, updated mailbox rejects stale card, reopen does not restore friend',
    );
  } finally {
    await rust.stopSession(root: bRoot);
    for (final c in children.reversed) {
      await c.stop();
    }
    await dir.delete(recursive: true);
    RustLib.dispose();
  }
}
