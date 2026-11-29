// CLI/FRB, independent private nodes, fresh unconnected identities.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';
import 'package:p2pchat_client/src/rust/api/simple.dart' as rust;
import 'package:p2pchat_client/src/rust/frb_generated.dart';
import 'cli_interop_smoke.dart' as t;

Future<void> main() async {
  final cli = Platform.environment['P2PCHAT_CLI']!;
  final library = Platform.environment['P2PCHAT_BRIDGE_LIB']!;
  await RustLib.init(externalLibrary: ExternalLibrary.open(library));
  final dir = await Directory.systemTemp.createTemp('p2pchat-network-friends-');
  final children = <t.Child>[];
  final aliceRoot = '${dir.path}/alice';
  final bobRoot = '${dir.path}/bob';
  final duplicateRoot = '${dir.path}/duplicate';
  const ips = <String>[];
  Future<String> invoke(List<String> args) async {
    final p = await Process.run(cli, args);
    t.check(p.exitCode == 0, '${p.stderr}');
    return (p.stdout as String).trim();
  }

  Future<t.Child> spawn(List<String> args) async {
    final child = t.Child(await Process.start(cli, args));
    children.add(child);
    return child;
  }

  Future<void> quit(t.Child child) async {
    child.line('/quit');
    t.check(
      await child.process.exitCode.timeout(const Duration(seconds: 10)) == 0,
      'CLI quit failed',
    );
  }

  try {
    final a = await invoke(['terminal', 'id', '--data-dir', aliceRoot]);
    final b = await rust.localPeer(root: bobRoot, labIps: ips);
    final c = await rust.localPeer(root: duplicateRoot, labIps: ips);
    await rust.setUsername(root: aliceRoot, labIps: ips, username: 'alice-net');
    final bHandle = await rust.setUsername(
      root: bobRoot,
      labIps: ips,
      username: 'same-name',
    );
    final cHandle = await rust.setUsername(
      root: duplicateRoot,
      labIps: ips,
      username: 'same-name',
    );
    await rust.setDisplayName(
      root: aliceRoot,
      labIps: ips,
      displayName: '测试发送者',
    );
    await rust.setDisplayName(root: bobRoot, labIps: ips, displayName: '同名用户');
    await rust.setDisplayName(
      root: duplicateRoot,
      labIps: ips,
      displayName: '同名用户',
    );
    final mailboxes = <String>[];
    for (var i = 0; i < 2; i++) {
      final m = await spawn([
        '--identity',
        '${dir.path}/mail$i.key',
        'mailbox-serve',
        '--db',
        '${dir.path}/mail$i.db',
        '--recipient',
        a,
        '--recipient',
        b,
        '--recipient',
        c,
        '--allow',
        a,
        '--allow',
        b,
        '--allow',
        c,
      ]);
      mailboxes.add(
        (await m.waitLine(
          (l) => l.startsWith('MAILBOX_LISTEN '),
        )).substring(15),
      );
    }
    final social = <String>[];
    final helpers = <t.Child>[];
    for (var i = 0; i < 2; i++) {
      final n = await spawn([
        '--identity',
        '${dir.path}/social$i.key',
        'social-serve',
        '--db',
        '${dir.path}/social$i.db',
        '--allow',
        a,
        '--allow',
        b,
        '--allow',
        c,
      ]);
      helpers.add(n);
      social.add(
        (await n.waitLine((l) => l.startsWith('SOCIAL_LISTEN '))).substring(14),
      );
    }
    await invoke([
      'terminal',
      'share',
      '--data-dir',
      aliceRoot,
      for (final m in mailboxes) ...['--mailbox', m],
    ]);
    for (final root in [bobRoot, duplicateRoot]) {
      await rust.createDescriptor(
        root: root,
        labIps: ips,
        mailboxes: mailboxes,
        senders: [],
      );
      await rust.startSessionSocial(
        root: root,
        labIps: ips,
        bootstrap: [],
        relays: [],
        socialNodes: social,
      );
    }
    final cfg = File('${dir.path}/chat.json');
    await cfg.writeAsString(
      jsonEncode({'listen': '/ip4/127.0.0.1/tcp/0', 'social': social}),
    );
    Future<t.Child> startAlice() async {
      final s = await spawn([
        'terminal',
        'chat',
        '--lab-unregistered',
        '--data-dir',
        aliceRoot,
        '--config',
        cfg.path,
      ]);
      await s.waitLine((l) => l.contains('CHAT_READY'));
      return s;
    }

    var shell = await startAlice();
    await t.until(() async {
      final rows = await rust.findUsers(
        root: aliceRoot,
        labIps: ips,
        socialNodes: social,
        query: 'same-name',
      );
      return rows.map((r) => r.handle).toSet().containsAll([
            bHandle,
            cHandle,
          ]) &&
          rows.length == 2;
    });
    final byDisplay = await rust.findUsers(
      root: aliceRoot,
      labIps: ips,
      socialNodes: social,
      query: '同名用户',
    );
    t.check(
      byDisplay.length == 2 &&
          byDisplay.every((r) => r.displayName == '同名用户') &&
          byDisplay.map((r) => r.handle).toSet().containsAll([
            bHandle,
            cHandle,
          ]),
      'Signed duplicate display-name search mismatch',
    );
    stdout.writeln(
      'PASS signed Unicode display name; identical username and display name still resolve two distinct PeerIDs',
    );
    shell.line('/find same-name');
    await shell.waitLine((l) => l.contains('USER_FOUND $bHandle'));
    await shell.waitLine((l) => l.contains('USER_FOUND $cHandle'));
    t.check(
      (await rust.findUsers(
            root: aliceRoot,
            labIps: ips,
            socialNodes: social,
            query: b,
          )).single.handle ==
          bHandle,
      'PeerID lookup mismatch',
    );
    stdout.writeln(
      'PASS duplicate username search returns two authenticated identities; exact PeerID lookup',
    );
    await rust.stopSession(root: bobRoot);
    await rust.stopSession(root: duplicateRoot);
    shell.line('/add $bHandle');
    final first = (await shell.waitLine(
      (l) => l.contains('REQUEST_QUEUED'),
    )).split('REQUEST_QUEUED ').last.split(' ').first;
    // Persisted request queue survives sender shutdown, while recipient offline.
    await quit(shell);
    shell = await startAlice();
    await t.until(() async {
      final files = await Directory('$aliceRoot/social-queue')
          .list()
          .where((e) => e is File && e.path.endsWith('.json'))
          .cast<File>()
          .toList();
      if (files.isEmpty) return false;
      final q =
          jsonDecode(await files.first.readAsString()) as Map<String, dynamic>;
      return (q['stored'] as List).length == 2;
    });
    t.check(
      (await rust.friendRequests(root: bobRoot, labIps: ips)).isEmpty,
      'Offline recipient unexpectedly imported request',
    );
    await helpers.first.stop();
    await rust.startSessionSocial(
      root: bobRoot,
      labIps: ips,
      bootstrap: [],
      relays: [],
      socialNodes: social,
    );
    await t.until(
      () async => (await rust.friendRequests(
        root: bobRoot,
        labIps: ips,
      )).any((r) => r.id == first && r.state == 'pending'),
    );
    t.check(
      (await rust.conversations(root: bobRoot, labIps: ips)).isEmpty,
      'Request auto-authorized recipient',
    );
    await rust.networkFriendDecision(
      root: bobRoot,
      labIps: ips,
      id: first,
      accept: false,
    );
    await t.until(
      () async => (await rust.friendRequests(
        root: aliceRoot,
        labIps: ips,
      )).any((r) => r.id == first && r.state == 'rejected'),
    );
    t.check(
      (await rust.conversations(root: aliceRoot, labIps: ips)).isEmpty,
      'Rejection created a friend',
    );
    stdout.writeln(
      'PASS sender restart, offline recipient, one social node unavailable, automatic rejection',
    );
    shell.line('/add $bHandle');
    final second = await (() async {
      for (var i = 0; i < 200; i++) {
        final rows = await rust.friendRequests(root: bobRoot, labIps: ips);
        for (final r in rows) {
          if (r.id != first && r.state == 'pending') return r.id;
        }
        await Future<void>.delayed(const Duration(milliseconds: 250));
      }
      throw StateError('Second request not received');
    })();
    await rust.networkFriendDecision(
      root: bobRoot,
      labIps: ips,
      id: second,
      accept: true,
    );
    await t.until(
      () async => (await rust.friendRequests(
        root: aliceRoot,
        labIps: ips,
      )).any((r) => r.id == second && r.state == 'accepted'),
    );
    t.check(
      (await rust.conversations(root: aliceRoot, labIps: ips)).single.peer == b,
      'Applicant missing friend',
    );
    t.check(
      (await rust.conversations(root: bobRoot, labIps: ips)).single.peer == a,
      'Approver missing friend',
    );
    t.check(
      (await rust.conversations(
            root: aliceRoot,
            labIps: ips,
          )).single.displayName ==
          '同名用户',
      'Signed recipient display name missing',
    );
    t.check(
      (await rust.conversations(
            root: bobRoot,
            labIps: ips,
          )).single.displayName ==
          '测试发送者',
      'Signed applicant display name missing',
    );
    shell.line('/chat same-name');
    await shell.waitLine((l) => l.contains('SELECTED_PEER $b'));
    shell.line('network-friend-live-chat-fixture-你好');
    await t.until(
      () async => (await rust.history(root: bobRoot, labIps: ips, peer: a)).any(
        (m) => !m.outgoing && m.text == 'network-friend-live-chat-fixture-你好',
      ),
    );
    final response = await rust.prepareMessage(
      root: bobRoot,
      labIps: ips,
      peer: a,
      text: 'approved-reply-你好',
    );
    await rust.wakeSession(root: bobRoot);
    await shell.waitLine((l) => l.contains('[received] approved-reply-你好'));
    await t.until(
      () async => (await rust.history(
        root: bobRoot,
        labIps: ips,
        peer: a,
      )).any((m) => m.id == response && m.state == 'delivered'),
    );
    t.check(
      (await rust.conversations(root: duplicateRoot, labIps: ips)).isEmpty,
      'Wrong same-name identity acquired friend',
    );
    for (var i = 0; i < 2; i++) {
      final bytes = await File('${dir.path}/social$i.db').readAsBytes();
      final data = String.fromCharCodes(bytes);
      t.check(
        !data.contains('p2pchat/friend-request') &&
            !data.contains('"contact"') &&
            !data.contains('network-friend-live-chat-fixture'),
        'Control payload plaintext on social node',
      );
    }
    t.check(
      !shell.logs.any(
        (l) => l.contains('FETCH_COMPLETE') || l.contains('ROUTE_PUT_ACK'),
      ),
      'Background logs leaked',
    );
    await quit(shell);
    stdout.writeln(
      'PASS automatic accepted response, reciprocal friend activation without manual restart, encrypted two-way text and receipt',
    );
  } finally {
    await rust.stopSession(root: bobRoot);
    await rust.stopSession(root: duplicateRoot);
    for (final child in children.reversed) {
      await child.stop();
    }
    await dir.delete(recursive: true);
    RustLib.dispose();
  }
}
