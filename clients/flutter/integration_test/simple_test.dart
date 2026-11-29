import 'dart:io';

import 'package:flutter_riverpod/flutter_riverpod.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:p2pchat_client/main.dart';
import 'package:p2pchat_client/app/chat_controller.dart';
import 'package:p2pchat_client/src/rust/api/simple.dart' as rust;
import 'package:p2pchat_client/src/rust/frb_generated.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(() async => await RustLib.init());

  testWidgets('Bundled Rust bridge: verified contact and encrypted history', (
    tester,
  ) async {
    final dir = await Directory.systemTemp.createTemp('p2pchat-macos-it-');
    addTearDown(() async {
      await dir.delete(recursive: true);
    });
    final aliceRoot = '${dir.path}/alice';
    final bobRoot = '${dir.path}/bob';
    const ips = <String>[];
    final alice = await rust.localPeer(root: aliceRoot, labIps: ips);
    final bob = await rust.localPeer(root: bobRoot, labIps: ips);
    final mailbox = await rust.localPeer(
      root: '${dir.path}/mailbox',
      labIps: ips,
    );
    expect(alice, isNot(bob));
    expect(await rust.localPeer(root: aliceRoot, labIps: ips), alice);
    final contact = await rust.createDescriptor(
      root: bobRoot,
      labIps: ips,
      mailboxes: ['/ip4/127.0.0.1/tcp/9/p2p/$mailbox'],
      senders: [alice],
    );
    expect(
      await rust.importDescriptor(
        root: aliceRoot,
        labIps: ips,
        expectedPeer: bob,
        descriptor: contact,
      ),
      bob,
    );
    final peers = await rust.conversations(root: aliceRoot, labIps: ips);
    expect(peers.single.canSend, true);
    const text = 'native-bridge-encrypted-history-fixture';
    final id = await rust.prepareMessage(
      root: aliceRoot,
      labIps: ips,
      peer: bob,
      text: text,
    );
    final history = await rust.history(root: aliceRoot, labIps: ips, peer: bob);
    expect(history.single.id, id);
    expect(history.single.text, text);
    expect(history.single.state, 'pending');
    final bytes = await File('$aliceRoot/outbox.db').readAsBytes();
    expect(String.fromCharCodes(bytes).contains(text), false);
    await tester.pumpWidget(
      ProviderScope(
        overrides: [
          chatProvider.overrideWith((ref) {
            final controller = ChatController(rootOverride: '${dir.path}/ui');
            Future.microtask(controller.initialize);
            return controller;
          }),
        ],
        child: const P2PChatApp(),
      ),
    );
    // Fresh GUI must register/unlock before starting chat.
    for (var i = 0; i < 80; i++) {
      await tester.pump(const Duration(milliseconds: 100));
      if (find.text('创建分布式账号').evaluate().isNotEmpty) break;
    }
    expect(find.text('创建分布式账号'), findsOneWidget);
    expect(find.text('开始一个分布式会话'), findsNothing);
    expect(find.byType(TextField), findsNWidgets(2));
    expect(find.text('创建账号'), findsNothing);
    await tester.tap(find.text('下一步'));
    await tester.pump();
    expect(find.text('创建账号'), findsNothing);
    expect(await File('${dir.path}/ui/vault.json').exists(), false);
    await tester.enterText(find.byType(TextField).at(0), 'test-vault');
    await tester.enterText(find.byType(TextField).at(1), '测试用户');
    await tester.tap(find.text('下一步'));
    await tester.pumpAndSettle();
    expect(find.text('测试用户 · @test-vault'), findsOneWidget);
    final fields = find.byType(TextField);
    expect(fields, findsNWidgets(2));
    await tester.enterText(fields.at(0), 'fixture-only-password-2026');
    await tester.enterText(fields.at(1), 'fixture-only-password-2026');
    await tester.ensureVisible(find.text('创建账号'));
    await tester.tap(find.text('创建账号'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('确认启用'));
    for (var i = 0; i < 100; i++) {
      await tester.pump(const Duration(milliseconds: 100));
      if (find.text('开始一个分布式会话').evaluate().isNotEmpty) break;
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
    final info = await rust.vaultInfo(root: '${dir.path}/ui');
    expect(info.state, 'unlocked');
    expect(info.plaintextRemaining, false);
    expect(await File('${dir.path}/ui/identity.key').exists(), false);
    expect(await File('${dir.path}/ui/registration-v1.json').exists(), true);
    expect(find.text('P2PChat'), findsOneWidget);
    expect(find.text('开始一个分布式会话'), findsOneWidget);
    expect(
      (await rust.localHandle(
        root: '${dir.path}/ui',
        labIps: ips,
      )).startsWith('test-vault#'),
      true,
    );
  });
}
