import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:p2pchat_go_client/desktop_attention.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:p2pchat_go_client/go_rpc.dart';
import 'package:p2pchat_go_client/account_directory.dart';
import 'package:p2pchat_go_client/main.dart';
import 'package:p2pchat_go_client/network_ui.dart';

Finder field(String label) => find.byWidgetPredicate(
  (w) => w is TextField && w.decoration?.labelText == label,
);
Future<void> until(
  WidgetTester tester,
  String reason,
  bool Function() ready,
) async {
  final deadline = DateTime.now().add(const Duration(seconds: 35));
  do {
    await tester.pump(const Duration(milliseconds: 80));
    if (ready()) return;
    await Future<void>.delayed(const Duration(milliseconds: 80));
  } while (DateTime.now().isBefore(deadline));
  fail('Native UI timed out: $reason');
}

Future<void> visible(WidgetTester tester, Finder finder, String reason) =>
    until(tester, reason, () => finder.evaluate().isNotEmpty);
Future<void> tap(WidgetTester tester, Finder finder, String reason) async {
  await visible(tester, finder, reason);
  await tester.ensureVisible(finder);
  await until(tester, '$reason: actionable', () {
    if (finder.hitTestable().evaluate().length != 1) return false;
    final widget = tester.widget(finder);
    if (widget is ButtonStyleButton) return widget.onPressed != null;
    if (widget is IconButton) return widget.onPressed != null;
    return true;
  });
  await tester.tap(finder.hitTestable());
  await tester.pump(const Duration(milliseconds: 400));
}

void main() {
  final binding = IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  WidgetController.hitTestWarningShouldBeFatal = true;
  // The standalone signed fixture app is launched by our bounded shell
  // harness, not the production entry point. Its status is authoritative.
  if (const bool.fromEnvironment('P2PCHAT_STANDALONE_NATIVE_TEST')) {
    unawaited(
      binding.allTestsPassed.future.then((passed) async {
        stdout.writeln(
          passed ? 'P2PCHAT_NATIVE_GUI_PASS' : 'P2PCHAT_NATIVE_GUI_FAIL',
        );
        await stdout.flush();
        exit(passed ? 0 : 1);
      }),
    );
  }

  testWidgets(
    'native sandbox runner uses bundled core for real chat',
    (tester) async {
      final dir = await Directory.systemTemp.createTemp('p2pchat-native-gui-');
      final engines = <GoRpc>[];
      final aPath = '${dir.path}/alice';
      const pw = 'test1234';
      Future<GoRpc> make() async {
        final engine = await GoRpc.start();
        engines.add(engine);
        return engine;
      }

      GoRpc? alice;
      try {
        final bob = await make();
        await bob.call('register_account', {
          'dir': '${dir.path}/bob',
          'name': 'bob',
          'display': 'Bob',
          'password': pw,
        });
        final bm = await bob.call('account_mode') as Map;
        expect(bm['DeviceCount'], 1);
        await tester.pumpWidget(
          P2PChatApp(
            initialProfile: aPath,
            engineFactory: () async => alice = await make(),
          ),
        );
        await tap(tester, find.text('注册'), 'registration switch');
        await tester.enterText(field('用户名（小写字母开头，3–24 字符）'), 'alice');
        await tester.enterText(field('显示名称'), 'Alice');
        await tester.enterText(field('密码（至少 8 个字符）'), pw);
        await tester.enterText(field('再次输入密码'), pw);
        await tap(tester, find.text('注册并登录'), 'create profile');
        await visible(tester, find.text('开始安全聊天'), 'registered chat screen');
        stdout.writeln('NATIVE_STEP registered');
        final a = await alice!.call('account') as Map;
        expect(a['Username'], 'alice');
        final am = await alice!.call('account_mode') as Map;
        expect(am['DeviceCount'], 1);
        expect(am['ManagedAuthority'], true);
        final aId = am['Account'] as String, bId = bm['Account'] as String;
        expect(aId, isNot(a['Peer']));
        final request =
            await alice!.call('invite_create', {
                  'text': 'friend',
                  'peer': bId,
                  'password': pw,
                })
                as String;
        final preview =
            await bob.call('invite_preview', {'contact': request}) as Map;
        final reply =
            await bob.call('invite_apply', {
                  'contact': request,
                  'peer': preview['Peer'],
                  'text': preview['Digest'],
                  'password': pw,
                })
                as Map;
        final invitation = reply['Code'] as String;
        // Confirm real signed invitation in the actual Flutter UI.
        await tap(tester, find.text('导入邀请开始聊天'), 'import invitation');
        await visible(tester, field('邀请代码'), 'invitation input');
        await tester.enterText(field('邀请代码'), invitation);
        await tap(tester, find.text('检查邀请'), 'preview verified invitation');
        await visible(tester, find.text(bId), 'verified peer');
        expect(
          tester
              .widget<FilledButton>(find.widgetWithText(FilledButton, '确认授权'))
              .onPressed,
          isNull,
        );
        await tap(
          tester,
          find.byType(CheckboxListTile),
          'fingerprint confirmation',
        );
        await tap(tester, find.text('确认授权'), 'apply invitation');
        await visible(tester, find.byTooltip('发送文件'), 'conversation open');
        stdout.writeln('NATIVE_STEP invitation verified');
        final cfg = {
          ...defaultNetworkConfig(),
          'listen': '/ip4/127.0.0.1/udp/0/quic-v1',
        };
        final bRuntime = await bob.call('start', {'network': cfg}) as Map;
        final route = (bRuntime['Addresses'] as List).first as String;
        await tap(tester, find.byTooltip('网络配置'), 'network form');
        await tester.enterText(
          find.byKey(const ValueKey('network-listen')),
          cfg['listen'] as String,
        );
        final connection = find.byKey(const ValueKey('network-connect'));
        await tester.ensureVisible(connection);
        await tester.enterText(connection, route);
        await tap(
          tester,
          find.byKey(const ValueKey('network-check')),
          'preflight',
        );
        await tap(
          tester,
          find.byKey(const ValueKey('network-confirm')),
          'save settings',
        );
        await visible(tester, find.text('启动'), 'stopped state');
        expect((await alice!.call('runtime') as Map)['Running'], false);
        await tap(tester, find.text('启动'), 'start real core');
        await visible(tester, find.text('停止'), 'running state');
        stdout.writeln('NATIVE_STEP network started');
        final input = find.byWidgetPredicate(
          (w) => w is TextField && w.decoration?.hintText == '输入消息，离线时自动排队',
        );
        await until(
          tester,
          'composer enabled',
          () =>
              input.evaluate().length == 1 &&
              tester.widget<TextField>(input).enabled != false,
        );
        await tester.enterText(input, 'native-sandbox-message');
        await tester.pump(const Duration(milliseconds: 350));
        stdout.writeln(
          'NATIVE_STEP composer entered, view size=${tester.view.physicalSize}, scale=${tester.view.devicePixelRatio}',
        );
        await tap(
          tester,
          find.widgetWithText(FilledButton, '发送'),
          'send message',
        );
        final deadline = DateTime.now().add(const Duration(seconds: 25));
        bool received = false;
        while (DateTime.now().isBefore(deadline)) {
          final history = await bob.call('history', {'peer': aId}) as List;
          if (history.any((m) => m['Text'] == 'native-sandbox-message')) {
            received = true;
            break;
          }
          await tester.pump(const Duration(milliseconds: 100));
        }
        expect(received, true, reason: 'real QUIC message reaches peer');
        stdout.writeln('NATIVE_STEP message received');
        await visible(
          tester,
          find.text('全部有效设备已送达'),
          'signed delivery displayed',
        );
        // Transfer a real fixture from Bob. The GUI performs consent;
        // verified export is checked through the same bundled helper.
        final source = File('${dir.path}/native-fixture.bin');
        final payload = List<int>.generate(73123, (i) => i % 251);
        await source.writeAsBytes(payload, flush: true);
        final transfer =
            await bob.call('file_send', {'peer': aId, 'path': source.path})
                as String;
        await tap(tester, find.text('接受文件'), 'incoming file consent');
        final end = DateTime.now().add(const Duration(seconds: 35));
        bool complete = false;
        while (DateTime.now().isBefore(end)) {
          final files = await alice!.call('files') as List;
          if (files.any(
            (f) =>
                f['ID'] == transfer &&
                ['received', 'confirmed'].contains(f['State']),
          )) {
            complete = true;
            break;
          }
          await tester.pump(const Duration(milliseconds: 100));
        }
        expect(complete, true, reason: 'accepted file completed');
        final exported = File('${dir.path}/verified-export.bin');
        await alice!.call('file_save', {
          'peer': bId,
          'transfer': transfer,
          'path': exported.path,
        });
        expect(await exported.readAsBytes(), payload);
        await expectLater(
          alice!.call('file_save', {
            'peer': bId,
            'transfer': transfer,
            'path': exported.path,
          }),
          throwsA(anything),
        );
        await tap(tester, find.byTooltip('退出登录'), 'lock account');
        await visible(tester, find.text('登录账户'), 'locked screen');
        await tester.enterText(field('密码'), pw);
        await tap(tester, find.text('登录账户'), 'reopen local account');
        await visible(
          tester,
          find.text('启动'),
          'network remains stopped after unlock',
        );
        final loaded = await alice!.call('network_load') as Map;
        expect((await alice!.call('account_mode') as Map)['Account'], aId);
        expect(loaded['listen'], cfg['listen']);
        expect(loaded['connect'], [route]);
        expect((await alice!.call('runtime') as Map)['Running'], false);
        await tap(tester, find.byTooltip('退出登录'), 'final lock');
        await visible(tester, find.text('登录账户'), 'closed session');
        stdout.writeln(
          'Native fixture: real signed invites, QUIC chat and receipt, file consent and verified non-overwriting export, encrypted settings restored without automatic network start.',
        );
      } finally {
        await tester.pumpWidget(const SizedBox.shrink());
        for (final engine in engines.reversed) {
          await engine.close();
        }
        await dir.delete(recursive: true);
      }
    },
    timeout: const Timeout(Duration(minutes: 4)),
  );
  testWidgets(
    'native menu bar, dock badge, background close, and session cleanup',
    (tester) async {
      const channel = MethodChannel('org.meshletter/desktop_attention');
      final bridge = MacAttentionBridge();
      await bridge.clear();
      stdout.writeln('NATIVE_ATTENTION_STEP clear');
      final session = attentionToken();
      try {
        final status = await bridge.configure(
          session,
          const NotificationPolicy(background: true),
        );
        expect(status.tray, true);
        stdout.writeln('NATIVE_ATTENTION_STEP configured');
        expect(
          await bridge.post(session, attentionToken()),
          false,
          reason: 'disabled notifications never post',
        );
        await bridge.badge(session, 12);
        final before = await channel.invokeMapMethod<String, dynamic>('status');
        expect(before?['badge'], 12);
        expect(before?['tray'], true);
        stdout.writeln('NATIVE_ATTENTION_STEP badge');
        expect(
          await channel.invokeMethod<bool>('fixture_window', {'hide': true}),
          false,
        );
        final hidden = await bridge.status();
        expect(hidden.focused, false);
        expect(hidden.tray, true);
        stdout.writeln('NATIVE_ATTENTION_STEP hidden');
        expect(
          await channel.invokeMethod<bool>('fixture_window', {'hide': false}),
          true,
        );
        stdout.writeln('NATIVE_ATTENTION_STEP reopened');
        await bridge.clear();
        final cleared = await channel.invokeMapMethod<String, dynamic>(
          'status',
        );
        expect(cleared?['tray'], false);
        expect(cleared?['badge'], 0);
        await bridge.badge(session, 99);
        expect(
          (await channel.invokeMapMethod<String, dynamic>('status'))?['badge'],
          0,
        );
        stdout.writeln(
          'NATIVE_ATTENTION_PASS: real menu bar item, Dock badge, close-to-background and reopen, disabled posting and stale-session rejection. No OS permission requested.',
        );
      } finally {
        await bridge.clear();
      }
    },
    timeout: const Timeout(Duration(seconds: 45)),
  );
  testWidgets(
    'native two encrypted account profiles switch through settings and persist the chooser',
    (tester) async {
      final root = await Directory.systemTemp.createTemp(
        'meshletter-native-accounts-',
      );
      final directory = FileAccountDirectory(root);
      final engines = <GoRpc>[];
      Future<GoRpc> make() async {
        final e = await GoRpc.start();
        engines.add(e);
        return e;
      }

      final aPath = '${directory.profilesPath}/alice';
      final bPath = '${directory.profilesPath}/bob';
      const aPw = 'native-alice-password', bPw = 'native-bob-password';
      String? aPeer, bPeer;
      GoRpc? current;
      try {
        await directory.load();
        for (final record in [
          (aPath, 'alice', 'Alice Native', aPw),
          (bPath, 'bob', 'Bob Native', bPw),
        ]) {
          final e = await make();
          final profile =
              await e.call('register_account', {
                    'dir': record.$1,
                    'name': record.$2,
                    'display': record.$3,
                    'password': record.$4,
                  })
                  as Map;
          await directory.remember(
            LocalAccountEntry(
              path: record.$1,
              username: profile['Username'] as String,
              display: profile['DisplayName'] as String,
              device: profile['Peer'] as String,
            ),
          );
          final a = record.$2 == 'alice';
          if (a) {
            aPeer = profile['Peer'] as String;
          } else {
            bPeer = profile['Peer'] as String;
          }
          await e.call('notification_settings', {
            'notifications': NotificationPolicy(dnd: !a).toJson(),
          });
          final config = defaultNetworkConfig()
            ..['listen'] = a
                ? '/ip4/127.0.0.1/tcp/0'
                : '/ip4/127.0.0.1/udp/0/quic-v1';
          await e.call('network_save', {'network': config});
          await e.close();
        }
        expect(aPeer, isNot(bPeer));
        await tester.pumpWidget(
          P2PChatApp(
            initialProfile: aPath,
            accountDirectory: directory,
            attentionBridge: NoDesktopAttention(),
            engineFactory: () async => current = await make(),
          ),
        );
        await tester.enterText(field('密码'), aPw);
        await tap(tester, find.text('登录账户'), 'login Alice');
        await visible(tester, find.text('开始安全聊天'), 'Alice workspace');
        final old = current!;
        expect((await old.call('account') as Map)['Peer'], aPeer);
        await tap(tester, find.byTooltip('设置'), 'settings Alice');
        await tap(tester, find.text('账号管理'), 'account management');
        await visible(tester, find.text('Bob Native'), 'Bob entry');
        await tap(
          tester,
          find.byKey(ValueKey('switch-account-$bPath')),
          'switch to Bob',
        );
        await visible(tester, find.text('登录账户'), 'locked before Bob');
        await expectLater(old.call('account'), throwsA(anything));
        await tester.enterText(field('密码'), bPw);
        await tap(tester, find.text('登录账户'), 'login Bob');
        await visible(tester, find.text('开始安全聊天'), 'Bob workspace');
        expect((await current!.call('account') as Map)['Peer'], bPeer);
        expect(
          (await current!.call('notification_settings') as Map)['dnd'],
          true,
        );
        expect(
          (await current!.call('network_load') as Map)['listen'],
          '/ip4/127.0.0.1/udp/0/quic-v1',
        );
        expect((await directory.load()).last, bPath);
        await tap(tester, find.byTooltip('设置'), 'settings Bob');
        await tap(tester, find.text('账号管理'), 'manage Bob');
        await tap(
          tester,
          find.byKey(ValueKey('switch-account-$aPath')),
          'switch back Alice',
        );
        await visible(tester, find.text('登录账户'), 'locked before Alice');
        await tester.enterText(field('密码'), aPw);
        await tap(tester, find.text('登录账户'), 'reopen Alice');
        await visible(tester, find.text('开始安全聊天'), 'Alice restored');
        expect((await current!.call('account') as Map)['Peer'], aPeer);
        expect(
          (await current!.call('notification_settings') as Map)['dnd'],
          false,
        );
        expect(
          (await current!.call('network_load') as Map)['listen'],
          '/ip4/127.0.0.1/tcp/0',
        );
        expect((await directory.load()).last, aPath);
        await tap(tester, find.byTooltip('退出登录'), 'lock final account');
        await visible(tester, find.text('登录账户'), 'final lock');
        stdout.writeln(
          'NATIVE_MULTI_ACCOUNT_PASS: separate real vaults and child processes, settings-driven switch, independent network/notification policies, persistent catalog',
        );
      } finally {
        await tester.pumpWidget(const SizedBox.shrink());
        for (final e in engines.reversed) {
          await e.close();
        }
        await root.delete(recursive: true);
      }
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );
}
