import 'dart:async';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:p2pchat_go_client/go_rpc.dart';
import 'package:p2pchat_go_client/account_directory.dart';
import 'package:p2pchat_go_client/desktop_attention.dart';
import 'package:p2pchat_go_client/main.dart';
import 'package:p2pchat_go_client/network_ui.dart';

class FakeEngine implements LocalEngine {
  final calls = <(String, Map<String, dynamic>)>[];
  bool root = false;
  bool imported = false;
  List<Map<String, dynamic>> fixtureContacts = [];
  List<Map<String, dynamic>> fixtureIndex = [];
  List<Map<String, dynamic>> fixtureFiles = [];
  Map<String, List<Map<String, dynamic>>> fixtureHistory = {};
  Map<String, dynamic> presentation = {};
  Map<String, dynamic> notificationPrefs = const NotificationPolicy().toJson();

  bool running = false;
  bool rejectNextStart = false;
  bool rejectValidation = false;
  bool accountMode = true;
  Map<String, dynamic> lastConfig = defaultNetworkConfig();
  Map<String, dynamic> extraRuntime = {};
  Map<String, dynamic> runtime() => {
    'Running': running,
    'Connections': [],
    'RelayStatus': [],
    'DialStatus': [],
    'HolePunchEvents': [],
    ...extraRuntime,
  };
  @override
  Future<dynamic> call(
    String op, [
    Map<String, dynamic> args = const {},
  ]) async {
    calls.add((op, args));
    switch (op) {
      case 'register_account':
        accountMode = true;
        return {'DisplayName': 'Alice', 'Peer': 'local-verified-fingerprint'};
      case 'register_join':
        return {'DisplayName': 'Alice', 'Peer': 'local-verified-fingerprint'};
      case 'register_root':
        root = true;
        accountMode = false;
        return {'DisplayName': 'Root', 'Peer': 'root-verified-fingerprint'};
      case 'unlock':
        return {'DisplayName': 'Alice', 'Peer': 'local-verified-fingerprint'};
      case 'account_mode':
        return {
          'Enabled': accountMode,
          'AuthorityOnly': root,
          'Active': true,
          'ManagedAuthority': accountMode,
          'DeviceCount': 1,
          'Account': 'account-verified-fingerprint',
        };
      case 'contacts':
        if (fixtureContacts.isNotEmpty) return fixtureContacts;
        return imported
            ? [
                {'Peer': 'friend-verified-fingerprint', 'Status': 'active'},
              ]
            : [];
      case 'runtime':
        return runtime();
      case 'network_load':
        return lastConfig;
      case 'network_save':
        lastConfig = Map<String, dynamic>.from(args['network'] as Map);
        return lastConfig;
      case 'file_settings':
        return {};
      case 'notification_settings':
        if (args['notifications'] is Map) {
          notificationPrefs = Map<String, dynamic>.from(
            args['notifications'] as Map,
          );
        }
        return notificationPrefs;
      case 'conversation_presentation':
        return presentation;
      case 'conversation_present':
        presentation[args['peer'] as String] = args['presentation'];
        return presentation;
      case 'conversation_index':
        return fixtureIndex;
      case 'conversation_read':
        fixtureIndex = fixtureIndex
            .map((r) => r['Peer'] == args['peer'] ? {...r, 'Unread': 0} : r)
            .toList();
        return true;
      case 'queue':
        final peer = args['peer'] as String;
        fixtureHistory.putIfAbsent(peer, () => []).insert(0, {
          'ID': 'sent-${calls.length}',
          'Direction': 'outgoing',
          'Status': 'pending',
          'Text': args['text'],
          'Timestamp': DateTime.now().millisecondsSinceEpoch,
        });
        return 'sent';

      case 'network_validate':
        if (rejectValidation) throw StateError('测试：无效配置');
        return {
          'Config': args['network'],
          'Warnings': ['测试：核对节点身份'],
        };
      case 'start_saved':
        if (lastConfig['autoStart'] != true) return runtime();
        if (rejectNextStart) {
          rejectNextStart = false;
          throw StateError('测试：自动联网失败');
        }
        running = true;
        return runtime();
      case 'start':
        if (rejectNextStart) {
          rejectNextStart = false;
          throw StateError('测试：端口被占用');
        }
        running = true;
        lastConfig = Map<String, dynamic>.from(args['network'] as Map);
        return runtime();
      case 'stop':
        running = false;
        return runtime();
      case 'history':
        final list = fixtureHistory[args['peer']] ?? [];
        return list
            .skip(args['offset'] as int? ?? 0)
            .take(args['limit'] as int? ?? 100)
            .toList();
      case 'files':
        return fixtureFiles;
      case 'contact_link':
        return 'meshletter:contact:v1:fixture-account';
      case 'contact_preview':
        return 'friend-verified-fingerprint';
      case 'invite_create':
        return 'p2pchat:v1:fixture';
      case 'invite_link':
        return 'meshletter:invite:v1:fixture';
      case 'invite_preview':
        return {
          'Kind': 'mutual',
          'Peer': 'friend-verified-fingerprint',
          'Local': 'local-verified-fingerprint',
          'Expires': 1893456000000,
          'Digest': 'verified-invite-digest',
        };
      case 'invite_apply':
        imported = true;
        return {'Kind': 'mutual', 'Peer': 'friend-verified-fingerprint'};
      default:
        throw StateError('Unexpected $op');
    }
  }

  @override
  Future<void> close() async {}
}

class MemoryAccounts implements AccountDirectory {
  @override
  String get profilesPath => '/tmp/meshletter-fixture-profiles';
  final entries = <String, LocalAccountEntry>{};
  String? last;
  @override
  Future<AccountDirectorySnapshot> load() async =>
      AccountDirectorySnapshot(entries.values.toList(), last: last);
  @override
  Future<void> remember(LocalAccountEntry entry) async {
    entries[entry.path] = entry;
    last = entry.path;
  }
}

class AccountEngine extends FakeEngine {
  AccountEngine(this.entry, this.password, {this.closeGate});
  final LocalAccountEntry entry;
  final String password;
  final Future<void>? closeGate;
  bool closed = false;
  @override
  Future<dynamic> call(
    String op, [
    Map<String, dynamic> args = const {},
  ]) async {
    if (op == 'unlock' || op == 'register_account') {
      calls.add((op, args));
      if (args['password'] != password) throw StateError('密码错误');
      return {
        'Username': entry.username,
        'DisplayName': entry.display,
        'Peer': entry.device,
      };
    }
    return super.call(op, args);
  }

  @override
  Future<void> close() async {
    if (closeGate != null) await closeGate;
    closed = true;
    running = false;
  }
}

class FakeAttention extends NoDesktopAttention {
  @override
  bool get supported => true;
  bool focused = true;
  bool authorized = true;
  bool tray = false;
  String session = '';
  int count = 0;
  int requests = 0;
  final posted = <String>[];
  final removed = <String>[];
  void Function(String)? open;
  @override
  void setOpenHandler(void Function(String)? callback) {
    open = callback;
  }

  @override
  Future<AttentionStatus> configure(
    String session,
    NotificationPolicy policy,
  ) async {
    this.session = session;
    tray = policy.background;
    return status();
  }

  @override
  Future<AttentionStatus> status() async => AttentionStatus(
    focused: focused,
    permission: authorized ? 'authorized' : 'notDetermined',
    tray: tray,
  );
  @override
  Future<AttentionStatus> requestPermission() async {
    requests++;
    authorized = true;
    return status();
  }

  @override
  Future<bool> post(String session, String token) async {
    if (this.session != session) return false;
    posted.add(token);
    return true;
  }

  @override
  Future<void> remove(String session, List<String> tokens) async {
    removed.addAll(tokens);
  }

  @override
  Future<void> badge(String session, int count) async {
    if (this.session == session) this.count = count;
  }

  @override
  Future<void> clear() async {
    session = '';
    tray = false;
    count = 0;
  }
}

Finder field(String label) => find.byWidgetPredicate(
  (w) => w is TextField && w.decoration?.labelText == label,
);

Future<void> launch(
  WidgetTester tester,
  FakeEngine engine, {
  DesktopAttentionBridge? attention,
}) async {
  tester.view.physicalSize = const Size(1200, 1000);
  tester.view.devicePixelRatio = 1.0;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  await tester.pumpWidget(
    P2PChatApp(
      initialProfile: '/tmp/new-go-profile',
      engineFactory: () async => engine,
      attentionBridge: attention,
    ),
  );
  await tester.pumpAndSettle();
}

Future<void> cleanup(WidgetTester tester) async {
  await tester.pumpWidget(const SizedBox.shrink());
  await tester.pumpAndSettle();
}

void main() {
  testWidgets(
    'login shows only unlock fields; registration checks password confirmation',
    (tester) async {
      final engine = FakeEngine();
      await launch(tester, engine);
      expect(find.text('登录'), findsOneWidget);
      expect(find.text('注册'), findsOneWidget);
      expect(find.text('安全聊天 · 你的账户由自己保管'), findsOneWidget);
      expect(field('用户名（小写字母开头，3–24 字符）'), findsNothing);
      await tester.tap(find.text('注册'));
      await tester.pumpAndSettle();
      await tester.enterText(field('用户名（小写字母开头，3–24 字符）'), 'alice');
      await tester.enterText(field('显示名称'), 'Alice');
      await tester.enterText(field('密码（至少 8 个字符）'), 'test-only-password');
      await tester.enterText(field('再次输入密码'), 'mismatch');
      await tester.ensureVisible(find.text('注册并登录'));
      await tester.tap(find.text('注册并登录'));
      await tester.pumpAndSettle();
      expect(find.textContaining('两次密码不一致'), findsOneWidget);
      expect(engine.calls, isEmpty);
      await cleanup(tester);
    },
  );

  testWidgets(
    'offline root creation uses authority registration and dashboard',
    (tester) async {
      final engine = FakeEngine();
      await launch(tester, engine);
      await tester.tap(find.text('注册'));
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.text('高级选项'));
      await tester.tap(find.text('高级选项'));
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.text('创建独立离线授权账户'));
      await tester.tap(find.text('创建独立离线授权账户'));
      await tester.pumpAndSettle();
      await tester.enterText(field('用户名（小写字母开头，3–24 字符）'), 'alice-root');
      await tester.enterText(field('显示名称'), 'Root');
      await tester.enterText(field('密码（至少 8 个字符）'), 'test-only-password');
      await tester.enterText(field('再次输入密码'), 'test-only-password');
      await tester.ensureVisible(find.text('创建离线账户'));
      await tester.tap(find.text('创建离线账户'));
      await tester.pumpAndSettle();
      expect(engine.calls.first.$1, 'register_root');
      expect(find.text('账户授权中心'), findsOneWidget);
      expect(find.text('导入并批准设备 / 好友邀请'), findsOneWidget);
      expect(find.text('启动'), findsNothing);
      expect(find.text('会话'), findsNothing);
      await cleanup(tester);
    },
  );

  testWidgets(
    'verified invitation confirmation is explicit and cancel makes no mutation',
    (tester) async {
      final engine = FakeEngine();
      await launch(tester, engine);
      await tester.enterText(field('密码'), 'test-only-password');
      await tester.tap(find.text('登录账户'));
      await tester.pumpAndSettle();
      expect(find.text('开始安全聊天'), findsOneWidget);
      Future<void> open() async {
        await tester.tap(find.text('导入邀请开始聊天'));
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 400));
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 400));
        await tester.enterText(field('邀请代码'), 'p2pchat:v1:fixture');
        await tester.tap(find.text('检查邀请'));
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 400));
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 400));
        expect(find.text('friend-verified-fingerprint'), findsOneWidget);
        final confirm = tester.widget<FilledButton>(
          find.widgetWithText(FilledButton, '确认授权'),
        );
        expect(confirm.onPressed, isNull);
      }

      await open();
      await tester.tap(find.text('取消'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      expect(engine.calls.where((c) => c.$1 == 'invite_apply'), isEmpty);
      await open();
      await tester.tap(find.byType(CheckboxListTile));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      expect(
        tester
            .widget<FilledButton>(find.widgetWithText(FilledButton, '确认授权'))
            .onPressed,
        isNotNull,
      );
      await tester.tap(find.text('确认授权'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      final applied = engine.calls.where((c) => c.$1 == 'invite_apply').single;
      expect(applied.$2['peer'], 'friend-verified-fingerprint');
      expect(applied.$2['text'], 'verified-invite-digest');
      expect(applied.$2['contact'], 'p2pchat:v1:fixture');
      expect(engine.imported, true);
      await cleanup(tester);
    },
  );

  testWidgets('network form validates, reviews and saves without starting', (
    tester,
  ) async {
    final engine = FakeEngine();
    await launch(tester, engine);
    await tester.enterText(field('密码'), 'test-only-password');
    await tester.tap(find.text('登录账户'));
    await tester.pumpAndSettle();
    await tester.tap(find.byTooltip('网络配置'));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 350));
    expect(find.text('监听方式'), findsOneWidget);
    await tester.enterText(
      find.byKey(const ValueKey('network-listen')),
      '/ip4/127.0.0.1/udp/0/quic-v1',
    );
    await tester.tap(find.byKey(const ValueKey('network-check')));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 350));
    expect(find.byKey(const ValueKey('network-checked')), findsOneWidget);
    expect(find.textContaining('测试：核对节点身份'), findsOneWidget);
    expect(
      engine.calls.where((c) => c.$1 == 'start' || c.$1 == 'stop'),
      isEmpty,
    );
    await tester.tap(find.byKey(const ValueKey('network-confirm')));
    await tester.pumpAndSettle();
    expect(engine.calls.where((c) => c.$1 == 'start'), isEmpty);
    await tester.tap(find.text('启动'));
    await tester.pumpAndSettle();
    expect(engine.running, true);
    expect(engine.lastConfig['listen'], '/ip4/127.0.0.1/udp/0/quic-v1');
    await cleanup(tester);
  });

  testWidgets(
    'invalid and cancelled configuration preserve running node; failed restart rolls back',
    (tester) async {
      final engine = FakeEngine();
      await launch(tester, engine);
      await tester.enterText(field('密码'), 'test-only-password');
      await tester.tap(find.text('登录账户'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('启动'));
      await tester.pumpAndSettle();
      expect(engine.running, true);
      Future<void> open() async {
        await tester.tap(find.byTooltip('网络配置'));
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 350));
      }

      Future<void> check() async {
        await tester.tap(find.byKey(const ValueKey('network-check')));
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 350));
      }

      await open();
      engine.rejectValidation = true;
      await check();
      expect(find.textContaining('测试：无效配置'), findsOneWidget);
      expect(engine.calls.where((c) => c.$1 == 'stop'), isEmpty);
      await tester.tap(find.text('取消'));
      await tester.pumpAndSettle();
      engine.rejectValidation = false;
      await open();
      await tester.enterText(
        find.byKey(const ValueKey('network-listen')),
        '/ip4/127.0.0.1/tcp/33333',
      );
      await check();
      expect(find.text('确认应用并重启'), findsOneWidget);
      engine.rejectNextStart = true;
      await tester.tap(find.byKey(const ValueKey('network-confirm')));
      await tester.pumpAndSettle();
      expect(engine.running, true);
      expect(engine.lastConfig['listen'], '/ip4/127.0.0.1/tcp/0');
      expect(find.textContaining('已恢复旧配置'), findsOneWidget);
      expect(engine.calls.where((c) => c.$1 == 'start').length, 3);
      expect(engine.calls.where((c) => c.$1 == 'stop').length, 1);
      await cleanup(tester);
    },
  );

  testWidgets(
    'advanced JSON validates local schema and supports visual roundtrip',
    (tester) async {
      await tester.pumpWidget(
        MaterialApp(
          home: NetworkConfigDialog(
            initial: defaultNetworkConfig(),
            accountMode: true,
            running: false,
            validate: (c) async => {'Config': c, 'Warnings': <String>[]},
          ),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.text('高级 JSON 编辑'));
      await tester.pumpAndSettle();
      final field = find.byKey(const ValueKey('network-json'));
      await tester.enterText(field, '{"unknown": true}');
      await tester.tap(find.byKey(const ValueKey('network-check')));
      await tester.pumpAndSettle();
      expect(find.textContaining('未知网络配置字段'), findsOneWidget);
      await tester.enterText(
        field,
        '{"listen":"/ip4/127.0.0.1/udp/0/quic-v1","nat":true}',
      );
      await tester.tap(find.text('返回可视化表单'));
      await tester.pumpAndSettle();
      expect(
        tester
            .widget<TextField>(find.byKey(const ValueKey('network-listen')))
            .controller!
            .text,
        '/ip4/127.0.0.1/udp/0/quic-v1',
      );
      expect(
        tester
            .widget<SwitchListTile>(
              find.widgetWithText(SwitchListTile, 'NAT 自动映射 / DCUtR'),
            )
            .value,
        true,
      );
      await cleanup(tester);
    },
  );

  testWidgets(
    'status dialog updates live and distinguishes direct dialing from hole punch',
    (tester) async {
      final engine = FakeEngine();
      await launch(tester, engine);
      await tester.enterText(field('密码'), 'test-only-password');
      await tester.tap(find.text('登录账户'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('启动'));
      await tester.pumpAndSettle();
      engine.extraRuntime = {
        'NAT': true,
        'HolePunchEnabled': true,
        'Connections': [
          {
            'Peer': 'remote1',
            'Path': 'direct',
            'RemoteAddress': '/ip4/127.0.0.1/udp/1234/quic-v1',
          },
          {
            'Peer': 'remote2',
            'Path': 'relay',
            'RemoteAddress': '/ip4/127.0.0.1/tcp/1234/p2p-circuit',
          },
        ],
        'RelayStatus': [
          {
            'Peer': 'relay',
            'State': 'reserved',
            'Expires': 1893456000000,
            'VerifiedAt': 1893455900000,
          },
        ],
        'HolePunchEvents': [
          {
            'Peer': 'remote1',
            'Event': 'DirectDial',
            'Success': true,
            'At': 1893455900000,
          },
        ],
      };
      await tester.tap(find.byTooltip('实时网络状态'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('刷新'));
      await tester.pumpAndSettle();
      expect(find.text('直连 1 条'), findsOneWidget);
      expect(find.text('中继路径 1 条'), findsOneWidget);
      expect(find.text('预约有效 1'), findsOneWidget);
      expect(find.text('直接拨号成功（非打洞证明）'), findsOneWidget);
      expect(find.text('DCUtR 打洞成功'), findsNothing);
      engine.extraRuntime['HolePunchEvents'] = [
        {
          'Peer': 'remote1',
          'Event': 'EndHolePunch',
          'Success': true,
          'At': 1893455900001,
        },
      ];
      await tester.pump(const Duration(seconds: 2));
      await tester.pumpAndSettle();
      expect(find.text('DCUtR 打洞成功'), findsOneWidget);
      await cleanup(tester);
    },
  );

  testWidgets(
    'polished conversations use real previews, pin, local nicknames, search and isolated drafts',
    (tester) async {
      const alice = 'friend-alpha-fingerprint';
      const bob = 'friend-bravo-fingerprint';
      final engine = FakeEngine()
        ..fixtureContacts = [
          {'Peer': alice, 'Status': 'active'},
          {'Peer': bob, 'Status': 'active'},
        ]
        ..fixtureIndex = [
          {
            'Peer': alice,
            'LastTimestamp': 1795940000000,
            'Unread': 2,
            'LastRow': 4,
          },
          {
            'Peer': bob,
            'LastTimestamp': 1795941000000,
            'Unread': 0,
            'LastRow': 0,
          },
        ]
        ..fixtureHistory = {
          alice: [
            {
              'ID': 'm1',
              'Text': '研究会议安排',
              'Direction': 'incoming',
              'Status': 'received',
              'Timestamp': 1795940000000,
            },
          ],
          bob: [
            {
              'ID': 'm2',
              'Text': '文件已发送',
              'Direction': 'outgoing',
              'Status': 'delivered',
              'Timestamp': 1795941000000,
            },
          ],
        };
      await launch(tester, engine);
      await tester.enterText(field('密码'), 'test-only-password');
      await tester.tap(find.text('登录账户'));
      await tester.pumpAndSettle();
      expect(find.text('研究会议安排'), findsOneWidget);
      expect(find.text('我：文件已发送'), findsOneWidget);
      await tester.tap(find.text('未读 2'));
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('conversation-$bob')), findsNothing);
      await tester.tap(find.text('全部'));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('conversation-$alice')));
      await tester.pumpAndSettle();
      final composer = find.byWidgetPredicate(
        (w) => w is TextField && w.decoration?.hintText == '输入消息，离线时自动排队',
      );
      await tester.enterText(composer, 'alpha only draft');
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('conversation-$bob')));
      await tester.pumpAndSettle();
      expect(tester.widget<TextField>(composer).controller!.text, isEmpty);
      await tester.enterText(composer, 'bravo draft');
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('conversation-$alice')));
      await tester.pumpAndSettle();
      expect(
        tester.widget<TextField>(composer).controller!.text,
        'alpha only draft',
      );
      await tester.tap(find.byTooltip('更多会话操作'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('编辑本地备注'));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 400));
      await tester.enterText(field('备注名称（留空恢复 Peer ID）'), '研究伙伴');
      await tester.tap(find.text('确定'));
      await tester.pumpAndSettle();
      expect(engine.presentation[alice]['alias'], '研究伙伴');
      expect(find.text('研究伙伴'), findsWidgets);
      await tester.tap(find.byTooltip('更多会话操作'));
      await tester.pumpAndSettle();
      await tester.tap(find.text('置顶会话'));
      await tester.pumpAndSettle();
      expect(engine.presentation[alice]['pinned'], true);
      expect(
        tester.getTopLeft(find.byKey(const ValueKey('conversation-$alice'))).dy,
        lessThan(
          tester.getTopLeft(find.byKey(const ValueKey('conversation-$bob'))).dy,
        ),
      );
      await tester.tap(find.byTooltip('搜索聊天记录'));
      await tester.pumpAndSettle();
      final search = find.byWidgetPredicate(
        (w) => w is TextField && w.decoration?.hintText == '搜索已加载消息',
      );
      await tester.enterText(search, 'not present');
      await tester.pumpAndSettle();
      expect(find.text('未找到匹配消息'), findsOneWidget);
      await tester.tap(find.byTooltip('关闭消息搜索'));
      await tester.pumpAndSettle();
      await tester.tap(find.widgetWithText(FilledButton, '发送'));
      await tester.pumpAndSettle();
      expect(engine.calls.where((c) => c.$1 == 'queue').single.$2, {
        'peer': alice,
        'text': 'alpha only draft',
      });
      await cleanup(tester);
    },
  );

  testWidgets(
    'adaptive 420 pixel dark chat and file layout keeps controls usable',
    (tester) async {
      const peer = 'friend-compact-fingerprint';
      final engine = FakeEngine()
        ..fixtureContacts = [
          {'Peer': peer, 'Status': 'active'},
        ]
        ..fixtureFiles = [
          {
            'ID': 'file-1',
            'Peer': peer,
            'Name': '研究报告与实验结果.xlsx',
            'Direction': 'incoming',
            'Size': 1024,
            'Chunks': 1,
            'TotalChunks': 1,
            'State': 'confirmed',
          },
        ]
        ..presentation = {
          peer: {'alias': '研究伙伴', 'pinned': true},
        };
      await launch(tester, engine);
      tester.view.physicalSize = const Size(420, 820);
      await tester.pumpAndSettle();
      await tester.enterText(field('密码'), 'test-only-password');
      await tester.tap(find.text('登录账户'));
      await tester.pumpAndSettle();
      await tester.tap(find.byKey(const ValueKey('conversation-$peer')));
      await tester.pumpAndSettle();
      expect(find.byTooltip('返回会话列表'), findsOneWidget);
      expect(find.byTooltip('发送文件'), findsOneWidget);
      await tester.tap(find.byTooltip('返回会话列表'));
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('conversation-$peer')), findsOneWidget);
      await tester.tap(find.byTooltip('文件'));
      await tester.pumpAndSettle();
      expect(find.text('文件管理'), findsOneWidget);
      expect(find.text('研究报告与实验结果.xlsx'), findsOneWidget);
      final fileSearch = find.byWidgetPredicate(
        (w) => w is TextField && w.decoration?.hintText == '搜索文件名或联系人',
      );
      await tester.enterText(fileSearch, 'unmatched');
      await tester.pumpAndSettle();
      expect(find.text('暂无匹配文件'), findsOneWidget);
      await tester.tap(find.byTooltip('设置'));
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.text('深色'));
      await tester.tap(find.text('深色'));
      await tester.pumpAndSettle();
      expect(
        tester.widget<MaterialApp>(find.byType(MaterialApp)).themeMode,
        ThemeMode.dark,
      );
      expect(tester.takeException(), isNull);
      await cleanup(tester);
    },
  );

  testWidgets(
    'normal registration requires eight characters and automatically creates one account device',
    (tester) async {
      final engine = FakeEngine();
      await launch(tester, engine);
      await tester.tap(find.text('注册'));
      await tester.pumpAndSettle();
      expect(find.text('账户用途'), findsNothing);
      expect(find.text('独立单设备聊天'), findsNothing);
      await tester.enterText(field('用户名（小写字母开头，3–24 字符）'), 'alice');
      await tester.enterText(field('显示名称'), 'Alice');
      await tester.enterText(field('密码（至少 8 个字符）'), '1234567');
      await tester.enterText(field('再次输入密码'), '1234567');
      await tester.ensureVisible(find.text('注册并登录'));
      await tester.tap(find.text('注册并登录'));
      await tester.pumpAndSettle();
      expect(find.textContaining('密码至少 8 个字符'), findsOneWidget);
      expect(engine.calls, isEmpty);
      await tester.enterText(field('密码（至少 8 个字符）'), '12345678');
      await tester.enterText(field('再次输入密码'), '12345678');
      await tester.tap(find.text('注册并登录'));
      await tester.pumpAndSettle();
      expect(engine.calls.first.$1, 'register_account');
      expect(engine.calls.first.$2['password'], '12345678');
      expect(find.text('开始安全聊天'), findsOneWidget);
      expect(find.byTooltip('退出登录'), findsOneWidget);
      await tester.tap(find.byTooltip('账户与设备授权'));
      await tester.pumpAndSettle();
      expect(find.text('设备管理（1 台）'), findsOneWidget);
      await tester.tapAt(const Offset(5, 5));
      await tester.pumpAndSettle();
      await cleanup(tester);
    },
  );
  testWidgets('saved auto-start is opt-in; failure leaves local account open', (
    tester,
  ) async {
    final engine = FakeEngine()
      ..lastConfig = {...defaultNetworkConfig(), 'autoStart': true}
      ..rejectNextStart = true;
    await launch(tester, engine);
    await tester.enterText(field('密码'), 'test-only-password');
    await tester.tap(find.text('登录账户'));
    await tester.pumpAndSettle();
    expect(engine.calls.where((c) => c.$1 == 'start_saved').length, 1);
    expect(engine.running, false);
    expect(find.textContaining('自动联网失败，仍可离线使用'), findsOneWidget);
    expect(find.byTooltip('退出登录'), findsOneWidget);
    await tester.tap(find.text('启动'));
    await tester.pumpAndSettle();
    expect(engine.running, true);
    await cleanup(tester);
  });
  testWidgets('quick LAN setup saves only after confirmation and starts', (
    tester,
  ) async {
    final engine = FakeEngine();
    await launch(tester, engine);
    await tester.enterText(field('密码'), 'test-only-password');
    await tester.tap(find.text('登录账户'));
    await tester.pumpAndSettle();
    expect(
      engine.calls.where((c) => c.$1 == 'start_saved' || c.$1 == 'start'),
      isEmpty,
    );
    await tester.tap(find.byTooltip('快速联网'));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 400));
    expect(find.text('局域网'), findsOneWidget);
    await tester.tap(find.byKey(const ValueKey('quick-network-check')));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 400));
    expect(
      engine.calls.where((c) => c.$1 == 'network_save' || c.$1 == 'start'),
      isEmpty,
    );
    await tester.tap(find.byKey(const ValueKey('quick-network-confirm')));
    await tester.pumpAndSettle();
    expect(engine.running, true);
    expect(engine.lastConfig['lanDiscovery'], true);
    expect(engine.lastConfig['autoStart'], true);
    expect(engine.lastConfig['nat'], false);
    expect(engine.lastConfig['relays'], isEmpty);
    await cleanup(tester);
  });
  testWidgets(
    'trusted-node import does not allow implicit NAT or other config fields',
    (tester) async {
      var validations = 0;
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: QuickNetworkDialog(
              initial: defaultNetworkConfig(),
              validate: (v) async {
                validations++;
                return {'Config': v, 'Warnings': []};
              },
            ),
          ),
        ),
      );
      await tester.tap(find.text('可信节点'));
      await tester.pumpAndSettle();
      await tester.enterText(
        find.byKey(const ValueKey('quick-node-config')),
        '{"nat":true,"relays":[]}',
      );
      await tester.tap(find.byKey(const ValueKey('quick-network-check')));
      await tester.pumpAndSettle();
      expect(find.textContaining('仅支持可信节点提供'), findsOneWidget);
      expect(validations, 0);
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.pumpAndSettle();
    },
  );
  testWidgets(
    'account card displays QR and imported card needs confirmation before signing',
    (tester) async {
      final engine = FakeEngine();
      Future<void> frame() async {
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 400));
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 400));
      }

      await launch(tester, engine);
      await tester.enterText(field('密码'), 'test-only-password');
      await tester.tap(find.text('登录账户'));
      await frame();
      await tester.tap(find.byTooltip('我的账户名片'));
      await frame();
      expect(find.byKey(const ValueKey('invitation-qr')), findsOneWidget);
      expect(find.text('复制名片链接'), findsOneWidget);
      expect(find.text('保存二维码'), findsOneWidget);
      await tester.tap(find.text('完成'));
      await frame();
      await tester.tap(find.text('导入邀请开始聊天'));
      await frame();
      await tester.enterText(field('邀请代码'), 'meshletter:contact:v1:fixture');
      await tester.tap(find.text('检查邀请'));
      await frame();
      expect(find.text('核对好友账户'), findsOneWidget);
      expect(
        tester
            .widget<FilledButton>(find.widgetWithText(FilledButton, '生成邀请'))
            .onPressed,
        isNull,
      );
      expect(
        engine.calls.where(
          (c) => c.$1 == 'invite_create' || c.$1 == 'invite_apply',
        ),
        isEmpty,
      );
      await tester.tap(find.byType(CheckboxListTile));
      await frame();
      await tester.tap(find.text('生成邀请'));
      await frame();
      expect(find.text('确认账户密码'), findsOneWidget);
      await tester.enterText(field('账户密码'), 'test-only-password');
      await tester.tap(find.text('确认'));
      await frame();
      expect(find.byKey(const ValueKey('invitation-qr')), findsOneWidget);
      expect(find.text('复制邀请链接'), findsOneWidget);
      expect(
        engine.calls.where((c) => c.$1 == 'invite_create').single.$2['peer'],
        'friend-verified-fingerprint',
      );
      expect(engine.calls.where((c) => c.$1 == 'invite_apply'), isEmpty);
      await tester.tap(find.text('完成'));
      await frame();
      await cleanup(tester);
    },
  );
  testWidgets(
    'background unread, muted contact, DND and notification activation are account scoped',
    (tester) async {
      const a = 'notification-fixture-alpha', b = 'notification-fixture-bravo';
      final native = FakeAttention();
      final engine = FakeEngine()
        ..fixtureContacts = [
          {'Peer': a, 'Status': 'active'},
          {'Peer': b, 'Status': 'active'},
        ]
        ..fixtureIndex = [
          {
            'Peer': a,
            'LastTimestamp': 1795940000000,
            'Unread': 1,
            'LastRow': 1,
          },
        ]
        ..notificationPrefs = const NotificationPolicy(
          enabled: true,
          background: true,
        ).toJson();
      void incoming(String p, int row, int unread, String text) {
        engine.fixtureIndex = [
          ...engine.fixtureIndex.where((r) => r['Peer'] != p),
          {
            'Peer': p,
            'LastTimestamp': 1795940000000 + row,
            'Unread': unread,
            'LastRow': row,
          },
        ];
        engine.fixtureHistory[p] = [
          {
            'ID': 'row-$row',
            'Text': text,
            'Direction': 'incoming',
            'Status': 'received',
            'Timestamp': 1795940000000 + row,
          },
        ];
      }

      Future<void> tick() async {
        await tester.pump(const Duration(seconds: 2));
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 400));
      }

      Future<void> frame() async {
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 400));
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 400));
      }

      await launch(tester, engine, attention: native);
      await tester.enterText(field('密码'), 'test-only-password');
      await tester.tap(find.text('登录账户'));
      await frame();
      expect(native.tray, true);
      expect(native.posted, isEmpty);
      await tick();
      expect(native.count, 1);
      await tester.tap(find.byKey(const ValueKey('conversation-$a')));
      await frame();
      native.focused = false;
      final reads = engine.calls
          .where((c) => c.$1 == 'conversation_read')
          .length;
      incoming(a, 2, 1, 'hidden incoming');
      await tick();
      expect(
        engine.calls.where((c) => c.$1 == 'conversation_read').length,
        reads,
      );
      expect(native.posted.length, 1);
      await tick();
      expect(native.posted.length, 1);
      incoming(b, 3, 1, 'activate bravo');
      await tick();
      expect(native.posted.length, 2);
      final token = native.posted.last;
      native.focused = true;
      native.open!(token);
      await frame();
      expect(find.text('activate bravo'), findsWidgets);
      expect(
        engine.calls
            .where((c) => c.$1 == 'history' && c.$2['peer'] == b)
            .isNotEmpty,
        true,
      );
      await tester.tap(find.byTooltip('更多会话操作'));
      await frame();
      await tester.tap(find.text('消息静音'));
      await frame();
      expect(engine.notificationPrefs['muted'][b], true);
      native.focused = false;
      incoming(b, 4, 1, 'muted incoming');
      await tick();
      expect(native.posted.length, 2);
      await tester.tap(find.byTooltip('设置'));
      await frame();
      await tester.ensureVisible(find.text('消息通知'));
      await tester.tap(find.text('消息通知'));
      await frame();
      await tester.tap(find.text('勿扰模式'));
      await frame();
      await tester.tap(find.text('保存通知设置'));
      await frame();
      expect(engine.notificationPrefs['dnd'], true);
      incoming(a, 5, 2, 'quiet incoming');
      await tick();
      expect(native.posted.length, 2);
      await tester.tap(find.byTooltip('退出登录'));
      await frame();
      expect(native.tray, false);
      expect(native.count, 0);
      native.open!(token);
      await frame();
      expect(find.text('登录账户'), findsOneWidget);
      await cleanup(tester);
    },
  );

  testWidgets(
    'notifications require explicit opt in before native permission request',
    (tester) async {
      final native = FakeAttention()..authorized = false;
      Future<void> frame() async {
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 400));
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 400));
      }

      final engine = FakeEngine();
      await launch(tester, engine, attention: native);
      await tester.enterText(field('密码'), 'test-only-password');
      await tester.tap(find.text('登录账户'));
      await frame();
      expect(native.requests, 0);
      expect(native.tray, false);
      await tester.tap(find.byTooltip('设置'));
      await frame();
      await tester.ensureVisible(find.text('消息通知'));
      await tester.tap(find.text('消息通知'));
      await frame();
      await tester.tap(find.text('新消息系统通知'));
      await frame();
      expect(native.requests, 0);
      await tester.tap(find.text('保存通知设置'));
      await frame();
      expect(native.requests, 1);
      expect(engine.notificationPrefs['enabled'], true);
      await cleanup(tester);
    },
  );
  testWidgets(
    'account management switches after old engine closes, isolates drafts, messages and settings',
    (tester) async {
      const alice = LocalAccountEntry(
        path: '/tmp/meshletter-fixture-profiles/alice',
        username: 'alice',
        display: 'Alice A',
        device: 'aliceDevice123',
      );
      const bob = LocalAccountEntry(
        path: '/tmp/meshletter-fixture-profiles/bob',
        username: 'bob',
        display: 'Bob B',
        device: 'bobDevice456',
      );
      final store = MemoryAccounts()
        ..entries[alice.path] = alice
        ..entries[bob.path] = bob
        ..last = alice.path;
      final gate = Completer<void>();
      final a = AccountEngine(alice, 'alice-password', closeGate: gate.future)
        ..fixtureContacts = [
          {'Peer': 'alice-friend', 'Status': 'active'},
        ]
        ..fixtureIndex = [
          {
            'Peer': 'alice-friend',
            'LastTimestamp': 1795940000000,
            'Unread': 4,
            'LastRow': 9,
          },
        ]
        ..fixtureHistory = {
          'alice-friend': [
            {
              'ID': 'a-message',
              'Text': 'Alice private history',
              'Direction': 'incoming',
              'Status': 'received',
              'Timestamp': 1795940000000,
            },
          ],
        }
        ..lastConfig = {...defaultNetworkConfig(), 'autoStart': true}
        ..notificationPrefs = const NotificationPolicy(
          enabled: true,
          background: true,
        ).toJson();
      final b = AccountEngine(bob, 'bob-password')
        ..fixtureContacts = [
          {'Peer': 'bob-friend', 'Status': 'active'},
        ]
        ..fixtureHistory = {
          'bob-friend': [
            {
              'ID': 'b-message',
              'Text': 'Bob private history',
              'Direction': 'incoming',
              'Status': 'received',
              'Timestamp': 1795940000000,
            },
          ],
        }
        ..notificationPrefs = const NotificationPolicy(dnd: true).toJson();
      final native = FakeAttention();
      var launches = 0;
      tester.view.physicalSize = const Size(1200, 1000);
      tester.view.devicePixelRatio = 1;
      addTearDown(tester.view.resetPhysicalSize);
      addTearDown(tester.view.resetDevicePixelRatio);
      await tester.pumpWidget(
        P2PChatApp(
          accountDirectory: store,
          attentionBridge: native,
          engineFactory: () async {
            launches++;
            return launches == 1 ? a : b;
          },
        ),
      );
      Future<void> frame() async {
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 400));
        await tester.pump();
        await tester.pump(const Duration(milliseconds: 400));
      }

      Future<void> manage() async {
        await tester.tap(find.byTooltip('设置'));
        await frame();
        await tester.ensureVisible(find.text('账号管理'));
        await tester.tap(find.text('账号管理'));
        await frame();
      }

      await frame();
      await tester.enterText(field('密码'), 'alice-password');
      await tester.tap(find.text('登录账户'));
      await frame();
      expect(a.running, true);
      expect(native.tray, true);
      expect(launches, 1);
      await tester.tap(find.byKey(const ValueKey('conversation-alice-friend')));
      await frame();
      final composer = find.byWidgetPredicate(
        (w) => w is TextField && w.decoration?.hintText == '输入消息，离线时自动排队',
      );
      await tester.enterText(composer, 'Alice draft');
      await manage();
      expect(find.text('当前账号'), findsOneWidget);
      expect(find.text('Bob B'), findsOneWidget);
      await tester.tap(find.text('完成'));
      await frame();
      expect(a.closed, false);
      expect(find.text('Alice draft'), findsOneWidget);
      await manage();
      await tester.tap(
        find.byKey(
          const ValueKey('switch-account-/tmp/meshletter-fixture-profiles/bob'),
        ),
      );
      await frame();
      expect(launches, 1);
      expect(find.text('Alice private history'), findsNothing);
      expect(find.text('Alice draft'), findsNothing);
      expect(
        tester
            .widget<FilledButton>(find.widgetWithText(FilledButton, '登录账户'))
            .onPressed,
        isNull,
      );
      gate.complete();
      await frame();
      expect(a.closed, true);
      expect(a.running, false);
      expect(native.tray, false);
      expect(tester.widget<TextField>(field('密码')).controller!.text, isEmpty);
      await tester.enterText(field('密码'), 'bob-password');
      await tester.tap(find.text('登录账户'));
      await frame();
      expect(launches, 2);
      expect(b.running, false);
      expect(b.calls.where((c) => c.$1 == 'unlock').single.$2['dir'], bob.path);
      expect(store.last, bob.path);
      expect(
        find.byKey(const ValueKey('conversation-alice-friend')),
        findsNothing,
      );
      await tester.tap(find.byKey(const ValueKey('conversation-bob-friend')));
      await frame();
      expect(find.text('Bob private history'), findsWidgets);
      expect(tester.widget<TextField>(composer).controller!.text, isEmpty);
      await manage();
      await tester.tap(find.text('注册新账号'));
      await frame();
      expect(b.closed, true);
      expect(find.text('注册并登录'), findsOneWidget);
      expect(
        tester.widget<TextField>(field('密码（至少 8 个字符）')).controller!.text,
        isEmpty,
      );
      await cleanup(tester);
    },
  );

  testWidgets(
    'remembered account device mismatch cannot open a different session',
    (tester) async {
      const expected = LocalAccountEntry(
        path: '/tmp/meshletter-fixture-profiles/known',
        username: 'alice',
        display: 'Alice',
        device: 'oldDevice123',
      );
      const swapped = LocalAccountEntry(
        path: '/tmp/meshletter-fixture-profiles/known',
        username: 'mallory',
        display: 'Mallory',
        device: 'newDevice456',
      );
      final store = MemoryAccounts()
        ..entries[expected.path] = expected
        ..last = expected.path;
      final engine = AccountEngine(swapped, 'fixture-password');
      await tester.pumpWidget(
        P2PChatApp(
          accountDirectory: store,
          attentionBridge: FakeAttention(),
          engineFactory: () async => engine,
        ),
      );
      await tester.pumpAndSettle();
      await tester.enterText(field('密码'), 'fixture-password');
      await tester.tap(find.text('登录账户'));
      await tester.pumpAndSettle();
      expect(engine.closed, true);
      expect(find.textContaining('设备身份不一致'), findsOneWidget);
      expect(store.entries[expected.path]!.device, expected.device);
      expect(engine.calls.where((c) => c.$1 == 'start_saved'), isEmpty);
      await cleanup(tester);
    },
  );
}
