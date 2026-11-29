import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:p2pchat_client/app/chat_controller.dart';
import 'package:p2pchat_client/app/login_panel.dart';
import 'package:p2pchat_client/src/rust/api/simple.dart' as rust;

class FixtureController extends ChatController {
  FixtureController(String state, {String? name, bool complete = false}) {
    account = rust.VaultInfoDto(
      state: state,
      peer: state == 'locked' || state == 'unlocked' ? 'fixture-peer' : null,
      native: state == 'locked',
      plaintextRemaining: false,
    );
    accountUsername = name;
    needsUsernameConfirmation = complete;
    systemAuthAvailable = true;
  }
  String? enrolledName;
  String? enrolledDisplay;
  String? confirmedName;
  int unlockCalls = 0;

  @override
  Future<void> enrollAccount(
    String password, {
    required bool native,
    required String username,
    required String displayName,
  }) async {
    enrolledName = username;
    enrolledDisplay = displayName;
  }

  @override
  Future<void> confirmUsername(String name, String display) async {
    confirmedName = name;
  }

  @override
  Future<void> unlockAccount({String? password, bool native = false}) async {
    unlockCalls++;
  }
}

Future<void> showPanel(WidgetTester tester, FixtureController c) async {
  await tester.pumpWidget(MaterialApp(home: LoginPanel(controller: c)));
  await tester.pumpAndSettle();
}

void main() {
  testWidgets('New account chooses valid username before any credential', (
    tester,
  ) async {
    final c = FixtureController('new');
    addTearDown(c.dispose);
    await showPanel(tester, c);
    expect(find.byType(TextField), findsNWidgets(2));
    expect(find.text('使用 Touch ID / Mac 密码创建保护'), findsNothing);
    await tester.tap(find.text('下一步'));
    await tester.pump();
    expect(find.textContaining('请输入 3–24 位'), findsOneWidget);
    await tester.enterText(find.byType(TextField).at(0), 'Bad Name');
    await tester.tap(find.text('下一步'));
    await tester.pump();
    expect(find.text('创建账号'), findsNothing);
    await tester.enterText(find.byType(TextField).at(0), 'alice-test');
    await tester.enterText(find.byType(TextField).at(1), '测试用户');
    await tester.tap(find.text('下一步'));
    await tester.pumpAndSettle();
    expect(find.text('测试用户 · @alice-test'), findsOneWidget);
    expect(find.text('使用 Touch ID / Mac 密码创建保护'), findsOneWidget);
    expect(find.byType(TextField), findsNWidgets(2));
    expect(c.enrolledName, isNull);
    await tester.tap(find.text('修改'));
    await tester.pumpAndSettle();
    expect(find.byType(TextField), findsNWidgets(2));
    expect(find.text('alice-test'), findsOneWidget);
    await tester.enterText(find.byType(TextField).at(0), 'alice-updated');
    await tester.tap(find.text('下一步'));
    await tester.pumpAndSettle();
    final fields = find.byType(TextField);
    await tester.enterText(fields.at(0), 'fixture-only-password-2026');
    await tester.enterText(fields.at(1), 'fixture-only-password-2026');
    await tester.ensureVisible(find.text('创建账号'));
    await tester.tap(find.text('创建账号'));
    await tester.pumpAndSettle();
    await tester.tap(find.text('确认启用'));
    await tester.pumpAndSettle();
    expect(c.enrolledName, 'alice-updated');
    expect(c.enrolledDisplay, '测试用户');
  });

  testWidgets('Legacy account pre-fills username; cannot bypass registration', (
    tester,
  ) async {
    final c = FixtureController('legacy', name: 'mac-gui');
    addTearDown(c.dispose);
    await showPanel(tester, c);
    expect(find.text('mac-gui'), findsOneWidget);
    expect(find.text('暂用旧版身份（本次不启用保护）'), findsNothing);
    expect(find.text('下一步'), findsOneWidget);
    expect(find.textContaining('现有身份、好友及历史消息保持不变'), findsOneWidget);
  });

  testWidgets('Registered protected account shows login, not registration', (
    tester,
  ) async {
    final c = FixtureController('locked', name: 'alice');
    addTearDown(c.dispose);
    await showPanel(tester, c);
    expect(find.text('登录已有账号'), findsOneWidget);
    expect(find.text('alice'), findsOneWidget);
    expect(find.text('下一步'), findsNothing);
    await tester.tap(find.text('使用 Touch ID / Mac 密码解锁'));
    await tester.pumpAndSettle();
    expect(c.unlockCalls, 1);
  });

  testWidgets('Previously protected account only confirms username', (
    tester,
  ) async {
    final c = FixtureController('unlocked', name: 'mac-gui', complete: true);
    addTearDown(c.dispose);
    await showPanel(tester, c);
    expect(find.text('完善账号资料'), findsOneWidget);
    expect(find.text('mac-gui'), findsOneWidget);
    expect(find.text('使用 Touch ID / Mac 密码创建保护'), findsNothing);
    await tester.enterText(find.byType(TextField).at(0), 'new-name');
    await tester.enterText(find.byType(TextField).at(1), '测试用户');
    await tester.tap(find.text('确认资料并进入聊天'));
    await tester.pumpAndSettle();
    expect(c.confirmedName, 'new-name');
    expect(c.enrolledName, isNull);
  });
}
