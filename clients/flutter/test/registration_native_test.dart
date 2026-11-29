import 'dart:convert';
import 'dart:io';
import 'package:flutter_test/flutter_test.dart';
import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';
import 'package:p2pchat_client/app/chat_controller.dart';
import 'package:p2pchat_client/src/rust/api/simple.dart' as rust;
import 'package:p2pchat_client/src/rust/frb_generated.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final lib = Platform.environment['P2PCHAT_BRIDGE_LIB'];
  if (lib == null) {
    test(
      'Registration with native bridge',
      () {},
      skip: 'Set P2PCHAT_BRIDGE_LIB to the bundled native library',
    );
    return;
  }
  setUpAll(
    () async => RustLib.init(externalLibrary: ExternalLibrary.open(lib)),
  );
  const password = 'fixture-only-registration-password';

  test(
    'Native registration requires name, then persists protected identity',
    () async {
      final dir = await Directory.systemTemp.createTemp(
        'p2pchat-registration-',
      );
      final root = '${dir.path}/new';
      final c = ChatController(rootOverride: root);
      try {
        await c.initialize();
        expect(c.account?.state, 'new');
        expect(c.ready, false);
        await c.enrollAccount(
          password,
          native: false,
          username: '',
          displayName: '测试用户',
        );
        expect(c.error, isNotNull);
        expect(await File('$root/vault.json').exists(), false);
        await c.enrollAccount(
          password,
          native: false,
          username: 'alice-new',
          displayName: '',
        );
        expect(c.error, isNotNull);
        expect(await File('$root/vault.json').exists(), false);
        await c.enrollAccount(
          password,
          native: false,
          username: 'alice-new',
          displayName: '测试用户',
        );
        expect(c.error, isNull);
        expect(c.ready, true);
        expect(c.account?.state, 'unlocked');
        expect(c.username, 'alice-new');
        expect(c.displayName, '测试用户');
        expect(
          await rust.localDisplayName(root: root, labIps: const []),
          '测试用户',
        );
        expect(await File('$root/identity.key').exists(), false);
        final marker =
            jsonDecode(await File('$root/registration-v1.json').readAsString())
                as Map<String, dynamic>;
        expect(marker['peer'], c.peerId);
        expect(
          await rust.localHandle(root: root, labIps: const []),
          'alice-new#${c.peerId}',
        );
        final next = ChatController(rootOverride: root);
        try {
          await next.initialize();
          expect(next.needsUsernameConfirmation, false);
          expect(next.peerId, c.peerId);
          expect(next.ready, true);
        } finally {
          next.dispose();
        }
      } finally {
        c.dispose();
        await rust.stopSession(root: root);
        await dir.delete(recursive: true);
      }
    },
  );

  test(
    'Earlier protected account confirms name without replacing identity or history',
    () async {
      final dir = await Directory.systemTemp.createTemp(
        'p2pchat-registration-existing-',
      );
      final root = '${dir.path}/existing';
      final remote = '${dir.path}/remote';
      const ips = <String>[];
      final c = ChatController(rootOverride: root);
      try {
        final owner = await rust.localPeer(root: root, labIps: ips);
        await rust.setUsername(root: root, labIps: ips, username: 'mac-gui');
        final peer = await rust.localPeer(root: remote, labIps: ips);
        final mailbox = await rust.localPeer(
          root: '${dir.path}/mail',
          labIps: ips,
        );
        final contact = await rust.createDescriptor(
          root: remote,
          labIps: ips,
          mailboxes: ['/ip4/127.0.0.1/tcp/9/p2p/$mailbox'],
          senders: [owner],
        );
        await rust.importDescriptor(
          root: root,
          labIps: ips,
          expectedPeer: peer,
          descriptor: contact,
        );
        final message = await rust.prepareMessage(
          root: root,
          labIps: ips,
          peer: peer,
          text: 'old-message-fixture',
        );
        final vaultId = await rust.newVaultId();
        await rust.enrollVault(
          root: root,
          id: vaultId,
          password: password,
          native: null,
        );
        await rust.cleanupLegacyKeys(root: root);
        final vaultBefore = await File('$root/vault.json').readAsBytes();
        await c.initialize();
        expect(c.account?.state, 'unlocked');
        expect(c.needsUsernameConfirmation, true);
        expect(c.ready, false);
        expect(c.accountUsername, 'mac-gui');
        await c.confirmUsername('alice-existing', '测试用户');
        expect(c.error, isNull);
        expect(c.ready, true);
        expect(c.peerId, owner);
        expect(c.username, 'alice-existing');
        expect(await File('$root/vault.json').readAsBytes(), vaultBefore);
        expect(
          (await rust.history(root: root, labIps: ips, peer: peer)).single.id,
          message,
        );
        expect(
          (await rust.history(root: root, labIps: ips, peer: peer)).single.text,
          'old-message-fixture',
        );
      } finally {
        c.dispose();
        await rust.stopSession(root: root);
        await dir.delete(recursive: true);
      }
    },
  );
}
