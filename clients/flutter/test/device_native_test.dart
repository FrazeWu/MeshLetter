import 'dart:io';
import 'dart:convert';
import 'package:flutter_test/flutter_test.dart';
import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';
import 'package:p2pchat_client/src/rust/api/simple.dart' as rust;
import 'package:p2pchat_client/src/rust/frb_generated.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final lib = Platform.environment['P2PCHAT_BRIDGE_LIB'];
  if (lib == null) {
    test(
      'Device admin with native bridge',
      () {},
      skip: 'Set P2PCHAT_BRIDGE_LIB to the bundled native library',
    );
    return;
  }
  setUpAll(
    () async => RustLib.init(externalLibrary: ExternalLibrary.open(lib)),
  );
  test(
    'Device admin authorizes and revokes independent encrypted profile',
    () async {
      final dir = await Directory.systemTemp.createTemp(
        'p2pchat-device-admin-',
      );
      const password = 'fixture-only-device-password';
      final root = '${dir.path}/root', device = '${dir.path}/device';
      try {
        final owner = await rust.enrollVault(
          root: root,
          id: await rust.newVaultId(),
          password: password,
          native: null,
        );
        await rust.cleanupLegacyKeys(root: root);
        final initial = await File('$root/vault.json').readAsBytes();
        expect(await rust.deviceList(root: root), isEmpty);
        final request = await rust.deviceCreateRequest(
          dir: device,
          account: owner,
          label: '测试设备',
          password: password,
        );
        final path = '${dir.path}/request.json';
        await rust.deviceWriteRecord(path: path, record: request);
        final review = await rust.deviceInspectRequest(root: root, path: path);
        expect(review.account, owner);
        expect(review.device, isNot(owner));
        expect(review.label, '测试设备');
        expect(review.fingerprint.length, 64);
        await expectLater(
          rust.deviceAuthorize(
            root: root,
            path: path,
            fingerprint: 'incorrect',
          ),
          throwsA(anything),
        );
        final grant = await rust.deviceAuthorize(
          root: root,
          path: path,
          fingerprint: review.fingerprint,
        );
        expect((await rust.deviceList(root: root)).single.state, 'authorized');
        expect(
          (await rust.deviceImportRegistry(dir: device, record: grant)).state,
          'authorized',
        );
        expect((await rust.deviceStatus(dir: device)).device, review.device);
        await expectLater(
          rust.localPeer(root: device, labIps: const []),
          throwsA(anything),
        );
        expect((await rust.deviceLinkState(root: root)).state, 'stopped');
        final started = await rust.deviceLinkStart(
          root: root,
          labIps: const [],
          listen: '/ip4/127.0.0.1/tcp/0',
          shareHistory: false,
          allowSend: false,
        );
        expect(started.state, anyOf('starting', 'ready'));
        rust.DeviceLinkDto ready = started;
        for (var i = 0; i < 100 && ready.state == 'starting'; i++) {
          await Future<void>.delayed(const Duration(milliseconds: 20));
          ready = await rust.deviceLinkState(root: root);
        }
        expect(ready.state, 'ready', reason: ready.error);
        final route = jsonDecode(ready.route!) as Map<String, dynamic>;
        expect(route['body']['account'], owner);
        expect(route['body']['address'], ready.address);
        final parts = ready.address!.split('/');
        final port = int.parse(parts[4]);
        final socket = await Socket.connect(
          '127.0.0.1',
          port,
          timeout: const Duration(seconds: 2),
        );
        socket.destroy();
        await expectLater(
          rust.deviceLinkStart(
            root: root,
            labIps: const [],
            listen: '/ip4/127.0.0.1/tcp/0',
            shareHistory: false,
            allowSend: false,
          ),
          throwsA(anything),
        );
        await rust.deviceLinkStop(root: root);
        expect((await rust.deviceLinkState(root: root)).state, 'stopped');
        await Future<void>.delayed(const Duration(milliseconds: 200));
        await expectLater(
          Socket.connect(
            '127.0.0.1',
            port,
            timeout: const Duration(seconds: 2),
          ),
          throwsA(anything),
        );
        final revoked = await rust.deviceRevoke(
          root: root,
          device: review.device,
        );
        expect(
          (await rust.deviceImportRegistry(dir: device, record: revoked)).state,
          'revoked',
        );
        await expectLater(
          rust.deviceImportRegistry(dir: device, record: grant),
          throwsA(anything),
        );
        expect((await rust.deviceList(root: root)).single.state, 'revoked');
        expect(await File('$root/vault.json').readAsBytes(), initial);
        expect(await File('$device/identity.key').exists(), false);
      } finally {
        await rust.deviceLinkStop(root: root);
        await dir.delete(recursive: true);
      }
    },
  );
}
