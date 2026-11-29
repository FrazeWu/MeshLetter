import 'dart:convert';
import 'dart:io';
import 'package:flutter_test/flutter_test.dart';
import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';
import 'package:p2pchat_client/src/rust/api/simple.dart' as rust;
import 'package:p2pchat_client/src/rust/frb_generated.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final lib = Platform.environment['P2PCHAT_BRIDGE_LIB'];
  if (lib == null) {
    test(
      'Full-duplex workspace native bridge',
      () {},
      skip: 'Set P2PCHAT_BRIDGE_LIB',
    );
    return;
  }
  setUpAll(() => RustLib.init(externalLibrary: ExternalLibrary.open(lib)));
  const password = 'fixture-only-workspace-password';
  const ips = <String>[];
  Future<String> protect(String root) async {
    final peer = await rust.enrollVault(
      root: root,
      id: await rust.newVaultId(),
      password: password,
      native: null,
    );
    await rust.cleanupLegacyKeys(root: root);
    return peer;
  }

  Future<String> pair(
    String root,
    String device,
    String account,
    String request,
  ) async {
    final record = await rust.deviceCreateRequest(
      dir: device,
      account: account,
      label: 'Test device',
      password: password,
    );
    await rust.deviceWriteRecord(path: request, record: record);
    final info = await rust.deviceInspectRequest(root: root, path: request);
    await rust.deviceAuthorize(
      root: root,
      path: request,
      fingerprint: info.fingerprint,
    );
    return info.device;
  }

  Future<Map<String, dynamic>> view(String root) async =>
      jsonDecode(await rust.directWorkspaceView(root: root, labIps: ips))
          as Map<String, dynamic>;
  Future<Map<String, dynamic>> waitFor(
    String root,
    bool Function(Map<String, dynamic>) ready,
  ) async {
    for (var i = 0; i < 100; i++) {
      final v = await view(root);
      if (ready(v)) return v;
      await Future<void>.delayed(const Duration(milliseconds: 200));
    }
    throw StateError('Workspace milestone not reached');
  }

  test(
    'Native full duplex, live route import, offline queue and lock',
    () async {
      final base = await Directory.systemTemp.createTemp('p2pchat-workspace-');
      final ar = '${base.path}/ar',
          br = '${base.path}/br',
          ad = '${base.path}/ad',
          bd = '${base.path}/bd';
      final a = await protect(ar), b = await protect(br);
      try {
        final mb = await rust.localPeer(root: '${base.path}/mail', labIps: ips);
        final ac = await rust.createDescriptor(
          root: ar,
          labIps: ips,
          mailboxes: ['/ip4/127.0.0.1/tcp/9/p2p/$mb'],
          senders: [b],
        );
        final bc = await rust.createDescriptor(
          root: br,
          labIps: ips,
          mailboxes: ['/ip4/127.0.0.1/tcp/9/p2p/$mb'],
          senders: [a],
        );
        await rust.importDescriptor(
          root: ar,
          labIps: ips,
          expectedPeer: b,
          descriptor: bc,
        );
        await rust.importDescriptor(
          root: br,
          labIps: ips,
          expectedPeer: a,
          descriptor: ac,
        );
        await pair(ar, ad, a, '${base.path}/areq.json');
        await pair(br, bd, b, '${base.path}/breq.json');
        final ag = '${base.path}/a-bundle.json',
            bg = '${base.path}/b-bundle.json';
        await rust.deviceWriteAccountBundle(
          path: ag,
          record: await rust.deviceAccountBundle(
            root: ar,
            friend: b,
            labIps: ips,
          ),
        );
        await rust.deviceWriteAccountBundle(
          path: bg,
          record: await rust.deviceAccountBundle(
            root: br,
            friend: a,
            labIps: ips,
          ),
        );
        expect(
          await rust.directConfigureAccount(
            root: ad,
            own: ag,
            remote: bg,
            labIps: ips,
          ),
          b,
        );
        expect(
          await rust.directConfigureAccount(
            root: bd,
            own: bg,
            remote: ag,
            labIps: ips,
          ),
          a,
        );
        await rust.directWorkspaceStart(
          root: ad,
          labIps: ips,
          listen: '/ip4/127.0.0.1/tcp/0',
          bootstrap: const [],
          registryDiscovery: false,
        );
        final av = await waitFor(ad, (v) => v['address'] != null);
        final apath = '${base.path}/a-route.json';
        await rust.deviceWriteRecord(
          path: apath,
          record: (av['peers'] as List).single['route'] as String,
        );
        final id = await rust.directWorkspaceQueueAccount(
          root: ad,
          account: b,
          text: 'native-workspace fixture',
        );
        expect((await view(ad))['messages'].single['state'], 'pending');
        await rust.directWorkspaceStart(
          root: bd,
          labIps: ips,
          listen: '/ip4/127.0.0.1/tcp/0',
          bootstrap: const [],
          registryDiscovery: false,
        );
        final bv = await waitFor(bd, (v) => v['address'] != null);
        final bpath = '${base.path}/b-route.json';
        await rust.deviceWriteRecord(
          path: bpath,
          record: (bv['peers'] as List).single['route'] as String,
        );
        await rust.directWorkspaceRoute(root: ad, path: bpath, labIps: ips);
        await rust.directWorkspaceRoute(root: bd, path: apath, labIps: ips);
        await waitFor(
          bd,
          (v) => (v['messages'] as List).any(
            (m) => m['id'] == id && m['state'] == 'received',
          ),
        );
        await waitFor(
          ad,
          (v) => (v['messages'] as List).any(
            (m) => m['id'] == id && m['state'] == 'delivered',
          ),
        );
        expect(
          ((await view(ad))['account_messages'] as List).single['state'],
          'delivered_all',
        );
        expect(
          ((await view(ad))['account_messages'] as List).single['total'],
          1,
        );
        final reply = await rust.directWorkspaceQueueAccount(
          root: bd,
          account: a,
          text: 'native-workspace reply',
        );
        await waitFor(
          ad,
          (v) => (v['messages'] as List).any(
            (m) => m['id'] == reply && m['state'] == 'received',
          ),
        );
        await rust.directWorkspaceStop(root: ad);
        await rust.directWorkspaceStop(root: bd);
        expect((await rust.vaultInfo(root: ad)).state, 'locked');
        await expectLater(
          rust.directWorkspaceView(root: ad, labIps: ips),
          throwsA(anything),
        );
        await rust.unlockVault(root: ad, password: password, native: null);
        expect((await view(ad))['messages'].length, 2);
        // The descriptor setup API is a real native core operation. Do not
        // start a mailbox with fixture data from a widget-only test.
        await rust.unlockVault(root: bd, password: password, native: null);
        final descriptor = await rust.directMailboxExport(
          root: bd,
          labIps: ips,
          mailboxes: ['/ip4/127.0.0.1/tcp/9/p2p/$mb'],
        );
        final descriptorPath = '${base.path}/b-mailbox.json';
        await rust.directMailboxWrite(path: descriptorPath, record: descriptor);
        await rust.directMailboxImport(
          root: ad,
          path: descriptorPath,
          labIps: ips,
        );
        expect((await view(bd))['local_mailbox'], true);
        expect(((await view(ad))['peers'] as List).single['mailbox'], true);
        await rust.directWorkspaceStop(root: bd);
        await rust.directWorkspaceStop(root: ad);
        expect(
          utf8.decode(
            await File('$ad/direct-device-v1.sealed').readAsBytes(),
            allowMalformed: true,
          ),
          isNot(contains('native-workspace fixture')),
        );
      } finally {
        for (final d in [ad, bd]) {
          try {
            await rust.directWorkspaceStop(root: d);
          } catch (_) {}
        }
        await base.delete(recursive: true);
      }
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );
}
