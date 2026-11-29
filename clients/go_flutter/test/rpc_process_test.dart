import 'dart:io';
import 'dart:convert';
import 'package:flutter_test/flutter_test.dart';
import 'package:p2pchat_go_client/go_rpc.dart';

void main() {
  test(
    'real Go child process supports unlock and concurrent RPC requests',
    () async {
      final dir = await Directory.systemTemp.createTemp('p2pchat-rpc-');
      final rpc = await GoRpc.start();
      try {
        final account =
            await rpc.call('register_account', {
                  'dir': '${dir.path}/alice',
                  'name': 'alice',
                  'display': 'Alice',
                  'password': 'test-only-long-password',
                })
                as Map;
        expect(account['Username'], 'alice');
        final values = await Future.wait([
          rpc.call('contacts'),
          rpc.call('files'),
          rpc.call('runtime'),
        ]);
        expect(values[0], []);
        expect(values[1], []);
        expect((values[2] as Map)['Running'], false);
        final running = await rpc.call('start') as Map;
        expect(running['Running'], true);
        expect(running['Addresses'], isNotEmpty);
        await rpc.call('stop');
        await rpc.call('lock');
        final again =
            await rpc.call('unlock', {
                  'dir': '${dir.path}/alice',
                  'password': 'test-only-long-password',
                })
                as Map;
        expect(again['Peer'], account['Peer']);
      } finally {
        await rpc.close();
        await dir.delete(recursive: true);
      }
    },
    skip: Platform.environment['P2PCHAT_GO_BIN'] == null
        ? 'Set P2PCHAT_GO_BIN to the built Go executable'
        : false,
  );

  test(
    'real Go child processes enroll devices and update root registry',
    () async {
      final dir = await Directory.systemTemp.createTemp('p2pchat-account-rpc-');
      final root = await GoRpc.start();
      final device = await GoRpc.start();
      try {
        final a =
            await root.call('register_root', {
                  'dir': '${dir.path}/root',
                  'name': 'root',
                  'display': 'Root',
                  'password': 'test-only-long-password',
                })
                as Map;
        final d =
            await device.call('register_join', {
                  'dir': '${dir.path}/device',
                  'root': a['Peer'],
                  'name': 'device',
                  'display': 'Device',
                  'password': 'test-only-long-password',
                })
                as Map;
        final request = await device.call('device_request', {
          'root': a['Peer'],
          'name': 'Laptop',
        });
        final registry = await root.call('device_approve', {
          'peer': d['Peer'],
          'contact': jsonEncode(request),
        });
        final imported =
            await device.call('device_import', {
                  'root': a['Peer'],
                  'contact': jsonEncode(registry),
                })
                as Map;
        expect(imported['Active'], true);
        final mode =
            await device.call('account_enable', {'root': a['Peer']}) as Map;
        expect(mode['Enabled'], true);
        expect(mode['Active'], true);
        expect(mode['Account'], a['Peer']);
        expect(await device.call('contacts'), []);
        final revoked = await root.call('device_revoke', {'peer': d['Peer']});
        final updated =
            await device.call('account_registry', {
                  'root': a['Peer'],
                  'contact': jsonEncode(revoked),
                })
                as Map;
        expect(updated['Active'], false);
        await expectLater(
          device.call('account_registry', {
            'root': a['Peer'],
            'contact': jsonEncode(registry),
          }),
          throwsA(anything),
        );
      } finally {
        await device.close();
        await root.close();
        await dir.delete(recursive: true);
      }
    },
    skip: Platform.environment['P2PCHAT_GO_BIN'] == null
        ? 'Set P2PCHAT_GO_BIN to the built Go executable'
        : false,
  );

  test(
    'account file RPC queues without mailbox card, redacts manifest and cancels',
    () async {
      final dir = await Directory.systemTemp.createTemp('p2pchat-file-rpc-');
      final engines = <GoRpc>[];
      Future<GoRpc> engine() async {
        final value = await GoRpc.start();
        engines.add(value);
        return value;
      }

      Future<Map> register(GoRpc rpc, String name, {String? account}) async =>
          await rpc.call(account == null ? 'register_root' : 'register_join', {
                'dir': '${dir.path}/$name',
                'root': ?account,
                'name': name,
                'display': name,
                'password': 'test-only-long-password',
              })
              as Map;
      Future<void> enroll(GoRpc root, GoRpc device, Map a, Map d) async {
        final req = await device.call('device_request', {
          'root': a['Peer'],
          'name': 'Laptop',
        });
        final registry = await root.call('device_approve', {
          'peer': d['Peer'],
          'contact': jsonEncode(req),
        });
        await device.call('device_import', {
          'root': a['Peer'],
          'contact': jsonEncode(registry),
        });
        await device.call('account_enable', {'root': a['Peer']});
      }

      try {
        final ar = await engine(),
            br = await engine(),
            a = await engine(),
            b = await engine();
        final ra = await register(ar, 'alice'), rb = await register(br, 'bob');
        final da = await register(
              a,
              'alice-device',
              account: ra['Peer'] as String,
            ),
            db = await register(b, 'bob-device', account: rb['Peer'] as String);
        await enroll(ar, a, ra, da);
        await enroll(br, b, rb, db);
        final ga = await ar.call('account_grant', {'peer': rb['Peer']});
        final gb = await br.call('account_grant', {'peer': ra['Peer']});
        await a.call('account_import', {
          'peer': rb['Peer'],
          'own_contact': jsonEncode(ga),
          'contact': jsonEncode(gb),
        });
        await b.call('account_import', {
          'peer': ra['Peer'],
          'own_contact': jsonEncode(gb),
          'contact': jsonEncode(ga),
        });
        final source = File('${dir.path}/rpc-fixture.bin');
        await source.writeAsBytes([1, 2, 3, 4]);
        final hard = await a.call('file_settings') as Map;
        expect(hard['HardLimits']['maxBytes'], 32 * 1048576);
        await a.call('file_settings', {
          'limits': {'maxBytes': 3, 'totalBytes': 6, 'maxFiles': 2},
        });
        await expectLater(
          a.call('file_send', {'peer': rb['Peer'], 'path': source.path}),
          throwsA(anything),
        );
        expect(await a.call('history', {'peer': rb['Peer']}), []);
        await a.call('file_settings', {
          'limits': {'maxBytes': 4, 'totalBytes': 4, 'maxFiles': 1},
        });
        final id = await a.call('file_send', {
          'peer': rb['Peer'],
          'path': source.path,
        });
        final history = await a.call('history', {'peer': rb['Peer']}) as List;
        expect(history.single['Text'], '文件邀请：rpc-fixture.bin');
        expect(history.single['File']['ID'], id);
        expect(history.single['File']['key'], isNull);
        final files = await a.call('files') as List;
        expect(files.single['ID'], id);
        expect(files.single['State'], 'offered');
        final used = await a.call('file_settings') as Map;
        expect(used['ReservedBytes'], 4);
        await expectLater(
          a.call('file_send', {'peer': rb['Peer'], 'path': source.path}),
          throwsA(anything),
        );
        await a.call('file_cancel', {'peer': rb['Peer'], 'transfer': id});
        final cancelled = await a.call('files') as List;
        expect(cancelled.single['State'], 'cancelled');
        expect(cancelled.single['Chunks'], 0);
        expect((await a.call('file_settings') as Map)['ReservedBytes'], 0);
      } finally {
        for (final rpc in engines.reversed) {
          await rpc.close();
        }
        await dir.delete(recursive: true);
      }
    },
    skip: Platform.environment['P2PCHAT_GO_BIN'] == null
        ? 'Set P2PCHAT_GO_BIN to the built Go executable'
        : false,
  );
}
