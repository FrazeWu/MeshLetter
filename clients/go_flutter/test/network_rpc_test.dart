import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:p2pchat_go_client/go_rpc.dart';
import 'package:p2pchat_go_client/network_ui.dart';

void main() {
  test(
    'real core preflights without binding and returns actual QUIC dial diagnostics',
    () async {
      final dir = await Directory.systemTemp.createTemp('p2pchat-network-ui-');
      final a = await GoRpc.start(), b = await GoRpc.start();
      ServerSocket? occupied;
      try {
        Future<Map> register(GoRpc rpc, String name) async =>
            await rpc.call('register', {
                  'dir': '${dir.path}/$name',
                  'name': name,
                  'display': name,
                  'password': 'fixture-only-password',
                })
                as Map;
        final ra = await register(a, 'alice'), rb = await register(b, 'bob');
        final contactA = await a.call('contact_export', {'peer': rb['Peer']});
        final contactB = await b.call('contact_export', {'peer': ra['Peer']});
        await a.call('contact_import', {
          'peer': rb['Peer'],
          'contact': contactB,
        });
        await b.call('contact_import', {
          'peer': ra['Peer'],
          'contact': contactA,
        });
        final cfg = {
          ...defaultNetworkConfig(),
          'listen': '/ip4/127.0.0.1/udp/0/quic-v1',
        };
        final valid = await a.call('network_validate', {'network': cfg}) as Map;
        expect(valid['Config']['listen'], cfg['listen']);
        expect((await a.call('runtime') as Map)['Running'], false);
        final bs = await b.call('start', {'network': cfg}) as Map;
        final route = (bs['Addresses'] as List).first as String;
        final ac = {
          ...cfg,
          'connect': [route],
        };
        await a.call('start', {'network': ac});
        final deadline = DateTime.now().add(const Duration(seconds: 15));
        Map? state;
        while (DateTime.now().isBefore(deadline)) {
          state = await a.call('runtime') as Map;
          if ((state['DialStatus'] as List).any(
            (r) => r['Peer'] == rb['Peer'] && r['State'] == 'connected',
          )) {
            break;
          }
          await Future<void>.delayed(const Duration(milliseconds: 100));
        }
        expect(state, isNotNull);
        expect((state!['DialStatus'] as List).single['State'], 'connected');
        expect(
          (state['Connections'] as List).any(
            (c) =>
                c['Peer'] == rb['Peer'] &&
                c['Path'] == 'direct' &&
                c['RemoteAddress'].contains('/quic-v1'),
          ),
          true,
        );
        expect(state['NAT'], false);
        expect(state['HolePunchEnabled'], false);
        expect(state['HolePunchEvents'], isEmpty);
        await expectLater(
          a.call('network_validate', {
            'network': {...ac, 'listen': 'broken'},
          }),
          throwsA(anything),
        );
        expect((await a.call('runtime') as Map)['Running'], true);
        // An occupied port is not detectable by a read-only format check.
        // The start failure must leave a stopped session that can restore
        // its previous working configuration.
        occupied = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
        final bad = {...cfg, 'listen': '/ip4/127.0.0.1/tcp/${occupied.port}'};
        await a.call('network_validate', {'network': bad});
        expect((await a.call('runtime') as Map)['Running'], true);
        await a.call('stop');
        await expectLater(a.call('start', {'network': bad}), throwsA(anything));
        expect((await a.call('runtime') as Map)['Running'], false);
        expect(
          (await a.call('start', {'network': ac}) as Map)['Running'],
          true,
        );
      } finally {
        await occupied?.close();
        await b.close();
        await a.close();
        await dir.delete(recursive: true);
      }
    },
    skip: Platform.environment['P2PCHAT_GO_BIN'] == null
        ? 'Set P2PCHAT_GO_BIN'
        : false,
    timeout: const Timeout(Duration(minutes: 2)),
  );
}
