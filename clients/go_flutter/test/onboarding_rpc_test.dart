import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:p2pchat_go_client/go_rpc.dart';

void main() {
  test(
    'signed invitation flow enrolls devices, completes mutual grants, and preserves verification',
    () async {
      final dir = await Directory.systemTemp.createTemp('p2pchat-invite-rpc-');
      final engines = <GoRpc>[];
      Future<GoRpc> engine() async {
        final rpc = await GoRpc.start();
        engines.add(rpc);
        return rpc;
      }

      Future<Map> register(GoRpc rpc, String name, {bool root = false}) async =>
          await rpc.call(root ? 'register_root' : 'register', {
                'dir': '${dir.path}/$name',
                'name': name,
                'display': name,
                'password': 'test-only-long-password',
              })
              as Map;
      Future<Map> preview(GoRpc rpc, String code) async =>
          await rpc.call('invite_preview', {'contact': code}) as Map;
      Future<Map> apply(GoRpc rpc, String code, Map p) async =>
          await rpc.call('invite_apply', {
                'contact': code,
                'peer': p['Peer'],
                'text': p['Digest'],
              })
              as Map;
      Future<String> create(GoRpc rpc, String kind, [String? peer]) async =>
          await rpc.call('invite_create', {
                'text': kind,
                'peer': ?peer,
                'name': 'Laptop',
              })
              as String;

      try {
        final ar = await engine(),
            br = await engine(),
            a = await engine(),
            b = await engine(),
            stray = await engine();
        final ra = await register(ar, 'alice-root', root: true);
        final rb = await register(br, 'bob-root', root: true);
        final da = await register(a, 'alice-device');
        final db = await register(b, 'bob-device');
        final ds = await register(stray, 'other-device');
        expect((await ar.call('account_mode') as Map)['AuthorityOnly'], true);
        await expectLater(ar.call('start'), throwsA(anything));
        await expectLater(
          create(ar, 'contact', db['Peer'] as String),
          throwsA(anything),
        );
        await expectLater(
          create(stray, 'friend', ra['Peer'] as String),
          throwsA(anything),
        );

        Future<String> pair(
          GoRpc root,
          GoRpc device,
          Map r,
          Map d,
          GoRpc wrongRoot,
        ) async {
          final request = await create(device, 'pair', r['Peer'] as String);
          await expectLater(preview(wrongRoot, request), throwsA(anything));
          final p = await preview(root, request);
          expect(p['Kind'], 'pair');
          expect(p['Peer'], d['Peer']);
          expect(p['Label'], 'Laptop');
          await expectLater(
            root.call('invite_apply', {
              'contact': request,
              'peer': ds['Peer'],
              'text': p['Digest'],
            }),
            throwsA(anything),
          );
          await expectLater(
            root.call('invite_apply', {
              'contact': request,
              'peer': p['Peer'],
              'text': 'wrong digest',
            }),
            throwsA(anything),
          );
          final envelope =
              jsonDecode(
                    utf8.decode(
                      base64Url.decode(
                        base64Url.normalize(
                          request.substring('p2pchat:v1:'.length),
                        ),
                      ),
                    ),
                  )
                  as Map;
          (envelope['record']['body'] as Map)['label'] = 'tampered';
          final changed =
              'p2pchat:v1:${base64Url.encode(utf8.encode(jsonEncode(envelope))).replaceAll('=', '')}';
          await expectLater(preview(root, changed), throwsA(anything));
          final approval = await apply(root, request, p);
          final code = approval['Code'] as String;
          await expectLater(preview(stray, code), throwsA(anything));
          final binding = await preview(device, code);
          expect(binding['Peer'], r['Peer']);
          expect(binding['Kind'], 'registry');
          final result = await apply(device, code, binding);
          expect((result['Mode'] as Map)['Active'], true);
          expect((result['Mode'] as Map)['Account'], r['Peer']);
          await expectLater(apply(root, request, p), throwsA(anything));
          return code;
        }

        final oldRegistry = await pair(ar, a, ra, da, br);
        await pair(br, b, rb, db, ar);
        await expectLater(
          create(a, 'friend', rb['Peer'] as String),
          throwsA(anything),
        );
        final friend = await create(ar, 'friend', rb['Peer'] as String);
        await expectLater(preview(ar, friend), throwsA(anything));
        await expectLater(preview(b, friend), throwsA(anything));
        final incoming = await preview(br, friend);
        expect(incoming['Peer'], ra['Peer']);
        final response = await apply(br, friend, incoming);
        final mutual = response['Code'] as String;
        final pa = await preview(a, mutual), pb = await preview(b, mutual);
        expect(pa['Peer'], rb['Peer']);
        expect(pb['Peer'], ra['Peer']);
        expect(pa['Local'], ra['Peer']);
        expect(pb['Local'], rb['Peer']);
        expect(await a.call('contacts'), []);
        expect(await b.call('contacts'), []);
        await apply(a, mutual, pa);
        await apply(b, mutual, pb);
        await apply(a, mutual, pa); // idempotent identical mutual grants
        expect((await a.call('contacts') as List).single['Peer'], rb['Peer']);
        expect((await b.call('contacts') as List).single['Peer'], ra['Peer']);
        await a.call('queue', {'peer': rb['Peer'], 'text': 'invitation smoke'});
        final runtime = await a.call('start') as Map;
        await b.call('start', {
          'network': {
            'connect': [runtime['Addresses'][0]],
          },
        });
        final until = DateTime.now().add(const Duration(seconds: 15));
        var delivered = false;
        while (DateTime.now().isBefore(until)) {
          final messages =
              await b.call('history', {'peer': ra['Peer']}) as List;
          if (messages.any((m) => m['Text'] == 'invitation smoke')) {
            delivered = true;
            break;
          }
          await Future<void>.delayed(const Duration(milliseconds: 200));
        }
        expect(delivered, true);
        await a.call('stop');
        await b.call('stop');
        final overview = await ar.call('device_overview') as Map;
        expect((overview['Devices'] as List).single['Peer'], da['Peer']);
        expect((overview['Devices'] as List).single['Active'], true);
        await ar.call('device_revoke', {'peer': da['Peer']});
        final revoked = await create(ar, 'registry');
        final updated = await preview(a, revoked);
        expect(updated['Existing'], true);
        expect(updated['Active'], false);
        final result = await apply(a, revoked, updated);
        expect((result['Mode'] as Map)['Active'], false);
        await expectLater(preview(a, mutual), throwsA(anything));
        await expectLater(preview(a, oldRegistry), throwsA(anything));
        final revokedOverview = await ar.call('device_overview') as Map;
        expect((revokedOverview['Devices'] as List).single['Revoked'], true);
      } finally {
        for (final rpc in engines.reversed) {
          await rpc.close();
        }
        await dir.delete(recursive: true);
      }
    },
    skip: Platform.environment['P2PCHAT_GO_BIN'] == null
        ? 'Set P2PCHAT_GO_BIN'
        : false,
    timeout: const Timeout(Duration(minutes: 2)),
  );

  test(
    'standalone signed contact invitation rejects wrong target',
    () async {
      final dir = await Directory.systemTemp.createTemp(
        'p2pchat-contact-invite-',
      );
      final a = await GoRpc.start(),
          b = await GoRpc.start(),
          c = await GoRpc.start();
      try {
        Future<Map> reg(GoRpc r, String n) async =>
            await r.call('register', {
                  'dir': '${dir.path}/$n',
                  'name': n,
                  'display': n,
                  'password': 'test-only-long-password',
                })
                as Map;
        final ra = await reg(a, 'alice'), rb = await reg(b, 'bob');
        await reg(c, 'carol');
        final code =
            await a.call('invite_create', {
                  'text': 'contact',
                  'peer': rb['Peer'],
                })
                as String;
        await expectLater(
          c.call('invite_preview', {'contact': code}),
          throwsA(anything),
        );
        final p = await b.call('invite_preview', {'contact': code}) as Map;
        expect(p['Peer'], ra['Peer']);
        await b.call('invite_apply', {
          'contact': code,
          'peer': p['Peer'],
          'text': p['Digest'],
        });
        expect((await b.call('contacts') as List).single['Peer'], ra['Peer']);
      } finally {
        await c.close();
        await b.close();
        await a.close();
        await dir.delete(recursive: true);
      }
    },
    skip: Platform.environment['P2PCHAT_GO_BIN'] == null
        ? 'Set P2PCHAT_GO_BIN'
        : false,
  );
}
