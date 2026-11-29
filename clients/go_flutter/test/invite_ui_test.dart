import 'dart:io';
import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:p2pchat_go_client/invite_ui.dart';
import 'package:p2pchat_go_client/go_rpc.dart';

void main() {
  testWidgets('account card and dense invitation QR PNG round trip offline', (
    tester,
  ) async {
    for (final text in [
      '${contactCardPrefix}12D3KooWfixture',
      '$inviteLinkPrefix${List.generate(1550, (i) => 'abcdefghijklmnopqrstuvwxyz0123456789_-'[(i * 13 + i ~/ 37) % 38]).join()}',
    ]) {
      await tester.runAsync(() async {
        final png = await inviteQrPng(text);
        expect(png.length, greaterThan(100));
        expect(await decodeInviteQr(png), text);
      });
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(body: InviteQr(text: text)),
        ),
      );
      await tester.pumpAndSettle();
      expect(find.byKey(const ValueKey('invitation-qr')), findsOneWidget);
    }
  });
  testWidgets('long signed invitations fall back to links/files', (
    tester,
  ) async {
    final text = '$inviteLinkPrefix${'a' * 1801}';
    expect(canShowInviteQr(text), false);
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(body: InviteQr(text: text)),
      ),
    );
    expect(find.textContaining('此邀请较长'), findsOneWidget);
    await expectLater(inviteQrPng(text), throwsFormatException);
    await expectLater(decodeInviteQr(Uint8List(32)), throwsFormatException);
  });
  testWidgets(
    'real signed friendship via generated QR PNGs and verified RPC',
    (tester) async {
      await tester.runAsync(() async {
        final dir = await Directory.systemTemp.createTemp(
          'meshletter-qr-fixture-',
        );
        final a = await GoRpc.start(), b = await GoRpc.start();
        const pw = 'fixture-only-qr-password';
        try {
          for (final item in [(a, 'alice'), (b, 'bob')]) {
            await item.$1.call('register_account', {
              'dir': '${dir.path}/${item.$2}',
              'name': item.$2,
              'display': item.$2,
              'password': pw,
            });
          }
          final card = await b.call('contact_link') as String;
          final scanned = await decodeInviteQr(await inviteQrPng(card));
          final id = await a.call('contact_preview', {'contact': scanned});
          final code =
              await a.call('invite_create', {
                    'peer': id,
                    'text': 'friend',
                    'password': pw,
                  })
                  as String;
          final link = await a.call('invite_link', {'contact': code}) as String;
          final request = await decodeInviteQr(await inviteQrPng(link));
          final preview =
              await b.call('invite_preview', {'contact': request}) as Map;
          expect((await b.call('contacts') as List), isEmpty);
          final reply =
              await b.call('invite_apply', {
                    'contact': request,
                    'peer': preview['Peer'],
                    'text': preview['Digest'],
                    'password': pw,
                  })
                  as Map;
          final mutual =
              await b.call('invite_link', {'contact': reply['Code']}) as String;
          final scanReply = await decodeInviteQr(await inviteQrPng(mutual));
          final finalPreview =
              await a.call('invite_preview', {'contact': scanReply}) as Map;
          await a.call('invite_apply', {
            'contact': scanReply,
            'peer': finalPreview['Peer'],
            'text': finalPreview['Digest'],
          });
          expect((await a.call('contacts') as List).length, 1);
          expect((await b.call('contacts') as List).length, 1);
        } finally {
          await a.close();
          await b.close();
          await dir.delete(recursive: true);
        }
      });
    },
    skip: Platform.environment['P2PCHAT_GO_BIN'] == null,
  );
}
