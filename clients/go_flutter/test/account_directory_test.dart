import 'dart:convert';
import 'dart:io';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;
import 'package:p2pchat_go_client/account_directory.dart';

void main() {
  test(
    'discover local directories; remember only authenticated metadata and last login',
    () async {
      final root = await Directory.systemTemp.createTemp(
        'meshletter-account-index-',
      );
      try {
        final directory = FileAccountDirectory(root);
        expect((await directory.load()).entries, isEmpty);
        final alice = await Directory(
          p.join(directory.profilesPath, 'alice'),
        ).create();
        await File(
          p.join(alice.path, 'go-profile-v1'),
        ).writeAsString('fixture');
        await File(p.join(alice.path, 'display-name')).writeAsString('Alice');
        await File(p.join(alice.path, 'username')).writeAsString('alice');
        await Directory(p.join(directory.profilesPath, 'unrelated')).create();
        if (!Platform.isWindows) {
          await Link(
            p.join(directory.profilesPath, 'alias'),
          ).create(alice.path);
        }
        final first = await directory.load();
        expect(first.entries.length, 1);
        expect(first.entries.single.title, 'Alice');
        expect(first.entries.single.remembered, false);
        const device = 'fixture12345678';
        await directory.remember(
          LocalAccountEntry(
            path: alice.path,
            username: 'alice',
            display: 'Alice',
            device: device,
          ),
        );
        final external = Directory(p.join(root.path, 'external'));
        await directory.remember(
          LocalAccountEntry(
            path: external.path,
            username: 'bob',
            display: 'Bob',
            device: 'fixture987654321',
          ),
        );
        final reopened = await FileAccountDirectory(root).load();
        expect(reopened.last, external.path);
        expect(reopened.entries.length, 2);
        expect(
          reopened.entries.where((a) => a.path == alice.path).single.device,
          device,
        );
        final file = File(p.join(root.path, 'account-directory-v1.json'));
        final raw = jsonDecode(await file.readAsString()) as Map;
        for (final entry in raw['entries'] as List) {
          expect((entry as Map).keys.toSet(), {
            'path',
            'username',
            'display',
            'device',
          });
        }
        if (!Platform.isWindows) expect((await file.stat()).mode & 0x3f, 0);
        final before = await file.readAsBytes();
        await expectLater(
          directory.remember(
            LocalAccountEntry(
              path: alice.path,
              username: 'alice',
              display: 'bad\u202e',
              device: device,
            ),
          ),
          throwsFormatException,
        );
        expect(await file.readAsBytes(), before);
        await file.writeAsString('invalid JSON');
        await expectLater(directory.load(), throwsFormatException);
        await expectLater(
          directory.remember(
            LocalAccountEntry(
              path: alice.path,
              username: 'alice',
              display: 'Alice',
              device: device,
            ),
          ),
          throwsFormatException,
        );
        expect(await file.readAsString(), 'invalid JSON');
        expect(await File(p.join(alice.path, 'go-profile-v1')).exists(), true);
      } finally {
        await root.delete(recursive: true);
      }
    },
  );
}
