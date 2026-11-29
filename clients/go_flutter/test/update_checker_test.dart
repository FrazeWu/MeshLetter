import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:pub_semver/pub_semver.dart';
import 'package:p2pchat_go_client/main.dart';
import 'package:p2pchat_go_client/update_checker.dart';

Map<String, Object?> release(
  String tag, {
  bool preview = false,
  bool draft = false,
}) => {
  'tag_name': tag,
  'prerelease': preview,
  'draft': draft,
  'html_url': 'https://untrusted.invalid/ignored',
};

class MemoryPreferences implements UpdatePreferenceStore {
  MemoryPreferences(this.enabled);
  bool enabled;
  bool fail = false;
  @override
  Future<bool> load() async {
    if (fail) throw StateError('fixture failure');
    return enabled;
  }

  @override
  Future<void> save(bool value) async {
    if (fail) throw StateError('fixture failure');
    enabled = value;
  }
}

void main() {
  test('preview version order, draft exclusion and trusted release URL', () {
    final latest = newestPublishedVersion([
      release('v0.1.0-alpha.10', preview: true),
      release('v0.1.0-alpha.2', preview: true),
      release('v9.0.0', draft: true),
      release('v0.1.0-alpha.3/../../outside'),
      release('v0.1.0-alpha.9', preview: true),
    ], Version.parse('0.1.0-alpha.2'))!;
    expect(latest.tag, 'v0.1.0-alpha.10');
    expect(
      latest.page.toString(),
      'https://github.com/FrazeWu/MeshLetter/releases/tag/v0.1.0-alpha.10',
    );
    expect(
      newestPublishedVersion([
        release('v0.1.0'),
        release('v0.1.0-alpha.100', preview: true),
      ], Version.parse('0.1.0-alpha.2'))!.tag,
      'v0.1.0',
    );
  });
  test(
    'preview Atom fallback validates repository links and rejects other feed types',
    () {
      final feed = parsePreviewReleaseFeed("""
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry><link rel="alternate" href="https://github.com/FrazeWu/MeshLetter/releases/tag/v0.1.0-alpha.12"/></entry>
  <entry><link rel="alternate" href="https://github.com/other/MeshLetter/releases/tag/v9.0.0"/></entry>
  <entry><link rel="alternate" href="https://github.com/FrazeWu/MeshLetter/releases/tag/v8.0.0/../bad"/></entry>
</feed>""");
      expect(
        newestPublishedVersion(feed, Version.parse('0.1.0-alpha.2'))!.tag,
        'v0.1.0-alpha.12',
      );
      expect(newestPublishedVersion(feed, Version.parse('0.1.0')), isNull);
      expect(() => parsePreviewReleaseFeed('<html/>'), throwsFormatException);
    },
  );
  test('stable channel excludes all prereleases and malformed records', () {
    expect(
      newestPublishedVersion([
        release('v2.0.0-beta.1', preview: true),
        release('v2.0.0-rc.1'),
        release('v1.8.0', preview: true),
        release('v1.2.0'),
        {'tag_name': 'v8.0.0'},
        release('v01.0.0'),
      ], Version.parse('1.0.0'))!.tag,
      'v1.2.0',
    );
    expect(newestPublishedVersion([], Version.parse('1.0.0')), isNull);
    expect(
      () => newestPublishedVersion({
        'message': 'rate limited',
      }, Version.parse('1.0.0')),
      throwsFormatException,
    );
  });
  test(
    'manual check, no downgrade, newer tag and recoverable failure',
    () async {
      var data = <Object?>[release('v0.1.0-alpha.1', preview: true)];
      var error = false;
      final c = UpdateController(
        preferences: MemoryPreferences(false),
        version: '0.1.0-alpha.2',
        fetch: () async {
          if (error) throw const SocketException('fixture network error');
          return data;
        },
      );
      addTearDown(c.dispose);
      await c.initialize(startAutomatic: false);
      expect(c.status, UpdateStatus.idle);
      await c.check();
      expect(c.status, UpdateStatus.current);
      data = [release('v0.1.0-alpha.3', preview: true)];
      await c.check();
      expect(c.available!.tag, 'v0.1.0-alpha.3');
      error = true;
      await c.check();
      expect(c.status, UpdateStatus.failed);
      expect(c.available!.tag, 'v0.1.0-alpha.3');
      error = false;
      data = [];
      await c.check();
      expect(c.available, isNull);
      expect(c.status, UpdateStatus.noRelease);
    },
  );
  test(
    'concurrent checks deduplicate and late completion after disposal is safe',
    () async {
      final pending = Completer<Object?>();
      var count = 0;
      final c = UpdateController(
        preferences: MemoryPreferences(false),
        fetch: () {
          count++;
          return pending.future;
        },
      );
      await c.initialize(startAutomatic: false);
      final running = c.check();
      await c.check();
      expect(count, 1);
      c.dispose();
      pending.complete([]);
      await running;
    },
  );
  test(
    'opt-out persists across app restarts and malformed setting fails closed',
    () async {
      final dir = await Directory.systemTemp.createTemp(
        'meshletter-update-test',
      );
      addTearDown(() => dir.delete(recursive: true));
      final file = File('${dir.path}/settings.json');
      final store = FileUpdatePreferenceStore(file);
      expect(await store.load(), true);
      await store.save(false);
      expect(await FileUpdatePreferenceStore(file).load(), false);
      await store.save(true);
      expect(await store.load(), true);
      await file.writeAsString('broken');
      final c = UpdateController(preferences: store, fetch: () async => []);
      await c.initialize(startAutomatic: false);
      expect(c.automatic, false);
      expect(c.preferenceError, isNotNull);
      c.dispose();
    },
  );
  testWidgets('startup, daily checks, disabling automatic and manual checks', (
    tester,
  ) async {
    var count = 0;
    final prefs = MemoryPreferences(true);
    final c = UpdateController(
      preferences: prefs,
      fetch: () async {
        count++;
        return [];
      },
    );
    await c.initialize();
    await tester.pump();
    expect(count, 1);
    await tester.pump(const Duration(hours: 24));
    expect(count, 2);
    await c.setAutomatic(false);
    await tester.pump(const Duration(hours: 24));
    expect(count, 2);
    await c.check();
    expect(count, 3);
    expect(prefs.enabled, false);
    c.dispose();
  });
  testWidgets(
    'login page exposes update dialog, new version and persistent toggle',
    (tester) async {
      final prefs = MemoryPreferences(false);
      final c = UpdateController(
        preferences: prefs,
        fetch: () async => [release('v0.2.0', preview: true)],
      );
      await tester.pumpWidget(
        P2PChatApp(
          initialProfile: '/disposable/update-fixture',
          updateController: c,
          engineFactory: () async =>
              throw StateError('Update must not access account'),
        ),
      );
      await tester.pumpAndSettle();
      await tester.tap(find.byTooltip('检查更新'));
      await tester.pumpAndSettle();
      expect(find.text('软件更新'), findsOneWidget);
      await tester.tap(find.text('立即检查'));
      await tester.pumpAndSettle();
      expect(find.text('发现新版本 v0.2.0'), findsWidgets);
      expect(find.text('查看新版本'), findsOneWidget);
      await tester.ensureVisible(find.byType(SwitchListTile));
      await tester.tap(find.byType(SwitchListTile));
      await tester.pumpAndSettle();
      expect(prefs.enabled, true);
      await tester.tap(find.text('关闭'));
      await tester.pumpAndSettle();
      expect(find.byTooltip('发现新版本 v0.2.0'), findsOneWidget);
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.pumpAndSettle();
    },
  );
  testWidgets(
    'opening the app automatically shows a new-version banner before login',
    (tester) async {
      var fetches = 0;
      final controller = UpdateController(
        preferences: MemoryPreferences(true),
        fetch: () async {
          fetches++;
          return [release('v0.2.0')];
        },
      );
      await tester.pumpWidget(
        P2PChatApp(
          initialProfile: '/disposable/auto-update-fixture',
          updateController: controller,
          engineFactory: () async => throw StateError('No account access'),
        ),
      );
      await tester.pumpAndSettle();
      expect(fetches, 1);
      expect(find.text('发现新版本 v0.2.0，建议更新'), findsOneWidget);
      expect(find.text('查看更新'), findsOneWidget);
      await tester.tap(find.text('查看更新'));
      await tester.pumpAndSettle();
      expect(find.text('查看新版本'), findsOneWidget);
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.pumpAndSettle();
    },
  );
}
