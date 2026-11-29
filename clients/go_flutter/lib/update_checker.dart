import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:pub_semver/pub_semver.dart';

import 'release_version.dart';

import 'release_catalog.dart';
export 'release_catalog.dart';

const _checkInterval = Duration(hours: 24);

/// App-wide preferences contain only update policy; no account information.
abstract interface class UpdatePreferenceStore {
  Future<bool> load();
  Future<void> save(bool enabled);
}

class FileUpdatePreferenceStore implements UpdatePreferenceStore {
  FileUpdatePreferenceStore(this.file);
  final File file;
  @override
  Future<bool> load() async {
    final type = await FileSystemEntity.type(file.path, followLinks: false);
    if (type == FileSystemEntityType.notFound) return true;
    if (type != FileSystemEntityType.file || await file.length() > 128) {
      throw const FormatException('Invalid update preference file');
    }
    final value = jsonDecode(await file.readAsString());
    if (value is! Map || value['autoCheck'] is! bool) {
      throw const FormatException('Invalid update preference');
    }
    return value['autoCheck'] as bool;
  }

  @override
  Future<void> save(bool enabled) async {
    final type = await FileSystemEntity.type(file.path, followLinks: false);
    if (type != FileSystemEntityType.notFound &&
        type != FileSystemEntityType.file) {
      throw const FileSystemException('Unsafe update preference path');
    }
    await file.parent.create(recursive: true);
    final tempDir = await file.parent.createTemp('.update-prefs-');
    try {
      final temp = File('${tempDir.path}/preferences.json');
      await temp.writeAsString(jsonEncode({'autoCheck': enabled}), flush: true);
      await temp.rename(file.path);
    } finally {
      await tempDir.delete(recursive: true);
    }
  }
}

enum UpdateStatus { idle, checking, current, available, noRelease, failed }

class UpdateController extends ChangeNotifier {
  UpdateController({
    required this.preferences,
    Future<Object?> Function()? fetch,
    String version = meshLetterVersion,
  }) : current = Version.parse(version),
       _fetch =
           fetch ??
           (() => fetchPublicReleases(
             allowPreviewFeed: Version.parse(version).isPreRelease,
           ));

  final UpdatePreferenceStore preferences;
  final Future<Object?> Function() _fetch;
  final Version current;
  bool automatic = true;
  bool ready = false;
  bool saving = false;
  String? preferenceError;
  UpdateStatus status = UpdateStatus.idle;
  PublishedVersion? available;
  DateTime? lastChecked;
  Timer? _timer;
  bool _closed = false;

  void _notify() {
    if (!_closed) notifyListeners();
  }

  Future<void> initialize({bool startAutomatic = true}) async {
    if (ready || _closed) return;
    try {
      automatic = await preferences.load();
    } catch (_) {
      // A corrupt or inaccessible preference file must not silently
      // override a possible opt-out.
      automatic = false;
      preferenceError = '无法读取自动更新设置，已暂停自动检查。';
    }
    if (_closed) return;
    ready = true;
    _notify();
    if (startAutomatic) {
      _timer = Timer.periodic(_checkInterval, (_) {
        if (automatic) unawaited(check());
      });
      if (automatic) unawaited(check());
    }
  }

  Future<void> setAutomatic(bool enabled) async {
    if (!ready || saving || _closed) return;
    saving = true;
    preferenceError = null;
    _notify();
    try {
      await preferences.save(enabled);
      automatic = enabled;
      if (enabled && !_closed) unawaited(check());
    } catch (_) {
      preferenceError = '无法保存自动更新设置，请重试。';
    } finally {
      saving = false;
      _notify();
    }
  }

  Future<void> check() async {
    if (!ready || _closed || status == UpdateStatus.checking) return;
    status = UpdateStatus.checking;
    _notify();
    try {
      final latest = newestPublishedVersion(await _fetch(), current);
      if (_closed) return;
      lastChecked = DateTime.now();
      available = latest != null && latest.version.compareTo(current) > 0
          ? latest
          : null;
      status = available != null
          ? UpdateStatus.available
          : latest == null
          ? UpdateStatus.noRelease
          : UpdateStatus.current;
    } catch (_) {
      if (_closed) return;
      // Preserve a previously verified newer tag on transient network errors.
      lastChecked = DateTime.now();
      status = UpdateStatus.failed;
    }
    _notify();
  }

  @override
  void dispose() {
    _closed = true;
    _timer?.cancel();
    super.dispose();
  }
}
