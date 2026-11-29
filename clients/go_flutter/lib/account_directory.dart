import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:path/path.dart' as p;

/// The local account chooser is an index, not an identity/trust database.
/// Names and paths are local presentation metadata, never passwords,
/// signing keys, chat history or proof of account authorization.
const _maxCatalogBytes = 1024 * 1024;
const _maxRemembered = 256;

bool _safeText(String value, int limit) =>
    value.isNotEmpty &&
    utf8.encode(value).length <= limit &&
    !RegExp(r'[\x00-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]').hasMatch(value);

String accountPath(String path) => p.normalize(p.absolute(path));

class LocalAccountEntry {
  const LocalAccountEntry({
    required this.path,
    this.username = '',
    this.display = '',
    this.device = '',
  });
  final String path, username, display, device;
  bool get remembered => device.isNotEmpty;
  String get shortDevice =>
      device.length > 10 ? device.substring(device.length - 8) : device;
  String get chooserLabel =>
      remembered ? '$title · @$username · $shortDevice' : title;
  String get title {
    if (display.isNotEmpty) return display;
    if (username.isNotEmpty) return username;
    final basename = p.basename(path);
    return _safeText(basename, 4096) ? basename : '本地账号';
  }

  Map<String, dynamic> toJson() => {
    'path': path,
    'username': username,
    'display': display,
    'device': device,
  };

  factory LocalAccountEntry.fromJson(Object? raw) {
    if (raw is! Map ||
        raw.length != 4 ||
        raw.keys.any(
          (k) => !['path', 'username', 'display', 'device'].contains(k),
        )) {
      throw const FormatException('Invalid account catalog entry');
    }
    final path = raw['path'],
        username = raw['username'],
        display = raw['display'],
        device = raw['device'];
    if (path is! String ||
        !_safeText(path, 4096) ||
        accountPath(path) != path ||
        username is! String ||
        !RegExp(r'^[a-z][a-z0-9_-]{2,23}$').hasMatch(username) ||
        display is! String ||
        !_safeText(display, 96) ||
        device is! String ||
        !RegExp(r'^[A-Za-z0-9]{1,128}$').hasMatch(device)) {
      throw const FormatException('Invalid account catalog fields');
    }
    return LocalAccountEntry(
      path: path,
      username: username,
      display: display,
      device: device,
    );
  }
}

class AccountDirectorySnapshot {
  const AccountDirectorySnapshot(this.entries, {this.last});
  final List<LocalAccountEntry> entries;
  final String? last;
}

abstract interface class AccountDirectory {
  String get profilesPath;
  Future<AccountDirectorySnapshot> load();
  Future<void> remember(LocalAccountEntry entry);
}

class FileAccountDirectory implements AccountDirectory {
  FileAccountDirectory(Directory support)
    : support = Directory(accountPath(support.path));
  final Directory support;
  @override
  String get profilesPath => '${support.path}${Platform.pathSeparator}profiles';
  File get _file =>
      File('${support.path}${Platform.pathSeparator}account-directory-v1.json');

  Future<AccountDirectorySnapshot> _read() async {
    final file = _file;
    final type = await FileSystemEntity.type(file.path, followLinks: false);
    if (type == FileSystemEntityType.notFound) {
      return const AccountDirectorySnapshot([]);
    }
    if (type != FileSystemEntityType.file ||
        await file.length() > _maxCatalogBytes) {
      throw const FormatException('Unsafe account catalog path or size');
    }
    if (!Platform.isWindows && (await file.stat()).mode & 0x3f != 0) {
      throw const FileSystemException('Account catalog is not private');
    }
    final bytes = _BoundedBytes(_maxCatalogBytes);
    await for (final chunk in file.openRead(0, _maxCatalogBytes + 1)) {
      bytes.add(chunk);
    }
    final value = jsonDecode(utf8.decode(bytes.take()));
    if (value is! Map ||
        value['version'] != 1 ||
        value['entries'] is! List ||
        (value['entries'] as List).length > _maxRemembered ||
        value.keys.any((k) => !['version', 'entries', 'last'].contains(k))) {
      throw const FormatException('Invalid account catalog');
    }
    final entries = (value['entries'] as List)
        .map(LocalAccountEntry.fromJson)
        .toList();
    final paths = entries.map((e) => e.path).toSet();
    if (paths.length != entries.length ||
        (value['last'] != null && !paths.contains(value['last']))) {
      throw const FormatException('Invalid account catalog selection');
    }
    return AccountDirectorySnapshot(entries, last: value['last'] as String?);
  }

  @override
  Future<AccountDirectorySnapshot> load() async {
    final parent = Directory(profilesPath);
    await parent.create(recursive: true);
    if (await FileSystemEntity.type(parent.path, followLinks: false) !=
        FileSystemEntityType.directory) {
      throw const FileSystemException('Unsafe profiles directory');
    }
    final remembered = await _read();
    final all = {for (final e in remembered.entries) e.path: e};
    await for (final item in parent.list(followLinks: false)) {
      if (item is! Directory) continue;
      final path = accountPath(item.path);
      if (all.containsKey(path) || !_safeText(path, 4096)) continue;
      final marker = '${item.path}${Platform.pathSeparator}go-profile-v1';
      if (await FileSystemEntity.type(marker, followLinks: false) !=
          FileSystemEntityType.file) {
        continue;
      }
      // Directory names are discovery hints. The Go vault is authoritative.
      if (all.length >= 512) break;
      // These are display hints from the same public local metadata files
      // already used by Go. Never mark the discovered identity as verified.
      final username = await _readLabel(File(p.join(path, 'username')), 24);
      final display = await _readLabel(File(p.join(path, 'display-name')), 96);
      all[path] = LocalAccountEntry(
        path: path,
        username: username,
        display: display,
      );
    }
    return AccountDirectorySnapshot(
      all.values.toList()..sort((a, b) => a.title.compareTo(b.title)),
      last: remembered.last,
    );
  }

  Future<String> _readLabel(File file, int max) async {
    try {
      if (await FileSystemEntity.type(file.path, followLinks: false) !=
              FileSystemEntityType.file ||
          await file.length() > max) {
        return '';
      }
      final bytes = _BoundedBytes(max);
      await for (final chunk in file.openRead(0, max + 1)) {
        bytes.add(chunk);
      }
      final label = utf8.decode(bytes.take());
      return _safeText(label, max) ? label : '';
    } catch (_) {
      return '';
    }
  }

  @override
  Future<void> remember(LocalAccountEntry entry) async {
    // Only data returned by a successful Go unlock should reach this method.
    final checked = LocalAccountEntry.fromJson(entry.toJson());
    final prior = await _read();
    final values = {
      for (final e in prior.entries) e.path: e,
      checked.path: checked,
    };
    if (values.length > _maxRemembered) {
      throw const FormatException('本地账号列表已达上限');
    }
    final data = utf8.encode(
      jsonEncode({
        'version': 1,
        'last': checked.path,
        'entries': values.values.map((e) => e.toJson()).toList(),
      }),
    );
    if (data.length > _maxCatalogBytes) throw const FormatException('账号列表过大');
    await support.create(recursive: true);
    final tempDir = await support.createTemp('.account-directory-');
    try {
      final temp = File('${tempDir.path}${Platform.pathSeparator}catalog.json');
      await temp.create(exclusive: true);
      if (!Platform.isWindows) {
        // mkdtemp is private; set mode before writing any account metadata.
        final result = await Process.run('/bin/chmod', ['600', temp.path]);
        if (result.exitCode != 0 || (await temp.stat()).mode & 0x3f != 0) {
          throw const FileSystemException('Cannot protect account catalog');
        }
      }
      await temp.writeAsBytes(data, flush: true);
      final type = await FileSystemEntity.type(_file.path, followLinks: false);
      if (type != FileSystemEntityType.notFound &&
          type != FileSystemEntityType.file) {
        throw const FileSystemException('Unsafe account catalog path');
      }
      await temp.rename(_file.path);
    } finally {
      await tempDir.delete(recursive: true);
    }
  }
}

class _BoundedBytes {
  _BoundedBytes(this.limit);
  final int limit;
  final _bytes = BytesBuilder(copy: false);
  void add(List<int> chunk) {
    if (_bytes.length + chunk.length > limit) {
      throw const FormatException('Account catalog too large');
    }
    _bytes.add(chunk);
  }

  Uint8List take() => _bytes.takeBytes();
}
