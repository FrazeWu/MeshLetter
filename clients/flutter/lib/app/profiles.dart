import 'dart:io';
import 'package:flutter/material.dart';
import 'package:path_provider/path_provider.dart';
import '../src/rust/api/simple.dart' as rust;

class LocalProfiles {
  static final _id = RegExp(
    r'^(root|device)-[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$',
  );
  static Future<String> _base() async =>
      (await getApplicationSupportDirectory()).path;
  static Future<String> defaultPath(bool secondary) async =>
      '${await _base()}/${secondary ? 'P2PChatDevice-v1' : 'P2PChatLab-v1'}';
  static Future<String> newPath(bool secondary) async {
    final parent = Directory('${await _base()}/P2PChatProfiles-v1');
    await parent.create(recursive: true);
    return '${parent.path}/${secondary ? 'device' : 'root'}-${await rust.newVaultId()}';
  }

  static Future<String> activeRoot() async {
    final path = File('${await _base()}/p2pchat-active-root');
    if (await path.exists() && await path.length() < 100) {
      final name = (await path.readAsString()).trim();
      if (_id.hasMatch(name) && name.startsWith('root-')) {
        return '${await _base()}/P2PChatProfiles-v1/$name';
      }
    }
    return defaultPath(false);
  }

  static Future<void> rememberRoot(String path) async {
    final base = await _base();
    final name = path.split('/').last;
    if (path != '$base/P2PChatLab-v1' &&
        (path != '$base/P2PChatProfiles-v1/$name' ||
            !_id.hasMatch(name) ||
            !name.startsWith('root-'))) {
      throw StateError('无效的本地账号目录');
    }
    final file = File('$base/p2pchat-active-root');
    final temp = File('${file.path}.tmp');
    await temp.writeAsString(name, flush: true);
    await temp.rename(file.path);
  }

  static Future<String?> choose(
    BuildContext context, {
    required bool secondary,
    String? current,
  }) async {
    final base = await _base(), paths = <String>[await defaultPath(secondary)];
    final dir = Directory('$base/P2PChatProfiles-v1');
    if (await dir.exists()) {
      await for (final entry in dir.list(followLinks: false)) {
        if (entry is! Directory) continue;
        final name = entry.path.split('/').last;
        if (_id.hasMatch(name) &&
            name.startsWith(secondary ? 'device-' : 'root-') &&
            await File('${entry.path}/vault.json').exists()) {
          paths.add(entry.path);
        }
        if (paths.length >= 32) break;
      }
    }
    if (current != null && !paths.contains(current)) paths.add(current);
    final titles = <String, String>{};
    for (final p in paths) {
      try {
        final info = await rust.vaultInfo(root: p);
        final name = File('$p/display-name');
        final display = await name.exists() && await name.length() <= 96
            ? await name.readAsString()
            : null;
        titles[p] = info.state == 'new'
            ? '默认空白资料'
            : display ?? info.peer ?? '旧资料';
      } catch (_) {
        titles[p] = '资料不可读';
      }
    }
    if (!context.mounted) return null;
    final selected = await showDialog<String>(
      context: context,
      builder: (ctx) => SimpleDialog(
        title: Text(secondary ? '选择副设备 / 登录' : '选择本地账号'),
        children: [
          for (final p in paths)
            SimpleDialogOption(
              onPressed: () => Navigator.pop(ctx, p),
              child: ListTile(
                dense: true,
                contentPadding: EdgeInsets.zero,
                leading: Icon(secondary ? Icons.devices : Icons.person_outline),
                title: Text(
                  titles[p]!,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                ),
                subtitle: Text(
                  p == current ? '当前账号' : p.split('/').last,
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
            ),
          const Divider(),
          SimpleDialogOption(
            onPressed: () => Navigator.pop(ctx, 'new'),
            child: Text(secondary ? '添加新副设备 / 恢复备份' : '创建 / 恢复另一个账号'),
          ),
        ],
      ),
    );
    return selected == 'new' ? newPath(secondary) : selected;
  }
}
