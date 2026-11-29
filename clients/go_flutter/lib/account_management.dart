import 'package:flutter/material.dart';

import 'account_directory.dart';
import 'chat_ui.dart';

enum AccountManagementAction { switchAccount, register, import, lock }

class AccountManagementChoice {
  const AccountManagementChoice(this.action, {this.path});
  final AccountManagementAction action;
  final String? path;
}

class AccountManagementDialog extends StatelessWidget {
  const AccountManagementDialog({
    super.key,
    required this.accounts,
    required this.currentPath,
    this.warning,
  });
  final List<LocalAccountEntry> accounts;
  final String currentPath;
  final String? warning;

  @override
  Widget build(BuildContext context) {
    final colors = Theme.of(context).colorScheme;
    final sorted = [...accounts]
      ..sort((a, b) {
        if (a.path == b.path) return 0;
        if (a.path == currentPath) return -1;
        if (b.path == currentPath) return 1;
        return a.title.compareTo(b.title);
      });
    return AlertDialog(
      title: const Text('账号管理'),
      scrollable: true,
      content: SizedBox(
        width: 510,
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(
              '本机共 ${sorted.length} 个账号 · 同一时间仅登录一个',
              style: Theme.of(context).textTheme.bodySmall,
            ),
            if (warning != null)
              Padding(
                padding: const EdgeInsets.only(top: 8),
                child: Text(
                  warning!,
                  style: TextStyle(color: colors.error, fontSize: 12),
                ),
              ),
            const SizedBox(height: 12),
            for (final entry in sorted)
              Card(
                color: entry.path == currentPath
                    ? colors.primaryContainer.withValues(alpha: .45)
                    : colors.surfaceContainerLow,
                child: ListTile(
                  leading: ChatAvatar(
                    id: entry.device.isEmpty ? entry.path : entry.device,
                    alias: entry.title,
                    size: 42,
                  ),
                  title: Text(
                    entry.title,
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                  ),
                  subtitle: Text(
                    entry.path == currentPath
                        ? '当前账号'
                        : (entry.username.isEmpty
                              ? '已发现本地目录 · 登录时核验'
                              : '@${entry.username} · 待登录'),
                    maxLines: 2,
                    overflow: TextOverflow.ellipsis,
                  ),
                  trailing: entry.path == currentPath
                      ? Icon(Icons.check_circle, color: colors.primary)
                      : TextButton(
                          key: ValueKey('switch-account-${entry.path}'),
                          onPressed: () => Navigator.pop(
                            context,
                            AccountManagementChoice(
                              AccountManagementAction.switchAccount,
                              path: entry.path,
                            ),
                          ),
                          child: const Text('切换'),
                        ),
                  onTap: entry.path == currentPath
                      ? null
                      : () => Navigator.pop(
                          context,
                          AccountManagementChoice(
                            AccountManagementAction.switchAccount,
                            path: entry.path,
                          ),
                        ),
                ),
              ),
            const Divider(),
            ListTile(
              leading: const Icon(Icons.person_add_alt_1),
              title: const Text('注册新账号'),
              subtitle: const Text('创建独立账号及本地数据目录'),
              onTap: () => Navigator.pop(
                context,
                const AccountManagementChoice(AccountManagementAction.register),
              ),
            ),
            ListTile(
              leading: const Icon(Icons.folder_open),
              title: const Text('添加已有账号'),
              subtitle: const Text('选择已有账号目录并输入密码'),
              onTap: () => Navigator.pop(
                context,
                const AccountManagementChoice(AccountManagementAction.import),
              ),
            ),
            const SizedBox(height: 8),
            const Text(
              '切换或添加账号将退出当前账号、停止其网络和通知；未发送草稿不保留。已发送消息、文件和账号数据不会删除。登录列表仅保存本地账号名称、路径和设备标识，不保存密码。',
              style: TextStyle(height: 1.5, fontSize: 12),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => Navigator.pop(
            context,
            const AccountManagementChoice(AccountManagementAction.lock),
          ),
          child: const Text('退出当前账号'),
        ),
        FilledButton.tonal(
          onPressed: () => Navigator.pop(context),
          child: const Text('完成'),
        ),
      ],
    );
  }
}
