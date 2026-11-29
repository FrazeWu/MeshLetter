import 'package:flutter/material.dart';
import 'package:file_selector/file_selector.dart';
import 'package:flutter/services.dart';
import '../src/rust/api/simple.dart' as rust;
import 'chat_controller.dart';
import 'secondary_screen.dart';
import 'profiles.dart';

/// A protected profile never starts the communication runtime before unlock.
class LoginPanel extends StatefulWidget {
  const LoginPanel({super.key, required this.controller});
  final ChatController controller;
  @override
  State<LoginPanel> createState() => _LoginPanelState();
}

class _LoginPanelState extends State<LoginPanel> {
  final _password = TextEditingController();
  final _repeat = TextEditingController();
  final _username = TextEditingController();
  final _display = TextEditingController();
  bool _hide = true;
  bool _chooseProtection = false;
  String? _nameMode;

  String? _error;

  @override
  void dispose() {
    _password.dispose();
    _repeat.dispose();
    _username.dispose();
    _display.dispose();
    super.dispose();
  }

  String get _newName => _username.text.trim();
  String get _newDisplay => _display.text.trim();

  bool _validateName() {
    if (ChatController.validUsername(_newName)) {
      if (ChatController.validDisplayName(_newDisplay)) return true;
      setState(() => _error = '请输入 1–32 字符的显示名（最多 96 UTF-8 字节）');
      return false;
    }
    setState(() => _error = '请输入 3–24 位小写字母、数字、下划线或连字符，以字母开头');
    return false;
  }

  void _next() {
    if (!_validateName()) return;
    setState(() {
      _error = null;
      _chooseProtection = true;
    });
  }

  void _back() {
    _password.clear();
    _repeat.clear();
    setState(() {
      _error = null;
      _chooseProtection = false;
    });
  }

  Future<bool> _confirmSetup(bool native) async =>
      await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(native ? '使用系统认证创建账号' : '使用密码创建账号'),
          content: const Text(
            '请先关闭使用同一个资料目录的其他客户端。启用后，身份与通信密钥将加密保存；旧明文密钥文件仅在校验一致后移除。好友、历史消息和 PeerID 保持不变。务必另存恢复码或密码，并备份加密密钥库。没有中心服务器可以重置密码。',
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx, false),
              child: const Text('取消'),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(ctx, true),
              child: const Text('确认启用'),
            ),
          ],
        ),
      ) ??
      false;

  Future<void> _nativeSetup(ChatController c) async {
    if (!_validateName()) return;
    setState(() => _error = null);
    try {
      final recovery = await rust.newRecoveryCode();
      if (!mounted) return;
      final saved = await showDialog<bool>(
        context: context,
        barrierDismissible: false,
        builder: (ctx) => _RecoveryDialog(code: recovery),
      );
      if (saved != true || !mounted) return;
      if (!await _confirmSetup(true)) return;
      await c.enrollAccount(
        recovery,
        native: true,
        username: _newName,
        displayName: _newDisplay,
      );
    } catch (_) {
      if (mounted) setState(() => _error = '无法生成恢复码，请重试');
    }
  }

  Future<void> _submitPassword(ChatController c, bool setup) async {
    setState(() => _error = null);
    if (setup && !_validateName()) return;
    if (_password.text.length < 12) {
      setState(() => _error = '请输入至少 12 个字符的密码或恢复码');
      return;
    }
    if (setup && _password.text != _repeat.text) {
      setState(() => _error = '两次密码不一致');
      return;
    }
    if (setup && !await _confirmSetup(false)) return;
    final password = _password.text;
    _password.clear();
    _repeat.clear();
    if (setup) {
      await c.enrollAccount(
        password,
        native: false,
        username: _newName,
        displayName: _newDisplay,
      );
    } else {
      await c.unlockAccount(password: password);
    }
  }

  Future<void> _restore(ChatController c) async {
    final backup = await openFile();
    if (backup == null || !mounted) return;
    final password = TextEditingController();
    try {
      final credential = await showDialog<String>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: const Text('恢复已有账号身份'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Text(
                '仅恢复到新账号目录，不覆盖原账号。备份仅包含加密私钥，不包含好友和消息记录。请勿同时运行原设备的同一身份。设备配对是独立功能。',
              ),
              const SizedBox(height: 12),
              TextField(
                controller: password,
                obscureText: true,
                autocorrect: false,
                enableSuggestions: false,
                decoration: const InputDecoration(
                  labelText: '备份密码或恢复码',
                  border: OutlineInputBorder(),
                ),
              ),
            ],
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx),
              child: const Text('取消'),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(ctx, password.text),
              child: const Text('恢复身份'),
            ),
          ],
        ),
      );
      if (credential != null && mounted) {
        await c.restoreAccount(backup.path, credential);
      }
    } finally {
      password.dispose();
    }
  }

  Future<void> _restoreFull(ChatController c) async {
    final file = await openFile(
      acceptedTypeGroups: [
        const XTypeGroup(label: '完整加密档案', extensions: ['p2pbackup']),
      ],
    );
    if (file == null || !mounted) return;
    final registry = await openFile(
      acceptedTypeGroups: [
        const XTypeGroup(label: '可选：独立可信的最新账号签名清单', extensions: ['json']),
      ],
    );
    if (!mounted) return;
    final pass = TextEditingController();
    try {
      final credential = await showDialog<String>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: const Text('完整账号恢复'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Text(
                '恢复到新资料目录。请先停止原身份。未提供最新签名清单时仅保留历史和身份，设备授权签发保持禁用，直到手动恢复清单。',
              ),
              TextField(
                controller: pass,
                obscureText: true,
                decoration: const InputDecoration(labelText: '密码或恢复码'),
              ),
            ],
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx),
              child: const Text('取消'),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(ctx, pass.text),
              child: const Text('恢复'),
            ),
          ],
        ),
      );
      if (credential != null && mounted) {
        await c.restoreFullProfile(file.path, credential, registry?.path);
      }
    } finally {
      pass.dispose();
    }
  }

  Future<void> _switchRoot(ChatController c) async {
    final path = await LocalProfiles.choose(
      context,
      secondary: false,
      current: c.root,
    );
    if (path != null && mounted && path != c.root) {
      _password.clear();
      _repeat.clear();
      _username.clear();
      _display.clear();
      setState(() {
        _nameMode = null;
        _chooseProtection = false;
        _error = null;
      });
      await c.switchProfile(path);
    }
  }

  Future<void> _secondary() async {
    final path = await LocalProfiles.choose(context, secondary: true);
    if (path != null && mounted) {
      await Navigator.of(context).push(
        MaterialPageRoute<void>(
          builder: (_) => SecondaryScreen(rootOverride: path),
        ),
      );
    }
  }

  @override
  Widget build(BuildContext context) {
    final c = widget.controller;
    final state = c.account?.state;
    final setup = state == 'legacy' || state == 'new';
    final legacy = state == 'legacy';
    final locked = state == 'locked';
    final pendingCleanup =
        state == 'unlocked' && c.account?.plaintextRemaining == true;
    final completeProfile =
        state == 'unlocked' && !pendingCleanup && c.needsUsernameConfirmation;
    final chooseName = (setup && !_chooseProtection) || completeProfile;
    final chooseAuth = setup && _chooseProtection;
    final mode = setup
        ? 'setup'
        : completeProfile
        ? 'complete'
        : null;
    if (mode != null && _nameMode != mode) {
      _nameMode = mode;
      _username.text = c.accountUsername == 'user'
          ? ''
          : (c.accountUsername ?? '');
      _display.text = c.accountDisplayName ?? '';
    }
    final theme = Theme.of(context);
    final colors = theme.colorScheme;
    return Scaffold(
      body: SafeArea(
        child: Center(
          child: SingleChildScrollView(
            padding: const EdgeInsets.all(28),
            child: ConstrainedBox(
              constraints: const BoxConstraints(maxWidth: 450),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Align(
                    alignment: Alignment.centerLeft,
                    child: Container(
                      width: 50,
                      height: 50,
                      decoration: BoxDecoration(
                        color: colors.primaryContainer,
                        borderRadius: BorderRadius.circular(14),
                      ),
                      child: Icon(
                        Icons.hub_outlined,
                        size: 29,
                        color: colors.onPrimaryContainer,
                      ),
                    ),
                  ),
                  const SizedBox(height: 18),
                  Text(
                    'P2PChat',
                    style: theme.textTheme.headlineMedium?.copyWith(
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                  const SizedBox(height: 6),
                  Text(
                    setup
                        ? '创建分布式账号'
                        : pendingCleanup
                        ? '完成密钥迁移'
                        : completeProfile
                        ? '完善账号资料'
                        : '登录已有账号',
                    style: theme.textTheme.titleLarge,
                  ),
                  const SizedBox(height: 8),
                  Text(
                    chooseName
                        ? (legacy || completeProfile
                              ? '确认或修改你的用户名和显示名。现有身份、好友及历史消息保持不变。'
                              : '先设置用户名和显示名，再选择登录方式。')
                        : chooseAuth
                        ? '为你的账号设置安全的登录方式。私钥只保存在本机。'
                        : '在本机验证身份。密码、恢复码和私钥不会发送给任何网络节点。',
                    style: theme.textTheme.bodyMedium?.copyWith(
                      color: colors.onSurfaceVariant,
                    ),
                  ),
                  if (locked && c.accountUsername != null) ...[
                    const SizedBox(height: 12),
                    Text(
                      c.accountUsername!,
                      style: theme.textTheme.titleMedium,
                    ),
                  ],
                  if (c.account?.peer != null && !setup) ...[
                    const SizedBox(height: 12),
                    SelectableText(
                      c.account!.peer!,
                      style: theme.textTheme.bodySmall,
                    ),
                  ],
                  const SizedBox(height: 22),
                  if (state == null && c.busy) const LinearProgressIndicator(),
                  if (chooseName) ...[
                    if (setup) ...[
                      Text(
                        '第 1 步 / 共 2 步 · 设置账号资料',
                        style: theme.textTheme.labelLarge?.copyWith(
                          color: colors.primary,
                        ),
                      ),
                      const SizedBox(height: 12),
                    ],
                    TextField(
                      controller: _username,
                      enabled: !c.busy,
                      autocorrect: false,
                      enableSuggestions: false,
                      maxLength: 24,
                      decoration: const InputDecoration(
                        labelText: '用户名',
                        hintText: 'alice',
                        helperText: '3–24 位小写字母、数字、下划线或连字符',
                        border: OutlineInputBorder(),
                      ),
                      onSubmitted: (_) {
                        if (!c.busy) {
                          if (completeProfile) {
                            if (_validateName()) {
                              c.confirmUsername(_newName, _newDisplay);
                            }
                          } else {
                            _next();
                          }
                        }
                      },
                    ),
                    const SizedBox(height: 8),
                    TextField(
                      controller: _display,
                      enabled: !c.busy,
                      maxLength: 32,
                      decoration: const InputDecoration(
                        labelText: '显示名',
                        hintText: '例如：张三',
                        helperText: '可使用中文、英文等；允许重名',
                        border: OutlineInputBorder(),
                      ),
                    ),
                    const SizedBox(height: 4),
                    Text(
                      '用户名可重名，完整账号标识由用户名与唯一 PeerID 组成。无需中心注册服务器。',
                      style: theme.textTheme.bodySmall?.copyWith(
                        color: colors.onSurfaceVariant,
                      ),
                    ),
                    const SizedBox(height: 16),
                    FilledButton(
                      onPressed: c.busy
                          ? null
                          : () async {
                              if (completeProfile) {
                                if (_validateName()) {
                                  await c.confirmUsername(
                                    _newName,
                                    _newDisplay,
                                  );
                                }
                              } else {
                                _next();
                              }
                            },
                      child: Text(completeProfile ? '确认资料并进入聊天' : '下一步'),
                    ),
                  ],
                  if (chooseAuth) ...[
                    Text(
                      '第 2 步 / 共 2 步 · 设置登录方式',
                      style: theme.textTheme.labelLarge?.copyWith(
                        color: colors.primary,
                      ),
                    ),
                    const SizedBox(height: 10),
                    Row(
                      children: [
                        Expanded(
                          child: Text(
                            '$_newDisplay · @$_newName',
                            style: theme.textTheme.titleMedium,
                          ),
                        ),
                        TextButton(
                          onPressed: c.busy ? null : _back,
                          child: const Text('修改'),
                        ),
                      ],
                    ),
                    const SizedBox(height: 12),
                  ],
                  if ((chooseAuth && c.systemAuthAvailable) ||
                      (locked &&
                          c.account?.native == true &&
                          c.systemAuthAvailable)) ...[
                    FilledButton.icon(
                      onPressed: c.busy
                          ? null
                          : () async {
                              if (setup) {
                                await _nativeSetup(c);
                              } else {
                                await c.unlockAccount(native: true);
                              }
                            },
                      icon: const Icon(Icons.fingerprint),
                      label: Text(
                        setup
                            ? '使用 Touch ID / Mac 密码创建保护'
                            : '使用 Touch ID / Mac 密码解锁',
                      ),
                    ),
                    const SizedBox(height: 14),
                    Row(
                      children: [
                        const Expanded(child: Divider()),
                        Padding(
                          padding: const EdgeInsets.symmetric(horizontal: 12),
                          child: Text(
                            setup ? '或使用本地密码' : '或使用恢复码',
                            style: theme.textTheme.bodySmall,
                          ),
                        ),
                        const Expanded(child: Divider()),
                      ],
                    ),
                    const SizedBox(height: 14),
                  ],
                  if (chooseAuth || locked) ...[
                    TextField(
                      controller: _password,
                      enabled: !c.busy,
                      obscureText: _hide,
                      autocorrect: false,
                      enableSuggestions: false,
                      decoration: InputDecoration(
                        labelText: setup ? '设置本地密码（至少 12 个字符）' : '密码或恢复码',
                        border: const OutlineInputBorder(),
                        suffixIcon: IconButton(
                          tooltip: '显示或隐藏',
                          onPressed: () => setState(() => _hide = !_hide),
                          icon: Icon(
                            _hide
                                ? Icons.visibility_outlined
                                : Icons.visibility_off_outlined,
                          ),
                        ),
                      ),
                      onSubmitted: (_) {
                        if (!setup && !c.busy) _submitPassword(c, false);
                      },
                    ),
                    if (setup) ...[
                      const SizedBox(height: 12),
                      TextField(
                        controller: _repeat,
                        enabled: !c.busy,
                        obscureText: true,
                        autocorrect: false,
                        enableSuggestions: false,
                        decoration: const InputDecoration(
                          labelText: '确认密码',
                          border: OutlineInputBorder(),
                        ),
                      ),
                    ],
                    const SizedBox(height: 14),
                    FilledButton.tonal(
                      onPressed: c.busy
                          ? null
                          : () => _submitPassword(c, setup),
                      child: Text(setup ? '创建账号' : '解锁'),
                    ),
                  ],
                  if (pendingCleanup)
                    FilledButton(
                      onPressed: c.busy
                          ? null
                          : () async {
                              if (await _confirmSetup(false)) {
                                await c.finishKeyCleanup();
                              }
                            },
                      child: const Text('校验并清除剩余旧密钥文件'),
                    ),
                  if (state == 'new' && chooseName) ...[
                    const SizedBox(height: 8),
                    TextButton(
                      onPressed: c.busy ? null : () => _restore(c),
                      child: const Text('从加密密钥库备份恢复'),
                    ),
                    TextButton(
                      onPressed: c.busy ? null : () => _restoreFull(c),
                      child: const Text('从完整加密账号备份恢复'),
                    ),
                  ],
                  if (state == 'unlocked' &&
                      !pendingCleanup &&
                      !completeProfile &&
                      !c.ready)
                    FilledButton.tonal(
                      onPressed: c.busy ? null : c.initialize,
                      child: const Text('重新打开账号'),
                    ),
                  const SizedBox(height: 8),
                  TextButton.icon(
                    onPressed: c.busy ? null : _secondary,
                    icon: const Icon(Icons.devices),
                    label: const Text('连接已有账号 / 副设备登录'),
                  ),
                  TextButton.icon(
                    onPressed: c.busy ? null : () => _switchRoot(c),
                    icon: const Icon(Icons.switch_account_outlined),
                    label: const Text('切换 / 新建本地账号'),
                  ),

                  if (c.busy) ...[
                    const SizedBox(height: 12),
                    const LinearProgressIndicator(),
                  ],
                  if (_error != null || c.error != null) ...[
                    const SizedBox(height: 12),
                    Text(
                      _error ?? c.error!,
                      style: TextStyle(color: colors.error),
                    ),
                    if (setup && c.systemAuthAvailable)
                      const Text('如果系统钥匙串拒绝当前开发签名，可改用本地密码保护。'),
                  ],
                  const SizedBox(height: 24),
                  Text(
                    '本地密钥库 · 无中心认证服务器 · 实验版本',
                    style: theme.textTheme.bodySmall?.copyWith(
                      color: colors.onSurfaceVariant,
                    ),
                  ),
                ],
              ),
            ),
          ),
        ),
      ),
    );
  }
}

class _RecoveryDialog extends StatefulWidget {
  const _RecoveryDialog({required this.code});
  final String code;
  @override
  State<_RecoveryDialog> createState() => _RecoveryDialogState();
}

class _RecoveryDialogState extends State<_RecoveryDialog> {
  final _verify = TextEditingController();
  @override
  void dispose() {
    _verify.dispose();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
    title: const Text('保存恢复码'),
    content: SizedBox(
      width: 440,
      child: Column(
        mainAxisSize: MainAxisSize.min,
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          const Text(
            '系统凭据不可用时，可用这段恢复码解锁加密密钥库。它不是云端密码，也不能单独恢复账号；还需保留加密 vault.json 备份。请离线保存，不要发送给别人。',
          ),
          const SizedBox(height: 12),
          SelectableText(
            widget.code,
            style: const TextStyle(
              fontFamily: 'monospace',
              fontWeight: FontWeight.w600,
            ),
          ),
          TextButton.icon(
            onPressed: () =>
                Clipboard.setData(ClipboardData(text: widget.code)),
            icon: const Icon(Icons.copy),
            label: const Text('复制恢复码'),
          ),
          const SizedBox(height: 10),
          TextField(
            controller: _verify,
            autocorrect: false,
            enableSuggestions: false,
            obscureText: true,
            decoration: const InputDecoration(
              labelText: '重新输入或粘贴恢复码',
              border: OutlineInputBorder(),
            ),
            onChanged: (_) => setState(() {}),
          ),
        ],
      ),
    ),
    actions: [
      TextButton(
        onPressed: () => Navigator.pop(context, false),
        child: const Text('取消'),
      ),
      FilledButton(
        onPressed: _verify.text.trim() == widget.code
            ? () => Navigator.pop(context, true)
            : null,
        child: const Text('已安全保存'),
      ),
    ],
  );
}
