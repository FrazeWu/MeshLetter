import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:file_selector/file_selector.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:path_provider/path_provider.dart';
import '../src/rust/api/simple.dart' as rust;
import 'pairing_qr.dart';

/// A separate protected secondary profile. Never opens the legacy Client
/// with the same PeerID or copies the root identity. Rust owns the session.
class SecondaryScreen extends StatefulWidget {
  const SecondaryScreen({super.key, this.rootOverride});
  final String? rootOverride;
  @override
  State<SecondaryScreen> createState() => _SecondaryScreenState();
}

class _SecondaryScreenState extends State<SecondaryScreen> {
  String? _root;
  rust.VaultInfoDto? _vault;
  rust.DeviceInfoDto? _status;
  rust.DeviceRequestDto? _request;
  Map<String, dynamic>? _view;
  String? _selected;
  String? _selectedAccount;
  bool _registryDiscovery = false;
  bool _accountSync = false;
  String? _error;
  String? _notice;
  bool _busy = true, _unlocked = false, _running = false, _polling = false;
  final _account = TextEditingController();
  final _label = TextEditingController(text: 'Mac');
  final _password = TextEditingController();
  final _repeat = TextEditingController();
  final _ips = TextEditingController(text: '127.0.0.1');
  final _listen = TextEditingController(text: '/ip4/127.0.0.1/tcp/39210');
  final _bootstrap = TextEditingController();
  final _compose = TextEditingController();
  final _search = TextEditingController();
  Timer? _timer;

  @override
  void initState() {
    super.initState();
    unawaited(_initialize());
    _timer = Timer.periodic(const Duration(seconds: 2), (_) {
      if (_running && _unlocked && !_busy && !_polling) unawaited(_poll());
    });
  }

  Future<void> _initialize() async {
    try {
      _root =
          widget.rootOverride ??
          '${(await getApplicationSupportDirectory()).path}/P2PChatDevice-v1';
      _vault = await rust.vaultInfo(root: _root!);
      if (_vault?.state == 'unlocked') {
        await rust.directWorkspaceStop(root: _root!);
        _vault = await rust.vaultInfo(root: _root!);
      }
      final file = File('$_root/direct-settings.json');
      if (await file.exists() && await file.length() <= 4096) {
        final settings =
            jsonDecode(await file.readAsString()) as Map<String, dynamic>;
        _ips.text = settings['ips'] as String? ?? _ips.text;
        _listen.text = settings['listen'] as String? ?? _listen.text;
        _bootstrap.text = settings['bootstrap'] as String? ?? '';
        _registryDiscovery = settings['registryDiscovery'] == true;
        _accountSync = settings['accountSync'] == true;
      }
    } catch (e) {
      _error = e.toString();
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  @override
  void dispose() {
    _timer?.cancel();
    // Ordinary navigation must use _lock; process exit also ends the worker.
    for (final c in [
      _account,
      _label,
      _password,
      _repeat,
      _ips,
      _listen,
      _bootstrap,
      _compose,
      _search,
    ]) {
      c.dispose();
    }
    super.dispose();
  }

  List<String> get _scope =>
      _ips.text.split(RegExp(r'[,\s]+')).where((x) => x.isNotEmpty).toList();
  List<Map<String, dynamic>> get _peers =>
      (_view?['peers'] as List? ?? []).cast<Map<String, dynamic>>();
  List<Map<String, dynamic>> get _messages =>
      (_view?['messages'] as List? ?? []).cast<Map<String, dynamic>>();
  Map<String, dynamic> get _accounts =>
      (_view?['account_targets'] as Map? ?? {}).cast<String, dynamic>();
  Map<String, dynamic> get _legacyContacts =>
      (_view?['legacy_contacts'] as Map? ?? {}).cast<String, dynamic>();
  Set<String> get _visibleAccounts => {
    ..._accounts.keys,
    ..._legacyContacts.keys,
    ..._accountMessages.map((m) => m['account'] as String),
  };
  List<Map<String, dynamic>> get _accountMessages =>
      (_view?['account_messages'] as List? ?? []).cast<Map<String, dynamic>>();
  List<String> get _seeds => _bootstrap.text
      .split(RegExp(r'[,\s]+'))
      .where((x) => x.isNotEmpty)
      .toList();
  Map<String, dynamic>? get _peer {
    for (final p in _peers) {
      if (p['device'] == _selected) return p;
    }
    return null;
  }

  String _short(String value) => value.length <= 18
      ? value
      : '${value.substring(0, 9)}…${value.substring(value.length - 6)}';
  String _state(String value) => switch (value) {
    'authorized' => '已授权',
    'pending' => '等待主账号授权',
    'revoked' => '已撤销',
    'expired' || 'request_expired' => '已过期',
    'authorization_required' => '需要更新授权',
    'connected' => '已连接',
    'available' => '地址已配置',
    'route_required' => '需要连接地址',
    'discovering' => '自动发现（待发送时）',
    'delivered' => '已送达',
    'delivered_all' => '全部设备已送达',
    'delivered_partial' => '部分设备已送达',
    'stored_all' => '全部设备已暂存信箱 · 待确认',
    'stored_partial' => '部分设备已暂存信箱',
    'stored_awaiting_receipt' => '已暂存信箱 · 待确认',
    'pending_direct_only' => '仅直连 · 超过离线封装上限',
    'synced_history' => '其他设备历史',
    'synced_reported_delivered' => '其他设备报告已送达',
    'legacy_archive' => '原账号历史归档 · 只读',
    'received' => '已接收',
    _ => '待发送',
  };

  Future<void> _run(Future<void> Function() action) async {
    if (_busy || _root == null) return;
    setState(() {
      _busy = true;
      _error = null;
      _notice = null;
    });
    // Do not change authorization/cache concurrently with a poll.
    try {
      while (_polling) {
        await Future<void>.delayed(const Duration(milliseconds: 30));
      }
      await action();
    } catch (e) {
      if (mounted) setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  Future<void> _reload() async {
    _status = await rust.deviceStatus(dir: _root!);
    _request = await rust.directRequestInfo(root: _root!);
    if (_status?.state == 'authorized') {
      _view =
          jsonDecode(
                await rust.directWorkspaceView(root: _root!, labIps: _scope),
              )
              as Map<String, dynamic>;
      if (_selectedAccount != null &&
          !_visibleAccounts.contains(_selectedAccount)) {
        _selectedAccount = null;
      }
      if (_selectedAccount == null &&
          !_peers.any((p) => p['device'] == _selected)) {
        _selected = _peers.isEmpty ? null : _peers.first['device'] as String;
      }
    } else {
      _view = null;
      _selected = null;
      _selectedAccount = null;
    }
    if (mounted) setState(() {});
  }

  Future<void> _poll() async {
    _polling = true;
    try {
      final data =
          jsonDecode(
                await rust.directWorkspaceView(root: _root!, labIps: _scope),
              )
              as Map<String, dynamic>;
      if (mounted) setState(() => _view = data);
    } catch (e) {
      try {
        await rust.directWorkspaceStop(root: _root!);
        _vault = await rust.vaultInfo(root: _root!);
        if (mounted) {
          setState(() {
            _error = '会话停止或授权失效：$e';
            _running = false;
            _unlocked = false;
            _view = null;
          });
        }
      } catch (stopError) {
        if (mounted) setState(() => _error = '会话状态不确定，请锁定并退出应用：$stopError');
      }
    } finally {
      _polling = false;
    }
  }

  Future<void> _create() => _run(() async {
    if (_password.text != _repeat.text ||
        utf8.encode(_password.text).length < 12) {
      throw StateError('密码至少 12 UTF-8 字节，两次输入应相同');
    }
    final password = _password.text;
    _password.clear();
    _repeat.clear();
    await rust.deviceCreateRequest(
      dir: _root!,
      account: _account.text.trim(),
      label: _label.text.trim(),
      password: password,
    );
    _unlocked = true;
    _vault = await rust.vaultInfo(root: _root!);
    await _reload();
    _notice = '新设备密钥已生成。导出配对请求，并在主设备核对指纹。';
  });
  Future<void> _unlock() => _run(() async {
    final password = _password.text;
    _password.clear();
    await rust.unlockVault(root: _root!, password: password, native: null);
    _unlocked = true;
    _vault = await rust.vaultInfo(root: _root!);
    await _reload();
  });
  Future<void> _lock({bool back = false}) => _run(() async {
    await rust.directWorkspaceStop(root: _root!);
    _running = false;
    _unlocked = false;
    _view = null;
    _status = null;
    _request = null;
    _compose.clear();
    _search.clear();
    _password.clear();
    _repeat.clear();
    _vault = await rust.vaultInfo(root: _root!);
    if (back && mounted) {
      setState(() {});
      Navigator.of(context).pop();
    }
  });
  Future<XFile?> _pick(String label) => openFile(
    acceptedTypeGroups: [
      XTypeGroup(label: label, extensions: const ['json']),
    ],
  );
  Future<void> _save(String name, String text) async {
    final location = await getSaveLocation(suggestedName: name);
    if (location != null) {
      await rust.deviceWriteRecord(path: location.path, record: text);
      _notice = '已导出签名记录，请仅分享给相关设备。';
    }
  }

  Future<void> _exportRequest() => _run(
    () async => _save(
      'p2pchat-pair-request.json',
      await rust.directExportRequest(root: _root!),
    ),
  );
  Future<void> _importRegistry() => _run(() async {
    final file = await _pick('账号授权清单');
    if (file == null) return;
    _status = await rust.directImportRegistry(root: _root!, path: file.path);
    await _reload();
  });
  Future<void> _configure() => _run(() async {
    final own = await _pick('选择主账号给本设备签发的好友授权');
    if (own == null) return;
    final remote = await _pick('选择好友账号签发的对应设备授权');
    if (remote == null) return;
    _selectedAccount = null;
    _selected = await rust.directConfigure(
      root: _root!,
      grant: own.path,
      remoteGrant: remote.path,
      route: null,
      labIps: _scope,
    );
    await _reload();
    _notice = '已保存双方授权。启动会话后导出和交换连接地址。';
  });
  Future<void> _qrRequest() => _run(() async {
    final record = await rust.directExportRequest(root: _root!);
    if (mounted) {
      await PairingQr.show(context, record, fingerprint: _request?.fingerprint);
    }
  });
  Future<void> _qrRegistry() => _run(() async {
    final record = await PairingQr.pickRecord();
    if (record == null) return;
    _status = await rust.directImportRegistryText(root: _root!, record: record);
    await _reload();
  });
  Future<void> _importOwnOffer() => _run(() async {
    final file = await _pick('本账号签发的好友授权包');
    if (file == null) return;
    final account = await rust.directImportOwnOffer(
      root: _root!,
      path: file.path,
      labIps: _scope,
    );
    await _reload();
    if (_visibleAccounts.contains(account)) _selectedAccount = account;
    _notice = '已导入本账号签名授权。启用账号同步后自动与获准好友交换配置。';
  });
  Future<String?> _credential(String title, String detail) async {
    final field = TextEditingController();
    try {
      return await showDialog<String>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: Text(title),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(detail),
              TextField(
                controller: field,
                obscureText: true,
                autocorrect: false,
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
              onPressed: () => Navigator.pop(ctx, field.text),
              child: const Text('确认'),
            ),
          ],
        ),
      );
    } finally {
      field.dispose();
    }
  }

  Future<void> _backupProfile() => _run(() async {
    final out = await getSaveLocation(
      suggestedName: 'p2pchat-device.p2pbackup',
    );
    if (out == null || !mounted) return;
    final pass = await _credential(
      '完整设备备份',
      '包含加密密钥、历史、好友配置与签名撤销状态。恢复时必须独立取得当前签名清单。',
    );
    if (pass == null) return;
    final count = await rust.profileBackup(
      root: _root!,
      output: out.path,
      password: pass,
    );
    _notice = '完整加密备份已创建（$count 个文件）';
  });
  Future<void> _restoreProfile() => _run(() async {
    final file = await openFile(
      acceptedTypeGroups: [
        const XTypeGroup(label: '完整加密备份', extensions: ['p2pbackup']),
      ],
    );
    if (file == null || !mounted) return;
    final registry = await _pick('当前独立取得的账号签名清单');
    if (registry == null || !mounted) return;
    final pass = await _credential(
      '恢复副设备',
      '请停止旧设备的同一身份。必须使用独立可信的当前清单，旧备份不能绕过撤销。',
    );
    if (pass == null) return;
    await rust.profileRestore(
      root: _root!,
      backup: file.path,
      password: pass,
      latestRegistry: registry.path,
      role: 'device',
    );
    _vault = await rust.vaultInfo(root: _root!);
    _notice = '恢复成功，请解锁已恢复的设备。';
  });
  Future<void> _configureAccount() => _run(() async {
    final own = await _pick('选择本账号签发的好友授权包');
    if (own == null) return;
    final remote = await _pick('选择好友账号签发的好友授权包');
    if (remote == null) return;
    _selectedAccount = await rust.directConfigureAccount(
      root: _root!,
      own: own.path,
      remote: remote.path,
      labIps: _scope,
    );
    _selected = null;
    await _reload();
    _notice = '已配置好友账号的全部获准设备。选择账号会话发送，即可分别投递。';
  });
  Future<void> _syncRegistry() => _run(() async {
    final changed = await rust.directSyncRegistry(
      root: _root!,
      account: null,
      labIps: _scope,
      bootstrap: _seeds,
    );
    await _reload();
    _notice = changed ? '已取得新签名清单。旧好友授权可能需要更新。' : '清单没有更新。';
  });
  Future<void> _exportMailbox() => _run(() async {
    final field = TextEditingController();
    try {
      final addresses = await showDialog<String>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: const Text('配置本设备的离线信箱'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Text(
                '填写一至两个已允许本设备收发的私网信箱节点完整地址。信箱保存密文，但能看到发送和接收设备标识。需要将签名描述文件私下发给好友设备。',
              ),
              const SizedBox(height: 12),
              TextField(
                controller: field,
                decoration: const InputDecoration(
                  labelText: '信箱 multiaddr（逗号分隔）',
                ),
                minLines: 2,
                maxLines: 4,
                autocorrect: false,
              ),
            ],
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx),
              child: const Text('取消'),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(ctx, field.text),
              child: const Text('启用并导出'),
            ),
          ],
        ),
      );
      if (addresses == null || !mounted) return;
      final location = await getSaveLocation(
        suggestedName: 'p2pchat-device-mailbox.json',
      );
      if (location == null) return;
      final record = await rust.directMailboxExport(
        root: _root!,
        labIps: _scope,
        mailboxes: addresses
            .split(RegExp(r'[,\s]+'))
            .where((s) => s.isNotEmpty)
            .toList(),
      );
      await rust.directMailboxWrite(path: location.path, record: record);
      await _reload();
      _notice = '本设备信箱已配置。请将签名描述文件私下发给好友设备。';
    } finally {
      field.dispose();
    }
  });
  Future<void> _importMailbox() => _run(() async {
    final file = await _pick('好友设备签名信箱描述');
    if (file == null) return;
    await rust.directMailboxImport(
      root: _root!,
      path: file.path,
      labIps: _scope,
    );
    await _reload();
    _notice = '已配置好友的加密离线信箱。可在接收设备不在线时暂存消息。';
  });
  Future<void> _importRoute() => _run(() async {
    final file = await _pick('好友设备的签名连接地址');
    if (file == null) return;
    await rust.directWorkspaceRoute(
      root: _root!,
      path: file.path,
      labIps: _scope,
    );
    await _reload();
  });
  Future<void> _start() => _run(() async {
    await File('$_root/direct-settings.json').writeAsString(
      jsonEncode({
        'ips': _ips.text,
        'listen': _listen.text,
        'bootstrap': _bootstrap.text,
        'registryDiscovery': _registryDiscovery,
        'accountSync': _accountSync,
      }),
      flush: true,
    );
    await rust.directWorkspaceStartSync(
      root: _root!,
      labIps: _scope,
      listen: _listen.text.trim(),
      bootstrap: _seeds,
      registryDiscovery: _registryDiscovery,
      accountSync: _accountSync,
    );
    _running = true;
    await _reload();
    _notice = '会话已启动。待发送消息会自动重试。';
  });
  Future<void> _forget() => _run(() async {
    final peer = _selected;
    if (peer == null) return;
    final yes = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('移除设备配置'),
        content: const Text('保留聊天历史和撤销状态，仅移除当前连接配置。'),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: const Text('取消'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('移除'),
          ),
        ],
      ),
    );
    if (yes != true) return;
    await rust.directForgetPeer(root: _root!, peer: peer);
    await _reload();
  });
  Future<void> _send() => _run(() async {
    final peer = _selected;
    final text = _compose.text;
    if (text.trim().isEmpty) return;
    if (_selectedAccount != null) {
      await rust.directWorkspaceQueueAccount(
        root: _root!,
        account: _selectedAccount!,
        text: text,
      );
    } else if (peer != null) {
      await rust.directWorkspaceQueue(root: _root!, peer: peer, text: text);
    } else {
      return;
    }
    _compose.clear();
    await _reload();
  });
  Widget _field(TextEditingController c, String name, {bool secret = false}) =>
      Padding(
        padding: const EdgeInsets.symmetric(vertical: 6),
        child: TextField(
          controller: c,
          enabled: !_busy,
          obscureText: secret,
          autocorrect: false,
          enableSuggestions: !secret,
          decoration: InputDecoration(
            labelText: name,
            border: const OutlineInputBorder(),
          ),
        ),
      );
  Widget _feedback() => Column(
    crossAxisAlignment: CrossAxisAlignment.start,
    children: [
      if (_busy) const LinearProgressIndicator(),
      if (_error != null)
        SelectableText(
          _error!,
          style: TextStyle(color: Theme.of(context).colorScheme.error),
        ),
      if (_notice != null) Text(_notice!),
    ],
  );
  Widget _login() => Center(
    child: SingleChildScrollView(
      padding: const EdgeInsets.all(24),
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 500),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text('副设备登录', style: Theme.of(context).textTheme.headlineSmall),
            const Text('使用独立设备密钥，不复制主账号私钥。当前支持签名配对文件和私网独立文字聊天。'),
            const SizedBox(height: 12),
            if (_vault?.state == 'new') ...[
              _field(_account, '主账号完整 PeerID'),
              _field(_label, '本设备名称'),
              _field(_password, '本设备密码', secret: true),
              _field(_repeat, '确认密码', secret: true),
              FilledButton(
                onPressed: _busy ? null : _create,
                child: const Text('生成配对请求'),
              ),
              OutlinedButton(
                onPressed: _busy ? null : _restoreProfile,
                child: const Text('从完整设备备份恢复'),
              ),
            ] else if (_vault?.state == 'locked') ...[
              _field(_password, '本设备密码', secret: true),
              FilledButton(
                onPressed: _busy ? null : _unlock,
                child: const Text('解锁副设备'),
              ),
            ],
            _feedback(),
          ],
        ),
      ),
    ),
  );
  Widget _workspace() {
    final peer = _peer;
    final query = _search.text.toLowerCase();
    final targetAccount = _selectedAccount ?? peer?['account'];
    final hasHistory = targetAccount != null;
    final canCompose = _selectedAccount != null
        ? _accounts.containsKey(_selectedAccount)
        : peer != null;
    final messages = (_selectedAccount != null ? _accountMessages : _messages)
        .where(
          (m) =>
              hasHistory &&
              m['account'] == targetAccount &&
              (_selectedAccount != null || m['device'] == _selected) &&
              (query.isEmpty ||
                  (m['text'] as String).toLowerCase().contains(query)),
        )
        .toList();
    return Column(
      children: [
        ConstrainedBox(
          constraints: const BoxConstraints(maxHeight: 270),
          child: SingleChildScrollView(
            child: Padding(
              padding: const EdgeInsets.all(12),
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    '账号：${_short(_request?.account ?? '')} · 设备：${_request?.label ?? ''} · ${_state(_status?.state ?? 'pending')}',
                  ),
                  if (_request != null)
                    Row(
                      children: [
                        Expanded(
                          child: SelectableText(
                            '配对指纹：${_request!.fingerprint}',
                            style: Theme.of(context).textTheme.bodySmall,
                          ),
                        ),
                        IconButton(
                          tooltip: '复制配对指纹',
                          onPressed: () => Clipboard.setData(
                            ClipboardData(text: _request!.fingerprint),
                          ),
                          icon: const Icon(Icons.copy),
                        ),
                      ],
                    ),
                  Wrap(
                    spacing: 8,
                    runSpacing: 8,
                    children: [
                      OutlinedButton(
                        onPressed: _busy ? null : _exportRequest,
                        child: const Text('导出配对请求'),
                      ),
                      if (PairingQr.supported)
                        OutlinedButton(
                          onPressed: _busy ? null : _qrRequest,
                          child: const Text('显示配对二维码'),
                        ),
                      if (PairingQr.supported)
                        OutlinedButton(
                          onPressed: _busy || _running ? null : _qrRegistry,
                          child: const Text('扫描授权二维码图片'),
                        ),
                      OutlinedButton(
                        onPressed: _busy || _running ? null : _backupProfile,
                        child: const Text('完整加密备份'),
                      ),

                      OutlinedButton(
                        onPressed: _busy || _running ? null : _importRegistry,
                        child: const Text('导入授权清单'),
                      ),
                      OutlinedButton(
                        onPressed: _busy || _running ? null : _configure,
                        child: const Text('添加 / 更新好友设备授权'),
                      ),
                      OutlinedButton(
                        onPressed: _busy || _running ? null : _configureAccount,
                        child: const Text('导入双方账号授权包'),
                      ),
                      OutlinedButton(
                        onPressed: _busy || _running ? null : _importOwnOffer,
                        child: const Text('导入本账号授权包（自动交换）'),
                      ),

                      OutlinedButton(
                        onPressed: _busy || _running || _peers.isEmpty
                            ? null
                            : _exportMailbox,
                        child: const Text('配置 / 导出离线信箱'),
                      ),
                      OutlinedButton(
                        onPressed: _busy || _running || _peers.isEmpty
                            ? null
                            : _importMailbox,
                        child: const Text('导入好友信箱'),
                      ),

                      OutlinedButton(
                        onPressed: _busy || _running || _seeds.isEmpty
                            ? null
                            : _syncRegistry,
                        child: const Text('从 DHT 更新本机清单'),
                      ),

                      OutlinedButton(
                        onPressed: _busy || _peers.isEmpty
                            ? null
                            : _importRoute,
                        child: const Text('导入好友地址'),
                      ),
                      OutlinedButton(
                        onPressed: _busy || !_running || peer?['route'] == null
                            ? null
                            : () => _run(
                                () => _save(
                                  'p2pchat-direct-route.json',
                                  peer!['route'] as String,
                                ),
                              ),
                        child: const Text('导出我的地址'),
                      ),
                      OutlinedButton(
                        onPressed: _busy || _running || peer == null
                            ? null
                            : _forget,
                        child: const Text('移除选中设备'),
                      ),
                    ],
                  ),
                  if (!_running)
                    _field(_bootstrap, '可选 DHT 引导节点（会发布设备 PeerID 与私网地址）'),
                  if (!_running)
                    CheckboxListTile(
                      dense: true,
                      contentPadding: EdgeInsets.zero,
                      value: _registryDiscovery,
                      title: const Text('自动检查本账号与已知好友账号的签名清单（DHT 节点可见查询账号）'),
                      onChanged: _busy
                          ? null
                          : (v) =>
                                setState(() => _registryDiscovery = v ?? false),
                    ),
                  if (!_running)
                    CheckboxListTile(
                      dense: true,
                      contentPadding: EdgeInsets.zero,
                      value: _accountSync,
                      title: const Text('启用账号同步：当前获准同账号设备可读取历史与配置；签名好友授权自动交换'),
                      onChanged: _busy
                          ? null
                          : (v) => setState(() => _accountSync = v ?? false),
                    ),
                  if (!_running)
                    Row(
                      children: [
                        Expanded(child: _field(_ips, '允许的私网 IPv4（逗号分隔）')),
                        const SizedBox(width: 8),
                        Expanded(child: _field(_listen, '本机监听地址')),
                        const SizedBox(width: 8),
                        FilledButton(
                          onPressed: _busy || (_peers.isEmpty && !_accountSync)
                              ? null
                              : _start,
                          child: const Text('启动会话'),
                        ),
                      ],
                    )
                  else
                    Text(
                      '监听中：${_view?['address'] ?? '正在启动'} · 待发送消息自动重试${_view?['local_mailbox'] == true ? ' · 离线信箱已配置' : ''}',
                    ),
                  _feedback(),
                ],
              ),
            ),
          ),
        ),
        const Divider(height: 1),
        Expanded(
          child: Row(
            children: [
              SizedBox(
                width: 230,
                child: ListView(
                  children: [
                    for (final account in _visibleAccounts)
                      Tooltip(
                        message: account,
                        child: ListTile(
                          leading: const Icon(Icons.people_outline),
                          selected: _selectedAccount == account,
                          title: Text(
                            _legacyContacts[account] as String? ??
                                _short(account),
                          ),
                          subtitle: Text(
                            _accounts.containsKey(account)
                                ? '账号会话 · ${(_accounts[account] as List).length} 台设备'
                                : '历史归档 · 等待授权',
                          ),
                          onTap: () => setState(() {
                            _selectedAccount = account;
                            _selected = null;
                          }),
                        ),
                      ),
                    for (final p in _peers)
                      Tooltip(
                        message: '${p['account']}\n${p['device']}',
                        child: ListTile(
                          selected: p['device'] == _selected,
                          title: Text(_short(p['account'] as String)),
                          subtitle: Text(
                            '${_short(p['device'] as String)} · ${_state(p['state'] as String)}${p['mailbox'] == true ? ' · 信箱' : ''}',
                          ),
                          onTap: () => setState(() {
                            _selected = p['device'] as String;
                            _selectedAccount = null;
                          }),
                        ),
                      ),
                    if (_peers.isEmpty)
                      const Padding(
                        padding: EdgeInsets.all(12),
                        child: Text('请先导入双方签名好友设备授权'),
                      ),
                  ],
                ),
              ),
              const VerticalDivider(width: 1),
              Expanded(
                child: Column(
                  children: [
                    if (hasHistory)
                      Padding(
                        padding: const EdgeInsets.all(8),
                        child: TextField(
                          controller: _search,
                          onChanged: (_) => setState(() {}),
                          decoration: const InputDecoration(
                            prefixIcon: Icon(Icons.search),
                            hintText: '搜索本地聊天记录',
                            isDense: true,
                            border: OutlineInputBorder(),
                          ),
                        ),
                      ),
                    Expanded(
                      child: messages.isEmpty
                          ? const Center(child: Text('暂无独立设备消息'))
                          : ListView.builder(
                              padding: const EdgeInsets.all(12),
                              itemCount: messages.length,
                              itemBuilder: (ctx, i) {
                                final m = messages[i];
                                final out = m['outgoing'] == true;
                                return Align(
                                  alignment: out
                                      ? Alignment.centerRight
                                      : Alignment.centerLeft,
                                  child: ConstrainedBox(
                                    constraints: const BoxConstraints(
                                      maxWidth: 460,
                                    ),
                                    child: Card(
                                      color: out
                                          ? Theme.of(
                                              context,
                                            ).colorScheme.primaryContainer
                                          : null,
                                      child: Padding(
                                        padding: const EdgeInsets.all(12),
                                        child: Column(
                                          crossAxisAlignment:
                                              CrossAxisAlignment.start,
                                          children: [
                                            SelectableText(m['text'] as String),
                                            Text(
                                              '${_state(m['state'] as String)}${_selectedAccount != null && out && (m['total'] as int? ?? 0) > 0 ? ' (${m['delivered']}/${m['total']})' : ''} · ${DateTime.fromMillisecondsSinceEpoch(m['issued'] as int).toLocal().toString().substring(0, 16)}',
                                              style: Theme.of(
                                                context,
                                              ).textTheme.labelSmall,
                                            ),
                                          ],
                                        ),
                                      ),
                                    ),
                                  ),
                                );
                              },
                            ),
                    ),
                    Padding(
                      padding: const EdgeInsets.all(10),
                      child: Row(
                        children: [
                          Expanded(
                            child: TextField(
                              controller: _compose,
                              enabled: !_busy && _running && canCompose,
                              onSubmitted: (_) => _send(),
                              decoration: const InputDecoration(
                                hintText: '输入文字消息',
                                border: OutlineInputBorder(),
                              ),
                            ),
                          ),
                          const SizedBox(width: 8),
                          FilledButton(
                            onPressed: !_busy && _running && canCompose
                                ? _send
                                : null,
                            child: const Text('发送'),
                          ),
                        ],
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
      ],
    );
  }

  @override
  Widget build(BuildContext context) => PopScope(
    canPop: !_unlocked && !_busy,
    child: Scaffold(
      appBar: AppBar(
        title: const Text('P2PChat · 副设备'),
        leading: IconButton(
          tooltip: '锁定并返回',
          icon: const Icon(Icons.arrow_back),
          onPressed: _busy
              ? null
              : () =>
                    _unlocked ? _lock(back: true) : Navigator.of(context).pop(),
        ),
        actions: [
          if (_unlocked)
            TextButton(
              onPressed: _busy ? null : () => _lock(),
              child: const Text('锁定 / 停止会话'),
            ),
        ],
      ),
      body: SafeArea(child: _unlocked ? _workspace() : _login()),
    ),
  );
}
