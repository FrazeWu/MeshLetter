import 'dart:async';
import 'dart:io';
import 'package:file_selector/file_selector.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import '../src/rust/api/simple.dart' as rust;
import 'pairing_qr.dart';

/// Root-account administration only. No claim that a paired device may
/// already use the existing single-PeerID messaging protocol.
class DevicePanel extends StatefulWidget {
  const DevicePanel({
    super.key,
    required this.root,
    required this.account,
    required this.labIps,
    this.bootstrap = const [],
  });
  final String root;
  final String account;
  final List<String> labIps;
  final List<String> bootstrap;
  @override
  State<DevicePanel> createState() => _DevicePanelState();
}

class _DevicePanelState extends State<DevicePanel> {
  List<rust.DeviceInfoDto> _devices = [];
  bool _busy = true;
  bool _autoPublish = false;
  String? _notice;
  String? _error;
  rust.DeviceLinkDto? _link;
  Timer? _linkTimer;
  bool _linkPolling = false;
  bool get _linkRunning =>
      _link?.state == 'ready' || _link?.state == 'starting';

  @override
  void initState() {
    super.initState();
    _load();
    _linkTimer = Timer.periodic(const Duration(seconds: 2), (_) {
      if (!_busy) unawaited(_pollLink());
    });
  }

  @override
  void dispose() {
    _linkTimer?.cancel();
    super.dispose();
  }

  Future<void> _pollLink() async {
    if (_linkPolling) return;
    _linkPolling = true;
    try {
      final state = await rust.deviceLinkState(root: widget.root);
      if (mounted) setState(() => _link = state);
    } catch (_) {
      // Transient status error is not proof of a stopped service.
    } finally {
      _linkPolling = false;
    }
  }

  Future<void> _load() async {
    try {
      final devices = await rust.deviceList(root: widget.root);
      final state = await rust.deviceLinkState(root: widget.root);
      if (mounted) {
        setState(() {
          _devices = devices;
          _link = state;
          _busy = false;
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _error = e.toString();
          _busy = false;
        });
      }
    }
  }

  Future<void> _run(Future<void> Function() action) async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _error = null;
      _notice = null;
    });
    try {
      await action();
    } catch (e) {
      if (mounted) setState(() => _error = e.toString());
    } finally {
      if (mounted) await _load();
    }
  }

  Future<void> _save(String record) async {
    if (_autoPublish) {
      try {
        await _publish();
      } catch (e) {
        if (mounted) setState(() => _error = '本机清单已提交，但网络发布失败：$e');
      }
    }

    final target = await getSaveLocation(
      suggestedName: 'p2pchat-device-registry.json',
    );
    if (target == null) {
      if (mounted) setState(() => _notice = '授权状态已保存到本机。尚未导出，可稍后使用导出按钮。');
      return;
    }
    try {
      await rust.deviceWriteRecord(path: target.path, record: record);
      if (mounted) setState(() => _notice = '签名授权清单已导出。请在新设备导入该文件。');
    } catch (_) {
      if (mounted) {
        setState(() => _notice = '本机状态已提交，但导出失败；请选择一个新文件名重新导出。');
      }
    }
  }

  Future<void> _authorize({bool qr = false}) => _run(() async {
    String? raw;
    if (qr) {
      raw = await PairingQr.pickRecord();
    } else {
      final file = await openFile(
        acceptedTypeGroups: [
          const XTypeGroup(label: '配对请求', extensions: ['json']),
        ],
      );
      if (file == null) return;
      if (await file.length() > 2048) throw StateError('配对请求过大');
      raw = await file.readAsString();
    }
    if (raw == null || !mounted) return;
    final req = await rust.deviceInspectRequestText(
      root: widget.root,
      record: raw,
    );
    if (!mounted) return;
    final confirmation = TextEditingController();
    String? fingerprint;
    try {
      fingerprint = await showDialog<String>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: const Text('核对新设备'),
          content: SizedBox(
            width: 510,
            child: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(req.label, style: Theme.of(ctx).textTheme.titleMedium),
                  const SizedBox(height: 8),
                  SelectableText(req.device),
                  const SizedBox(height: 12),
                  const Text('请在新设备上独立核对完整 SHA-256 配对指纹。只授权你亲自控制的设备。'),
                  const SizedBox(height: 8),
                  SelectableText(
                    req.fingerprint,
                    style: const TextStyle(fontFamily: 'monospace'),
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    controller: confirmation,
                    autocorrect: false,
                    enableSuggestions: false,
                    decoration: const InputDecoration(
                      labelText: '输入新设备显示的完整指纹',
                      border: OutlineInputBorder(),
                    ),
                  ),
                ],
              ),
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx),
              child: const Text('取消'),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(ctx, confirmation.text.trim()),
              child: const Text('确认授权'),
            ),
          ],
        ),
      );
    } finally {
      confirmation.dispose();
    }
    if (fingerprint == null || !mounted) return;
    if (fingerprint != req.fingerprint) throw StateError('指纹不一致，未授权');
    // The Rust core re-reads and verifies the selected request before signing.
    final record = await rust.deviceAuthorizeText(
      root: widget.root,
      record: raw,
      fingerprint: fingerprint,
    );
    if (qr && PairingQr.supported && PairingQr.fits(record) && mounted) {
      await PairingQr.show(context, record);
    }
    if (mounted) await _save(record);
  });

  Future<void> _grantFriend({bool all = false}) => _run(() async {
    final devices = _devices.where((d) => d.state == 'authorized').toList();
    if (devices.isEmpty) throw StateError('先授权副设备');
    final contacts = (await rust.conversations(
      root: widget.root,
      labIps: widget.labIps,
    )).where((c) => c.canSend).toList();
    if (contacts.isEmpty) throw StateError('没有可授权的已验证好友');
    if (!mounted) return;
    final device = all
        ? null
        : await showDialog<rust.DeviceInfoDto>(
            context: context,
            builder: (ctx) => SimpleDialog(
              title: const Text('选择要授权独立通信的副设备'),
              children: [
                for (final d in devices)
                  SimpleDialogOption(
                    onPressed: () => Navigator.pop(ctx, d),
                    child: Text(d.label),
                  ),
              ],
            ),
          );
    if ((!all && device == null) || !mounted) return;
    final contact = await showDialog<rust.ConversationDto>(
      context: context,
      builder: (ctx) => SimpleDialog(
        title: const Text('选择允许该设备通信的好友'),
        children: [
          for (final c in contacts)
            SimpleDialogOption(
              onPressed: () => Navigator.pop(ctx, c),
              child: Text(c.displayName ?? c.username ?? c.peer),
            ),
        ],
      ),
    );
    if (contact == null || !mounted) return;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('确认独立通信授权'),
        content: Text(
          '允许 ${all ? '当前所有已授权设备' : device!.label} 在本机离线时与 ${contact.displayName ?? contact.username ?? contact.peer} 的已授权设备直接交换文字。授权最长 24 小时；未取得最新撤销清单的离线设备可能继续使用未过期授权。',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: const Text('取消'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('签发授权'),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;
    final record = all
        ? await rust.deviceAccountBundle(
            root: widget.root,
            friend: contact.peer,
            labIps: widget.labIps,
          )
        : await rust.directIssueGrant(
            root: widget.root,
            device: device!.device,
            friend: contact.peer,
            labIps: widget.labIps,
          );
    final location = await getSaveLocation(
      suggestedName: all
          ? 'p2pchat-account-friend-bundle.json'
          : 'p2pchat-direct-friend-grant.json',
    );
    if (location == null) return;
    if (all) {
      await rust.deviceWriteAccountBundle(path: location.path, record: record);
    } else {
      await rust.directWriteGrant(path: location.path, record: record);
    }
    if (mounted) {
      setState(
        () => _notice = all
            ? '账号好友授权包已导出。双方各签发一个包，副设备导入后自动配置获准设备。'
            : '独立好友授权已导出。',
      );
    }
  });

  Future<void> _publish() async {
    final version = await rust.devicePublishRegistry(
      root: widget.root,
      labIps: widget.labIps,
      bootstrap: widget.bootstrap,
    );
    if (mounted) setState(() => _notice = '签名清单版本 $version 已发布并读回验证。');
  }

  Future<void> _publishConfirm() => _run(() async {
    final yes = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('发布签名设备清单'),
        content: const Text(
          '配置的 DHT 节点将缓存本账号及设备 ID、设备名称、授权和撤销状态。不发布好友授权包、聊天正文或密钥。无法保证所有副本同时更新。',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: const Text('取消'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('发布'),
          ),
        ],
      ),
    );
    if (yes == true) await _publish();
  });

  Future<void> _revoke(rust.DeviceInfoDto device) => _run(() async {
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('撤销设备授权'),
        content: Text(
          '撤销 ${device.label} 的授权。此操作不会删除原账号，也无法召回对方已保存的数据。离线验证方需取得最新签名记录；当前为本地配对实验。',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: const Text('取消'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('确认撤销'),
          ),
        ],
      ),
    );
    if (confirmed != true || !mounted) return;
    final record = await rust.deviceRevoke(
      root: widget.root,
      device: device.device,
    );
    if (mounted) await _save(record);
  });

  Future<void> _startLink() => _run(() async {
    final ip = TextEditingController(text: '127.0.0.1');
    var share = false;
    var send = false;
    ({String ip, bool share, bool send})? settings;
    try {
      settings = await showDialog<({String ip, bool share, bool send})>(
        context: context,
        builder: (ctx) => StatefulBuilder(
          builder: (ctx, update) => AlertDialog(
            title: const Text('启动设备连接'),
            content: SizedBox(
              width: 440,
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  const Text(
                    '主设备需保持在线。仅允许已有授权的设备通过加密连接访问账号。选择本机实际拥有的私网 IPv4；127.0.0.1 只供本机测试。不会开放公网或配置端口转发。',
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    controller: ip,
                    autocorrect: false,
                    enableSuggestions: false,
                    decoration: const InputDecoration(
                      labelText: '本机私网 IPv4',
                      border: OutlineInputBorder(),
                    ),
                  ),
                  CheckboxListTile(
                    value: share,
                    onChanged: (v) => update(() => share = v ?? false),
                    title: const Text('允许读取联系人与最近文字消息'),
                    subtitle: const Text('默认关闭。副设备可同步最近文字到独立加密缓存，已缓存数据无法远程召回。'),
                    contentPadding: EdgeInsets.zero,
                  ),
                  CheckboxListTile(
                    value: send,
                    onChanged: (v) => update(() => send = v ?? false),
                    title: const Text('允许副设备以本账号发送文字'),
                    subtitle: const Text(
                      '默认关闭。已授权设备可向现有好友提交消息，由本机发送。仅限当前连接服务运行期间。',
                    ),
                    contentPadding: EdgeInsets.zero,
                  ),
                ],
              ),
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(ctx),
                child: const Text('取消'),
              ),
              FilledButton(
                onPressed: () => Navigator.pop(ctx, (
                  ip: ip.text.trim(),
                  share: share,
                  send: send,
                )),
                child: const Text('启动（30 分钟）'),
              ),
            ],
          ),
        ),
      );
    } finally {
      ip.dispose();
    }
    if (settings == null || !mounted) return;
    final address = InternetAddress.tryParse(settings.ip);
    if (address == null ||
        address.type != InternetAddressType.IPv4 ||
        address.address != settings.ip) {
      throw ArgumentError('请输入本机明确的 IPv4 地址');
    }
    final ips = {...widget.labIps, settings.ip}.toList();
    final result = await rust.deviceLinkStart(
      root: widget.root,
      labIps: ips,
      listen: '/ip4/${settings.ip}/tcp/0',
      shareHistory: settings.share,
      allowSend: settings.send,
    );
    if (mounted) {
      setState(() {
        _link = result;
        _notice = '连接服务正在启动。就绪后导出连接地址给新设备。';
      });
    }
  });

  Future<void> _stopLink() => _run(() async {
    await rust.deviceLinkStop(root: widget.root);
    if (mounted) setState(() => _notice = '已停止设备连接');
  });

  Future<void> _exportLink() => _run(() async {
    final state = await rust.deviceLinkState(root: widget.root);
    if (state.state != 'ready' || state.route == null) {
      throw StateError('连接尚未就绪或已停止');
    }
    final target = await getSaveLocation(
      suggestedName: 'p2pchat-device-route.json',
    );
    if (target == null) return;
    final current = await rust.deviceLinkState(root: widget.root);
    if (current.state != 'ready' || current.route != state.route) {
      throw StateError('连接状态已改变，请重新导出');
    }
    await rust.deviceWriteRecord(path: target.path, record: state.route!);
    if (mounted) setState(() => _notice = '签名地址已导出。请在新设备使用 connect 命令。');
  });

  @override
  Widget build(BuildContext context) => PopScope(
    canPop: !_busy,
    child: AlertDialog(
      title: const Text('设备管理 · 实验'),
      content: SizedBox(
        width: 620,
        height: 580,
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text('主账号身份'),
            Row(
              children: [
                Expanded(
                  child: SelectableText(
                    widget.account,
                    style: Theme.of(context).textTheme.bodySmall,
                  ),
                ),
                IconButton(
                  tooltip: '复制完整账号 ID',
                  onPressed: () =>
                      Clipboard.setData(ClipboardData(text: widget.account)),
                  icon: const Icon(Icons.copy),
                ),
              ],
            ),
            const SizedBox(height: 8),
            Text(
              '独立密钥 · 签名授权 · 可撤销。账号级授权包覆盖当前全部获准设备；主设备可离线。授权清单有效期 24 小时。',
              style: Theme.of(context).textTheme.bodySmall,
            ),
            const SizedBox(height: 12),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                FilledButton.tonalIcon(
                  onPressed: _busy ? null : () => _authorize(),
                  icon: const Icon(Icons.add),
                  label: const Text('导入配对请求'),
                ),
                if (PairingQr.supported)
                  OutlinedButton.icon(
                    onPressed: _busy ? null : () => _authorize(qr: true),
                    icon: const Icon(Icons.qr_code_scanner),
                    label: const Text('扫描配对二维码图片'),
                  ),

                OutlinedButton(
                  onPressed:
                      _busy || !_devices.any((d) => d.state == 'authorized')
                      ? null
                      : () => _grantFriend(),
                  child: const Text('签发独立好友授权'),
                ),
                OutlinedButton(
                  onPressed:
                      _busy || !_devices.any((d) => d.state == 'authorized')
                      ? null
                      : () => _grantFriend(all: true),
                  child: const Text('签发账号好友授权包'),
                ),
                OutlinedButton(
                  onPressed:
                      _busy || widget.bootstrap.isEmpty || _devices.isEmpty
                      ? null
                      : _publishConfirm,
                  child: const Text('发布清单至 DHT'),
                ),

                OutlinedButton(
                  onPressed: _busy || _devices.isEmpty
                      ? null
                      : () => _run(() async {
                          await _save(
                            await rust.deviceExport(root: widget.root),
                          );
                        }),
                  child: const Text('导出清单'),
                ),
                OutlinedButton(
                  onPressed: _busy || _devices.isEmpty
                      ? null
                      : () => _run(() async {
                          await _save(
                            await rust.deviceRefresh(root: widget.root),
                          );
                        }),
                  child: const Text('刷新有效期'),
                ),
              ],
            ),
            if (widget.bootstrap.isNotEmpty)
              CheckboxListTile(
                dense: true,
                contentPadding: EdgeInsets.zero,
                value: _autoPublish,
                onChanged: _busy
                    ? null
                    : (v) => setState(() => _autoPublish = v ?? false),
                title: const Text('本窗口内授权/撤销/刷新后自动发布清单（包含设备 ID 和名称）'),
              ),
            const SizedBox(height: 8),
            Wrap(
              spacing: 8,
              runSpacing: 8,
              children: [
                FilledButton.tonalIcon(
                  onPressed:
                      _busy ||
                          _linkRunning ||
                          !_devices.any((d) => d.state == 'authorized')
                      ? null
                      : _startLink,
                  icon: const Icon(Icons.link),
                  label: const Text('启动设备连接'),
                ),
                OutlinedButton(
                  onPressed: _busy || _link?.state != 'ready'
                      ? null
                      : _exportLink,
                  child: const Text('导出连接地址'),
                ),
                OutlinedButton(
                  onPressed: _busy || !_linkRunning ? null : _stopLink,
                  child: const Text('停止连接'),
                ),
              ],
            ),
            const SizedBox(height: 5),
            if (_link?.state == 'ready')
              SelectableText(
                '连接中 · ${_link!.address}',
                style: Theme.of(context).textTheme.bodySmall,
              )
            else if (_link?.state == 'starting')
              const Text('正在启动连接…')
            else if (_link?.state == 'error')
              Text(
                _link?.error ?? '连接服务启动失败',
                style: TextStyle(color: Theme.of(context).colorScheme.error),
              ),
            if (_busy) const LinearProgressIndicator(),
            if (_notice != null)
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 8),
                child: Text(_notice!),
              ),
            if (_error != null)
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 8),
                child: Text(
                  _error!,
                  style: TextStyle(color: Theme.of(context).colorScheme.error),
                ),
              ),
            const Divider(),
            Expanded(
              child: _devices.isEmpty
                  ? const Center(child: Text('尚无副设备授权'))
                  : ListView.builder(
                      itemCount: _devices.length,
                      itemBuilder: (ctx, i) {
                        final d = _devices[i];
                        final state = switch (d.state) {
                          'authorized' => '已授权',
                          'revoked' => '已撤销',
                          'expired' => '授权已过期',
                          _ => d.state,
                        };
                        return ListTile(
                          leading: const Icon(Icons.devices_outlined),
                          title: Text(d.label),
                          subtitle: SelectableText(
                            '$state · 清单版本 ${d.sequence}\n${d.device}',
                            style: Theme.of(ctx).textTheme.bodySmall,
                          ),
                          trailing: d.state == 'revoked'
                              ? null
                              : TextButton(
                                  onPressed: _busy ? null : () => _revoke(d),
                                  child: const Text('撤销'),
                                ),
                        );
                      },
                    ),
            ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: _busy ? null : () => Navigator.pop(context),
          child: const Text('关闭'),
        ),
      ],
    ),
  );
}
