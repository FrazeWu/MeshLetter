import 'dart:convert';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

typedef NetworkJson = Map<String, dynamic>;

NetworkJson defaultNetworkConfig() => {
  'listen': '/ip4/127.0.0.1/tcp/0',
  'connect': <String>[],
  'mailboxes': <String>[],
  'relays': <String>[],
  'bootstrap': <String>[],
  'discoverCidrs': <String>[],
  'nat': false,
  'autoSync': false,
  'fileRelay': false,
  'autoStart': false,
  'lanDiscovery': false,
};

const _routeKeys = [
  'connect',
  'mailboxes',
  'relays',
  'bootstrap',
  'discoverCidrs',
];
const _boolKeys = ['nat', 'autoSync', 'fileRelay', 'autoStart', 'lanDiscovery'];

// Reject unsupported fields/types in the advanced editor locally before
// sending the strict JSON-lines RPC. The Go core validates address semantics.
NetworkJson parseNetworkConfig(dynamic raw) {
  if (raw is! Map) throw const FormatException('网络配置必须是 JSON 对象');
  final out = defaultNetworkConfig();
  for (final entry in raw.entries) {
    final key = entry.key;
    final value = entry.value;
    if (!out.containsKey(key)) throw FormatException('未知网络配置字段：$key');
    if (key == 'listen' && value is String) {
      out[key] = value.trim();
    } else if (_routeKeys.contains(key) &&
        value is List &&
        value.every((v) => v is String)) {
      out[key] = value.cast<String>().map((v) => v.trim()).toList();
    } else if (_boolKeys.contains(key) && value is bool) {
      out[key] = value;
    } else {
      throw FormatException('字段 $key 的类型不正确');
    }
  }
  if (utf8.encode(jsonEncode(out)).length > 100000) {
    throw const FormatException('网络配置过大');
  }
  return out;
}

List<String> networkStrings(dynamic v) =>
    v is List ? v.whereType<String>().toList() : <String>[];

List<NetworkJson> networkRows(dynamic v) => v is List
    ? v.whereType<Map>().map((r) => Map<String, dynamic>.from(r)).toList()
    : <NetworkJson>[];

class NetworkConfigDialog extends StatefulWidget {
  const NetworkConfigDialog({
    super.key,
    required this.initial,
    required this.accountMode,
    required this.running,
    required this.validate,
  });
  final NetworkJson initial;
  final bool accountMode;
  final bool running;
  final Future<NetworkJson> Function(NetworkJson) validate;

  @override
  State<NetworkConfigDialog> createState() => _NetworkConfigDialogState();
}

class _NetworkConfigDialogState extends State<NetworkConfigDialog> {
  static const _presets = {
    '/ip4/127.0.0.1/tcp/0': '仅本机 · TCP（默认）',
    '/ip4/0.0.0.0/tcp/0': '所有 IPv4 网卡 · TCP',
    '/ip4/127.0.0.1/udp/0/quic-v1': '仅本机 · QUIC',
    '/ip4/0.0.0.0/udp/0/quic-v1': '所有 IPv4 网卡 · QUIC',
    'custom': '自定义地址 / 端口',
  };
  final _listen = TextEditingController();
  final _routes = {for (final key in _routeKeys) key: TextEditingController()};
  final _json = TextEditingController();
  bool _nat = false, _autoSync = false, _fileRelay = false;
  bool _autoStart = false, _lanDiscovery = false;
  bool _advanced = false, _checking = false;
  NetworkJson? _checked;
  List<String> _warnings = [];
  String? _error;

  @override
  void initState() {
    super.initState();
    _load(parseNetworkConfig(widget.initial));
  }

  void _load(NetworkJson c) {
    _listen.text = c['listen'] as String;
    for (final k in _routeKeys) {
      _routes[k]!.text = networkStrings(c[k]).join('\n');
    }
    _nat = c['nat'] == true;
    _autoSync = c['autoSync'] == true;
    _fileRelay = c['fileRelay'] == true;
    _autoStart = c['autoStart'] == true;
    _lanDiscovery = c['lanDiscovery'] == true;
  }

  NetworkJson _draft() => parseNetworkConfig({
    'listen': _listen.text,
    for (final k in _routeKeys)
      k: _routes[k]!.text
          .split('\n')
          .map((v) => v.trim())
          .where((v) => v.isNotEmpty)
          .toList(),
    'nat': _nat,
    'autoSync': _autoSync,
    'fileRelay': _fileRelay,
    'autoStart': _autoStart,
    'lanDiscovery': _lanDiscovery,
  });

  void _invalidate() {
    _checked = null;
    _warnings = [];
    _error = null;
  }

  void _changed() => setState(_invalidate);

  void _switchEditor() {
    setState(() {
      try {
        if (_advanced) {
          _load(parseNetworkConfig(jsonDecode(_json.text)));
        } else {
          _json.text = const JsonEncoder.withIndent('  ').convert(_draft());
        }
        _advanced = !_advanced;
        _invalidate();
      } catch (e) {
        _error = e.toString();
        _checked = null;
      }
    });
  }

  Future<void> _check() async {
    setState(() {
      _checking = true;
      _invalidate();
    });
    try {
      final candidate = _advanced
          ? parseNetworkConfig(jsonDecode(_json.text))
          : _draft();
      final validated = await widget.validate(candidate);
      final normalized = parseNetworkConfig(validated['Config']);
      if (!mounted) return;
      setState(() {
        _checked = normalized;
        _warnings = networkStrings(validated['Warnings']);
      });
    } catch (e) {
      if (mounted) setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _checking = false);
    }
  }

  Widget _heading(String title, String detail) => Padding(
    padding: const EdgeInsets.only(top: 16, bottom: 8),
    child: Column(
      crossAxisAlignment: CrossAxisAlignment.start,
      children: [
        Text(title, style: Theme.of(context).textTheme.titleMedium),
        const SizedBox(height: 4),
        Text(detail, style: Theme.of(context).textTheme.bodySmall),
      ],
    ),
  );

  Widget _routeField(String key, String label, String hint, int max) => Padding(
    padding: const EdgeInsets.only(bottom: 12),
    child: TextField(
      key: ValueKey('network-$key'),
      controller: _routes[key],
      enabled: !_checking,
      onChanged: (_) => _changed(),
      minLines: 2,
      maxLines: 4,
      autocorrect: false,
      enableSuggestions: false,
      decoration: InputDecoration(
        labelText: label,
        hintText: hint,
        helperText: '每行一条，最多 $max 条',
        helperMaxLines: 2,
        alignLabelWithHint: true,
      ),
    ),
  );

  Widget _switch(
    String label,
    String detail,
    bool value,
    ValueChanged<bool>? change,
  ) => SwitchListTile(
    contentPadding: EdgeInsets.zero,
    title: Text(label),
    subtitle: Text(detail),
    value: value,
    onChanged: _checking || change == null
        ? null
        : (v) => setState(() {
            change(v);
            _invalidate();
          }),
  );

  Widget _form() {
    final selected =
        _presets.containsKey(_listen.text) && _listen.text != 'custom'
        ? _listen.text
        : 'custom';
    return Column(
      crossAxisAlignment: CrossAxisAlignment.stretch,
      children: [
        _switch(
          '登录后自动联网',
          '只启动本账户已保存的配置，退出登录会停止。默认关闭。',
          _autoStart,
          (v) => _autoStart = v,
        ),
        _switch(
          '局域网自动发现',
          '只使用私有 IPv4 网卡、已签名授权的好友；会在局域网广播本设备标识和地址。不能与公网节点配置混用。',
          _lanDiscovery,
          (v) {
            _lanDiscovery = v;
            if (v) _listen.text = '/ip4/127.0.0.1/udp/0/quic-v1';
          },
        ),
        _heading('本机监听', '0 表示由系统分配端口。仅本机模式无法接受其他局域网设备主动连接。'),
        DropdownButtonFormField<String>(
          key: ValueKey('listen-preset-$selected'),
          initialValue: selected,
          isExpanded: true,
          decoration: const InputDecoration(labelText: '监听方式'),
          items: _presets.entries
              .map((e) => DropdownMenuItem(value: e.key, child: Text(e.value)))
              .toList(),
          onChanged: _checking
              ? null
              : (v) => setState(() {
                  if (v != null && v != 'custom') _listen.text = v;
                  if (v == 'custom' && _presets.containsKey(_listen.text)) {
                    _listen.text = '';
                  }
                  _invalidate();
                }),
        ),
        const SizedBox(height: 12),
        TextField(
          key: const ValueKey('network-listen'),
          controller: _listen,
          enabled: !_checking,
          onChanged: (_) => _changed(),
          autocorrect: false,
          enableSuggestions: false,
          decoration: const InputDecoration(
            labelText: '监听地址',
            hintText: '/ip4/0.0.0.0/udp/0/quic-v1',
          ),
        ),
        _heading(
          '好友与可信服务',
          '填写完整 multiaddr（包含 /p2p/PeerID），先通过独立渠道核对节点身份。没有预置公共节点。',
        ),
        _routeField(
          'connect',
          '好友 / 账户设备连接地址',
          '/ip4/192.0.2.1/tcp/9000/p2p/…',
          64,
        ),
        _routeField(
          'relays',
          '可信中继节点',
          '/ip4/192.0.2.1/udp/9000/quic-v1/p2p/…',
          4,
        ),
        _routeField('mailboxes', '可信留言节点', '/ip4/192.0.2.2/tcp/9001/p2p/…', 8),
        _heading('连接与同步', '按需开启，不会自动启用路由器映射或公开服务。'),
        _switch(
          'NAT 自动映射 / DCUtR',
          '允许路由器端口映射；配置中继后也尝试打洞。开启不代表成功。',
          _nat,
          (v) => _nat = v,
        ),
        if (widget.accountMode) ...[
          _switch(
            '账户自动同步',
            '需要 1–2 个可信留言节点；签名账户关系与路由元数据会对节点可见。',
            _autoSync,
            (v) => _autoSync = v,
          ),
          _switch(
            '文件接力',
            '允许本设备缓存和转发已授权同账户的文件密文，占用本地空间。',
            _fileRelay,
            (v) => _fileRelay = v,
          ),
        ] else
          const Text('多设备账户绑定后可配置账户自动同步和文件接力。'),
        const SizedBox(height: 8),
        ExpansionTile(
          tilePadding: EdgeInsets.zero,
          childrenPadding: const EdgeInsets.only(top: 8),
          title: const Text('高级：限定范围的节点发现'),
          subtitle: const Text('默认不启用；启用后网段过滤作用于所有节点连接。'),
          initiallyExpanded:
              _routes['bootstrap']!.text.isNotEmpty ||
              _routes['discoverCidrs']!.text.isNotEmpty,
          children: [
            _routeField(
              'bootstrap',
              'DHT 引导节点',
              '/ip4/127.0.0.1/tcp/9002/p2p/…',
              8,
            ),
            _routeField(
              'discoverCidrs',
              '允许发现的 CIDR 网段',
              '127.0.0.0/8\n::1/128',
              16,
            ),
          ],
        ),
      ],
    );
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
    scrollable: true,
    title: const Text('网络配置'),
    content: SizedBox(
      width: 660,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        mainAxisSize: MainAxisSize.min,
        children: [
          Text(
            widget.running
                ? '当前网络正在运行。检查配置不会影响现有连接；确认应用后才重启节点。'
                : '当前网络已停止。保存至本账户加密本地配置，不会自动启动。',
          ),
          const SizedBox(height: 8),
          if (_checked != null) ...[
            const Text(
              '格式与本地授权条件已检查；尚未测试远端可达性。',
              key: ValueKey('network-checked'),
            ),
            const SizedBox(height: 12),
            Text(
              _checked!['lanDiscovery'] == true
                  ? '监听：私有 IPv4 局域网（启动时选择网卡）'
                  : '监听：${_checked!['listen']}',
            ),
            Text('登录自动联网：${_checked!['autoStart'] == true ? '开启' : '关闭'}'),
            Text(
              '好友地址 ${networkStrings(_checked!['connect']).length} 条 · 中继 ${networkStrings(_checked!['relays']).length} 个 · 留言 ${networkStrings(_checked!['mailboxes']).length} 个',
            ),
            Text(
              'NAT ${_checked!['nat'] == true ? '开启' : '关闭'} · 自动同步 ${_checked!['autoSync'] == true ? '开启' : '关闭'} · 文件接力 ${_checked!['fileRelay'] == true ? '开启' : '关闭'}',
            ),
            if (_warnings.isNotEmpty) ...[
              const SizedBox(height: 12),
              Text(
                '请确认以下网络与权限提示',
                style: Theme.of(context).textTheme.titleMedium,
              ),
              for (final w in _warnings)
                Padding(
                  padding: const EdgeInsets.only(top: 6),
                  child: Text('• $w'),
                ),
            ],
          ] else ...[
            Align(
              alignment: Alignment.centerLeft,
              child: TextButton.icon(
                onPressed: _checking ? null : _switchEditor,
                icon: Icon(_advanced ? Icons.tune : Icons.code),
                label: Text(_advanced ? '返回可视化表单' : '高级 JSON 编辑'),
              ),
            ),
            if (_error != null)
              SelectableText(
                _error!,
                style: TextStyle(color: Theme.of(context).colorScheme.error),
              ),
            if (_advanced)
              TextField(
                key: const ValueKey('network-json'),
                controller: _json,
                enabled: !_checking,
                onChanged: (_) => _changed(),
                maxLines: 15,
                autocorrect: false,
                enableSuggestions: false,
                decoration: const InputDecoration(labelText: '网络配置 JSON'),
              )
            else
              _form(),
          ],
        ],
      ),
    ),
    actions: [
      TextButton(
        onPressed: _checking ? null : () => Navigator.pop(context),
        child: const Text('取消'),
      ),
      if (_error != null)
        const Tooltip(
          message: '请检查表单上方的错误提示',
          child: Icon(Icons.error_outline),
        ),
      if (_checking)
        const SizedBox(
          width: 20,
          height: 20,
          child: CircularProgressIndicator(strokeWidth: 2),
        ),
      if (_checked != null)
        TextButton(onPressed: _changed, child: const Text('返回修改')),
      if (_checked != null)
        FilledButton(
          key: const ValueKey('network-confirm'),
          onPressed: _checking ? null : () => Navigator.pop(context, _checked),
          child: Text(widget.running ? '确认应用并重启' : '确认保存配置'),
        )
      else
        FilledButton(
          key: const ValueKey('network-check'),
          onPressed: _checking ? null : _check,
          child: const Text('检查配置'),
        ),
    ],
  );

  @override
  void dispose() {
    _listen.dispose();
    _json.dispose();
    for (final c in _routes.values) {
      c.dispose();
    }
    super.dispose();
  }
}

String relayStateLabel(dynamic state) => switch (state) {
  'reserved' => '预约有效',
  'renewing' => '正在续约',
  'connecting' => '连接中',
  'unavailable' => '不可用 / 预约失效',
  _ => '尚未预约',
};

String dialStateLabel(dynamic state) => switch (state) {
  'connected' => '目标已连接',
  'connecting' => '正在尝试',
  'failed' => '本次连接未成功',
  'untrusted' => '未获有效授权',
  'invalid' => '地址无效',
  'disconnected' => '连接已断开',
  _ => '等待连接',
};

String holePunchLabel(NetworkJson event) {
  final ok = event['Success'];
  return switch (event['Event']) {
    'EndHolePunch' =>
      ok == true ? 'DCUtR 打洞成功' : (ok == false ? 'DCUtR 打洞失败' : 'DCUtR 结束'),
    'DirectDial' =>
      ok == true ? '直接拨号成功（非打洞证明）' : (ok == false ? '直接拨号失败' : '直接拨号'),
    'StartHolePunch' => '开始协商打洞',
    'HolePunchAttempt' => '尝试打洞',
    'ProtocolError' => '打洞协议异常',
    _ => '打洞事件',
  };
}

String _stamp(dynamic v) {
  if (v is! int || v <= 0) return '—';
  final t = DateTime.fromMillisecondsSinceEpoch(v).toLocal();
  String two(int n) => n.toString().padLeft(2, '0');
  return '${two(t.month)}-${two(t.day)} ${two(t.hour)}:${two(t.minute)}:${two(t.second)}';
}

String _transport(String route) => route.contains('/quic-v1')
    ? 'QUIC'
    : (route.contains('/tcp/') ? 'TCP' : '其他传输');
String _target(String route) => route.split('/p2p/').last;

class NetworkStatusDialog extends StatelessWidget {
  const NetworkStatusDialog({
    super.key,
    required this.snapshot,
    required this.config,
    required this.onRefresh,
  });
  final ValueNotifier<NetworkJson> snapshot;
  final NetworkJson config;
  final VoidCallback onRefresh;

  Widget _section(BuildContext context, String title, List<Widget> children) =>
      Padding(
        padding: const EdgeInsets.only(top: 18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Text(title, style: Theme.of(context).textTheme.titleMedium),
            const SizedBox(height: 6),
            ...children,
          ],
        ),
      );

  Widget _detail(String text) => Padding(
    padding: const EdgeInsets.only(bottom: 6),
    child: SelectableText(text),
  );

  Widget _record(
    String title,
    String subtitle,
    List<Widget> details, {
    IconData icon = Icons.hub_outlined,
  }) => Card(
    margin: const EdgeInsets.only(bottom: 6),
    elevation: 0,
    child: ExpansionTile(
      leading: Icon(icon),
      title: Text(title),
      subtitle: Text(subtitle),
      childrenPadding: const EdgeInsets.fromLTRB(16, 0, 16, 12),
      expandedCrossAxisAlignment: CrossAxisAlignment.stretch,
      children: details,
    ),
  );

  @override
  Widget build(BuildContext context) => ValueListenableBuilder<NetworkJson>(
    valueListenable: snapshot,
    builder: (context, state, _) {
      final running = state['Running'] == true;
      final connections = networkRows(state['Connections']);
      final relays = networkRows(state['RelayStatus']);
      final dials = networkRows(state['DialStatus']);
      final events = networkRows(state['HolePunchEvents']).reversed.toList();
      final nat = state['NAT'] == true;
      final punch = state['HolePunchEnabled'] == true;
      final direct = connections.where((r) => r['Path'] == 'direct').length;
      final circuit = connections.where((r) => r['Path'] == 'relay').length;
      final services = <String, Set<String>>{};
      for (final pair in [
        ('relays', '中继'),
        ('mailboxes', '留言'),
        ('bootstrap', '发现引导'),
      ]) {
        for (final route in networkStrings(config[pair.$1])) {
          services.putIfAbsent(_target(route), () => {}).add(pair.$2);
        }
      }
      return AlertDialog(
        scrollable: true,
        title: const Text('实时网络状态'),
        content: SizedBox(
          width: 720,
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            mainAxisSize: MainAxisSize.min,
            children: [
              Wrap(
                spacing: 14,
                runSpacing: 8,
                children: [
                  Chip(
                    avatar: Icon(
                      running ? Icons.circle : Icons.circle_outlined,
                      size: 16,
                    ),
                    label: Text(running ? '节点运行中' : '节点未启动'),
                  ),
                  Chip(label: Text('直连 $direct 条')),
                  Chip(label: Text('中继路径 $circuit 条')),
                  Chip(
                    label: Text(
                      '预约有效 ${relays.where((r) => r['State'] == 'reserved' || r['State'] == 'renewing').length}',
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 8),
              Text(
                '最近读取：${_stamp(state['UpdatedAt'])} · 约每 2 秒刷新。仅显示本设备观察到的连接，不代表好友在线或消息送达。',
              ),
              if (state['RefreshError'] == true)
                Text(
                  '刷新失败，以下为上次读取的状态，可能已失效。',
                  style: TextStyle(color: Theme.of(context).colorScheme.error),
                ),
              if (config['lanDiscovery'] == true)
                _section(context, '局域网发现', [
                  Text(
                    running
                        ? (state['LANStatus'] == 'retrying'
                              ? '发现服务暂时不可用，正在重试'
                              : '正在发现已授权的局域网设备')
                        : '节点未启动',
                  ),
                  Text(
                    '已发现可信候选设备：${state['LANCandidates'] ?? 0}。候选不代表已连接或已送达。',
                  ),
                ]),
              _section(context, '当前连接', [
                if (connections.isEmpty) const Text('没有已观察到的连接。'),
                for (final r in connections)
                  _record(
                    r['Path'] == 'relay' ? '经中继连接' : '直接连接',
                    '${_transport(r['RemoteAddress']?.toString() ?? '')} · ${services[r['Peer']]?.join(' / ') ?? '远端节点'}${r['Limited'] == true ? ' · 有资源限制' : ''}',
                    [
                      _detail('Peer ID：${r['Peer']}'),
                      _detail('远端地址：${r['RemoteAddress']}'),
                      _detail(
                        '方向：${r['Direction'] == 'Inbound' ? '入站' : (r['Direction'] == 'Outbound' ? '出站' : r['Direction'])}',
                      ),
                    ],
                    icon: r['Path'] == 'relay' ? Icons.alt_route : Icons.link,
                  ),
              ]),
              _section(context, '好友地址连接尝试', [
                if (dials.isEmpty && networkStrings(config['connect']).isEmpty)
                  const Text('暂无显式好友连接尝试。'),
                for (final route in networkStrings(config['connect']))
                  if (!dials.any((r) => r['Route'] == route))
                    _record('尚未连接', running ? '等待连接尝试' : '节点未启动', [
                      _detail(route),
                    ]),
                for (final r in dials)
                  _record(
                    dialStateLabel(r['State']),
                    '最近尝试：${_stamp(r['LastAttempt'])}',
                    [
                      _detail('目标：${r['Peer']}'),
                      _detail('配置地址：${r['Route']}'),
                      const Text('目标连接可能经由其他地址或中继建立。'),
                    ],
                  ),
              ]),
              _section(context, '中继预约', [
                if (relays.isEmpty && networkStrings(config['relays']).isEmpty)
                  const Text('暂无中继预约记录。'),
                for (final route in networkStrings(config['relays']))
                  if (!relays.any((r) => r['Peer'] == _target(route)))
                    _record('尚未预约', running ? '等待预约状态' : '节点未启动', [
                      _detail(route),
                    ], icon: Icons.router_outlined),
                for (final r in relays)
                  _record(
                    relayStateLabel(r['State']),
                    '有效期：${_stamp(r['Expires'])} · 验证：${_stamp(r['VerifiedAt'])}',
                    [
                      _detail('Peer ID：${r['Peer']}'),
                      _detail('配置地址：${r['Route']}'),
                      _detail('最近尝试：${_stamp(r['LastAttempt'])}'),
                    ],
                    icon: Icons.router_outlined,
                  ),
              ]),
              _section(context, 'NAT / DCUtR', [
                Text(
                  'NAT 自动映射：${nat ? '已启用' : '未启用'} · DCUtR：${punch ? '已启用' : '未启用'}',
                ),
                if (events.isEmpty)
                  const Text('尚未观察到打洞事件。开启设置或成功预约中继均不代表打洞成功。'),
                for (final r in events)
                  _record(holePunchLabel(r), _stamp(r['At']), [
                    _detail('对端 Peer ID：${r['Peer']}'),
                  ], icon: Icons.swap_horiz),
              ]),
              _section(context, '本设备地址', [
                const Text('这些地址可能只在本机或局域网可达。诊断包含网络地址及节点身份，仅在本地显示；请勿随意公开。'),
                for (final r in networkStrings(state['Addresses'])) _detail(r),
                for (final r in networkStrings(state['Relays'])) _detail(r),
              ]),
              _section(context, '已配置的可信留言与发现节点', [
                if (networkStrings(config['mailboxes']).isEmpty &&
                    networkStrings(config['bootstrap']).isEmpty)
                  const Text('未配置留言或发现节点。'),
                for (final key in ['mailboxes', 'bootstrap'])
                  for (final route in networkStrings(config[key]))
                    _record(
                      key == 'mailboxes' ? '留言节点' : '发现引导节点',
                      connections.any((c) => c['Peer'] == _target(route))
                          ? '已连接（不代表服务可用）'
                          : '当前未观察到连接',
                      [_detail(route)],
                    ),
              ]),
            ],
          ),
        ),
        actions: [
          TextButton.icon(
            onPressed: () => Clipboard.setData(
              ClipboardData(
                text: const JsonEncoder.withIndent('  ').convert(state),
              ),
            ),
            icon: const Icon(Icons.copy),
            label: const Text('复制本地诊断'),
          ),
          TextButton(onPressed: onRefresh, child: const Text('刷新')),
          FilledButton(
            onPressed: () => Navigator.pop(context),
            child: const Text('关闭'),
          ),
        ],
      );
    },
  );
}

/// User-confirmed presets. Never fetch a remote configuration, trust a
/// signature implicitly, or combine the LAN-only preset with public routes.
class QuickNetworkDialog extends StatefulWidget {
  const QuickNetworkDialog({
    super.key,
    required this.initial,
    required this.validate,
  });
  final NetworkJson initial;
  final Future<NetworkJson> Function(NetworkJson) validate;
  @override
  State<QuickNetworkDialog> createState() => _QuickNetworkDialogState();
}

class _QuickNetworkDialogState extends State<QuickNetworkDialog> {
  String _mode = 'lan';
  bool _autoStart = true;
  bool _checking = false;
  bool _sync = false;
  final _descriptor = TextEditingController();
  NetworkJson? _checked;
  List<String> _warnings = [];
  String? _error;

  void _changed() => setState(() {
    _checked = null;
    _warnings = [];
    _error = null;
  });

  Future<void> _check() async {
    setState(() {
      _checking = true;
      _error = null;
    });
    try {
      final config = defaultNetworkConfig()
        ..['autoStart'] = _autoStart
        ..['fileRelay'] = widget.initial['fileRelay'] == true
        ..['listen'] = '/ip4/127.0.0.1/udp/0/quic-v1';
      if (_mode == 'lan') {
        config['lanDiscovery'] = true;
      } else {
        if (utf8.encode(_descriptor.text).length > 24000) {
          throw const FormatException('节点配置过大');
        }
        final raw = jsonDecode(_descriptor.text);
        if (raw is! Map ||
            raw.keys.any((k) => k != 'relays' && k != 'mailboxes')) {
          throw const FormatException('仅支持可信节点提供的 relays 与 mailboxes JSON 字段');
        }
        final normalized = parseNetworkConfig(raw);
        final relays = networkStrings(normalized['relays']);
        final mailboxes = networkStrings(normalized['mailboxes']);
        if (relays.isEmpty && mailboxes.isEmpty) {
          throw const FormatException('至少配置一个可信节点');
        }
        config['relays'] = relays;
        config['mailboxes'] = mailboxes;
        config['autoSync'] = _sync;
      }
      final result = await widget.validate(parseNetworkConfig(config));
      if (!mounted) return;
      setState(() {
        _checked = parseNetworkConfig(result['Config']);
        _warnings = networkStrings(result['Warnings']);
      });
    } catch (e) {
      if (mounted) setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _checking = false);
    }
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
    title: const Text('快速联网'),
    scrollable: true,
    content: SizedBox(
      width: 500,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        mainAxisSize: MainAxisSize.min,
        children: [
          const Text('选择联网方式。确认应用将替换本账户原有网络路由配置；不会修改好友授权。'),
          if (_checked == null) ...[
            const SizedBox(height: 12),
            SegmentedButton<String>(
              segments: const [
                ButtonSegment(
                  value: 'lan',
                  icon: Icon(Icons.wifi),
                  label: Text('局域网'),
                ),
                ButtonSegment(
                  value: 'trusted',
                  icon: Icon(Icons.dns_outlined),
                  label: Text('可信节点'),
                ),
              ],
              selected: {_mode},
              onSelectionChanged: _checking
                  ? null
                  : (v) => setState(() {
                      _mode = v.first;
                      _error = null;
                    }),
            ),
            const SizedBox(height: 12),
            if (_mode == 'lan')
              const Text(
                '无需填写地址。仅连接同网段已授权设备；会广播本设备 ID 和地址。不使用公网中继、NAT 映射或留言节点。切换网卡后需重启网络。',
              )
            else ...[
              const Text(
                '粘贴通过可信渠道从节点管理员获得的配置。节点必须事先允许本设备访问；请独立核验完整节点 ID。该 JSON 本身不是签名授权。',
              ),
              const SizedBox(height: 8),
              TextField(
                key: const ValueKey('quick-node-config'),
                controller: _descriptor,
                enabled: !_checking,
                maxLines: 5,
                maxLength: 24000,
                decoration: const InputDecoration(
                  labelText: '可信节点配置 JSON',
                  hintText: '{"relays": [], "mailboxes": []}',
                ),
              ),
              SwitchListTile(
                contentPadding: EdgeInsets.zero,
                title: const Text('启用账户自动同步'),
                subtitle: const Text('需要 1–2 个留言节点，节点可见签名账户关系及路由元数据。'),
                value: _sync,
                onChanged: _checking ? null : (v) => setState(() => _sync = v),
              ),
            ],
            SwitchListTile(
              contentPadding: EdgeInsets.zero,
              title: const Text('以后登录后自动联网'),
              value: _autoStart,
              onChanged: _checking
                  ? null
                  : (v) => setState(() => _autoStart = v),
            ),
          ] else ...[
            const SizedBox(height: 12),
            Text(
              _checked!['lanDiscovery'] == true
                  ? '已检查：仅局域网自动发现'
                  : '已检查：仅使用指定可信节点',
            ),
            for (final key in ['relays', 'mailboxes'])
              for (final address in networkStrings(_checked![key]))
                Padding(
                  padding: const EdgeInsets.only(top: 6),
                  child: SelectableText('$key: $address'),
                ),
            for (final warning in _warnings)
              Padding(
                padding: const EdgeInsets.only(top: 8),
                child: Text(warning),
              ),
            const SizedBox(height: 8),
            const Text('检查通过不代表远端一定可达。确认后保存配置并启动网络。'),
          ],
          if (_error != null)
            Padding(
              padding: const EdgeInsets.only(top: 8),
              child: Text(
                _error!,
                style: TextStyle(color: Theme.of(context).colorScheme.error),
              ),
            ),
        ],
      ),
    ),
    actions: [
      TextButton(
        onPressed: _checking ? null : () => Navigator.pop(context),
        child: const Text('取消'),
      ),
      if (_checked != null)
        TextButton(onPressed: _changed, child: const Text('返回修改')),
      if (_checking)
        const SizedBox(
          width: 20,
          height: 20,
          child: CircularProgressIndicator(strokeWidth: 2),
        )
      else if (_checked == null)
        FilledButton(
          key: const ValueKey('quick-network-check'),
          onPressed: _check,
          child: const Text('检查配置'),
        )
      else
        FilledButton(
          key: const ValueKey('quick-network-confirm'),
          onPressed: () => Navigator.pop(context, _checked),
          child: const Text('确认联网'),
        ),
    ],
  );
  @override
  void dispose() {
    _descriptor.dispose();
    super.dispose();
  }
}
