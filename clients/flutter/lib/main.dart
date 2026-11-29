import 'dart:io';
import 'package:file_selector/file_selector.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_riverpod/flutter_riverpod.dart';

import 'app/chat_controller.dart';
import 'app/login_panel.dart';
import 'app/device_panel.dart';
import 'app/secondary_screen.dart';
import 'app/profiles.dart';
import 'src/rust/api/simple.dart' as rust;
import 'src/rust/frb_generated.dart';

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  await RustLib.init();
  runApp(const ProviderScope(child: P2PChatApp()));
}

class P2PChatApp extends StatelessWidget {
  const P2PChatApp({super.key});
  @override
  Widget build(BuildContext context) => MaterialApp(
    debugShowCheckedModeBanner: false,
    title: 'P2PChat',
    theme: ThemeData(
      useMaterial3: true,
      colorScheme: ColorScheme.fromSeed(seedColor: const Color(0xff236c64)),
      visualDensity: VisualDensity.standard,
    ),
    darkTheme: ThemeData(
      useMaterial3: true,
      colorScheme: ColorScheme.fromSeed(
        seedColor: const Color(0xff75cfc0),
        brightness: Brightness.dark,
      ),
    ),
    home: const ChatScreen(),
  );
}

String shortPeer(String peer) => peer.length > 18
    ? '${peer.substring(0, 9)}…${peer.substring(peer.length - 6)}'
    : peer;
List<String> lines(String value) => value
    .split(RegExp(r'[\r\n,]+'))
    .map((s) => s.trim())
    .where((s) => s.isNotEmpty)
    .toList();
String statusLabel(rust.MessageDto m) => switch (m.state) {
  'pending' => '待发送',
  'partial_storage' => '部分信箱已保存 ${m.storageReceipts}/${m.expectedReplicas}',
  'stored_awaiting_receipt' => '已存信箱 · 待送达确认',
  'delivered' => '已送达',
  'expired' => '已过期',
  'received' => '已接收',
  'receiving' => '接收中',
  'invalid_file' => '文件校验失败',
  'file_offered' => '等待接收方接受',
  'file_uploading' => '上传加密分片',
  'file_waiting_accept' => '分片已暂存 · 等待接收',
  'file_receiving' => '下载并校验分片',
  'file_received' => '文件已完整接收',
  'file_delivered' => '文件已完整送达',
  'file_cancelled' => '传输已取消',
  'file_revoked' => '授权已撤销',
  'file_expired' => '文件邀约已过期',
  _ => m.state,
};

class ChatScreen extends ConsumerStatefulWidget {
  const ChatScreen({super.key});
  @override
  ConsumerState<ChatScreen> createState() => _ChatScreenState();
}

class _ChatScreenState extends ConsumerState<ChatScreen> {
  final _composer = TextEditingController();
  final _scroll = ScrollController();

  @override
  void dispose() {
    _composer.dispose();
    _scroll.dispose();
    super.dispose();
  }

  Future<List<String>?> _fields(
    String title,
    String detail,
    List<(String, String, int)> fields,
  ) async {
    final controllers = fields
        .map((f) => TextEditingController(text: f.$2))
        .toList();
    try {
      return await showDialog<List<String>>(
        context: context,
        builder: (context) => AlertDialog(
          title: Text(title),
          content: SizedBox(
            width: 520,
            child: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(detail, style: Theme.of(context).textTheme.bodySmall),
                  const SizedBox(height: 18),
                  for (var i = 0; i < fields.length; i++) ...[
                    TextField(
                      controller: controllers[i],
                      minLines: fields[i].$3,
                      maxLines: fields[i].$3,
                      autocorrect: false,
                      decoration: InputDecoration(
                        labelText: fields[i].$1,
                        border: const OutlineInputBorder(),
                      ),
                    ),
                    const SizedBox(height: 12),
                  ],
                ],
              ),
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(context),
              child: const Text('取消'),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(
                context,
                controllers.map((c) => c.text).toList(),
              ),
              child: const Text('确认'),
            ),
          ],
        ),
      );
    } finally {
      for (final c in controllers) {
        c.dispose();
      }
    }
  }

  Future<void> _settings(ChatController c) async {
    final v = await _fields(
      '网络设置',
      '仅支持明确授权的 IPv4 私网与回环地址。留空 IP 使用 127.0.0.1；留空 DHT 引导节点时直接使用联系人信箱。',
      [
        ('允许的实验 IP，每行一个', c.labIps.join('\n'), 3),
        ('DHT 引导节点 Multiaddr，每行一个', c.bootstrap.join('\n'), 4),
        ('中继节点 Multiaddr，每行一个', c.relays.join('\n'), 3),
        ('好友申请节点 Multiaddr（可选，每行一个）', c.socialNodes.join('\n'), 3),
        ('独立文件节点 Multiaddr（可选，最多两个）', c.fileNodes.join('\n'), 3),
      ],
    );
    if (v != null) {
      await c.configure(
        lines(v[0]),
        lines(v[1]),
        lines(v[2]),
        lines(v[3]),
        lines(v[4]),
      );
    }
  }

  Future<void> _import(ChatController c) async {
    final v = await _fields(
      '添加联系人',
      '请核对对方完整用户名（名称#PeerID）或 PeerID，再粘贴签名好友名片。Rust 将验证签名、授权和有效期。',
      [('已核对的完整用户名或 PeerID', '', 1), ('签名好友名片 JSON', '', 6)],
    );
    if (v != null) await c.importContact(v[0], v[1]);
  }

  Future<void> _showDescriptor(
    String descriptor, {
    String title = "我的签名联系人描述",
  }) async {
    if (!mounted) return;
    await showDialog<void>(
      context: context,
      builder: (context) => AlertDialog(
        title: Text(title),
        content: SizedBox(
          width: 540,
          child: SingleChildScrollView(child: SelectableText(descriptor)),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(context),
            child: const Text('关闭'),
          ),
          FilledButton.icon(
            onPressed: () async {
              await Clipboard.setData(ClipboardData(text: descriptor));
              if (context.mounted) Navigator.pop(context);
            },
            icon: const Icon(Icons.copy),
            label: const Text('复制描述'),
          ),
        ],
      ),
    );
  }

  Future<void> _create(ChatController c) async {
    final v = await _fields(
      '创建我的联系人描述',
      '指定 1–2 个已授权的信箱节点和允许向你发送消息的 PeerID。请将生成的描述与自己的 PeerID 通过可信渠道交给联系人。',
      [('信箱 Multiaddr，每行一个', '', 3), ('允许发送的 PeerID，每行一个', '', 3)],
    );
    if (v == null) return;
    final descriptor = await c.createContact(lines(v[0]), lines(v[1]));
    if (descriptor != null) await _showDescriptor(descriptor);
  }

  Future<void> _name(ChatController c) async {
    final v = await _fields(
      '个人资料',
      '3–24 位小写字母、数字、下划线或连字符，以字母开头。完整名称包含公钥身份标识。',
      [('用户名', c.username, 1), ('显示名', c.displayName, 1)],
    );
    if (v != null) await c.setProfile(v[0], v[1]);
  }

  Future<void> _allow(ChatController c) async {
    final v = await _fields(
      '授权新好友',
      '输入对方核对过的 PeerID 或完整用户名。生成的新签名名片需交给对方；测试信箱和中继也必须授权其身份。',
      [('对方 PeerID 或完整用户名', '', 1)],
    );
    if (v == null) return;
    final card = await c.authorizeFriend(v[0]);
    if (card != null) await _showDescriptor(card);
  }

  Future<void> _requestFriend(ChatController c) async {
    if (c.socialNodes.isNotEmpty) {
      final v = await _fields('查找好友', '输入用户名或完整身份。重名用户会分别显示，核对完整身份后选择。', [
        ('用户名或 PeerID', '', 1),
      ]);
      if (v == null || !mounted) return;
      try {
        final results = await c.findUsers(v[0]);
        if (!mounted) return;
        final target = await showDialog<String>(
          context: context,
          builder: (ctx) => AlertDialog(
            title: const Text('签名用户资料'),
            content: SizedBox(
              width: 560,
              height: 300,
              child: results.isEmpty
                  ? const Text('未找到匹配的已发布用户资料')
                  : ListView(
                      children: [
                        for (final r in results)
                          ListTile(
                            title: Text(r.displayName ?? r.username),
                            subtitle: SelectableText(r.handle),
                            trailing: FilledButton(
                              onPressed: () => Navigator.pop(ctx, r.handle),
                              child: const Text('申请'),
                            ),
                          ),
                      ],
                    ),
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(ctx),
                child: const Text('关闭'),
              ),
            ],
          ),
        );
        if (target != null && mounted) await c.requestNetworkFriend(target);
      } catch (e) {
        if (mounted) {
          ScaffoldMessenger.of(
            context,
          ).showSnackBar(SnackBar(content: Text('查询失败：$e')));
        }
      }
      return;
    }
    final v = await _fields(
      '发起好友申请',
      '输入通过可信渠道核对过的完整用户名或 PeerID。申请尚未自动通过网络投递，请将生成的签名 JSON 交给对方。',
      [('对方身份', '', 1)],
    );
    if (v == null) return;
    final event = await c.createFriendRequest(v[0]);
    if (event != null) await _showDescriptor(event, title: '签名好友申请');
  }

  Future<void> _receiveRequest(ChatController c) async {
    final v = await _fields('导入好友申请', '核对申请者身份并粘贴签名申请。导入不会自动添加好友。', [
      ('申请者完整用户名或 PeerID', '', 1),
      ('签名申请 JSON', '', 6),
    ]);
    if (v != null) await c.receiveFriendRequest(v[0], v[1]);
  }

  Future<void> _receiveDecision(ChatController c) async {
    final v = await _fields('导入好友审批回执', '粘贴对方返回的签名审批回执。仅能处理与本机已发申请相匹配的结果。', [
      ('签名审批 JSON', '', 6),
    ]);
    if (v != null) await c.receiveFriendDecision(v[0]);
  }

  Future<void> _requests(ChatController c) async {
    try {
      final requests = await c.requests();
      if (!mounted) return;
      final selected = await showDialog<(String, String)>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: const Text('好友申请'),
          content: SizedBox(
            width: 560,
            height: 350,
            child: requests.isEmpty
                ? const Text('暂无好友申请')
                : ListView(
                    shrinkWrap: true,
                    children: [
                      for (final r in requests)
                        ListTile(
                          title: Text(r.peer, overflow: TextOverflow.ellipsis),
                          subtitle: Text(
                            '${r.outgoing ? "我发起的" : "收到的"} · ${switch (r.state) {
                              "pending" => "待审批",
                              "accepted" => "已接受",
                              "rejected" => "已拒绝",
                              "expired" => "已过期",
                              "decision_pending_apply" => "待完成审批",
                              _ => r.state,
                            }}',
                          ),
                          trailing:
                              !r.outgoing &&
                                  (r.state == 'pending' ||
                                      r.state == 'decision_pending_apply')
                              ? Wrap(
                                  spacing: 4,
                                  children: [
                                    TextButton(
                                      onPressed: () =>
                                          Navigator.pop(ctx, (r.id, "reject")),
                                      child: const Text('拒绝'),
                                    ),
                                    FilledButton(
                                      onPressed: () =>
                                          Navigator.pop(ctx, (r.id, "accept")),
                                      child: const Text('接受'),
                                    ),
                                  ],
                                )
                              : ((r.outgoing && r.state == 'pending') ||
                                    (!r.outgoing &&
                                        (r.state == 'accepted' ||
                                            r.state == 'rejected')))
                              ? IconButton(
                                  tooltip: '导出签名事件',
                                  onPressed: () =>
                                      Navigator.pop(ctx, (r.id, "export")),
                                  icon: const Icon(Icons.copy),
                                )
                              : null,
                        ),
                    ],
                  ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx),
              child: const Text('关闭'),
            ),
          ],
        ),
      );
      if (selected == null) return;
      if (selected.$2 != 'export' && c.socialNodes.isNotEmpty) {
        await c.decideNetworkFriend(selected.$1, selected.$2 == 'accept');
        return;
      }
      final event = selected.$2 == 'export'
          ? await c.exportFriendEvent(selected.$1)
          : await c.decideFriendRequest(selected.$1, selected.$2 == 'accept');
      if (event != null) await _showDescriptor(event, title: '签名申请或审批回执');
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(
          context,
        ).showSnackBar(SnackBar(content: Text('读取申请失败：$e')));
      }
    }
  }

  Future<void> _revoke(ChatController c, bool block) async {
    final peer = c.selected;
    if (peer == null) return;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(block ? '拉黑好友' : '删除好友'),
        content: Text(
          '撤销 ${c.peerLabel(peer)} 的聊天授权，停止后续消息及文件传输。保留本机历史。重新添加需先解除限制并建立新关系。',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: const Text('取消'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('确认'),
          ),
        ],
      ),
    );
    if (confirmed == true) await c.revokeFriend(peer, block);
  }

  Future<void> _friendPolicies(ChatController c) async {
    try {
      final rules = await c.friendPolicies();
      if (!mounted) return;
      final peer = await showDialog<String>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: const Text('删除及拉黑记录'),
          content: SizedBox(
            width: 560,
            height: 300,
            child: rules.isEmpty
                ? const Text('暂无记录')
                : ListView(
                    children: [
                      for (final r in rules)
                        ListTile(
                          title: SelectableText(r.peer),
                          subtitle: Text(switch (r.state) {
                            'blocked' => '已拉黑',
                            'removed' => '已删除',
                            'reopened' => '已解除限制 · 需重新添加',
                            _ => r.state,
                          }),
                          trailing: r.state == 'reopened'
                              ? null
                              : TextButton(
                                  onPressed: () => Navigator.pop(ctx, r.peer),
                                  child: const Text('解除限制'),
                                ),
                        ),
                    ],
                  ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx),
              child: const Text('关闭'),
            ),
          ],
        ),
      );
      if (peer != null && mounted) await c.reopenFriend(peer);
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(
          context,
        ).showSnackBar(SnackBar(content: Text('查询失败：$e')));
      }
    }
  }

  Future<void> _fileAction(
    ChatController c,
    rust.MessageDto m,
    bool accept,
  ) async {
    final peer = c.selected;
    if (peer == null) return;
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(accept ? '接受文件' : '取消传输'),
        content: Text('${m.fileName} · ${m.fileSize} 字节'),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: const Text('返回'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('确认'),
          ),
        ],
      ),
    );
    if (ok == true) {
      if (accept) {
        await c.acceptFile(peer, m.id);
      } else {
        await c.cancelFile(peer, m.id);
      }
    }
  }

  Future<void> _attach(ChatController c) async {
    final peer = c.selected;
    final file = await openFile();
    if (file == null || !mounted) return;
    final length = await file.length();
    if (!mounted) return;
    if (length < 1 || length > c.maxFileBytes) {
      ScaffoldMessenger.of(
        context,
      ).showSnackBar(SnackBar(content: Text('文件上限：${c.maxFileBytes} 字节')));
      return;
    }
    final confirm = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('发送附件'),
        content: Text('${file.name} · $length 字节'),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: const Text('取消'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('发送'),
          ),
        ],
      ),
    );
    if (confirm == true && c.selected == peer) {
      final bytes = await file
          .openRead(0, c.maxFileBytes + 1)
          .fold<List<int>>(<int>[], (result, part) => result..addAll(part));
      if (bytes.length <= c.maxFileBytes && c.selected == peer) {
        await c.sendFile(file.name, Uint8List.fromList(bytes));
      }
    }
  }

  Future<void> _save(ChatController c, rust.MessageDto message) async {
    try {
      final peer = c.selected;
      if (peer == null) return;
      final location = await getSaveLocation(suggestedName: message.fileName!);
      if (location == null) return;
      final bytes = await c.attachmentBytes(message.id, peer: peer);
      final file = File(location.path);
      // Exclusive creation: never silently replace an existing local file.
      await file.create(exclusive: true);
      await file.writeAsBytes(bytes, flush: true);
      if (mounted) {
        ScaffoldMessenger.of(
          context,
        ).showSnackBar(const SnackBar(content: Text('附件已保存')));
      }
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(
          context,
        ).showSnackBar(SnackBar(content: Text('保存失败：$e')));
      }
    }
  }

  Future<void> _send(ChatController c) async {
    final text = _composer.text;
    if (await c.send(text) && mounted) {
      _composer.clear();
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (_scroll.hasClients) {
          _scroll.jumpTo(_scroll.position.maxScrollExtent);
        }
      });
    }
  }

  Future<void> _openDevice({String? path}) async {
    final selected =
        path ?? await LocalProfiles.choose(context, secondary: true);
    if (selected != null && mounted) {
      await Navigator.of(context).push(
        MaterialPageRoute<void>(
          builder: (_) => SecondaryScreen(rootOverride: selected),
        ),
      );
    }
  }

  Future<void> _fullBackup(ChatController c) async {
    final target = await getSaveLocation(
      suggestedName: 'p2pchat-root.p2pbackup',
    );
    if (target == null || !mounted) return;
    final pass = TextEditingController();
    try {
      final value = await showDialog<String>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: const Text('完整加密账号备份'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              const Text('暂时停止通信，备份受保护密钥、联系人、消息记录、文件状态与授权清单；请另存恢复码或密码。'),
              TextField(
                controller: pass,
                obscureText: true,
                decoration: const InputDecoration(labelText: '账号密码或恢复码'),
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
              child: const Text('备份'),
            ),
          ],
        ),
      );
      if (value != null) await c.exportFullProfile(target.path, value);
    } finally {
      pass.dispose();
    }
  }

  Future<void> _migrate(ChatController c) async {
    final label = TextEditingController(text: '本机日常通信设备'),
        pass = TextEditingController(),
        repeat = TextEditingController();
    bool history = true, authority = true;
    try {
      final yes = await showDialog<bool>(
        context: context,
        builder: (ctx) => StatefulBuilder(
          builder: (ctx, setLocal) => AlertDialog(
            title: const Text('创建独立日常通信设备'),
            content: SingleChildScrollView(
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  const Text(
                    '独立设备使用新密钥。根账号保留完整旧历史及权限管理。双方须具备有效的设备授权包并启用同步，才能迁移为独立设备通信。',
                  ),
                  TextField(
                    controller: label,
                    decoration: const InputDecoration(labelText: '设备名称'),
                  ),
                  TextField(
                    controller: pass,
                    obscureText: true,
                    decoration: const InputDecoration(
                      labelText: '独立设备密码（至少 12 UTF-8 字节）',
                    ),
                  ),
                  TextField(
                    controller: repeat,
                    obscureText: true,
                    decoration: const InputDecoration(labelText: '确认密码'),
                  ),
                  CheckboxListTile(
                    value: history,
                    onChanged: (v) => setLocal(() => history = v ?? false),
                    title: const Text('导入可见旧会话的有限文字与附件元数据归档'),
                  ),
                  CheckboxListTile(
                    value: authority,
                    onChanged: (v) => setLocal(() => authority = v ?? false),
                    title: const Text('创建成功后根账号仅管理授权，暂停旧通信'),
                  ),
                ],
              ),
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(ctx, false),
                child: const Text('取消'),
              ),
              FilledButton(
                onPressed: () {
                  if (pass.text == repeat.text && pass.text.length >= 12) {
                    Navigator.pop(ctx, true);
                  }
                },
                child: const Text('创建独立设备'),
              ),
            ],
          ),
        ),
      );
      if (yes != true || !mounted) return;
      final path = await LocalProfiles.newPath(true);
      final result = await c.migrateDailyDevice(
        path,
        label.text.trim(),
        pass.text,
        history,
        authority,
      );
      if (result != null && mounted) await _openDevice(path: path);
    } finally {
      label.dispose();
      pass.dispose();
      repeat.dispose();
    }
  }

  @override
  Widget build(BuildContext context) {
    final c = ref.watch(chatProvider);
    if (!c.ready) return LoginPanel(controller: c);
    final theme = Theme.of(context);
    final colors = theme.colorScheme;
    final enabled = c.ready && !c.busy;
    return Scaffold(
      body: SafeArea(
        child: Column(
          children: [
            Container(
              height: 64,
              padding: const EdgeInsets.symmetric(horizontal: 20),
              decoration: BoxDecoration(
                border: Border(
                  bottom: BorderSide(color: colors.outlineVariant),
                ),
              ),
              child: Row(
                children: [
                  Container(
                    width: 34,
                    height: 34,
                    decoration: BoxDecoration(
                      color: colors.primary,
                      borderRadius: BorderRadius.circular(10),
                    ),
                    child: Icon(
                      Icons.hub_outlined,
                      color: colors.onPrimary,
                      size: 21,
                    ),
                  ),
                  const SizedBox(width: 10),
                  Text(
                    'P2PChat',
                    style: theme.textTheme.titleLarge?.copyWith(
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                  const SizedBox(width: 12),
                  Flexible(
                    child: Text(
                      c.authorityOnly ? '根账号 · 仅管理授权' : '私网实验版',
                      style: theme.textTheme.labelSmall,
                      overflow: TextOverflow.ellipsis,
                    ),
                  ),
                  const Spacer(),
                  IconButton(
                    tooltip: '同步信箱',
                    onPressed: enabled ? c.synchronize : null,
                    icon: const Icon(Icons.sync),
                  ),
                  IconButton(
                    tooltip: '网络设置',
                    onPressed: enabled ? () => _settings(c) : null,
                    icon: const Icon(Icons.settings_outlined),
                  ),
                  PopupMenuButton<String>(
                    enabled: enabled,
                    tooltip: '本地身份',
                    icon: const Icon(Icons.person_outline),
                    onSelected: (v) async {
                      if (v == 'id') {
                        await Clipboard.setData(
                          ClipboardData(text: c.handle ?? c.peerId!),
                        );
                        if (context.mounted) {
                          ScaffoldMessenger.of(context).showSnackBar(
                            const SnackBar(content: Text('完整用户名已复制')),
                          );
                        }
                      } else if (v == 'lock') {
                        await c.lockAndExit();
                      } else if (v == 'secondary') {
                        await _openDevice();
                      } else if (v == 'switch-root') {
                        final path = await LocalProfiles.choose(
                          context,
                          secondary: false,
                          current: c.root,
                        );
                        if (path != null) {
                          _composer.clear();
                          await c.switchProfile(path);
                        }
                      } else if (v == 'migrate') {
                        await _migrate(c);
                      } else if (v == 'root-mode') {
                        final confirmed = await showDialog<bool>(
                          context: context,
                          builder: (ctx) => AlertDialog(
                            title: const Text('切换根账号通信模式'),
                            content: Text(
                              c.authorityOnly
                                  ? '恢复旧账号通信（保留独立设备资料）。'
                                  : '暂停根账号日常通信，使用已经授权的独立设备。',
                            ),
                            actions: [
                              TextButton(
                                onPressed: () => Navigator.pop(ctx, false),
                                child: const Text('取消'),
                              ),
                              FilledButton(
                                onPressed: () => Navigator.pop(ctx, true),
                                child: const Text('确认'),
                              ),
                            ],
                          ),
                        );
                        if (confirmed == true) {
                          await c.changeRootMode(!c.authorityOnly);
                        }
                      } else if (v == 'backup-full') {
                        await _fullBackup(c);
                      } else if (v == 'recover-registry') {
                        final file = await openFile(
                          acceptedTypeGroups: [
                            const XTypeGroup(
                              label: '独立可信的最新签名清单',
                              extensions: ['json'],
                            ),
                          ],
                        );
                        if (file != null) {
                          await c.recoverRootRegistry(file.path);
                        }
                      } else if (v == 'devices') {
                        if (c.root != null && c.peerId != null) {
                          await showDialog<void>(
                            context: context,
                            barrierDismissible: false,
                            builder: (_) => DevicePanel(
                              root: c.root!,
                              account: c.peerId!,
                              labIps: c.labIps,
                              bootstrap: c.bootstrap,
                            ),
                          );
                        }
                      } else if (v == 'backup-vault') {
                        final location = await getSaveLocation(
                          suggestedName: 'p2pchat-vault.json',
                        );
                        if (location != null) {
                          await c.exportVault(location.path);
                        }
                      } else if (v == 'name') {
                        await _name(c);
                      } else if (v == 'import-card') {
                        await _import(c);
                      } else if (v == 'policies') {
                        await _friendPolicies(c);
                      } else if (v == 'remove') {
                        await _revoke(c, false);
                      } else if (v == 'block') {
                        await _revoke(c, true);
                      } else if (v == 'request') {
                        await _requestFriend(c);
                      } else if (v == 'receive-request') {
                        await _receiveRequest(c);
                      } else if (v == 'requests') {
                        await _requests(c);
                      } else if (v == 'receive-decision') {
                        await _receiveDecision(c);
                      } else if (v == 'allow') {
                        await _allow(c);
                      } else if (v == 'create') {
                        await _create(c);
                      } else {
                        final descriptor = await c.exportContact();
                        if (descriptor != null) {
                          await _showDescriptor(descriptor);
                        }
                      }
                    },
                    itemBuilder: (_) => [
                      PopupMenuItem(value: 'id', child: Text('复制我的完整用户名')),
                      PopupMenuItem(value: 'name', child: Text('个人资料')),
                      const PopupMenuItem(
                        value: 'switch-root',
                        child: Text('切换 / 新建本地账号'),
                      ),
                      const PopupMenuItem(
                        value: 'migrate',
                        child: Text('迁移至独立日常通信设备'),
                      ),
                      PopupMenuItem(
                        value: 'root-mode',
                        child: Text(c.authorityOnly ? '启用旧账号通信' : '根账号仅管理授权'),
                      ),
                      const PopupMenuItem(
                        value: 'backup-full',
                        child: Text('完整加密账号备份'),
                      ),
                      const PopupMenuItem(
                        value: 'recover-registry',
                        child: Text('恢复根账号授权清单'),
                      ),

                      const PopupMenuItem(
                        value: 'secondary',
                        child: Text('副设备工作区'),
                      ),
                      if (c.account?.state == 'unlocked')
                        const PopupMenuItem(
                          value: 'devices',
                          child: Text('设备管理 · 实验'),
                        ),
                      if (c.account?.state == 'unlocked')
                        const PopupMenuItem(
                          value: 'backup-vault',
                          child: Text('备份加密密钥库'),
                        ),
                      PopupMenuItem(
                        value: 'lock',
                        child: Text(
                          c.account?.state == 'legacy' ? '退出并启用账号保护' : '锁定并退出',
                        ),
                      ),
                      PopupMenuItem(value: 'request', child: Text('查找好友并发起申请')),
                      PopupMenuItem(
                        value: 'import-card',
                        child: Text('导入签名好友名片'),
                      ),
                      PopupMenuItem(
                        value: 'receive-request',
                        child: Text('导入好友申请'),
                      ),
                      PopupMenuItem(value: 'requests', child: Text('好友申请与审批')),
                      PopupMenuItem(value: 'remove', child: Text('删除当前好友')),
                      PopupMenuItem(value: 'block', child: Text('拉黑当前好友')),
                      PopupMenuItem(value: 'policies', child: Text('删除及拉黑记录')),
                      PopupMenuItem(
                        value: 'receive-decision',
                        child: Text('导入审批回执'),
                      ),
                      PopupMenuItem(value: 'allow', child: Text('直接授权（实验）')),
                      PopupMenuItem(value: 'create', child: Text('创建我的联系人描述')),
                      PopupMenuItem(value: 'export', child: Text('导出已有联系人描述')),
                    ],
                  ),
                ],
              ),
            ),
            if (c.busy) const LinearProgressIndicator(minHeight: 2),
            Expanded(
              child: Row(
                children: [
                  SizedBox(
                    width: 235,
                    child: Container(
                      color: colors.surfaceContainerLow,
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: [
                          Padding(
                            padding: const EdgeInsets.fromLTRB(16, 15, 10, 10),
                            child: Row(
                              children: [
                                Expanded(
                                  child: Text(
                                    '会话',
                                    style: theme.textTheme.titleMedium
                                        ?.copyWith(fontWeight: FontWeight.w700),
                                  ),
                                ),
                                IconButton(
                                  tooltip: '好友申请',
                                  onPressed: enabled
                                      ? () => _requests(c)
                                      : null,
                                  icon: Badge(
                                    isLabelVisible: c.friendEvents.any(
                                      (r) =>
                                          !r.outgoing && r.state == 'pending',
                                    ),
                                    child: const Icon(
                                      Icons.person_add_outlined,
                                    ),
                                  ),
                                ),
                                IconButton(
                                  tooltip: '查找及添加好友',
                                  onPressed: enabled
                                      ? () => _requestFriend(c)
                                      : null,
                                  icon: const Icon(
                                    Icons.person_add_alt_1_outlined,
                                  ),
                                ),
                              ],
                            ),
                          ),
                          if (c.contacts.isEmpty)
                            Padding(
                              padding: const EdgeInsets.all(16),
                              child: Text(
                                '暂无会话。\n添加已验证的联系人开始聊天。',
                                style: theme.textTheme.bodySmall,
                              ),
                            ),
                          Expanded(
                            child: ListView.builder(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 8,
                              ),
                              itemCount: c.contacts.length,
                              itemBuilder: (_, i) {
                                final contact = c.contacts[i];
                                return Padding(
                                  padding: const EdgeInsets.symmetric(
                                    vertical: 2,
                                  ),
                                  child: ListTile(
                                    shape: RoundedRectangleBorder(
                                      borderRadius: BorderRadius.circular(10),
                                    ),
                                    selected: c.selected == contact.peer,
                                    selectedTileColor:
                                        colors.secondaryContainer,
                                    leading: CircleAvatar(
                                      child: Text(
                                        contact.peer
                                            .substring(contact.peer.length - 2)
                                            .toUpperCase(),
                                      ),
                                    ),
                                    title: Text(
                                      contact.displayName ??
                                          contact.username ??
                                          shortPeer(contact.peer),
                                      style: theme.textTheme.bodyMedium
                                          ?.copyWith(
                                            fontWeight: FontWeight.w600,
                                          ),
                                    ),
                                    subtitle: Text(
                                      contact.username != null
                                          ? "@${contact.username} · ${shortPeer(contact.peer)}"
                                          : (contact.canSend
                                                ? '已验证联系人'
                                                : '仅接收 · 待导入'),
                                    ),
                                    onTap: enabled
                                        ? () => c.select(contact.peer)
                                        : null,
                                  ),
                                );
                              },
                            ),
                          ),
                          Padding(
                            padding: const EdgeInsets.all(14),
                            child: Column(
                              crossAxisAlignment: CrossAxisAlignment.start,
                              children: [
                                Row(
                                  children: [
                                    Icon(
                                      c.ready
                                          ? Icons.verified_user_outlined
                                          : Icons.hourglass_empty,
                                      color: colors.primary,
                                      size: 17,
                                    ),
                                    const SizedBox(width: 6),
                                    Expanded(
                                      child: Text(
                                        c.ready ? '本地身份已就绪' : '正在初始化',
                                        style: theme.textTheme.labelMedium,
                                      ),
                                    ),
                                  ],
                                ),
                                const SizedBox(height: 6),
                                if (c.peerId != null)
                                  SelectableText(
                                    "\${c.username} · \${shortPeer(c.peerId!)}",
                                    style: theme.textTheme.bodySmall,
                                  ),
                                const SizedBox(height: 8),
                                Text(
                                  '无账户服务器 · 默认无推送',
                                  style: theme.textTheme.labelSmall,
                                ),
                              ],
                            ),
                          ),
                        ],
                      ),
                    ),
                  ),
                  VerticalDivider(width: 1, color: colors.outlineVariant),
                  Expanded(
                    child: c.selected == null
                        ? Center(
                            child: Padding(
                              padding: const EdgeInsets.all(28),
                              child: Column(
                                mainAxisSize: MainAxisSize.min,
                                children: [
                                  Icon(
                                    Icons.forum_outlined,
                                    size: 48,
                                    color: colors.primary,
                                  ),
                                  const SizedBox(height: 18),
                                  Text(
                                    '开始一个分布式会话',
                                    style: theme.textTheme.headlineSmall,
                                  ),
                                  const SizedBox(height: 10),
                                  Text(
                                    '先配置自治信箱并交换签名联系人描述。\n消息由 Rust 核心加密，直接或经信箱投递。',
                                    textAlign: TextAlign.center,
                                    style: theme.textTheme.bodyMedium,
                                  ),
                                  const SizedBox(height: 22),
                                  Wrap(
                                    spacing: 8,
                                    runSpacing: 8,
                                    alignment: WrapAlignment.center,
                                    children: [
                                      FilledButton.icon(
                                        onPressed: enabled
                                            ? () => _import(c)
                                            : null,
                                        icon: const Icon(Icons.person_add_alt),
                                        label: const Text('添加联系人'),
                                      ),
                                      OutlinedButton(
                                        onPressed: enabled
                                            ? () => _create(c)
                                            : null,
                                        child: const Text('创建我的描述'),
                                      ),
                                      if (!c.ready && !c.busy)
                                        OutlinedButton(
                                          onPressed: c.initialize,
                                          child: const Text('重试初始化'),
                                        ),
                                    ],
                                  ),
                                ],
                              ),
                            ),
                          )
                        : Column(
                            crossAxisAlignment: CrossAxisAlignment.stretch,
                            children: [
                              Container(
                                padding: const EdgeInsets.fromLTRB(
                                  20,
                                  12,
                                  12,
                                  12,
                                ),
                                decoration: BoxDecoration(
                                  border: Border(
                                    bottom: BorderSide(
                                      color: colors.outlineVariant,
                                    ),
                                  ),
                                ),
                                child: Row(
                                  children: [
                                    Expanded(
                                      child: Column(
                                        crossAxisAlignment:
                                            CrossAxisAlignment.start,
                                        children: [
                                          Text(
                                            c.peerLabel(c.selected!),
                                            style: theme.textTheme.titleMedium
                                                ?.copyWith(
                                                  fontWeight: FontWeight.w600,
                                                ),
                                          ),
                                          SelectableText(
                                            c.selected!,
                                            maxLines: 1,
                                            style: theme.textTheme.bodySmall,
                                          ),
                                        ],
                                      ),
                                    ),
                                    IconButton(
                                      tooltip: '刷新本地历史',
                                      onPressed: enabled
                                          ? c.refreshLocal
                                          : null,
                                      icon: const Icon(Icons.refresh),
                                    ),
                                    IconButton(
                                      tooltip: '查询送达凭证',
                                      onPressed: enabled
                                          ? c.refreshReceipts
                                          : null,
                                      icon: const Icon(Icons.done_all),
                                    ),
                                  ],
                                ),
                              ),
                              Expanded(
                                child: c.messages.isEmpty
                                    ? Center(
                                        child: Text(
                                          '暂无消息',
                                          style: theme.textTheme.bodySmall,
                                        ),
                                      )
                                    : ListView.builder(
                                        controller: _scroll,
                                        padding: const EdgeInsets.all(20),
                                        itemCount: c.messages.length,
                                        itemBuilder: (_, i) {
                                          final m = c.messages[i];
                                          final time =
                                              DateTime.fromMillisecondsSinceEpoch(
                                                int.parse(m.timestampMs),
                                              ).toLocal();
                                          return Align(
                                            alignment: m.outgoing
                                                ? Alignment.centerRight
                                                : Alignment.centerLeft,
                                            child: ConstrainedBox(
                                              constraints: const BoxConstraints(
                                                maxWidth: 440,
                                              ),
                                              child: Padding(
                                                padding:
                                                    const EdgeInsets.symmetric(
                                                      vertical: 7,
                                                    ),
                                                child: Column(
                                                  crossAxisAlignment: m.outgoing
                                                      ? CrossAxisAlignment.end
                                                      : CrossAxisAlignment
                                                            .start,
                                                  children: [
                                                    Container(
                                                      padding:
                                                          const EdgeInsets.symmetric(
                                                            horizontal: 15,
                                                            vertical: 11,
                                                          ),
                                                      decoration: BoxDecoration(
                                                        color: m.outgoing
                                                            ? colors
                                                                  .primaryContainer
                                                            : colors
                                                                  .surfaceContainerHighest,
                                                        borderRadius:
                                                            BorderRadius.circular(
                                                              14,
                                                            ),
                                                      ),
                                                      child: m.fileName != null
                                                          ? Row(
                                                              mainAxisSize:
                                                                  MainAxisSize
                                                                      .min,
                                                              children: [
                                                                const Icon(
                                                                  Icons
                                                                      .insert_drive_file_outlined,
                                                                ),
                                                                const SizedBox(
                                                                  width: 8,
                                                                ),
                                                                Flexible(
                                                                  child: Text(
                                                                    '${m.fileName} · ${m.fileSize} B · ${m.filePartsDone}/${m.filePartsTotal} 分片',
                                                                  ),
                                                                ),
                                                                if (m.state ==
                                                                    'file_offered')
                                                                  IconButton(
                                                                    tooltip:
                                                                        '接受文件',
                                                                    onPressed:
                                                                        enabled
                                                                        ? () => _fileAction(
                                                                            c,
                                                                            m,
                                                                            true,
                                                                          )
                                                                        : null,
                                                                    icon: const Icon(
                                                                      Icons
                                                                          .check_circle_outline,
                                                                    ),
                                                                  ),
                                                                if (const [
                                                                  'file_offered',
                                                                  'file_uploading',
                                                                  'file_waiting_accept',
                                                                  'file_receiving',
                                                                ].contains(
                                                                  m.state,
                                                                ))
                                                                  IconButton(
                                                                    tooltip:
                                                                        '取消传输',
                                                                    onPressed:
                                                                        enabled
                                                                        ? () => _fileAction(
                                                                            c,
                                                                            m,
                                                                            false,
                                                                          )
                                                                        : null,
                                                                    icon: const Icon(
                                                                      Icons
                                                                          .cancel_outlined,
                                                                    ),
                                                                  ),
                                                                IconButton(
                                                                  tooltip:
                                                                      '另存附件',
                                                                  onPressed:
                                                                      enabled &&
                                                                          ((m.outgoing &&
                                                                                  !const [
                                                                                    'file_cancelled',
                                                                                    'file_revoked',
                                                                                  ].contains(m.state)) ||
                                                                              m.state ==
                                                                                  'received' ||
                                                                              m.state ==
                                                                                  'file_received')
                                                                      ? () =>
                                                                            _save(
                                                                              c,
                                                                              m,
                                                                            )
                                                                      : null,
                                                                  icon: const Icon(
                                                                    Icons
                                                                        .download_outlined,
                                                                  ),
                                                                ),
                                                              ],
                                                            )
                                                          : SelectableText(
                                                              m.text ??
                                                                  '旧版消息 · 本机无可恢复发件预览',
                                                            ),
                                                    ),
                                                    const SizedBox(height: 3),
                                                    Wrap(
                                                      crossAxisAlignment:
                                                          WrapCrossAlignment
                                                              .center,
                                                      spacing: 6,
                                                      children: [
                                                        Text(
                                                          '${time.hour.toString().padLeft(2, '0')}:${time.minute.toString().padLeft(2, '0')} · ${statusLabel(m)}',
                                                          style: theme
                                                              .textTheme
                                                              .labelSmall,
                                                        ),
                                                        if (m.outgoing &&
                                                            (m.state ==
                                                                    'pending' ||
                                                                m.state ==
                                                                    'partial_storage'))
                                                          InkWell(
                                                            onTap: enabled
                                                                ? () => c.retry(
                                                                    m.id,
                                                                  )
                                                                : null,
                                                            child: Text(
                                                              '重试',
                                                              style: TextStyle(
                                                                color: colors
                                                                    .primary,
                                                                fontSize: 12,
                                                              ),
                                                            ),
                                                          ),
                                                      ],
                                                    ),
                                                  ],
                                                ),
                                              ),
                                            ),
                                          );
                                        },
                                      ),
                              ),
                              Container(
                                padding: const EdgeInsets.all(15),
                                decoration: BoxDecoration(
                                  border: Border(
                                    top: BorderSide(
                                      color: colors.outlineVariant,
                                    ),
                                  ),
                                ),
                                child: Row(
                                  crossAxisAlignment: CrossAxisAlignment.end,
                                  children: [
                                    IconButton(
                                      tooltip:
                                          '选择文件（最大 ${c.maxFileBytes ~/ 1024} KiB）',
                                      onPressed: enabled && c.canSend
                                          ? () => _attach(c)
                                          : null,
                                      icon: const Icon(Icons.attach_file),
                                    ),
                                    Expanded(
                                      child: TextField(
                                        controller: _composer,
                                        enabled: enabled && c.canSend,
                                        minLines: 1,
                                        maxLines: 4,
                                        decoration: InputDecoration(
                                          hintText: c.canSend
                                              ? '输入消息…'
                                              : '请先导入对方签名联系人描述',
                                          filled: true,
                                          fillColor: colors.surfaceContainerLow,
                                          border: OutlineInputBorder(
                                            borderRadius: BorderRadius.circular(
                                              13,
                                            ),
                                            borderSide: BorderSide.none,
                                          ),
                                        ),
                                      ),
                                    ),
                                    const SizedBox(width: 10),
                                    FilledButton(
                                      onPressed: enabled && c.canSend
                                          ? () => _send(c)
                                          : null,
                                      child: const Padding(
                                        padding: EdgeInsets.symmetric(
                                          vertical: 12,
                                        ),
                                        child: Icon(Icons.send_rounded),
                                      ),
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
            Container(
              height: 31,
              padding: const EdgeInsets.symmetric(horizontal: 14),
              decoration: BoxDecoration(
                border: Border(top: BorderSide(color: colors.outlineVariant)),
              ),
              child: Row(
                children: [
                  Icon(
                    c.error != null ? Icons.error_outline : Icons.info_outline,
                    size: 14,
                    color: c.error != null ? colors.error : colors.primary,
                  ),
                  const SizedBox(width: 6),
                  Expanded(
                    child: Text(
                      c.error ??
                          c.notice ??
                          (c.sessionActive
                              ? '自动接收 · 分布式网络 · 实验协议'
                              : '请创建好友名片以启动自动接收'),
                      maxLines: 1,
                      overflow: TextOverflow.ellipsis,
                      style: theme.textTheme.labelSmall?.copyWith(
                        color: c.error != null
                            ? colors.error
                            : colors.onSurfaceVariant,
                      ),
                    ),
                  ),
                  if (c.error != null)
                    TextButton(
                      onPressed: () => showDialog<void>(
                        context: context,
                        builder: (ctx) => AlertDialog(
                          title: const Text('操作提示'),
                          content: SelectableText(c.error!),
                          actions: [
                            TextButton(
                              onPressed: () => Navigator.pop(ctx),
                              child: const Text('关闭'),
                            ),
                          ],
                        ),
                      ),
                      child: const Text('详情'),
                    ),
                ],
              ),
            ),
          ],
        ),
      ),
    );
  }
}
