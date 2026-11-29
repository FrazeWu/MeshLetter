import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter_riverpod/legacy.dart';

import '../src/rust/api/simple.dart' as rust;
import 'local_auth.dart';
import 'profiles.dart';

final chatProvider = ChangeNotifierProvider<ChatController>((ref) {
  final controller = ChatController();
  Future.microtask(controller.initialize);
  return controller;
});

class ChatController extends ChangeNotifier {
  ChatController({this.rootOverride});
  final String? rootOverride;
  String? root;
  rust.VaultInfoDto? account;
  bool systemAuthAvailable = false;
  String? accountUsername;
  String? accountDisplayName;
  bool needsUsernameConfirmation = false;
  bool authorityOnly = false;
  bool _chatReady = false;
  static final _usernamePattern = RegExp(r'^[a-z][a-z0-9_-]{2,23}$');
  static bool validUsername(String value) => _usernamePattern.hasMatch(value);
  static bool validDisplayName(String value) =>
      value.isNotEmpty &&
      value.trim() == value &&
      value.runes.length <= 32 &&
      utf8.encode(value).length <= 96 &&
      !value.runes.any(
        (n) =>
            n < 32 ||
            (n >= 127 && n <= 159) ||
            (n >= 0x2028 && n <= 0x202e) ||
            (n >= 0x2066 && n <= 0x2069) ||
            n == 0x200e ||
            n == 0x200f ||
            n == 0x061c,
      );

  String? peerId;
  String? handle;
  String session = "not_configured";
  Timer? _timer;
  bool _polling = false;
  String? selected;
  List<String> labIps = const [];
  List<String> bootstrap = const [];
  List<String> relays = const [];
  List<String> socialNodes = const [];
  List<String> fileNodes = const [];
  int get maxFileBytes => fileNodes.isEmpty ? 65536 : 1048576;
  List<rust.FriendRequestDto> friendEvents = const [];
  List<rust.ConversationDto> contacts = const [];
  List<rust.MessageDto> messages = const [];
  bool busy = false;
  String? error;
  String? notice;
  bool _disposed = false;

  bool get ready => _chatReady;
  String get displayName => accountDisplayName ?? username;
  String get username => handle?.split('#').first ?? 'user';
  String peerLabel(String peer) {
    for (final c in contacts) {
      if (c.peer == peer && c.displayName != null) return c.displayName!;
      if (c.peer == peer && c.username != null) return c.username!;
    }
    return peer.length > 18
        ? '${peer.substring(0, 9)}…${peer.substring(peer.length - 6)}'
        : peer;
  }

  bool get sessionActive =>
      session != 'not_configured' &&
      !session.startsWith('receiver_error') &&
      session != 'receiver_stopped';

  bool get canSend =>
      !authorityOnly &&
      selected != null &&
      contacts.any((c) => c.peer == selected && c.canSend);

  void _notify() {
    if (!_disposed) notifyListeners();
  }

  Future<void> _run(Future<void> Function() action) async {
    if (busy || _disposed) return;
    busy = true;
    error = null;
    notice = null;
    _notify();
    try {
      await action();
    } catch (e) {
      error = e.toString();
    } finally {
      busy = false;
      _notify();
    }
  }

  Future<void> initialize() => _run(() async {
    await _loadProfile(rootOverride ?? await LocalProfiles.activeRoot());
  });
  Future<void> _loadProfile(String path) async {
    root = path;
    authorityOnly = await rust.rootAuthorityOnly(root: path);
    final settings = File('$root/settings.json');
    if (await settings.exists()) {
      final json =
          jsonDecode(await settings.readAsString()) as Map<String, dynamic>;
      labIps = List<String>.from(json['labIps'] as List? ?? []);
      bootstrap = List<String>.from(json['bootstrap'] as List? ?? []);
      relays = List<String>.from(json['relays'] as List? ?? []);
      socialNodes = List<String>.from(json['socialNodes'] as List? ?? []);
      fileNodes = List<String>.from(json['fileNodes'] as List? ?? []);
    }
    account = await rust.vaultInfo(root: root!);
    // A username is public account metadata, not an unlock credential.
    final nameFile = File('$root/username');
    if (await nameFile.exists() && await nameFile.length() <= 24) {
      final name = await nameFile.readAsString();
      if (validUsername(name)) accountUsername = name;
    }
    final displayFile = File('$root/display-name');
    if (await displayFile.exists() && await displayFile.length() <= 96) {
      accountDisplayName = await displayFile.readAsString();
    }
    systemAuthAvailable = await SystemKeychain.available();
    if (account!.state == 'unlocked' && !account!.plaintextRemaining) {
      await _enterAccount();
    }
  }

  Future<void> switchProfile(String path) => _run(() async {
    if (root == path) return;
    _timer?.cancel();
    while (_polling) {
      await Future<void>.delayed(const Duration(milliseconds: 25));
    }
    if (root != null) await rust.quiesceRoot(root: root!, lock: true);
    _chatReady = false;
    account = null;
    accountUsername = null;
    accountDisplayName = null;
    peerId = null;
    handle = null;
    needsUsernameConfirmation = false;
    selected = null;
    labIps = [];
    bootstrap = [];
    relays = [];
    socialNodes = [];
    fileNodes = [];
    contacts = [];
    messages = [];
    friendEvents = [];
    session = 'not_configured';
    authorityOnly = false;
    await LocalProfiles.rememberRoot(path);
    await _loadProfile(path);
  });
  Future<void> restoreFullProfile(
    String backup,
    String pass,
    String? registry,
  ) => _run(() async {
    if (account?.state != 'new') throw StateError('完整恢复需要一个新账号目录');
    await rust.profileRestore(
      root: root!,
      backup: backup,
      password: pass,
      latestRegistry: registry,
      role: 'root',
    );
    await _loadProfile(root!);
    notice = '完整账号已恢复；请先停止原设备的同一身份，再解锁。未提供最新清单时根授权功能处于恢复保护状态。';
  });
  Future<void> exportFullProfile(String output, String password) =>
      _run(() async {
        _timer?.cancel();
        while (_polling) {
          await Future<void>.delayed(const Duration(milliseconds: 25));
        }
        await rust.quiesceRoot(root: root!, lock: false);
        try {
          final count = await rust.profileBackup(
            root: root!,
            output: output,
            password: password,
          );
          notice = '完整加密备份已保存：$count 个文件';
        } finally {
          await _startSession();
          _timer = Timer.periodic(
            const Duration(seconds: 2),
            (_) => unawaited(_poll()),
          );
        }
      });
  Future<String?> migrateDailyDevice(
    String destination,
    String label,
    String password,
    bool history,
    bool authority,
  ) async {
    String? result;
    await _run(() async {
      _timer?.cancel();
      while (_polling) {
        await Future<void>.delayed(const Duration(milliseconds: 25));
      }
      await rust.quiesceRoot(root: root!, lock: false);
      try {
        result = await rust.migrateRootDevice(
          root: root!,
          dir: destination,
          label: label,
          password: password,
          labIps: labIps,
          history: history,
        );
        if (authority) {
          await rust.setRootAuthorityOnly(root: root!, enabled: true);
          authorityOnly = true;
        }
        notice = '独立通信设备已创建；原账号与历史保持不变。';
      } finally {
        await _startSession();
        _timer = Timer.periodic(
          const Duration(seconds: 2),
          (_) => unawaited(_poll()),
        );
      }
    });
    return result;
  }

  Future<void> changeRootMode(bool authority) => _run(() async {
    while (_polling) {
      await Future<void>.delayed(const Duration(milliseconds: 25));
    }
    await rust.quiesceRoot(root: root!, lock: false);
    await rust.setRootAuthorityOnly(root: root!, enabled: authority);
    authorityOnly = authority;
    await _startSession();
    notice = authority ? '根账号只管理授权，使用独立设备聊天' : '已显式启用旧账号通信';
  });
  Future<void> recoverRootRegistry(String path) => _run(() async {
    await rust.rootRecoverRegistry(root: root!, path: path);
    notice = '已导入签名清单并解除根授权恢复保护。';
  });

  File get _registrationFile => File('$root/registration-v1.json');

  Future<bool> _hasRegistration(String peer) async {
    final file = _registrationFile;
    if (!await file.exists() || await file.length() > 1024) return false;
    try {
      final data =
          jsonDecode(await file.readAsString()) as Map<String, dynamic>;
      return data['version'] == 2 && data['peer'] == peer;
    } on FormatException {
      return false;
    } on TypeError {
      return false;
    }
  }

  Future<void> _recordRegistration(String name, String display) async {
    final normalized = name.trim();
    if (!validUsername(normalized)) {
      throw ArgumentError('用户名须为 3–24 位小写字母、数字、下划线或连字符，以字母开头');
    }
    // Require an unlocked vault, not merely access to public account metadata.
    final info = await rust.vaultInfo(root: root!);
    if (info.state != 'unlocked' || info.plaintextRemaining) {
      throw StateError('请先完成账号保护和解锁');
    }
    final nextDisplay = await rust.setDisplayName(
      root: root!,
      labIps: labIps,
      displayName: display.trim(),
    );
    final nextHandle = await rust.setUsername(
      root: root!,
      labIps: labIps,
      username: normalized,
    );
    final peer = await rust.localPeer(root: root!, labIps: labIps);
    // A small public UI completion marker, never an authentication token.
    // Persist only after Rust has committed the username.
    final file = _registrationFile;
    final temp = File(
      '${file.path}.${DateTime.now().microsecondsSinceEpoch}.tmp',
    );
    await temp.writeAsString(
      jsonEncode({'version': 2, 'peer': peer}),
      flush: true,
    );
    await temp.rename(file.path);
    accountUsername = normalized;
    accountDisplayName = nextDisplay;
    handle = nextHandle;
  }

  Future<void> _enterAccount() async {
    final localPeer = await rust.localPeer(root: root!, labIps: labIps);
    handle = await rust.localHandle(root: root!, labIps: labIps);
    accountUsername = handle!.split('#').first;
    accountDisplayName = await rust.localDisplayName(
      root: root!,
      labIps: labIps,
    );
    final nameFile = File('$root/username');
    if (!await nameFile.exists() ||
        accountDisplayName == null ||
        !await _hasRegistration(localPeer)) {
      needsUsernameConfirmation = true;
      return;
    }
    needsUsernameConfirmation = false;
    peerId = localPeer;
    await _startSession();
    await _reload();
    _chatReady = true;
    _timer?.cancel();
    _timer = Timer.periodic(
      const Duration(seconds: 2),
      (_) => unawaited(_poll()),
    );
  }

  Future<void> confirmUsername(String name, String display) => _run(() async {
    if (!needsUsernameConfirmation) throw StateError('当前不需要补充注册资料');
    await _recordRegistration(name, display);
    await _enterAccount();
    notice = '账号资料已确认';
  });

  Future<void> enrollAccount(
    String password, {
    required bool native,
    required String username,
    required String displayName,
  }) => _run(() async {
    if (account == null || !['new', 'legacy'].contains(account!.state)) {
      throw StateError('账号已经启用保护');
    }
    if (!validUsername(username.trim())) {
      throw ArgumentError('用户名须为 3–24 位小写字母、数字、下划线或连字符，以字母开头');
    }
    if (!validDisplayName(displayName.trim())) {
      throw ArgumentError('显示名须为 1–32 字符，最多 96 UTF-8 字节');
    }
    Uint8List? key;
    try {
      final id = await rust.newVaultId();
      if (native) key = await SystemKeychain.credential(id, create: true);
      await rust.enrollVault(
        root: root!,
        id: id,
        password: password,
        native: key,
      );
      // Explicit user confirmation is collected in the setup view.
      await rust.cleanupLegacyKeys(root: root!);
      await _recordRegistration(username, displayName);
      await _enterAccount();
      notice = '账号保护已启用；请备份加密密钥库并单独保存密码或恢复码';
    } finally {
      key?.fillRange(0, key.length, 0);
      account = await rust.vaultInfo(root: root!);
    }
  });

  Future<void> unlockAccount({String? password, bool native = false}) =>
      _run(() async {
        if (account?.state != 'locked') throw StateError('账号不是锁定状态');
        Uint8List? key;
        try {
          if (native) {
            if (account?.native != true) throw StateError('尚未配置系统认证');
            key = await SystemKeychain.credential(account!.id!, create: false);
          }
          await rust.unlockVault(
            root: root!,
            password: native ? null : password,
            native: key,
          );
          account = await rust.vaultInfo(root: root!);
          if (!account!.plaintextRemaining) await _enterAccount();
        } finally {
          key?.fillRange(0, key.length, 0);
          account = await rust.vaultInfo(root: root!);
        }
      });

  Future<void> finishKeyCleanup() => _run(() async {
    if (account?.state != 'unlocked') throw StateError('请先解锁');
    await rust.cleanupLegacyKeys(root: root!);
    account = await rust.vaultInfo(root: root!);
    await _enterAccount();
  });

  Future<void> restoreAccount(String backup, String password) => _run(() async {
    if (account?.state != 'new') throw StateError('只能恢复到新的空账号目录');
    try {
      await rust.restoreVault(root: root!, backup: backup, password: password);
      await _enterAccount();
      notice = '账号身份已恢复；请重新配置网络和好友，不能与旧设备同时使用同一身份';
    } finally {
      account = await rust.vaultInfo(root: root!);
    }
  });

  Future<void> exportVault(String path) => _run(() async {
    await rust.backupVault(root: root!, output: path);
    notice = '加密密钥库已备份；不包含聊天记录，请另存密码或恢复码';
  });

  Future<void> lockAndExit() async {
    if (busy || _disposed) return;
    _timer?.cancel();
    if (root != null) await rust.stopSession(root: root!);
    // End process instead of pretending all Rust/network clones are cleared
    // by a cosmetic login screen. Next launch requires the credential.
    exit(0);
  }

  Future<void> _startSession() async {
    if (authorityOnly || !await File('$root/self.contact').exists()) {
      await rust.stopSession(root: root!);
      session = 'not_configured';
      return;
    }
    session = await rust.startSessionFull(
      root: root!,
      labIps: labIps,
      bootstrap: bootstrap,
      relays: relays,
      socialNodes: socialNodes,
      fileNodes: fileNodes,
    );
  }

  Future<void> _poll() async {
    if (!ready || busy || _polling || _disposed) return;
    _polling = true;
    final oldPeer = selected;
    final currentRoot = root!;
    final ips = List<String>.of(labIps);
    try {
      final state = await rust.sessionState(root: currentRoot);
      final nextEvents = await rust.friendRequests(
        root: currentRoot,
        labIps: ips,
      );
      final nextContacts = await rust.conversations(
        root: currentRoot,
        labIps: ips,
      );
      final nextPeer =
          oldPeer != null && nextContacts.any((c) => c.peer == oldPeer)
          ? oldPeer
          : (nextContacts.isEmpty ? null : nextContacts.first.peer);
      final nextMessages = nextPeer == null
          ? <rust.MessageDto>[]
          : await rust.history(root: currentRoot, labIps: ips, peer: nextPeer);
      if (_disposed ||
          busy ||
          selected != oldPeer ||
          root != currentRoot ||
          !listEquals(labIps, ips)) {
        return;
      }
      final changed =
          state != session ||
          nextPeer != selected ||
          !listEquals(friendEvents, nextEvents) ||
          !listEquals(contacts, nextContacts) ||
          !listEquals(messages, nextMessages);
      session = state;
      friendEvents = nextEvents;
      contacts = nextContacts;
      selected = nextPeer;
      messages = nextMessages;
      if (changed) _notify();
    } catch (_) {
      // Avoid repeating idle diagnostics in the UI; explicit sync exposes errors.
    } finally {
      _polling = false;
    }
  }

  Future<void> setProfile(String name, String display) => _run(() async {
    if (!validUsername(name.trim()) || !validDisplayName(display.trim())) {
      throw ArgumentError('请检查用户名及显示名格式');
    }
    handle = await rust.setUsername(
      root: root!,
      labIps: labIps,
      username: name.trim(),
    );
    accountUsername = handle!.split('#').first;
    accountDisplayName = await rust.setDisplayName(
      root: root!,
      labIps: labIps,
      displayName: display.trim(),
    );
    notice = '已更新个人资料';
  });

  Future<void> setUsername(String name) => _run(() async {
    handle = await rust.setUsername(
      root: root!,
      labIps: labIps,
      username: name.trim(),
    );
    accountUsername = handle!.split('#').first;
    notice = '已更新用户名';
  });

  Future<String?> authorizeFriend(String peer) async {
    String? card;
    await _run(() async {
      card = await rust.authorizeFriend(
        root: root!,
        labIps: labIps,
        peer: peer.trim(),
      );
      await _startSession();
      notice = '已授权好友；辅助节点仍需允许其身份';
    });
    return card;
  }

  Future<List<rust.UserSearchDto>> findUsers(String query) async {
    return rust.findUsers(
      root: root!,
      labIps: labIps,
      socialNodes: socialNodes,
      query: query.trim(),
    );
  }

  Future<void> requestNetworkFriend(String target) => _run(() async {
    await rust.networkFriendRequest(
      root: root!,
      labIps: labIps,
      socialNodes: socialNodes,
      target: target,
    );
    await _reload();
    notice = '好友申请已加入加密投递队列';
  });

  Future<void> decideNetworkFriend(String id, bool accept) => _run(() async {
    await rust.networkFriendDecision(
      root: root!,
      labIps: labIps,
      id: id,
      accept: accept,
    );
    await _reload();
    notice = accept ? '已接受，审批回执将自动投递' : '已拒绝，审批回执将自动投递';
  });

  Future<String?> createFriendRequest(String target) async {
    String? event;
    await _run(() async {
      event = await rust.createFriendRequest(
        root: root!,
        labIps: labIps,
        target: target.trim(),
      );
      notice = '申请已生成，需将签名申请发给对方';
    });
    return event;
  }

  Future<void> receiveFriendRequest(String expected, String event) =>
      _run(() async {
        await rust.receiveFriendRequest(
          root: root!,
          labIps: labIps,
          expected: expected.trim(),
          event: event.trim(),
        );
        notice = '申请待审批，尚未建立好友关系';
      });

  Future<List<rust.FriendRequestDto>> requests() async {
    if (!ready) return [];
    return rust.friendRequests(root: root!, labIps: labIps);
  }

  Future<String?> decideFriendRequest(String id, bool accept) async {
    String? event;
    await _run(() async {
      event = await rust.decideFriendRequest(
        root: root!,
        labIps: labIps,
        id: id,
        accept: accept,
      );
      if (accept) {
        await _startSession();
        await _reload();
      }
      notice = accept ? '已接受，需将签名审批回执发给申请者' : '已拒绝，未添加联系人';
    });
    return event;
  }

  Future<void> receiveFriendDecision(String event) => _run(() async {
    await rust.receiveFriendDecision(
      root: root!,
      labIps: labIps,
      event: event.trim(),
    );
    await _startSession();
    await _reload();
    notice = '已验证并处理审批回执';
  });

  Future<String?> exportFriendEvent(String id) async {
    String? event;
    await _run(() async {
      event = await rust.exportFriendEvent(root: root!, labIps: labIps, id: id);
    });
    return event;
  }

  Future<void> _reload() async {
    friendEvents = await rust.friendRequests(root: root!, labIps: labIps);
    contacts = await rust.conversations(root: root!, labIps: labIps);
    if (selected == null || !contacts.any((c) => c.peer == selected)) {
      selected = contacts.isEmpty ? null : contacts.first.peer;
    }
    messages = selected == null
        ? const []
        : await rust.history(root: root!, labIps: labIps, peer: selected!);
    _notify();
  }

  Future<void> select(String peer) => _run(() async {
    selected = peer;
    messages = const [];
    await _reload();
  });

  Future<void> configure(
    List<String> ips,
    List<String> seeds,
    List<String> routes,
    List<String> directoryNodes,
    List<String> spools,
  ) => _run(() async {
    if (seeds.length > 8 ||
        routes.length > 8 ||
        directoryNodes.length > 4 ||
        spools.length > 2) {
      throw ArgumentError('最多 8 个 DHT 引导或中继节点');
    }
    await rust.localPeer(root: root!, labIps: ips);
    final file = File('$root/settings.json');
    final temp = File('$root/settings.json.tmp');
    await temp.writeAsString(
      jsonEncode({
        'labIps': ips,
        'bootstrap': seeds,
        'relays': routes,
        'socialNodes': directoryNodes,
        'fileNodes': spools,
      }),
      flush: true,
    );
    await temp.rename(file.path);
    labIps = ips;
    bootstrap = seeds;
    relays = routes;
    socialNodes = directoryNodes;
    fileNodes = spools;
    await _startSession();
    await _reload();
    notice = '网络设置已保存';
  });

  Future<void> importContact(String peer, String descriptor) => _run(() async {
    selected = await rust.importDescriptor(
      root: root!,
      labIps: labIps,
      expectedPeer: peer.trim(),
      descriptor: descriptor.trim(),
    );
    await _reload();
    notice = '已验证联系人签名';
  });

  Future<String?> createContact(
    List<String> mailboxes,
    List<String> senders,
  ) async {
    String? descriptor;
    await _run(() async {
      await rust.createDescriptor(
        root: root!,
        labIps: labIps,
        mailboxes: mailboxes,
        senders: senders,
      );
      descriptor = await rust.friendCard(root: root!, labIps: labIps);
      await _startSession();
      notice = '已生成签名好友名片';
    });
    return descriptor;
  }

  Future<String?> exportContact() async {
    String? descriptor;
    await _run(() async {
      descriptor = await rust.friendCard(root: root!, labIps: labIps);
    });
    return descriptor;
  }

  Future<bool> send(String text) async {
    if (!canSend || busy || text.trim().isEmpty) return false;
    var prepared = false;
    await _run(() async {
      final id = await rust.prepareMessage(
        root: root!,
        labIps: labIps,
        peer: selected!,
        text: text,
      );
      prepared = true;
      await _reload();
      if (sessionActive) {
        await rust.wakeSession(root: root!);
        notice = '消息已加入加密发送队列';
      } else {
        try {
          final status = await rust.dispatchMessage(
            root: root!,
            labIps: labIps,
            id: id,
            bootstrap: bootstrap,
          );
          notice = status.state == 'delivered' ? '接收方已确认送达' : '消息已保存在发件箱';
        } finally {
          await _reload();
        }
      }
    });
    return prepared;
  }

  Future<void> sendFile(String name, Uint8List bytes) => _run(() async {
    if (!canSend) throw StateError('请先选择已验证好友');
    if (bytes.length > maxFileBytes) throw StateError('文件超过当前配置限制');
    final id = bytes.length > 65536
        ? await rust.prepareLargeFile(
            root: root!,
            labIps: labIps,
            peer: selected!,
            name: name,
            bytes: bytes,
            fileNodes: fileNodes,
          )
        : await rust.prepareFile(
            root: root!,
            labIps: labIps,
            peer: selected!,
            name: name,
            bytes: bytes,
          );
    if (sessionActive) {
      await rust.wakeSession(root: root!);
    } else {
      await rust.dispatchMessage(
        root: root!,
        labIps: labIps,
        id: id,
        bootstrap: bootstrap,
      );
    }
    await _reload();
    notice = '附件已加入加密发送队列';
  });

  Future<List<rust.FriendPolicyDto>> friendPolicies() async =>
      rust.friendPolicy(root: root!, labIps: labIps);

  Future<void> revokeFriend(String peer, bool block) => _run(() async {
    await rust.revokeFriend(
      root: root!,
      labIps: labIps,
      peer: peer,
      block: block,
    );
    await _reload();
    notice = block ? '已拉黑，历史保留' : '已删除好友并撤销授权，历史保留';
  });

  Future<void> reopenFriend(String peer) => _run(() async {
    await rust.reopenFriend(root: root!, labIps: labIps, peer: peer);
    await _reload();
    notice = '可重新发起好友申请，旧授权不会恢复';
  });

  Future<void> acceptFile(String peer, String id) => _run(() async {
    await rust.acceptLargeFile(
      root: root!,
      labIps: labIps,
      peer: peer,
      id: id,
      fileNodes: fileNodes,
    );
    await _reload();
    notice = '已接受文件，等待分片下载';
  });

  Future<void> cancelFile(String peer, String id) => _run(() async {
    await rust.cancelLargeFile(root: root!, labIps: labIps, peer: peer, id: id);
    await _reload();
    notice = '已取消本地传输';
  });

  Future<Uint8List> attachmentBytes(String id, {String? peer}) async {
    return rust.attachmentBytes(
      root: root!,
      labIps: labIps,
      peer: peer ?? selected!,
      id: id,
    );
  }

  Future<void> retry(String id) => _run(() async {
    try {
      if (sessionActive) {
        await rust.wakeSession(root: root!);
      } else {
        await rust.dispatchMessage(
          root: root!,
          labIps: labIps,
          id: id,
          bootstrap: bootstrap,
        );
      }
    } finally {
      await _reload();
    }
  });

  Future<void> synchronize() => _run(() async {
    if (authorityOnly) throw StateError('根账号仅管理授权，请在独立设备同步消息');
    try {
      if (!sessionActive) {
        await rust.syncInbox(root: root!, labIps: labIps);
        notice = '信箱同步完成';
      } else {
        notice = '接收服务运行中，已刷新本地消息';
      }
    } finally {
      // A partial sync may have already committed valid received messages.
      await _reload();
    }
  });

  Future<void> refreshReceipts() => _run(() async {
    final pending = messages.where(
      (m) =>
          m.outgoing &&
          m.state != 'delivered' &&
          m.state != 'expired' &&
          m.storageReceipts > 0,
    );
    try {
      for (final m in pending.take(10)) {
        await rust.refreshMessage(root: root!, labIps: labIps, id: m.id);
      }
      notice = '已查询送达凭证';
    } finally {
      await _reload();
    }
  });

  Future<void> refreshLocal() => _run(_reload);

  @override
  void dispose() {
    _disposed = true;
    _timer?.cancel();
    if (root != null) {
      unawaited(rust.stopSession(root: root!).catchError((Object _) {}));
    }
    super.dispose();
  }
}
