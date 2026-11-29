import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:file_selector/file_selector.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:path_provider/path_provider.dart';
import 'package:url_launcher/url_launcher.dart';

import 'go_rpc.dart';
import 'account_directory.dart';
import 'account_management.dart';
import 'invite_ui.dart';
import 'desktop_attention.dart';
import 'chat_ui.dart';
import 'network_ui.dart';
import 'release_version.dart';
import 'update_checker.dart';

void main() => runApp(const P2PChatApp());

class P2PChatApp extends StatefulWidget {
  const P2PChatApp({
    super.key,
    this.engineFactory,
    this.initialProfile,
    this.updateController,
    this.attentionBridge,
    this.accountDirectory,
  });
  final Future<LocalEngine> Function()? engineFactory;
  final String? initialProfile;
  final UpdateController? updateController;
  final DesktopAttentionBridge? attentionBridge;
  final AccountDirectory? accountDirectory;

  @override
  State<P2PChatApp> createState() => _P2PChatAppState();
}

class _P2PChatAppState extends State<P2PChatApp> {
  ThemeMode _themeMode = ThemeMode.system;
  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'MeshLetter',
    debugShowCheckedModeBanner: false,
    theme: chatTheme(Brightness.light),
    darkTheme: chatTheme(Brightness.dark),
    themeMode: _themeMode,
    home: ChatScreen(
      engineFactory: widget.engineFactory ?? GoRpc.start,
      initialProfile: widget.initialProfile,
      updateController: widget.updateController,
      attentionBridge: widget.attentionBridge,
      accountDirectory: widget.accountDirectory,
      themeMode: _themeMode,
      onThemeChanged: (mode) => setState(() => _themeMode = mode),
    ),
  );
}

typedef Json = Map<String, dynamic>;

class ChatScreen extends StatefulWidget {
  const ChatScreen({
    super.key,
    required this.engineFactory,
    this.initialProfile,
    this.themeMode = ThemeMode.system,
    this.onThemeChanged,
    this.updateController,
    this.attentionBridge,
    this.accountDirectory,
  });
  final UpdateController? updateController;
  final DesktopAttentionBridge? attentionBridge;
  final AccountDirectory? accountDirectory;
  final ThemeMode themeMode;
  final ValueChanged<ThemeMode>? onThemeChanged;
  final Future<LocalEngine> Function() engineFactory;
  final String? initialProfile;
  @override
  State<ChatScreen> createState() => _ChatScreenState();
}

class _ChatScreenState extends State<ChatScreen>
    with SingleTickerProviderStateMixin {
  final _profile = TextEditingController();
  final _name = TextEditingController();
  final _display = TextEditingController();
  final _password = TextEditingController();
  final _passwordConfirm = TextEditingController();
  final _joinRoot = TextEditingController();
  bool _creating = false;
  bool _customProfile = false;
  String _creationRole = 'unified';
  String? _profilesParent;
  List<String> _knownProfiles = [];
  AccountDirectory? _accountDirectory;
  final _accountEntries = <String, LocalAccountEntry>{};
  String? _activeProfilePath;
  String? _accountDirectoryWarning;
  LocalEngine? _closingEngine;
  int _sessionGeneration = 0;

  static const _inviteMaxBytes = 120000;
  final _message = TextEditingController();
  final _conversationSearch = TextEditingController();
  final _messageSearch = TextEditingController();
  final _fileSearch = TextEditingController();
  String? _filePeer;
  final _composerFocus = FocusNode();
  Map<String, Json> _presentation = {};
  final _drafts = <String, String>{};
  final _previews = <String, Json>{};
  final _previewVersions = <String, String>{};
  bool _unreadOnly = false;
  bool _searchingMessages = false;
  bool _detailsOpen = false;

  Map<String, Json> _conversationIndex = {};
  Json _fileSettings = {};
  String _fileFilter = 'all';
  final int _historyLimit = 100;
  late final TabController _chatTabs;
  bool _hasOlder = true;
  bool _loadingOlder = false;
  List<Json> _older = [];

  LocalEngine? _engine;
  Json? _account;
  Json _network = defaultNetworkConfig();
  Json _runtime = {'Running': false};
  final _networkSnapshot = ValueNotifier<Json>({'Running': false});
  int _runtimeRevision = 0;

  void _publishRuntime(Json state) {
    _runtime = state;
    _networkSnapshot.value = {
      ...state,
      'UpdatedAt': DateTime.now().millisecondsSinceEpoch,
    };
  }

  Json _deviceMode = {'Enabled': false};
  bool get _accountMode => _deviceMode['Enabled'] == true;
  bool get _authorityOnly => _deviceMode['AuthorityOnly'] == true;
  bool get _managedAuthority => _deviceMode['ManagedAuthority'] == true;
  bool get _pendingJoin =>
      !_accountMode && (_deviceMode['JoinRoot'] as String? ?? '').isNotEmpty;
  int get _deviceCount => _deviceMode['DeviceCount'] as int? ?? 1;
  List<Json> _contacts = [];
  List<Json> _messages = [];
  List<Json> _files = [];
  String? _peer;
  String? _error;
  bool _busy = false;
  int? _pollingGeneration;
  bool _ready = false;
  late final DesktopAttentionBridge _attention;
  final _attentionLedger = AttentionLedger();
  NotificationPolicy _notificationPolicy = const NotificationPolicy();
  AttentionStatus _attentionStatus = const AttentionStatus();
  String? _attentionSession;
  String? _notificationTarget;
  bool _notificationsLoaded = false;
  int _lastBadge = -1;
  bool _attentionReady = false;

  bool get _chatVisible {
    final route = ModalRoute.of(context);
    return _attentionStatus.focused &&
        (route == null || route.isCurrent) &&
        _chatTabs.index == 0 &&
        !_searchingMessages &&
        !_busy;
  }

  bool _muted(String peer) => _notificationPolicy.muted.contains(peer);

  Future<void> _clearAttention() async {
    _attentionSession = null;
    _notificationTarget = null;
    _notificationsLoaded = false;
    _notificationPolicy = const NotificationPolicy();
    _attentionLedger.reset();
    _lastBadge = -1;
    _attentionStatus = const AttentionStatus();
    try {
      await _attention.clear();
    } catch (_) {}
  }

  Future<void> _configureAttention() async {
    if (!_notificationsLoaded ||
        !_accountMode ||
        _deviceMode['Active'] != true ||
        _authorityOnly ||
        _pendingJoin) {
      return;
    }
    final engine = _engine;
    if (engine == null) return;
    final session = attentionToken();
    _attentionSession = session;
    _notificationTarget = null;
    _attentionLedger.clearTokens();
    _lastBadge = -1;
    try {
      final status = await _attention.configure(session, _notificationPolicy);
      if (mounted && _engine == engine && _attentionSession == session) {
        setState(() => _attentionStatus = status);
      }
    } catch (_) {
      if (mounted && _engine == engine && _attentionSession == session) {
        setState(
          () => _attentionStatus = const AttentionStatus(focused: false),
        );
      }
    }
  }

  Future<void> _loadAttention() async {
    final engine = _engine;
    if (engine == null || !_accountMode || _authorityOnly || _pendingJoin) {
      return;
    }
    try {
      final policy = NotificationPolicy.fromJson(
        _map(await engine.call('notification_settings')),
      );
      if (!mounted || _engine != engine) return;
      setState(() {
        _notificationPolicy = policy;
        _notificationsLoaded = true;
      });
      await _configureAttention();
    } catch (_) {
      // Notifications must fail closed without preventing local login.
      if (mounted && _engine == engine) await _clearAttention();
    }
  }

  void _openNotification(String token) {
    if (!mounted || _engine == null || !_notificationsLoaded) return;
    final peer = _attentionLedger.take(token);
    if (peer == null) return;
    _notificationTarget = peer;
    _consumeNotificationTarget();
  }

  void _consumeNotificationTarget() {
    final peer = _notificationTarget;
    if (!mounted || peer == null || _busy || _engine == null) return;
    final route = ModalRoute.of(context);
    if (route != null && !route.isCurrent) return;
    _notificationTarget = null;
    if (!_accountMode ||
        _deviceMode['Active'] != true ||
        !_contacts.any((c) => c['Peer'] == peer && c['Status'] == 'active')) {
      return;
    }
    _switchConversation(peer);
    if (_chatTabs.index != 0) _chatTabs.index = 0;
    setState(() {
      _searchingMessages = false;
      _messageSearch.clear();
    });
    unawaited(_refresh());
  }

  Future<void> _observeAttention(
    LocalEngine engine,
    Map<String, Json> index,
    List<Json> contacts,
    Json mode,
  ) async {
    if (!mounted || _engine != engine) return;
    final eligible = mode['Active'] == true && mode['Enabled'] == true
        ? {
            for (final c in contacts)
              if (c['Status'] == 'active') c['Peer'] as String,
          }
        : <String>{};
    if (mode['Active'] != true || mode['Enabled'] != true) {
      if (_attentionSession != null) {
        _attentionSession = null;
        _notificationTarget = null;
        _attentionLedger.clearTokens();
        _lastBadge = -1;
        try {
          await _attention.clear();
        } catch (_) {}
      }
    } else if (_notificationsLoaded && _attentionSession == null) {
      await _configureAttention();
      if (!mounted || _engine != engine) return;
    }
    final session = _attentionSession;
    final batch = _attentionLedger.observe(
      index: index,
      eligible: eligible,
      policy: _notificationsLoaded
          ? _notificationPolicy
          : const NotificationPolicy(),
      permitted: _attentionStatus.authorized && session != null,
      visiblePeer: _chatVisible ? _peer : null,
    );
    if (session == null || !_notificationsLoaded || !_attention.supported) {
      return;
    }
    bool current() =>
        mounted && _engine == engine && _attentionSession == session;
    try {
      if (batch.remove.isNotEmpty) {
        await _attention.remove(session, batch.remove);
      }
      if (!current()) return;
      if (_lastBadge != batch.badge) {
        await _attention.badge(session, batch.badge);
        if (!current()) return;
        _lastBadge = batch.badge;
      }
      for (final token in batch.post) {
        if (!current()) return;
        if (!await _attention.post(session, token)) {
          _attentionLedger.take(token);
        }
      }
    } catch (_) {
      // No retry storm or duplicate alert on a failing native API.
      if (current()) _attentionLedger.clearTokens();
    }
  }

  Future<void> _saveNotificationPolicy(
    NotificationPolicy value, {
    bool request = false,
  }) async {
    final engine = _engine;
    if (engine == null) return;
    final saved = NotificationPolicy.fromJson(
      _map(
        await engine.call('notification_settings', {
          'notifications': value.toJson(),
        }),
      ),
    );
    if (!mounted || _engine != engine) return;
    setState(() {
      _notificationPolicy = saved;
      _notificationsLoaded = true;
    });
    await _configureAttention();
    if (request &&
        _attention.supported &&
        saved.enabled &&
        _attentionStatus.permission == 'notDetermined') {
      final session = _attentionSession;
      unawaited(() async {
        try {
          final status = await _attention.requestPermission();
          if (mounted && _engine == engine && _attentionSession == session) {
            setState(() => _attentionStatus = status);
          }
        } catch (_) {}
      }());
    }
    await _refresh();
  }

  Future<void> _toggleMute(String peer) => _action(() async {
    if (!_notificationsLoaded) await _loadAttention();
    if (!_notificationsLoaded) throw StateError('无法读取本账户通知设置');
    final muted = {..._notificationPolicy.muted};
    if (!muted.remove(peer)) muted.add(peer);
    await _saveNotificationPolicy(_notificationPolicy.copyWith(muted: muted));
  });

  Future<void> _notificationSettings() => _action(() async {
    if (!_notificationsLoaded) await _loadAttention();
    if (!_notificationsLoaded) throw StateError('无法读取本账户通知设置');
    if (!mounted) return;
    var policy = _notificationPolicy;
    final result = await showDialog<NotificationPolicy>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, update) => AlertDialog(
          title: const Text('消息通知'),
          scrollable: true,
          content: SizedBox(
            width: 500,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                if (!_attention.supported)
                  const Text('当前平台未接入系统通知及托盘，应用内未读和静音设置仍可使用。'),
                if (_attention.supported)
                  ListTile(
                    contentPadding: EdgeInsets.zero,
                    leading: const Icon(Icons.notifications_outlined),
                    title: const Text('系统通知权限'),
                    subtitle: Text(switch (_attentionStatus.permission) {
                      'authorized' => '已授权',
                      'denied' => '已拒绝，请在 macOS 系统设置 → 通知 → MeshLetter 修改',
                      'notDetermined' => '未授权，开启后将请求系统权限',
                      _ => '无法获取系统权限状态',
                    }),
                  ),
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  title: const Text('新消息系统通知'),
                  subtitle: const Text('只显示“你有一条新消息”，不显示姓名、正文或文件名。'),
                  value: policy.enabled,
                  onChanged: _attention.supported
                      ? (v) =>
                            update(() => policy = policy.copyWith(enabled: v))
                      : null,
                ),
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  title: const Text('勿扰模式'),
                  subtitle: const Text('暂停系统消息提醒，保留未读记录与角标。'),
                  value: policy.dnd,
                  onChanged: (v) =>
                      update(() => policy = policy.copyWith(dnd: v)),
                ),
                SwitchListTile(
                  contentPadding: EdgeInsets.zero,
                  title: const Text('关闭窗口后保持运行'),
                  subtitle: const Text(
                    '启用菜单栏入口；账户保持解锁并按已保存配置通信。退出登录或退出应用才会停止。',
                  ),
                  value: policy.background,
                  onChanged: _attention.supported
                      ? (v) => update(
                          () => policy = policy.copyWith(background: v),
                        )
                      : null,
                ),
                ListTile(
                  contentPadding: EdgeInsets.zero,
                  leading: const Icon(Icons.notifications_off_outlined),
                  title: Text('已静音会话：${policy.muted.length}'),
                  subtitle: const Text('在具体会话的更多操作中开启或取消静音。'),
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
              onPressed: () => Navigator.pop(ctx, policy),
              child: const Text('保存通知设置'),
            ),
          ],
        ),
      ),
    );
    if (result != null) await _saveNotificationPolicy(result, request: true);
  });

  Timer? _timer;
  UpdateController? _updates;

  @override
  void initState() {
    super.initState();
    _attention =
        widget.attentionBridge ??
        (Platform.isMacOS && widget.initialProfile == null
            ? MacAttentionBridge()
            : NoDesktopAttention());
    _attention.setOpenHandler(_openNotification);
    _chatTabs = TabController(length: 2, vsync: this);
    _chatTabs.addListener(() {
      if (mounted) setState(() {});
      if (_chatTabs.index == 0 && !_busy) unawaited(_refresh());
    });
    unawaited(
      _clearAttention()
          .then((_) {
            if (mounted) _attentionReady = true;
          })
          .then((_) => _initialize()),
    );
  }

  Future<void> _initializeUpdates(Directory? support) async {
    // Test fixtures use an explicitly injected controller or no updater.
    // Normal app launches use app-wide preferences outside any profile.
    if (!mounted) return;
    final controller =
        widget.updateController ??
        (support == null
            ? null
            : UpdateController(
                preferences: FileUpdatePreferenceStore(
                  File('${support.path}/update-preferences.json'),
                ),
              ));
    if (controller == null) return;
    _updates = controller;
    controller.addListener(_updatesChanged);
    await controller.initialize(
      startAutomatic:
          widget.initialProfile == null || widget.updateController != null,
    );
  }

  void _updatesChanged() {
    if (mounted) setState(() {});
  }

  Future<void> _initialize() async {
    Directory? support;
    try {
      if (widget.initialProfile == null && widget.accountDirectory == null) {
        support = await getApplicationSupportDirectory();
      }
      _accountDirectory =
          widget.accountDirectory ??
          (support == null ? null : FileAccountDirectory(support));
      _profilesParent = _accountDirectory?.profilesPath;
      final snapshot = await _discoverProfiles();
      if (widget.initialProfile != null) {
        _profile.text = widget.initialProfile!;
      } else if (_profilesParent != null) {
        _creating = _knownProfiles.isEmpty;
        _profile.text =
            snapshot?.last != null && _knownProfiles.contains(snapshot!.last)
            ? snapshot.last!
            : (_knownProfiles.isNotEmpty
                  ? _knownProfiles.first
                  : '$_profilesParent/default');
      }
      if (mounted) {
        setState(() => _ready = true);
        unawaited(_initializeUpdates(support));
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _error = e.toString();
          _ready = true;
        });
      }
    }
  }

  Future<AccountDirectorySnapshot?> _discoverProfiles() async {
    final directory = _accountDirectory;
    if (directory == null) return null;
    try {
      final snapshot = await directory.load();
      if (!mounted) return null;
      _accountEntries.addEntries(
        snapshot.entries.map((e) => MapEntry(e.path, e)),
      );
      _knownProfiles = _accountEntries.keys.toList()
        ..sort((a, b) => _profileLabel(a).compareTo(_profileLabel(b)));
      _accountDirectoryWarning = null;
      return snapshot;
    } catch (_) {
      if (mounted) _accountDirectoryWarning = '无法读取本地账号列表，可手动选择账号目录；不会覆盖原有列表。';
      return null;
    }
  }

  Future<void> _rememberAccount(String path, Json account) async {
    final entry = LocalAccountEntry(
      path: path,
      username: account['Username'] as String? ?? '',
      display: account['DisplayName'] as String? ?? '',
      device: account['Peer'] as String? ?? '',
    );
    _accountEntries[path] = entry;
    if (!_knownProfiles.contains(path)) _knownProfiles.add(path);
    final directory = _accountDirectory;
    if (directory == null) return;
    try {
      await directory.remember(entry);
      _accountDirectoryWarning = null;
    } catch (_) {
      _accountDirectoryWarning = '账号已登录，但未能保存账号列表。下次可手动选择原账号目录。';
    }
  }

  String _profileLabel(String path) =>
      (_accountEntries[path] ?? LocalAccountEntry(path: path)).chooserLabel;
  String _newProfilePath() {
    final parent = _profilesParent;
    if (parent == null || _customProfile) return _profile.text.trim();
    final random = Random.secure();
    final suffix = List.generate(
      8,
      (_) => random.nextInt(256).toRadixString(16).padLeft(2, '0'),
    ).join();
    return '$parent/${_name.text.trim()}-$suffix';
  }

  Future<void> _chooseProfileFolder() => _action(() async {
    final path = await getDirectoryPath();
    if (path == null || !mounted) return;
    setState(() {
      _profile.text = accountPath(path);
      _password.clear();
      _customProfile = true;
      _creating = false;
    });
  });

  void _setCreating(bool creating) {
    setState(() {
      _creating = creating;
      _creationRole = 'unified';
      if (creating && _profilesParent != null) _customProfile = false;
      _error = null;
      _password.clear();
      _passwordConfirm.clear();
    });
  }

  Future<void> _action(Future<void> Function() f) async {
    if (_busy) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await f();
    } catch (e) {
      if (mounted) setState(() => _error = e.toString());
    } finally {
      if (mounted) {
        setState(() => _busy = false);
        _consumeNotificationTarget();
      }
    }
  }

  List<Json> _rows(dynamic v) =>
      (v as List).map((r) => Map<String, dynamic>.from(r as Map)).toList();
  Json _map(dynamic v) => Map<String, dynamic>.from(v as Map);
  Future<dynamic> _call(String op, [Json args = const {}]) async {
    final engine = _engine!;
    final mutation = op == 'start' || op == 'stop' || op == 'start_saved';
    if (mutation) _runtimeRevision++;
    final result = await engine.call(op, args);
    if (mutation && mounted && _engine == engine) {
      setState(() => _publishRuntime(_map(result)));
    }
    return result;
  }

  Future<void> _login(bool register) => _action(() async {
    if (_engine != null || _account != null) throw StateError('请先退出当前账号');
    if (_closingEngine != null) {
      await _closingEngine!.close();
      _closingEngine = null;
    }
    final passwordBytes = utf8.encode(_password.text).length;
    if (passwordBytes == 0 ||
        passwordBytes > 512 ||
        (register && _password.text.runes.length < 8)) {
      throw StateError(register ? '密码至少 8 个字符，最多 512 字节' : '请输入有效密码');
    }
    if (register) {
      if (!RegExp(r'^[a-z][a-z0-9_-]{2,23}$').hasMatch(_name.text.trim())) {
        throw StateError('用户名须为 3–24 个小写字母、数字、下划线或短横线，以字母开头');
      }
      if (_display.text.trim().isEmpty) throw StateError('请输入显示名称');
      if (_password.text != _passwordConfirm.text) throw StateError('两次密码不一致');
      if (_creationRole == 'device' && _joinRoot.text.trim().isEmpty) {
        throw StateError('请输入并核对已有账户 ID');
      }
      _profile.text = _newProfilePath();
    }
    if (_profile.text.trim().isEmpty) throw StateError('请选择账户目录');
    final path = accountPath(_profile.text.trim());
    final expected = !register && !_customProfile
        ? _accountEntries[path]?.device
        : null;
    final engine = await widget.engineFactory();
    try {
      final account = _map(
        await engine.call(
          register
              ? switch (_creationRole) {
                  'root' => 'register_root',
                  'device' => 'register_join',
                  _ => 'register_account',
                }
              : 'unlock',
          {
            'dir': path,
            'password': _password.text,
            if (register) 'name': _name.text.trim(),
            if (register) 'display': _display.text.trim(),
            if (register && _creationRole == 'device')
              'root': _joinRoot.text.trim(),
          },
        ),
      );
      if (!mounted) {
        await engine.close();
        return;
      }
      if (expected != null &&
          expected.isNotEmpty &&
          account['Peer'] != expected) {
        throw StateError('账号目录与上次登录的设备身份不一致。请核对原目录，或重新选择已有账号目录。');
      }
      _sessionGeneration++;
      _pollingGeneration = null;
      setState(() {
        _engine = engine;
        _account = account;
        _activeProfilePath = path;
        _profile.text = path;
        _password.clear();
        _passwordConfirm.clear();
        _network = defaultNetworkConfig();
      });
      await _rememberAccount(path, account);
      if (!mounted || _engine != engine) return;
      await _refresh();
      await _loadAttention();
      if (!_authorityOnly && !_pendingJoin) {
        try {
          final stored = parseNetworkConfig(await _call('network_load'));
          final storage = _map(await _call('file_settings'));
          final presentation = _map(await _call('conversation_presentation'));
          if (mounted) {
            setState(() {
              _network = stored;
              _fileSettings = storage;
              _presentation = {
                for (final entry in presentation.entries)
                  entry.key: _map(entry.value),
              };
            });
          }
          if (mounted && stored['autoStart'] == true) {
            try {
              await _call('start_saved');
            } catch (e) {
              if (mounted) setState(() => _error = '自动联网失败，仍可离线使用：$e');
            }
          }
        } catch (e) {
          if (mounted) setState(() => _error = '读取本地设置失败，未自动联网：$e');
        }
      }
      _timer = Timer.periodic(const Duration(seconds: 2), (_) {
        if (!_busy) unawaited(_refresh());
      });
      if (register) {
        await _discoverProfiles();
        if (_creationRole == 'device') {
          final code =
              await _call('invite_create', {
                    'text': 'pair',
                    'peer': _joinRoot.text.trim(),
                    'name': _display.text.trim(),
                  })
                  as String;
          await _shareInvite(
            '设备配对请求',
            code,
            '请交给根账户持有人审批。请求有效期为 10 分钟；批准后，回到本设备导入对方提供的签名注册表邀请。',
          );
        }
      }
    } catch (_) {
      if (_engine != engine) {
        _closingEngine = engine;
        await engine.close();
        _closingEngine = null;
      }
      rethrow;
    }
  });

  Future<void> _lock() => _action(_closeSession);
  Future<void> _closeSession() async {
    _timer?.cancel();
    _timer = null;
    final engine = _engine;
    _engine = null;
    _closingEngine = engine ?? _closingEngine;
    _sessionGeneration++;
    _pollingGeneration = null;
    if (!mounted) return;
    setState(() {
      _account = null;
      _activeProfilePath = null;
      _deviceMode = {'Enabled': false};
      _contacts = [];
      _messages = [];
      _files = [];
      _peer = null;
      _runtimeRevision++;
      _publishRuntime({'Running': false});
      _network = defaultNetworkConfig();
      _conversationIndex = {};
      _fileSettings = {};
      _conversationSearch.clear();
      _resetChatPresentation();
      _older = [];
      _hasOlder = true;
      _loadingOlder = false;
      _fileFilter = 'all';
      _chatTabs.index = 0;
      _creating = false;
      _creationRole = 'unified';
      _customProfile = false;
      _name.clear();
      _display.clear();
      _password.clear();
      _passwordConfirm.clear();
      _joinRoot.clear();
      _message.clear();
    });
    await _clearAttention();
    if (_closingEngine != null) {
      await _closingEngine!.close();
      _closingEngine = null;
    }
  }

  Future<void> _manageAccounts() => _action(() async {
    final current = _activeProfilePath;
    if (current == null || _account == null) return;
    await _discoverProfiles();
    if (!mounted) return;
    final choice = await showDialog<AccountManagementChoice>(
      context: context,
      builder: (_) => AccountManagementDialog(
        accounts: _accountEntries.values.toList(),
        currentPath: current,
        warning: _accountDirectoryWarning,
      ),
    );
    if (choice == null || !mounted) return;
    String? selected = choice.path;
    if (choice.action == AccountManagementAction.import) {
      final folder = await getDirectoryPath();
      if (folder == null || !mounted) return;
      selected = accountPath(folder);
      if (await FileSystemEntity.type(
            '$selected${Platform.pathSeparator}go-profile-v1',
            followLinks: false,
          ) !=
          FileSystemEntityType.file) {
        throw StateError('所选目录不是可识别的 MeshLetter 本地账号目录');
      }
    }
    if (choice.action == AccountManagementAction.switchAccount &&
        (selected == null ||
            selected == current ||
            !_accountEntries.containsKey(selected))) {
      return;
    }
    await _closeSession();
    if (!mounted) return;
    setState(() {
      if (choice.action == AccountManagementAction.register) {
        _creating = true;
        _customProfile = _profilesParent == null;
        _profile.text = _profilesParent == null
            ? ''
            : '$_profilesParent/default';
      } else if (choice.action != AccountManagementAction.lock &&
          selected != null) {
        _profile.text = selected;
        _customProfile = choice.action == AccountManagementAction.import;
      }
    });
  });

  Future<void> _refresh() async {
    final engine = _engine;
    final generation = _sessionGeneration;
    if (engine == null || _pollingGeneration == generation) return;
    _pollingGeneration = generation;
    bool current() =>
        mounted && _engine == engine && _sessionGeneration == generation;
    final selected = _peer;
    final revision = _runtimeRevision;
    try {
      final deviceMode = _map(await engine.call('account_mode'));
      final contacts = _rows(await engine.call('contacts'));
      final runtime = _map(await engine.call('runtime'));
      final files = _rows(await engine.call('files'));
      final index = deviceMode['AuthorityOnly'] == true
          ? <Json>[]
          : _rows(await engine.call('conversation_index'));
      final indexed = {for (final r in index) r['Peer'] as String: r};
      final messages = selected == null
          ? <Json>[]
          : _rows(
              await engine.call('history', {'peer': selected, 'limit': 100}),
            );
      final previews = <String, Json>{};
      final versions = <String, String>{};
      var budget = 4;
      for (final contact in contacts) {
        final id = contact['Peer'] as String;
        final index = indexed[id];
        if (index == null) continue;
        final version = "${index['LastTimestamp']}:${index['LastRow']}";
        if (id == selected && messages.isNotEmpty) {
          previews[id] = messages.first;
          versions[id] = version;
        } else if (_previewVersions[id] != version && budget > 0) {
          budget--;
          try {
            final latest = _rows(
              await engine.call('history', {'peer': id, 'limit': 1}),
            );
            if (latest.isNotEmpty) {
              previews[id] = latest.first;
              versions[id] = version;
            }
          } catch (_) {}
        }
      }
      if (!current()) return;
      if (_attention.supported && _attentionReady) {
        try {
          final status = await _attention.status();
          if (current()) _attentionStatus = status;
        } catch (_) {
          if (current()) {
            _attentionStatus = const AttentionStatus(focused: false);
          }
        }
      } else if (!_attention.supported) {
        final state = WidgetsBinding.instance.lifecycleState;
        _attentionStatus = AttentionStatus(
          focused: state == null || state == AppLifecycleState.resumed,
        );
      }
      if (!current()) return;
      // Mark only the watermark observed before retrieving the selected
      // history, never a newly arriving message unseen in this refresh.
      if (selected != null &&
          _chatVisible &&
          _peer == selected &&
          messages.isNotEmpty &&
          indexed[selected] != null &&
          (indexed[selected]!['Unread'] as int? ?? 0) > 0) {
        await engine.call('conversation_read', {
          'peer': selected,
          'watermark': indexed[selected]!['LastRow'],
        });
        indexed[selected] = {...indexed[selected]!, 'Unread': 0};
      }
      if (!current()) return;
      setState(() {
        _deviceMode = deviceMode;
        if (_pendingJoin) _joinRoot.text = deviceMode['JoinRoot'] as String;
        _contacts = contacts;
        if (revision == _runtimeRevision) _publishRuntime(runtime);
        _files = files;
        _conversationIndex = indexed;
        _previews.addAll(previews);
        _previewVersions.addAll(versions);
        if (_peer == selected) {
          if (_older.isNotEmpty && _messages.isNotEmpty) {
            final keys = messages.map(_messageKey).toSet();
            _older = [
              ..._messages.where((m) => !keys.contains(_messageKey(m))),
              ..._older,
            ];
          }
          _messages = messages;
          if (_older.isEmpty) _hasOlder = messages.length >= _historyLimit;
        }
      });
      if (_accountMode && !_notificationsLoaded && !_busy) {
        await _loadAttention();
      }
      if (!current()) return;
      await _observeAttention(engine, indexed, contacts, deviceMode);
      if (!current()) return;
      _consumeNotificationTarget();
    } catch (e) {
      if (current()) {
        setState(() => _error = e.toString());
        if (revision == _runtimeRevision) {
          _networkSnapshot.value = {
            ..._networkSnapshot.value,
            'RefreshError': true,
          };
        }
      }
    } finally {
      if (_pollingGeneration == generation) _pollingGeneration = null;
    }
  }

  Future<String?> _prompt(
    String title,
    String label, {
    String initial = '',
    int lines = 1,
  }) async {
    final c = TextEditingController(text: initial);
    final route = DialogRoute<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(title),
        content: SizedBox(
          width: 560,
          child: TextField(
            controller: c,
            maxLines: lines,
            decoration: InputDecoration(labelText: label),
            autofocus: true,
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('取消'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, c.text.trim()),
            child: const Text('确定'),
          ),
        ],
      ),
    );
    final result = await Navigator.of(context, rootNavigator: true).push(route);
    await route.completed;
    c.dispose();
    return result;
  }

  Future<Json> _validateNetwork(Json draft) async =>
      _map(await _call('network_validate', {'network': draft}));

  // Invalid configurations are rejected before stopping an active node.
  // If binding/starting the new configuration fails, restore the previous
  // configuration and attempt to restart it. Never silently auto-start a
  // previously stopped node.
  Future<void> _applyNetwork(Json config) async {
    final prior = _network;
    final running = _runtime['Running'] == true;
    if (!running) {
      final saved = parseNetworkConfig(
        await _call('network_save', {'network': config}),
      );
      if (mounted) setState(() => _network = saved);
      return;
    }
    await _call('stop');
    bool started = false;
    try {
      await _call('start', {'network': config});
      started = true;
      final saved = parseNetworkConfig(
        await _call('network_save', {'network': config}),
      );
      if (mounted) setState(() => _network = saved);
    } catch (e) {
      if (mounted) setState(() => _network = prior);
      try {
        if (started) await _call('stop');
        await _call('start', {'network': prior});
      } catch (restoreError) {
        throw StateError('新配置应用失败：$e；旧配置已保留，但恢复启动也失败：$restoreError');
      }
      throw StateError('新配置启动失败，已恢复旧配置：$e');
    }
  }

  Future<void> _quickNetwork() => _action(() async {
    final config = await showDialog<Json>(
      context: context,
      barrierDismissible: false,
      builder: (_) =>
          QuickNetworkDialog(initial: _network, validate: _validateNetwork),
    );
    if (config == null || !mounted) return;
    await _applyNetwork(config);
    if (_runtime['Running'] != true) {
      try {
        await _call('start', {'network': config});
      } catch (e) {
        throw StateError('配置已保存，但网络未启动。仍可离线使用，检查网络后重试：$e');
      }
    }
    await _refresh();
  });

  Future<void> _configure() => _action(() async {
    final draft = await showDialog<Json>(
      context: context,
      barrierDismissible: false,
      builder: (_) => NetworkConfigDialog(
        initial: _network,
        accountMode: _accountMode,
        running: _runtime['Running'] == true,
        validate: _validateNetwork,
      ),
    );
    if (draft == null || !mounted) return;
    await _applyNetwork(draft);
    await _refresh();
  });

  Future<void> _showNetworkStatus() async {
    if (!mounted) return;
    await showDialog<void>(
      context: context,
      builder: (_) => NetworkStatusDialog(
        snapshot: _networkSnapshot,
        config: _network,
        onRefresh: () => unawaited(_refresh()),
      ),
    );
  }

  Future<void> _toggleAutoSync() => _action(() async {
    final enabled = _network['autoSync'] == true;
    final routes = _network['mailboxes'] as List? ?? [];
    if (!enabled) {
      if (routes.isEmpty || routes.length > 2) {
        throw StateError('请先配置 1–2 个可信留言节点');
      }
      if (!mounted) return;
      final agreed = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: const Text('启用账户自动同步？'),
          content: const Text(
            '可信留言节点将获得签名设备注册表、双向好友授权和投递卡（账户及设备关系、路由信息可见），聊天历史和配置正文端到端加密。只使用已配置的节点。',
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx, false),
              child: const Text('取消'),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(ctx, true),
              child: const Text('启用'),
            ),
          ],
        ),
      );
      if (agreed != true) return;
    }
    final checked = await _validateNetwork({..._network, 'autoSync': !enabled});
    await _applyNetwork(parseNetworkConfig(checked['Config']));
    await _refresh();
  });

  Future<void> _toggleFileRelay() => _action(() async {
    final enabled = _network['fileRelay'] == true;
    if (!enabled) {
      if (!mounted) return;
      final agreed = await showDialog<bool>(
        context: context,
        builder: (ctx) => AlertDialog(
          title: const Text('启用文件接力？'),
          content: const Text(
            '本设备将从已授权同账户设备缓存发出的文件密文，并在原发送设备离线时接力传输。最多 16 份活跃文件，每份最多 32 MiB。若同时启用自动同步，可信留言节点可以在设备完全错开在线时传递密文缓存；仍需验证好友及设备授权。取消传输无法即时通知离线设备。',
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx, false),
              child: const Text('取消'),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(ctx, true),
              child: const Text('启用'),
            ),
          ],
        ),
      );
      if (agreed != true) return;
    }
    final checked = await _validateNetwork({
      ..._network,
      'fileRelay': !enabled,
    });
    await _applyNetwork(parseNetworkConfig(checked['Config']));
    await _refresh();
  });

  Future<void> _toggleNetwork() => _action(() async {
    if (_runtime['Running'] == true) {
      await _call('stop');
    } else {
      final checked = await _validateNetwork(_network);
      final config = parseNetworkConfig(checked['Config']);
      await _call('start', {'network': config});
      if (mounted) setState(() => _network = config);
    }
    await _refresh();
  });

  Future<String?> _readInvite({bool targetOnly = false}) async {
    final c = TextEditingController();
    String? error;
    var loading = false;
    if (!mounted) return null;
    final route = DialogRoute<String>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, update) => AlertDialog(
          title: Text(targetOnly ? '添加好友' : '导入名片或签名邀请'),
          scrollable: true,
          content: SizedBox(
            width: 520,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(
                  targetOnly
                      ? '粘贴对方账户名片或完整账户 ID，或者导入名片二维码图片。名片本身不授予聊天权限。'
                      : '粘贴名片、邀请链接或完整邀请代码，也可导入二维码图片和邀请文件。核对身份后再批准。',
                ),
                const SizedBox(height: 16),
                TextField(
                  controller: c,
                  minLines: 3,
                  maxLines: 5,
                  maxLength: _inviteMaxBytes,
                  decoration: InputDecoration(
                    labelText: targetOnly ? '对方名片或账户 ID' : '邀请代码',
                    counterText: '',
                  ),
                ),
                Wrap(
                  spacing: 8,
                  children: [
                    TextButton.icon(
                      icon: const Icon(Icons.content_paste),
                      label: const Text('从剪贴板粘贴'),
                      onPressed: loading
                          ? null
                          : () async {
                              try {
                                final raw =
                                    (await Clipboard.getData(
                                      Clipboard.kTextPlain,
                                    ))?.text ??
                                    '';
                                if (raw.length > _inviteMaxBytes) {
                                  throw StateError('邀请过大');
                                }
                                if (ctx.mounted) {
                                  update(() {
                                    c.text = raw;
                                    error = null;
                                  });
                                }
                              } catch (e) {
                                if (ctx.mounted) {
                                  update(() => error = e.toString());
                                }
                              }
                            },
                    ),
                    TextButton.icon(
                      icon: const Icon(Icons.qr_code_scanner),
                      label: const Text('导入二维码图片'),
                      onPressed: loading
                          ? null
                          : () async {
                              update(() {
                                loading = true;
                                error = null;
                              });
                              try {
                                final text = await chooseInviteQr();
                                if (ctx.mounted && text != null) {
                                  update(() => c.text = text);
                                }
                              } catch (e) {
                                if (ctx.mounted) {
                                  update(() => error = e.toString());
                                }
                              } finally {
                                if (ctx.mounted) update(() => loading = false);
                              }
                            },
                    ),
                    TextButton.icon(
                      icon: const Icon(Icons.folder_open),
                      label: const Text('打开邀请文件'),
                      onPressed: loading
                          ? null
                          : () async {
                              update(() {
                                loading = true;
                                error = null;
                              });
                              try {
                                final f = await openFile();
                                if (f != null) {
                                  if (await f.length() > _inviteMaxBytes) {
                                    throw StateError('邀请过大');
                                  }
                                  final data = <int>[];
                                  await for (final chunk in f.openRead(
                                    0,
                                    _inviteMaxBytes + 1,
                                  )) {
                                    if (data.length + chunk.length >
                                        _inviteMaxBytes) {
                                      throw StateError('邀请过大');
                                    }
                                    data.addAll(chunk);
                                  }
                                  final raw = utf8.decode(data);
                                  if (utf8.encode(raw).length >
                                      _inviteMaxBytes) {
                                    throw StateError('邀请过大');
                                  }
                                  if (ctx.mounted) update(() => c.text = raw);
                                }
                              } catch (e) {
                                if (ctx.mounted) {
                                  update(() => error = e.toString());
                                }
                              } finally {
                                if (ctx.mounted) update(() => loading = false);
                              }
                            },
                    ),
                  ],
                ),
                if (error != null)
                  Text(
                    error!,
                    style: TextStyle(color: Theme.of(ctx).colorScheme.error),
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
              onPressed: loading
                  ? null
                  : () {
                      final code = c.text.trim();
                      if (code.isEmpty ||
                          (!targetOnly &&
                              !isSignedInvitation(code) &&
                              !isContactCard(code)) ||
                          (targetOnly && isSignedInvitation(code)) ||
                          utf8.encode(code).length > _inviteMaxBytes) {
                        update(
                          () => error = targetOnly
                              ? '请输入对方名片或账户 ID。'
                              : '不是有效的 MeshLetter 名片或签名邀请。',
                        );
                        return;
                      }
                      Navigator.pop(ctx, code);
                    },
              child: Text(targetOnly ? '核对对方身份' : '检查邀请'),
            ),
          ],
        ),
      ),
    );
    final result = await Navigator.of(context, rootNavigator: true).push(route);
    await route.completed;
    c.dispose();
    return result;
  }

  Future<void> _shareInvite(
    String title,
    String code,
    String description, {
    bool contact = false,
  }) async {
    if (!mounted) return;
    String link = code;
    if (!contact) {
      try {
        link = await _call('invite_link', {'contact': code}) as String;
      } catch (_) {
        /* Full signed code is still available. */
      }
    }
    if (!mounted) return;
    String? status;
    bool saving = false;
    await showDialog<void>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, update) => AlertDialog(
          title: Text(title),
          scrollable: true,
          content: SizedBox(
            width: 520,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                Text(description),
                const SizedBox(height: 16),
                Text(
                  contact
                      ? '名片只包含账户 ID，不是好友授权。请通过可信渠道核验身份。'
                      : '邀请包含签名身份和授权关系，不含密码或私钥。请只分享给预期接收方。',
                ),
                const SizedBox(height: 12),
                InviteQr(text: link),
                const SizedBox(height: 8),
                SelectableText(
                  link.length > 100 ? '${link.substring(0, 100)}…' : link,
                ),
                if (status != null)
                  Padding(
                    padding: const EdgeInsets.only(top: 12),
                    child: Text(status!),
                  ),
              ],
            ),
          ),
          actions: [
            if (contact)
              TextButton(
                onPressed: saving
                    ? null
                    : () async {
                        try {
                          await Clipboard.setData(
                            ClipboardData(
                              text: code.substring(contactCardPrefix.length),
                            ),
                          );
                          if (ctx.mounted) update(() => status = '账户 ID 已复制');
                        } catch (e) {
                          if (ctx.mounted) update(() => status = e.toString());
                        }
                      },
                child: const Text('复制账户 ID'),
              ),

            TextButton.icon(
              onPressed: saving
                  ? null
                  : () async {
                      try {
                        await Clipboard.setData(ClipboardData(text: link));
                        if (ctx.mounted) {
                          update(
                            () => status = contact ? '名片链接已复制' : '完整邀请链接已复制',
                          );
                        }
                      } catch (e) {
                        if (ctx.mounted) update(() => status = e.toString());
                      }
                    },
              icon: const Icon(Icons.link),
              label: Text(contact ? '复制名片链接' : '复制邀请链接'),
            ),
            if (canShowInviteQr(link))
              TextButton.icon(
                onPressed: saving
                    ? null
                    : () async {
                        update(() => saving = true);
                        try {
                          final saved = await saveInviteQr(link);
                          if (ctx.mounted && saved) {
                            update(() => status = '二维码已保存');
                          }
                        } catch (e) {
                          if (ctx.mounted) update(() => status = '保存失败：$e');
                        } finally {
                          if (ctx.mounted) update(() => saving = false);
                        }
                      },
                icon: const Icon(Icons.qr_code),
                label: const Text('保存二维码'),
              ),
            if (!contact)
              TextButton.icon(
                onPressed: saving
                    ? null
                    : () async {
                        try {
                          await Clipboard.setData(ClipboardData(text: code));
                          if (ctx.mounted) update(() => status = '完整邀请已复制');
                        } catch (e) {
                          if (ctx.mounted) update(() => status = e.toString());
                        }
                      },
                icon: const Icon(Icons.copy),
                label: const Text('复制完整邀请'),
              ),
            if (!contact)
              TextButton.icon(
                onPressed: saving
                    ? null
                    : () async {
                        update(() => saving = true);
                        try {
                          final location = await getSaveLocation(
                            suggestedName: 'p2pchat-invite.p2pchat',
                          );
                          if (location != null) {
                            final file = File(location.path);
                            await file.create(exclusive: true);
                            await file.writeAsString(code, flush: true);
                            if (ctx.mounted) update(() => status = '已保存邀请文件');
                          }
                        } catch (e) {
                          if (ctx.mounted) update(() => status = '保存失败：$e');
                        } finally {
                          if (ctx.mounted) update(() => saving = false);
                        }
                      },
                icon: const Icon(Icons.save_alt),
                label: const Text('保存邀请文件'),
              ),
            FilledButton(
              onPressed: saving ? null : () => Navigator.pop(ctx),
              child: const Text('完成'),
            ),
          ],
        ),
      ),
    );
  }

  Future<String?> _confirmAccountPassword() async {
    final c = TextEditingController();
    final route = DialogRoute<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('确认账户密码'),
        content: TextField(
          controller: c,
          obscureText: true,
          autofocus: true,
          autocorrect: false,
          enableSuggestions: false,
          decoration: const InputDecoration(
            labelText: '账户密码',
            helperText: '仅用于本地签名授权，不会发送给其他设备。',
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('取消'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, c.text),
            child: const Text('确认'),
          ),
        ],
      ),
    );
    final result = await Navigator.of(context, rootNavigator: true).push(route);
    await route.completed;
    c.clear();
    c.dispose();
    return result;
  }

  Future<dynamic> _authorityCall(String op, Json args) async {
    if (!_managedAuthority) return _call(op, args);
    final password = await _confirmAccountPassword();
    if (password == null || password.isEmpty) return null;
    return _call(op, {...args, 'password': password});
  }

  Future<void> _myContactCard() async {
    final card = await _call('contact_link') as String;
    await _shareInvite(
      '我的账户名片',
      card,
      '让好友扫描或导入二维码、复制名片链接。对方核验账户身份后可生成指定给你的好友邀请。',
      contact: true,
    );
  }

  Future<String?> _verifiedContact(String raw) async {
    final peer = await _call('contact_preview', {'contact': raw}) as String;
    if (!mounted) return null;
    bool verified = false;
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, update) => AlertDialog(
          title: const Text('核对好友账户'),
          scrollable: true,
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Text('此名片不是签名授权。请在独立可信渠道核对完整账户 ID，确认后才生成定向好友邀请。'),
              const SizedBox(height: 12),
              SelectableText(peer),
              CheckboxListTile(
                contentPadding: EdgeInsets.zero,
                value: verified,
                onChanged: (v) => update(() => verified = v == true),
                title: const Text('已核对完整账户 ID'),
              ),
            ],
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(ctx, false),
              child: const Text('取消'),
            ),
            FilledButton(
              onPressed: verified ? () => Navigator.pop(ctx, true) : null,
              child: const Text('生成邀请'),
            ),
          ],
        ),
      ),
    );
    return ok == true ? peer : null;
  }

  Future<void> _createInvitation(String kind, {String? target}) async {
    String? peer;
    String? label;
    if (kind == 'friend') {
      final raw = target ?? await _readInvite(targetOnly: true);
      if (raw == null) return;
      peer = await _verifiedContact(raw);
      if (peer == null) return;
    } else if (kind == 'pair') {
      peer = await _prompt(
        '加入现有账户',
        '已有账户 ID（从原设备获取）',
        initial: _joinRoot.text.trim(),
      );
      if (peer == null || peer.isEmpty) return;
    }
    if (kind == 'pair') {
      label = await _prompt(
        '设备名称',
        '例如：我的 Mac',
        initial: _account?['DisplayName'] as String? ?? '',
      );
      if (label == null || label.isEmpty) return;
    }
    if (!_managedAuthority &&
        (kind == 'friend' || kind == 'registry') &&
        _runtime['Running'] == true) {
      throw StateError('请先停止网络，再操作独立根账户');
    }
    final args = <String, dynamic>{'text': kind, 'peer': ?peer, 'name': ?label};
    final response = kind == 'friend' || kind == 'registry'
        ? await _authorityCall('invite_create', args)
        : await _call('invite_create', args);
    if (response is! String) return;
    final code = response;
    if (kind == 'pair' && peer != null) _joinRoot.text = peer;
    final instructions = switch (kind) {
      'pair' => '请在 10 分钟内交给根账户批准。批准后，回到本设备导入注册表邀请。',
      'registry' => '将签名注册表交给已获批准的设备导入。包含注册表中的设备身份信息。',
      'friend' => '请把好友邀请交给对方。对方确认身份并批准后，将生成双方的签名授权邀请，发回给你导入。',
      _ => '交给指定的对方设备导入，并请对方生成邀请给你。双方必须分别授权。',
    };
    await _shareInvite('签名邀请已生成', code, instructions);
  }

  Future<void> _importInvitation() async {
    final code = await _readInvite();
    if (code == null) return;
    if (isContactCard(code)) {
      await _createInvitation('friend', target: code);
      return;
    }
    final preview = _map(await _call('invite_preview', {'contact': code}));
    if (!mounted) return;
    final kind = preview['Kind'] as String;
    final peer = preview['Peer'] as String;
    final registryUpdate = kind == 'registry' && preview['Existing'] == true;
    if (kind == 'registry' &&
        _joinRoot.text.trim().isNotEmpty &&
        peer != _joinRoot.text.trim()) {
      throw StateError('批准邀请中的根账户与刚才请求配对的根账户不一致');
    }
    bool verified = false;
    final approved = await showDialog<bool>(
      context: context,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, update) => AlertDialog(
          scrollable: true,
          title: Text(switch (kind) {
            'pair' => '批准新设备',
            'registry' => registryUpdate ? '更新设备授权' : '确认绑定账户',
            'friend' => '批准好友申请',
            'mutual' => '导入双向好友授权',
            _ => '添加联系人',
          }),
          content: SizedBox(
            width: 520,
            child: Column(
              mainAxisSize: MainAxisSize.min,
              crossAxisAlignment: CrossAxisAlignment.start,
              children: [
                const Text('签名、目标账户及有效期检查已通过。签名只能证明密钥身份，不能证明现实中的持有人。'),
                const SizedBox(height: 12),
                if (preview['Label'] != null) Text('设备名称：${preview['Label']}'),
                Text('对方完整 Peer ID', style: Theme.of(ctx).textTheme.labelLarge),
                SelectableText(peer),
                const SizedBox(height: 10),
                const Text('本地身份'),
                SelectableText(preview['Local'] as String),
                const SizedBox(height: 8),
                Text(
                  '有效期至：${DateTime.fromMillisecondsSinceEpoch(preview['Expires'] as int).toLocal()}',
                ),
                const SizedBox(height: 8),
                if (kind == 'registry')
                  Text(
                    registryUpdate
                        ? (preview['Active'] == true
                              ? '将应用新的签名注册表，保留已有账户和聊天记录。'
                              : '新注册表已撤销本设备授权。确认后本设备不得继续使用账户聊天。')
                        : '绑定后使用该根账户身份通信。',
                  ),
                CheckboxListTile(
                  contentPadding: EdgeInsets.zero,
                  value: verified,
                  onChanged: (v) => update(() => verified = v == true),
                  title: const Text('我已通过独立可信渠道核对完整 Peer ID，并确认此授权。'),
                  controlAffinity: ListTileControlAffinity.leading,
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
              onPressed: verified ? () => Navigator.pop(ctx, true) : null,
              child: const Text('确认授权'),
            ),
          ],
        ),
      ),
    );
    if (approved != true) return;
    if ((kind == 'registry' ||
            (!_managedAuthority && (kind == 'pair' || kind == 'friend'))) &&
        _runtime['Running'] == true) {
      await _call('stop');
    }
    final args = <String, dynamic>{
      'contact': code,
      'peer': peer,
      'text': preview['Digest'],
    };
    final response = _managedAuthority && (kind == 'pair' || kind == 'friend')
        ? await _authorityCall('invite_apply', args)
        : await _call('invite_apply', args);
    if (response == null) return;
    final result = _map(response);
    if (!mounted) return;
    if (kind == 'registry') {
      setState(() {
        _deviceMode = _map(result['Mode']);
        _joinRoot.clear();
        if (!registryUpdate) {
          _network = defaultNetworkConfig();
          _fileSettings = {};
          _conversationIndex = {};
          _older = [];
          _peer = null;
          _messages = [];
          _contacts = [];
          _resetChatPresentation();
          _attentionLedger.reset();
        }
      });
    } else if (kind == 'mutual' || (kind == 'friend' && _managedAuthority)) {
      _switchConversation(peer);
    }
    await _refresh();
    if (kind == 'registry' && !registryUpdate) await _loadAttention();
    final reply = result['Code'];
    if (reply is String) {
      await _shareInvite(
        kind == 'pair' ? '设备已批准' : '双方好友授权已完成',
        reply,
        kind == 'pair'
            ? '将此注册表邀请交给刚刚批准的设备导入。'
            : '将同一份双向授权邀请交给双方已授权聊天设备。只需分别导入一次；后续可由同账户同步分发。',
      );
    } else if (mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(
            kind == 'registry'
                ? (registryUpdate ? '设备授权已更新' : '账户设备绑定成功')
                : '联系人导入成功',
          ),
        ),
      );
    }
  }

  Future<void> _showRecord(String title, dynamic value) async {
    final raw = const JsonEncoder.withIndent('  ').convert(value);
    if (!mounted) return;
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(title),
        content: SizedBox(
          width: 600,
          height: 340,
          child: SingleChildScrollView(child: SelectableText(raw)),
        ),
        actions: [
          TextButton(
            onPressed: () async {
              await Clipboard.setData(ClipboardData(text: raw));
              if (ctx.mounted) Navigator.pop(ctx);
            },
            child: const Text('复制并关闭'),
          ),
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('关闭'),
          ),
        ],
      ),
    );
  }

  Future<void> _manageDevices() async {
    final overview = _map(await _call('device_overview'));
    final devices = _rows(overview['Devices']);
    if (!mounted) return;
    final selected = await showDialog<Json>(
      context: context,
      builder: (ctx) => AlertDialog(
        scrollable: true,
        title: const Text('已授权设备'),
        content: SizedBox(
          width: 540,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              if (overview['Sequence'] == 0)
                const Text('尚无设备。请先导入一个签名设备配对邀请。')
              else ...[
                Text('注册表版本：${overview['Sequence']}'),
                Text(
                  '有效期至：${DateTime.fromMillisecondsSinceEpoch(overview['Expires'] as int).toLocal()}',
                ),
              ],
              for (final device in devices)
                Card(
                  child: Padding(
                    padding: const EdgeInsets.all(12),
                    child: Column(
                      crossAxisAlignment: CrossAxisAlignment.start,
                      children: [
                        Row(
                          children: [
                            Icon(
                              device['Active'] == true
                                  ? Icons.verified_outlined
                                  : Icons.block,
                            ),
                            const SizedBox(width: 8),
                            Expanded(
                              child: Text(
                                device['Label'] as String,
                                style: Theme.of(ctx).textTheme.titleMedium,
                              ),
                            ),
                            Text(
                              device['Revoked'] == true
                                  ? '已撤销'
                                  : (device['Active'] == true ? '有效' : '授权已过期'),
                            ),
                          ],
                        ),
                        const SizedBox(height: 6),
                        SelectableText(device['Peer'] as String),
                        Text(
                          '批准时间：${DateTime.fromMillisecondsSinceEpoch(device['Approved'] as int).toLocal()}',
                        ),
                        if (device['Revoked'] != true &&
                            (!_accountMode ||
                                (_managedAuthority &&
                                    device['Peer'] != _account?['Peer'])))
                          Align(
                            alignment: Alignment.centerRight,
                            child: TextButton(
                              onPressed: () => Navigator.pop(ctx, device),
                              child: const Text('撤销此设备'),
                            ),
                          ),
                      ],
                    ),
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
    if (selected == null || !mounted) return;
    final approved = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text('撤销 ${selected['Label']} 的授权？'),
        content: SizedBox(
          width: 450,
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              SelectableText(selected['Peer'] as String),
              const SizedBox(height: 12),
              const Text('撤销不可恢复旧授权。新签名注册表必须同步给其他设备及可信节点；断网设备无法即时获知变化。'),
            ],
          ),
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
    if (approved != true) return;
    String code;
    if (_managedAuthority) {
      final result = await _authorityCall('managed_revoke', {
        'peer': selected['Peer'],
      });
      if (result is! String) return;
      code = result;
      await _refresh();
    } else {
      await _call('device_revoke', {'peer': selected['Peer']});
      code = await _call('invite_create', {'text': 'registry'}) as String;
    }
    await _shareInvite(
      '设备已撤销',
      code,
      '将最新注册表邀请同步给自己的账户设备。已撤销设备也可导入此更新以停止使用旧授权。',
    );
  }

  Future<void> _refreshRegistryInvitation() async {
    String code;
    if (_managedAuthority) {
      final result = await _authorityCall('managed_refresh', {});
      if (result is! String) return;
      code = result;
      await _refresh();
    } else {
      await _call('device_refresh');
      code = await _call('invite_create', {'text': 'registry'}) as String;
    }
    await _shareInvite('注册表有效期已刷新', code, '请将最新签名注册表邀请导入自己的账户设备，保持授权有效。');
  }

  Future<void> _deviceAction(String action) => _action(() async {
    Future<String?> rootPrompt() => _prompt(
      '根账户',
      '通过可信渠道核对根账户完整 Peer ID',
      initial: _deviceMode['Account'] as String? ?? '',
    );
    Future<String?> recordPrompt(String title) =>
        _prompt(title, '粘贴完整签名 JSON', lines: 10);
    Future<String?> peerPrompt(String title) => _prompt(title, '核对完整 Peer ID');
    switch (action) {
      case 'manage_devices':
        await _manageDevices();
      case 'refresh_code':
        await _refreshRegistryInvitation();
      case 'my_card':
        await _myContactCard();
      case 'invite_import':
        await _importInvitation();
      case 'pair_code':
        await _createInvitation('pair');
      case 'friend_code':
        await _createInvitation('friend');
      case 'registry_code':
        await _createInvitation('registry');
      case 'registry':
        final root = await rootPrompt();
        if (root == null || root.isEmpty) return;
        final raw = await recordPrompt('最新签名账户注册表');
        if (raw == null || raw.isEmpty) return;
        await _call('account_registry', {'root': root, 'contact': raw});
      case 'registry_export':
        final root = await rootPrompt();
        if (root == null || root.isEmpty) return;
        await _showRecord(
          '已验证签名注册表',
          await _call('account_registry_export', {'root': root}),
        );
      case 'mail_card':
        final peer = await _prompt(
          '生成离线投递卡',
          '对方根账户 Peer ID',
          initial: _peer ?? '',
        );
        if (peer == null || peer.isEmpty) return;
        final routes = _network['mailboxes'] as List? ?? [];
        if (routes.isEmpty || routes.length > 2) {
          throw StateError('请先在网络配置中指定一至两个可信留言节点');
        }
        await _showRecord(
          '本设备签名的离线投递卡（交给对方设备）',
          await _call('account_mail_card', {'peer': peer, 'network': _network}),
        );
      case 'mail_import':
        final peer = await peerPrompt('对方收件设备的完整 Peer ID');
        if (peer == null || peer.isEmpty) return;
        final raw = await recordPrompt('该设备签名的离线投递卡');
        if (raw == null || raw.isEmpty) return;
        await _call('account_mail_import', {'peer': peer, 'contact': raw});
        await _showRecord(
          '已验证投递卡；请在网络配置中指定可信留言节点',
          await _call('account_mail_list'),
        );
      case 'mail_list':
        await _showRecord('本设备已导入的离线投递卡', await _call('account_mail_list'));
      case 'resync':
        await _call('account_resync');
      case 'mode':
        await _showRecord('本设备授权状态', await _call('account_mode'));
    }
    await _refresh();
  });

  Future<void> _send() => _action(() async {
    final peer = _peer;
    final text = _message.text.trim();
    if (peer == null || text.isEmpty) return;
    if (utf8.encode(text).length > 4096) throw StateError('消息最多 4096 字节');
    await _call('queue', {'peer': peer, 'text': text});
    _drafts.remove(peer);
    if (_peer == peer) _message.clear();
    await _refresh();
    if (mounted && _peer == peer) _composerFocus.requestFocus();
  });

  Future<void> _sendFile() => _action(() async {
    final peer = _peer;
    if (peer == null) return;
    final file = await openFile();
    if (file == null) return;
    final maxSize =
        (_fileSettings['Limits'] as Map?)?['maxBytes'] as int? ?? 32 * 1048576;
    if (await file.length() > maxSize) {
      throw StateError('当前文件上限为 ${_sizeLabel(maxSize)}');
    }
    // Stage only explicitly chosen content in app-owned storage. The child
    // process does not need dynamic security-scoped access to user paths.
    final support = await getApplicationSupportDirectory();
    final stage = await Directory(support.path).createTemp('file-stage-');
    try {
      final name = file.name;
      if (name.contains('/') ||
          name.contains('\\') ||
          name == '.' ||
          name == '..') {
        throw StateError('无效文件名');
      }
      final path = '${stage.path}/$name';
      final output = File(path).openWrite();
      try {
        var bytes = 0;
        await for (final chunk in file.openRead(0, maxSize + 1)) {
          bytes += chunk.length;
          if (bytes > maxSize) throw StateError('源文件大小已变化，超过本地配额');
          output.add(chunk);
          await output.flush();
        }
        if (bytes == 0) throw StateError('不能发送空文件');
      } finally {
        await output.close();
      }
      await _call('file_send', {'peer': peer, 'path': path});
    } finally {
      await stage.delete(recursive: true);
    }
    await _refresh();
  });

  Future<void> _accept(Json m) => _action(() async {
    final peer = _peer;
    if (peer == null) return;
    await _call('file_accept', {'peer': peer, 'message': m['ID']});
    await _refresh();
  });

  Future<void> _saveFile(Json f) => _action(() async {
    final originalName = f['Name'] as String;
    final safeName = originalName
        .replaceAll(RegExp(r'[<>:"/\\|?*]'), '_')
        .trim();
    final location = await getSaveLocation(
      suggestedName: safeName.isEmpty ? 'attachment.bin' : safeName,
    );
    if (location == null) return;
    // Export through the verified Go path into app storage first.
    final support = await getApplicationSupportDirectory();
    final stage = await Directory(support.path).createTemp('file-export-');
    try {
      final path = '${stage.path}/verified.bin';
      await _call('file_save', {
        'peer': f['Peer'],
        'transfer': f['ID'],
        'path': path,
      });
      final dest = File(location.path);
      await dest.create(exclusive: true);
      final output = dest.openWrite();
      try {
        await output.addStream(File(path).openRead());
        await output.flush();
      } finally {
        await output.close();
      }
    } finally {
      await stage.delete(recursive: true);
    }
  });

  Future<void> _block(bool reopen) => _action(() async {
    final peer = _peer;
    if (peer == null) return;
    final confirmed = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: Text(reopen ? '重新启用联系人？' : '屏蔽联系人？'),
        content: Text(
          reopen
              ? '仅在已有签名授权仍有效时恢复后续通信，不会恢复屏蔽期间的旧消息。'
              : '将在本设备阻止与“${_contactName(peer)}”的新通信。历史记录仍保留；已经传送的内容无法撤回。',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: const Text('取消'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, true),
            child: Text(reopen ? '重新启用' : '确认屏蔽'),
          ),
        ],
      ),
    );
    if (confirmed != true) return;
    await _call(reopen ? 'reopen' : 'block', {'peer': peer});
    await _refresh();
  });

  String _short(String p) =>
      p.length > 23 ? '${p.substring(0, 10)}…${p.substring(p.length - 9)}' : p;
  String _stateLabel(String s) => switch (s) {
    'pending' => '待送达',
    'stored' => '已暂存',
    'stored_awaiting_receipt' => '节点报告已暂存，待签名回执',
    'delivered' => '已送达',
    'delivered_some' => '部分设备已送达',
    'delivered_all' => '全部有效设备已送达',
    'received' => '已接收',
    'confirmed' => '已接收并确认',
    'expired' => '已过期',
    'offered' => '已发送文件邀请',
    'caching' => '缓存接力中',
    'accepted' => '传输中',
    'cancelled' => '已取消',
    'purged' => '本地内容已清理',
    'active' => '已验证',
    'blocked_or_invalid' => '已屏蔽或无效',
    _ => s,
  };

  Widget _field(TextEditingController c, String label, {bool secret = false}) =>
      Padding(
        padding: const EdgeInsets.only(bottom: 12),
        child: TextField(
          controller: c,
          enabled: !_busy,
          obscureText: secret,
          enableSuggestions: !secret,
          autocorrect: !secret,
          decoration: InputDecoration(labelText: label),
        ),
      );

  Widget _loginScreen() => Center(
    child: SingleChildScrollView(
      padding: const EdgeInsets.all(16),
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 480),
        child: Card(
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                Center(
                  child: Container(
                    width: 72,
                    height: 72,
                    decoration: BoxDecoration(
                      color: Theme.of(context).colorScheme.primaryContainer,
                      borderRadius: BorderRadius.circular(24),
                    ),
                    child: Icon(
                      Icons.hub_outlined,
                      size: 36,
                      color: Theme.of(context).colorScheme.onPrimaryContainer,
                    ),
                  ),
                ),
                const SizedBox(height: 14),
                Text(
                  'MeshLetter',
                  textAlign: TextAlign.center,
                  style: Theme.of(context).textTheme.headlineMedium,
                ),
                const Text('安全聊天 · 你的账户由自己保管', textAlign: TextAlign.center),
                const SizedBox(height: 24),
                SegmentedButton<bool>(
                  segments: const [
                    ButtonSegment(value: false, label: Text('登录')),
                    ButtonSegment(value: true, label: Text('注册')),
                  ],
                  selected: {_creating},
                  onSelectionChanged: _busy
                      ? null
                      : (v) => _setCreating(v.first),
                ),
                const SizedBox(height: 20),
                if (_creating) ...[
                  if (_creationRole == 'device')
                    const Text('关联已有账户：本设备会生成独立密钥，已有设备批准后即可使用同一账户。')
                  else if (_creationRole == 'root')
                    const Text('高级：创建仅用于签名授权的离线账户，不用于日常聊天。'),
                  if (_creationRole != 'unified')
                    TextButton(
                      onPressed: _busy
                          ? null
                          : () => setState(() => _creationRole = 'unified'),
                      child: const Text('返回普通注册'),
                    ),
                  _field(_name, '用户名（小写字母开头，3–24 字符）'),
                  _field(_display, _creationRole == 'device' ? '设备名称' : '显示名称'),
                  if (_creationRole == 'device') _field(_joinRoot, '已有账户 ID'),
                ] else ...[
                  if (_knownProfiles.isNotEmpty)
                    DropdownButtonFormField<String>(
                      key: ValueKey(_profile.text),
                      initialValue: _knownProfiles.contains(_profile.text)
                          ? _profile.text
                          : null,
                      decoration: const InputDecoration(labelText: '本地账户'),
                      isExpanded: true,
                      items: _knownProfiles
                          .map(
                            (path) => DropdownMenuItem(
                              value: path,
                              child: Text(
                                _profileLabel(path),
                                overflow: TextOverflow.ellipsis,
                              ),
                            ),
                          )
                          .toList(),
                      onChanged: _busy
                          ? null
                          : (v) => setState(() {
                              _profile.text = v!;
                              _password.clear();
                              _customProfile = false;
                            }),
                    ),
                  if (_customProfile && !_knownProfiles.contains(_profile.text))
                    const Text('已选择新的本地账号目录，登录成功后加入列表。'),
                  Align(
                    alignment: Alignment.centerLeft,
                    child: TextButton.icon(
                      onPressed: _busy ? null : _chooseProfileFolder,
                      icon: const Icon(Icons.folder_open),
                      label: const Text('选择已有账户目录'),
                    ),
                  ),
                ],
                if (widget.initialProfile != null ||
                    _customProfile ||
                    !_creating && _knownProfiles.isEmpty)
                  _field(_profile, _creating ? '新账户目录（必须不存在）' : '账户目录')
                else if (_creating)
                  const Padding(
                    padding: EdgeInsets.only(bottom: 12),
                    child: Text('账户将自动保存在应用的本地账户目录，无需手动填写路径。'),
                  ),
                _field(
                  _password,
                  _creating ? '密码（至少 8 个字符）' : '密码',
                  secret: true,
                ),
                if (_creating) _field(_passwordConfirm, '再次输入密码', secret: true),
                if (_accountDirectoryWarning != null)
                  Text(
                    _accountDirectoryWarning!,
                    style: Theme.of(context).textTheme.bodySmall,
                  ),
                if (_error != null)
                  Text(
                    _error!,
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.error,
                    ),
                  ),
                const SizedBox(height: 10),
                FilledButton.icon(
                  onPressed: _ready && !_busy ? () => _login(_creating) : null,
                  icon: Icon(
                    _creating ? Icons.person_add_alt : Icons.lock_open,
                  ),
                  label: Text(
                    _creating
                        ? (_creationRole == 'device'
                              ? '申请关联'
                              : _creationRole == 'root'
                              ? '创建离线账户'
                              : '注册并登录')
                        : '登录账户',
                  ),
                ),
                const SizedBox(height: 8),
                if (!_creating)
                  TextButton.icon(
                    onPressed: _busy
                        ? null
                        : () {
                            _setCreating(true);
                            setState(() => _creationRole = 'device');
                          },
                    icon: const Icon(Icons.devices_other),
                    label: const Text('关联已有账户'),
                  ),
                if (_creating && _creationRole == 'unified')
                  ExpansionTile(
                    tilePadding: EdgeInsets.zero,
                    title: const Text('高级选项'),
                    children: [
                      ListTile(
                        title: const Text('关联已有账户'),
                        subtitle: const Text('在新设备上使用已经注册的账户'),
                        onTap: _busy
                            ? null
                            : () => setState(() => _creationRole = 'device'),
                      ),
                      ListTile(
                        title: const Text('创建独立离线授权账户'),
                        subtitle: const Text('仅适用于需要单独管理签名密钥的用户'),
                        onTap: _busy
                            ? null
                            : () => setState(() => _creationRole = 'root'),
                      ),
                    ],
                  ),
                if (!_creating)
                  const Text(
                    '登录仅打开本设备的加密账户，无需联网。',
                    textAlign: TextAlign.center,
                  ),
              ],
            ),
          ),
        ),
      ),
    ),
  );

  Widget _networkBar({bool compact = false}) {
    final running = _runtime['Running'] == true;
    final stale = _networkSnapshot.value['RefreshError'] == true;
    final connections = networkRows(_runtime['Connections']);
    final direct = connections.where((r) => r['Path'] == 'direct').length;
    final relay = connections.where((r) => r['Path'] == 'relay').length;
    final addresses = [
      ...networkStrings(_runtime['Addresses']),
      ...networkStrings(_runtime['Relays']),
    ];
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 10, vertical: 2),
      color: Theme.of(context).colorScheme.surface,
      child: Row(
        children: [
          Icon(
            stale
                ? Icons.warning_amber_outlined
                : (running ? Icons.circle : Icons.circle_outlined),
            size: 12,
            color: running && !stale ? Colors.green : null,
          ),
          const SizedBox(width: 8),
          Expanded(
            child: InkWell(
              onTap: _busy ? null : _showNetworkStatus,
              child: Padding(
                padding: const EdgeInsets.symmetric(vertical: 8),
                child: Text(
                  stale
                      ? '网络状态未更新 · 点击查看'
                      : (running
                            ? (compact
                                  ? '本节点运行中'
                                  : (_network['lanDiscovery'] == true
                                        ? '局域网 · 直连 $direct'
                                        : '本节点运行中 · 直连 $direct · 中继 $relay'))
                            : (compact ? '可离线排队' : '节点未启动 · 可离线排队')),
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                ),
              ),
            ),
          ),
          IconButton(
            tooltip: '实时网络状态',
            onPressed: _busy ? null : _showNetworkStatus,
            icon: const Icon(Icons.monitor_heart_outlined),
          ),
          if (!compact && addresses.isNotEmpty)
            IconButton(
              tooltip: '复制所有监听地址',
              onPressed: () =>
                  Clipboard.setData(ClipboardData(text: addresses.join('\n'))),
              icon: const Icon(Icons.copy, size: 18),
            ),
          TextButton(
            onPressed: _busy || _authorityOnly ? null : _toggleNetwork,
            child: Text(running ? '停止' : '启动'),
          ),
          if (_accountMode && !compact)
            PopupMenuButton<String>(
              tooltip: '账户网络功能',
              enabled: !_busy && !_authorityOnly,
              icon: const Icon(Icons.sync),
              onSelected: (v) {
                if (v == 'sync') {
                  unawaited(_toggleAutoSync());
                }
                if (v == 'relay') {
                  unawaited(_toggleFileRelay());
                }
              },
              itemBuilder: (_) => [
                PopupMenuItem(
                  value: 'sync',
                  child: Text(
                    _network['autoSync'] == true ? '关闭账户自动同步' : '启用账户自动同步',
                  ),
                ),
                PopupMenuItem(
                  value: 'relay',
                  child: Text(
                    _network['fileRelay'] == true ? '关闭文件接力' : '启用文件接力',
                  ),
                ),
              ],
            ),
          IconButton(
            tooltip: '快速联网',
            onPressed: _busy || _authorityOnly ? null : _quickNetwork,
            icon: const Icon(Icons.wifi_find),
          ),
          IconButton(
            tooltip: '网络配置',
            onPressed: _busy || _authorityOnly ? null : _configure,
            icon: const Icon(Icons.settings),
          ),
        ],
      ),
    );
  }

  void _resetChatPresentation() {
    _presentation = {};
    _previews.clear();
    _previewVersions.clear();
    _drafts.clear();
    _message.clear();
    _messageSearch.clear();
    _searchingMessages = false;
    _fileSearch.clear();
    _filePeer = null;
    _unreadOnly = false;
    _detailsOpen = false;
  }

  String _alias(String peer) => _presentation[peer]?['alias'] as String? ?? '';
  String _contactName(String peer) =>
      _alias(peer).isEmpty ? _short(peer) : _alias(peer);
  bool _pinned(String peer) => _presentation[peer]?['pinned'] == true;
  int get _totalUnread => _conversationIndex.values.fold(
    0,
    (sum, row) => sum + (row['Unread'] as int? ?? 0),
  );

  void _switchConversation(String? peer) {
    if (_peer == peer) return;
    setState(() {
      if (_peer != null) {
        if (_message.text.trim().isEmpty) {
          _drafts.remove(_peer);
        } else {
          _drafts[_peer!] = _message.text;
        }
      }
      _peer = peer;
      _message.text = peer == null ? '' : (_drafts[peer] ?? '');
      _messageSearch.clear();
      _searchingMessages = false;
      _messages = [];
      _older = [];
      _hasOlder = true;
      _detailsOpen = false;
    });
    if (peer != null && _chatTabs.index != 0) _chatTabs.index = 0;
  }

  void _selectConversation(String peer) {
    if (_busy) return;
    _switchConversation(peer);
    unawaited(_refresh());
  }

  Future<void> _savePresentation(
    String peer, {
    String? alias,
    bool? pinned,
  }) async {
    final value = _map(
      await _call('conversation_present', {
        'peer': peer,
        'presentation': {
          'alias': alias ?? _alias(peer),
          'pinned': pinned ?? _pinned(peer),
        },
      }),
    );
    if (mounted) {
      setState(
        () => _presentation = {
          for (final e in value.entries) e.key: _map(e.value),
        },
      );
    }
  }

  Future<void> _renameContact(String peer) => _action(() async {
    final name = await _prompt(
      '编辑本地备注',
      '备注名称（留空恢复 Peer ID）',
      initial: _alias(peer),
    );
    if (name == null) return;
    await _savePresentation(peer, alias: name.trim());
  });
  Future<void> _pinContact(String peer) =>
      _action(() => _savePresentation(peer, pinned: !_pinned(peer)));
  String _dateLabel(dynamic ts) {
    if (ts is! int || ts <= 0) return '';
    final t = DateTime.fromMillisecondsSinceEpoch(ts).toLocal();
    final now = DateTime.now();
    final day = DateTime(t.year, t.month, t.day);
    if (day == DateTime(now.year, now.month, now.day)) return '今天';
    if (day == DateTime(now.year, now.month, now.day - 1)) return '昨天';
    return "${t.year == now.year ? '' : '${t.year}年'}${t.month}月${t.day}日";
  }

  String _preview(String peer, Json contact) {
    final draft = peer == _peer ? _message.text : (_drafts[peer] ?? '');
    if (draft.trim().isNotEmpty) return '草稿：${draft.trim()}';
    final last = _previews[peer];
    if (last == null) return _stateLabel(contact['Status'] as String);
    final file = last['File'];
    final body = file is Map
        ? '[文件] ${file['Name']}'
        : (last['Text'] as String? ?? '');
    return "${last['Direction'] == 'outgoing' ? '我：' : ''}${body.replaceAll(RegExp(r'[\r\n]+'), ' ')}";
  }

  String _messageKey(Json m) =>
      "${m['Author'] ?? ''}:${m['ID']}:${m['Direction']}";
  List<Json> get _visibleMessages {
    final seen = <String>{};
    return [
      ..._messages,
      ..._older,
    ].where((m) => seen.add(_messageKey(m))).toList();
  }

  Future<void> _loadOlder() async {
    if (_loadingOlder || !_hasOlder || _peer == null || _engine == null) return;
    final peer = _peer;
    final engine = _engine;
    setState(() => _loadingOlder = true);
    try {
      final page = _rows(
        await engine!.call('history', {
          'peer': peer,
          'limit': _historyLimit,
          'offset': _visibleMessages.length,
        }),
      );
      if (mounted && _peer == peer && _engine == engine) {
        setState(() {
          _older = [..._older, ...page];
          _hasOlder = page.length >= _historyLimit;
        });
      }
    } catch (e) {
      if (mounted && _engine == engine) setState(() => _error = e.toString());
    } finally {
      if (mounted && _engine == engine) setState(() => _loadingOlder = false);
    }
  }

  String _chatTime(dynamic timestamp) {
    if (timestamp is! int || timestamp <= 0) return '';
    final t = DateTime.fromMillisecondsSinceEpoch(timestamp).toLocal();
    final now = DateTime.now();
    String two(int n) => n.toString().padLeft(2, '0');
    return "${t.year == now.year && t.month == now.month && t.day == now.day ? '' : '${two(t.month)}-${two(t.day)} '}${two(t.hour)}:${two(t.minute)}";
  }

  String _sizeLabel(dynamic bytes) {
    final n = bytes is num ? bytes.toDouble() : 0.0;
    if (n >= 1048576) return "${(n / 1048576).toStringAsFixed(1)} MiB";
    if (n >= 1024) return "${(n / 1024).toStringAsFixed(1)} KiB";
    return "${n.toInt()} B";
  }

  Widget _sidebar({bool compact = false}) {
    final theme = Theme.of(context), colors = Theme.of(context).colorScheme;
    final query = _conversationSearch.text.trim().toLowerCase();
    final visible =
        _contacts.where((c) {
          final p = c['Peer'] as String;
          return (!_unreadOnly ||
                  (_conversationIndex[p]?['Unread'] as int? ?? 0) > 0) &&
              (p.toLowerCase().contains(query) ||
                  _alias(p).toLowerCase().contains(query));
        }).toList()..sort((a, b) {
          final ap = a['Peer'] as String, bp = b['Peer'] as String;
          if (_pinned(ap) != _pinned(bp)) return _pinned(ap) ? -1 : 1;
          final ta = _conversationIndex[ap]?['LastTimestamp'] as int? ?? 0;
          final tb = _conversationIndex[bp]?['LastTimestamp'] as int? ?? 0;
          return tb == ta ? ap.compareTo(bp) : tb.compareTo(ta);
        });
    return Container(
      width: compact ? double.infinity : 300,
      color: colors.surface,
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          Padding(
            padding: const EdgeInsets.fromLTRB(18, 18, 10, 12),
            child: Row(
              children: [
                Expanded(
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        '会话',
                        style: theme.textTheme.headlineSmall?.copyWith(
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                      Text(
                        '${_contacts.length} 位联系人',
                        style: theme.textTheme.labelSmall?.copyWith(
                          color: colors.onSurfaceVariant,
                        ),
                      ),
                    ],
                  ),
                ),
                IconButton(
                  tooltip: '生成好友邀请',
                  onPressed: _busy || !_managedAuthority
                      ? null
                      : () => _deviceAction('friend_code'),
                  icon: const Icon(Icons.ios_share),
                ),
                IconButton.filledTonal(
                  tooltip: '导入签名邀请',
                  onPressed: _busy
                      ? null
                      : () => _deviceAction('invite_import'),
                  icon: const Icon(Icons.person_add_alt_1),
                ),
              ],
            ),
          ),
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 14),
            child: TextField(
              controller: _conversationSearch,
              onChanged: (_) => setState(() {}),
              decoration: InputDecoration(
                hintText: '搜索联系人或备注',
                prefixIcon: const Icon(Icons.search, size: 19),
                isDense: true,
                suffixIcon: _conversationSearch.text.isEmpty
                    ? null
                    : IconButton(
                        tooltip: '清除搜索',
                        onPressed: () => setState(_conversationSearch.clear),
                        icon: const Icon(Icons.close, size: 17),
                      ),
              ),
            ),
          ),
          Padding(
            padding: const EdgeInsets.fromLTRB(14, 10, 14, 6),
            child: Wrap(
              spacing: 8,
              children: [
                ChoiceChip(
                  label: const Text('全部'),
                  selected: !_unreadOnly,
                  onSelected: (_) => setState(() => _unreadOnly = false),
                ),
                ChoiceChip(
                  label: Text(_totalUnread > 0 ? '未读 $_totalUnread' : '未读'),
                  selected: _unreadOnly,
                  onSelected: (_) => setState(() => _unreadOnly = true),
                ),
              ],
            ),
          ),
          Expanded(
            child: visible.isEmpty
                ? ChatEmptyState(
                    icon: _contacts.isEmpty
                        ? Icons.people_outline
                        : Icons.search_off,
                    title: _contacts.isEmpty
                        ? (compact ? '开始安全聊天' : '还没有联系人')
                        : '没有匹配的会话',
                    description: _contacts.isEmpty
                        ? '通过已核验的签名邀请添加好友。'
                        : '可以清除搜索或切换到全部会话。',
                    actions: _contacts.isEmpty
                        ? [
                            TextButton(
                              onPressed: _busy
                                  ? null
                                  : () => _deviceAction('invite_import'),
                              child: Text(compact ? '导入邀请开始聊天' : '添加联系人'),
                            ),
                          ]
                        : [],
                  )
                : ListView.builder(
                    padding: const EdgeInsets.fromLTRB(8, 4, 8, 12),
                    itemCount: visible.length,
                    itemBuilder: (_, i) {
                      final c = visible[i], p = c['Peer'] as String;
                      final index = _conversationIndex[p] ?? {};
                      final unread = index['Unread'] as int? ?? 0;
                      final selected = p == _peer;
                      return Padding(
                        padding: const EdgeInsets.only(bottom: 3),
                        child: Material(
                          color: selected
                              ? colors.primaryContainer.withValues(alpha: .8)
                              : Colors.transparent,
                          borderRadius: BorderRadius.circular(12),
                          child: InkWell(
                            key: ValueKey('conversation-$p'),
                            borderRadius: BorderRadius.circular(12),
                            onTap: _busy ? null : () => _selectConversation(p),
                            child: Padding(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 10,
                                vertical: 12,
                              ),
                              child: Row(
                                children: [
                                  ChatAvatar(id: p, alias: _alias(p), size: 44),
                                  const SizedBox(width: 11),
                                  Expanded(
                                    child: Column(
                                      crossAxisAlignment:
                                          CrossAxisAlignment.start,
                                      children: [
                                        Row(
                                          children: [
                                            Expanded(
                                              child: Text(
                                                _contactName(p),
                                                overflow: TextOverflow.ellipsis,
                                                maxLines: 1,
                                                style: theme
                                                    .textTheme
                                                    .bodyMedium
                                                    ?.copyWith(
                                                      fontWeight:
                                                          FontWeight.w700,
                                                    ),
                                              ),
                                            ),
                                            if (_muted(p))
                                              Icon(
                                                Icons
                                                    .notifications_off_outlined,
                                                size: 13,
                                                color: colors.onSurfaceVariant,
                                              ),
                                            if (_pinned(p))
                                              Icon(
                                                Icons.push_pin,
                                                size: 13,
                                                color: colors.onSurfaceVariant,
                                              ),
                                          ],
                                        ),
                                        const SizedBox(height: 4),
                                        Text(
                                          _preview(p, c),
                                          maxLines: 1,
                                          overflow: TextOverflow.ellipsis,
                                          style: theme.textTheme.bodySmall
                                              ?.copyWith(
                                                color: colors.onSurfaceVariant,
                                              ),
                                        ),
                                      ],
                                    ),
                                  ),
                                  const SizedBox(width: 6),
                                  Column(
                                    crossAxisAlignment: CrossAxisAlignment.end,
                                    children: [
                                      Text(
                                        _chatTime(index['LastTimestamp']),
                                        style: theme.textTheme.labelSmall
                                            ?.copyWith(
                                              color: colors.onSurfaceVariant,
                                              fontSize: 10,
                                            ),
                                      ),
                                      const SizedBox(height: 5),
                                      if (unread > 0)
                                        Badge(
                                          label: Text(
                                            unread > 99 ? '99+' : '$unread',
                                          ),
                                        )
                                      else if (c['Status'] != 'active')
                                        Icon(
                                          Icons.shield_outlined,
                                          size: 15,
                                          color: colors.onSurfaceVariant,
                                        )
                                      else
                                        const SizedBox(height: 16),
                                    ],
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
        ],
      ),
    );
  }

  Widget _conversationDetails(String peer, bool active, {VoidCallback? close}) {
    final theme = Theme.of(context), c = theme.colorScheme;
    final files = _files.where((f) => f['Peer'] == peer).toList();
    return Material(
      color: c.surface,
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(18),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            Row(
              children: [
                Expanded(
                  child: Text(
                    '会话详情',
                    style: theme.textTheme.titleMedium?.copyWith(
                      fontWeight: FontWeight.w700,
                    ),
                  ),
                ),
                IconButton(
                  tooltip: '关闭详情',
                  onPressed:
                      close ?? () => setState(() => _detailsOpen = false),
                  icon: const Icon(Icons.close),
                ),
              ],
            ),
            const SizedBox(height: 18),
            Center(
              child: ChatAvatar(id: peer, alias: _alias(peer), size: 74),
            ),
            const SizedBox(height: 12),
            Text(
              _contactName(peer),
              textAlign: TextAlign.center,
              style: theme.textTheme.titleMedium?.copyWith(
                fontWeight: FontWeight.w700,
              ),
            ),
            const SizedBox(height: 5),
            Text(
              active ? '签名联系人已验证' : '当前授权不可用',
              textAlign: TextAlign.center,
              style: theme.textTheme.bodySmall?.copyWith(
                color: c.onSurfaceVariant,
              ),
            ),
            const SizedBox(height: 22),
            Text('完整 Peer ID', style: theme.textTheme.labelMedium),
            const SizedBox(height: 6),
            SelectableText(peer, style: theme.textTheme.bodySmall),
            Align(
              alignment: Alignment.centerLeft,
              child: TextButton.icon(
                onPressed: () => Clipboard.setData(ClipboardData(text: peer)),
                icon: const Icon(Icons.copy, size: 16),
                label: const Text('复制完整 ID'),
              ),
            ),
            const Divider(),
            ListTile(
              contentPadding: EdgeInsets.zero,
              leading: const Icon(Icons.edit_outlined),
              title: const Text('本地备注'),
              subtitle: const Text('不改变签名身份'),
              onTap: _busy
                  ? null
                  : () {
                      close?.call();
                      unawaited(_renameContact(peer));
                    },
            ),
            ListTile(
              contentPadding: EdgeInsets.zero,
              leading: const Icon(Icons.push_pin_outlined),
              title: Text(_pinned(peer) ? '取消置顶' : '置顶会话'),
              onTap: _busy
                  ? null
                  : () {
                      close?.call();
                      unawaited(_pinContact(peer));
                    },
            ),
            ListTile(
              contentPadding: EdgeInsets.zero,
              leading: Icon(
                _muted(peer)
                    ? Icons.notifications_off_outlined
                    : Icons.notifications_outlined,
              ),
              title: Text(_muted(peer) ? '取消消息静音' : '消息静音'),
              subtitle: const Text('只影响本设备系统通知，仍接收消息'),
              onTap: _busy
                  ? null
                  : () {
                      close?.call();
                      unawaited(_toggleMute(peer));
                    },
            ),
            const Divider(),
            ListTile(
              contentPadding: EdgeInsets.zero,
              leading: const Icon(Icons.folder_copy_outlined),
              title: Text('共享文件（${files.length}）'),
              onTap: () {
                close?.call();
                setState(() {
                  _fileFilter = 'all';
                  _filePeer = peer;
                  _fileSearch.clear();
                });
                _chatTabs.index = 1;
              },
            ),
            ListTile(
              contentPadding: EdgeInsets.zero,
              leading: Icon(
                active ? Icons.block : Icons.refresh,
                color: active ? c.error : c.onSurfaceVariant,
              ),
              title: Text(active ? '屏蔽联系人' : '重新启用联系人'),
              onTap: _busy
                  ? null
                  : () {
                      close?.call();
                      unawaited(_block(!active));
                    },
            ),
            const SizedBox(height: 10),
            Text(
              '备注、置顶和已读状态仅用于本设备。可信身份以完整 Peer ID 和有效签名授权为准。',
              style: theme.textTheme.bodySmall?.copyWith(
                color: c.onSurfaceVariant,
                height: 1.5,
              ),
            ),
          ],
        ),
      ),
    );
  }

  void _showDetails(String peer, bool active, bool wide) {
    if (wide) {
      setState(() => _detailsOpen = !_detailsOpen);
      return;
    }
    showDialog<void>(
      context: context,
      builder: (ctx) => Dialog(
        child: SizedBox(
          width: 370,
          child: _conversationDetails(
            peer,
            active,
            close: () => Navigator.pop(ctx),
          ),
        ),
      ),
    );
  }

  Widget _messageBubble(Json m, String peer, bool active) {
    final theme = Theme.of(context), c = theme.colorScheme;
    final outgoing = m['Direction'] == 'outgoing', file = m['File'];
    final status = m['Status'] as String;
    final tone = outgoing ? c.primaryContainer : c.surface;
    final transfer = file is Map
        ? _files
              .where((f) => f['ID'] == file['ID'] && f['Peer'] == peer)
              .firstOrNull
        : null;
    final delivered = [
      'delivered',
      'delivered_all',
      'delivered_some',
    ].contains(status);
    final statusIcon = delivered
        ? Icons.done_all
        : ['stored', 'stored_awaiting_receipt'].contains(status)
        ? Icons.cloud_done_outlined
        : status == 'expired'
        ? Icons.error_outline
        : Icons.schedule;
    final metaStyle = theme.textTheme.labelSmall?.copyWith(
      color: c.onSurfaceVariant,
      fontSize: 11,
    );
    return Align(
      alignment: outgoing ? Alignment.centerRight : Alignment.centerLeft,
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 540),
        child: Container(
          key: ValueKey('message-${_messageKey(m)}'),
          margin: const EdgeInsets.only(bottom: 9),
          padding: const EdgeInsets.fromLTRB(14, 11, 14, 8),
          decoration: BoxDecoration(
            color: tone,
            border: outgoing
                ? null
                : Border.all(color: c.outlineVariant.withValues(alpha: .55)),
            borderRadius: BorderRadius.only(
              topLeft: const Radius.circular(16),
              topRight: const Radius.circular(16),
              bottomLeft: Radius.circular(outgoing ? 16 : 4),
              bottomRight: Radius.circular(outgoing ? 4 : 16),
            ),
          ),
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              if (file is Map) ...[
                Row(
                  mainAxisSize: MainAxisSize.min,
                  children: [
                    Container(
                      width: 42,
                      height: 42,
                      decoration: BoxDecoration(
                        color: c.primary.withValues(alpha: .11),
                        borderRadius: BorderRadius.circular(12),
                      ),
                      child: Icon(Icons.description_outlined, color: c.primary),
                    ),
                    const SizedBox(width: 12),
                    Flexible(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            file['Name'] as String? ?? '文件',
                            maxLines: 2,
                            overflow: TextOverflow.ellipsis,
                            style: theme.textTheme.bodyMedium?.copyWith(
                              fontWeight: FontWeight.w700,
                            ),
                          ),
                          Text(_sizeLabel(file['Size']), style: metaStyle),
                        ],
                      ),
                    ),
                  ],
                ),
                if (transfer != null &&
                    ['accepted', 'caching'].contains(transfer['State'])) ...[
                  const SizedBox(height: 8),
                  LinearProgressIndicator(
                    value:
                        ((transfer['Chunks'] as int? ?? 0) /
                                max(
                                  1,
                                  transfer['TotalChunks'] as int? ??
                                      ((transfer['Size'] as int? ?? 0) +
                                              65535) ~/
                                          65536,
                                ))
                            .clamp(0.0, 1.0),
                  ),
                ],
                if (!outgoing && transfer == null)
                  TextButton(
                    onPressed: _busy || !active ? null : () => _accept(m),
                    child: const Text('接受文件'),
                  ),
                if (transfer != null &&
                    !outgoing &&
                    ['received', 'confirmed'].contains(transfer['State']))
                  TextButton.icon(
                    onPressed: _busy ? null : () => _saveFile(transfer),
                    icon: const Icon(Icons.download, size: 17),
                    label: const Text('另存为'),
                  ),
                if (transfer != null)
                  Text(
                    _stateLabel(transfer['State'] as String),
                    style: metaStyle,
                  ),
              ] else
                SelectableText(
                  m['Text'] as String? ?? '',
                  style: theme.textTheme.bodyMedium?.copyWith(
                    height: 1.45,
                    fontSize: 14.5,
                    color: outgoing ? c.onPrimaryContainer : c.onSurface,
                  ),
                ),
              const SizedBox(height: 6),
              Wrap(
                spacing: 6,
                crossAxisAlignment: WrapCrossAlignment.center,
                children: [
                  Text(_chatTime(m['Timestamp']), style: metaStyle),
                  if (outgoing) ...[
                    Tooltip(
                      message: delivered
                          ? '已获得接收设备的签名送达回执，不代表对方已读'
                          : _stateLabel(status),
                      child: Icon(
                        statusIcon,
                        size: 15,
                        color: delivered ? c.primary : c.onSurfaceVariant,
                      ),
                    ),
                    Text(
                      (file is Map ? '邀请：' : '') + _stateLabel(status),
                      style: metaStyle,
                    ),
                    if (m['ExpectedDevices'] != null)
                      Text(
                        "${m['DeliveredDevices'] ?? 0}/${m['ExpectedDevices']} 台",
                        style: metaStyle,
                      ),
                    if ((m['StoredDevices'] as int? ?? 0) > 0)
                      Text("暂存 ${m['StoredDevices']} 台", style: metaStyle),
                  ],
                ],
              ),
            ],
          ),
        ),
      ),
    );
  }

  Widget _conversation({bool compact = false, bool wideDetails = false}) {
    final peer = _peer;
    final theme = Theme.of(context), c = theme.colorScheme;
    if (peer == null) {
      return ChatEmptyState(
        icon: Icons.forum_outlined,
        title: _contacts.isEmpty ? '开始安全聊天' : '选择联系人开始聊天',
        description: '交换签名好友邀请，即可在已授权设备间安全聊天。',
        actions: [
          if (_runtime['Running'] != true)
            FilledButton.tonalIcon(
              onPressed: _busy ? null : _quickNetwork,
              icon: const Icon(Icons.wifi_find),
              label: const Text('快速联网'),
            ),
          FilledButton.icon(
            onPressed: _busy ? null : () => _deviceAction('invite_import'),
            icon: const Icon(Icons.person_add_alt),
            label: const Text('导入邀请开始聊天'),
          ),
          TextButton.icon(
            onPressed: _busy ? null : () => _deviceAction('my_card'),
            icon: const Icon(Icons.qr_code_2),
            label: const Text('我的账户名片'),
          ),
          if (_managedAuthority)
            TextButton(
              onPressed: _busy ? null : () => _deviceAction('friend_code'),
              child: const Text('生成好友邀请'),
            ),
        ],
      );
    }
    final active =
        !_authorityOnly &&
        _deviceMode['Active'] == true &&
        _contacts.any((v) => v['Peer'] == peer && v['Status'] == 'active');
    final all = _visibleMessages;
    final query = _messageSearch.text.trim().toLowerCase();
    final messages = query.isEmpty
        ? all
        : all
              .where(
                (m) =>
                    ('${m['Text']} ${(m['File'] is Map) ? m['File']['Name'] : ''}')
                        .toLowerCase()
                        .contains(query),
              )
              .toList();
    return Column(
      children: [
        Container(
          color: c.surface,
          padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 9),
          child: Row(
            children: [
              if (compact)
                IconButton(
                  tooltip: '返回会话列表',
                  onPressed: _busy ? null : () => _switchConversation(null),
                  icon: const Icon(Icons.arrow_back),
                ),
              ChatAvatar(id: peer, alias: _alias(peer), size: 42),
              const SizedBox(width: 11),
              Expanded(
                child: InkWell(
                  onTap: () => _showDetails(peer, active, wideDetails),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      Text(
                        _contactName(peer),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                        style: theme.textTheme.titleMedium?.copyWith(
                          fontWeight: FontWeight.w700,
                        ),
                      ),
                      Row(
                        children: [
                          Icon(
                            active
                                ? Icons.verified_user_outlined
                                : Icons.shield_outlined,
                            size: 13,
                            color: active ? c.primary : c.onSurfaceVariant,
                          ),
                          const SizedBox(width: 5),
                          Flexible(
                            child: Text(
                              active ? '签名身份已验证' : '当前授权不可用',
                              overflow: TextOverflow.ellipsis,
                              style: theme.textTheme.labelSmall?.copyWith(
                                color: c.onSurfaceVariant,
                              ),
                            ),
                          ),
                        ],
                      ),
                    ],
                  ),
                ),
              ),
              IconButton(
                tooltip: '搜索聊天记录',
                onPressed: () => setState(() {
                  _searchingMessages = !_searchingMessages;
                  if (!_searchingMessages) _messageSearch.clear();
                }),
                icon: const Icon(Icons.search),
              ),
              IconButton(
                tooltip: '会话详情',
                onPressed: () => _showDetails(peer, active, wideDetails),
                icon: const Icon(Icons.info_outline),
              ),
              PopupMenuButton<String>(
                tooltip: '更多会话操作',
                enabled: !_busy,
                onSelected: (v) {
                  if (v == 'rename') unawaited(_renameContact(peer));
                  if (v == 'pin') unawaited(_pinContact(peer));
                  if (v == 'mute') unawaited(_toggleMute(peer));
                  if (v == 'copy') {
                    unawaited(Clipboard.setData(ClipboardData(text: peer)));
                  }
                  if (v == 'block' || v == 'reopen') {
                    unawaited(_block(v == 'reopen'));
                  }
                },
                itemBuilder: (_) => [
                  const PopupMenuItem(value: 'rename', child: Text('编辑本地备注')),
                  PopupMenuItem(
                    value: 'pin',
                    child: Text(_pinned(peer) ? '取消置顶' : '置顶会话'),
                  ),
                  PopupMenuItem(
                    value: 'mute',
                    child: Text(_muted(peer) ? '取消消息静音' : '消息静音'),
                  ),
                  const PopupMenuItem(
                    value: 'copy',
                    child: Text('复制完整 Peer ID'),
                  ),
                  const PopupMenuDivider(),
                  const PopupMenuItem(value: 'block', child: Text('屏蔽')),
                  const PopupMenuItem(value: 'reopen', child: Text('重新启用')),
                ],
              ),
            ],
          ),
        ),
        const Divider(),
        if (_searchingMessages)
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 9, 16, 5),
            child: TextField(
              controller: _messageSearch,
              onChanged: (_) => setState(() {}),
              decoration: InputDecoration(
                prefixIcon: const Icon(Icons.search),
                hintText: '搜索已加载消息',
                isDense: true,
                suffixIcon: IconButton(
                  tooltip: '关闭消息搜索',
                  onPressed: () => setState(() {
                    _searchingMessages = false;
                    _messageSearch.clear();
                  }),
                  icon: const Icon(Icons.close),
                ),
              ),
            ),
          ),
        Expanded(
          child: messages.isEmpty && (all.isEmpty || !_hasOlder)
              ? ChatEmptyState(
                  icon: query.isEmpty ? Icons.lock_outline : Icons.search_off,
                  title: query.isEmpty ? '开始你们的对话' : '未找到匹配消息',
                  description: query.isEmpty
                      ? '消息在设备间加密传输。节点未启动时也可排队发送。'
                      : '搜索范围仅包含当前已加载的本地历史。',
                )
              : ListView.builder(
                  key: ValueKey('history-$peer'),
                  reverse: true,
                  padding: const EdgeInsets.fromLTRB(18, 16, 18, 14),
                  itemCount: messages.length + (_hasOlder ? 1 : 0),
                  itemBuilder: (_, i) {
                    if (i == messages.length) {
                      return Center(
                        child: TextButton(
                          onPressed: _loadingOlder || all.isEmpty
                              ? null
                              : _loadOlder,
                          child: Text(_loadingOlder ? '加载中…' : '加载更早的消息'),
                        ),
                      );
                    }
                    final m = messages[i], day = _dateLabel(m['Timestamp']);
                    final newDay =
                        day.isNotEmpty &&
                        (i == messages.length - 1 ||
                            _dateLabel(messages[i + 1]['Timestamp']) != day);
                    return Column(
                      children: [
                        if (newDay)
                          Center(
                            child: Container(
                              margin: const EdgeInsets.only(
                                top: 10,
                                bottom: 15,
                              ),
                              padding: const EdgeInsets.symmetric(
                                horizontal: 12,
                                vertical: 5,
                              ),
                              decoration: BoxDecoration(
                                color: c.surfaceContainerHigh,
                                borderRadius: BorderRadius.circular(20),
                              ),
                              child: Text(
                                day,
                                style: theme.textTheme.labelSmall?.copyWith(
                                  color: c.onSurfaceVariant,
                                ),
                              ),
                            ),
                          ),
                        _messageBubble(m, peer, active),
                      ],
                    );
                  },
                ),
        ),
        const Divider(),
        Container(
          color: c.surface,
          padding: const EdgeInsets.fromLTRB(13, 9, 13, 10),
          child: Column(
            children: [
              if (!active)
                Padding(
                  padding: const EdgeInsets.only(bottom: 7),
                  child: Text(
                    '当前联系人授权不可用，无法发送新消息。',
                    style: theme.textTheme.labelSmall?.copyWith(color: c.error),
                  ),
                ),
              Row(
                crossAxisAlignment: CrossAxisAlignment.end,
                children: [
                  IconButton(
                    tooltip: '发送文件',
                    onPressed: _busy || !active ? null : _sendFile,
                    icon: const Icon(Icons.attach_file),
                  ),
                  const SizedBox(width: 4),
                  Expanded(
                    child: CallbackShortcuts(
                      bindings: {
                        const SingleActivator(
                          LogicalKeyboardKey.enter,
                          meta: true,
                        ): () {
                          if (active &&
                              !_busy &&
                              _message.value.composing.isCollapsed) {
                            unawaited(_send());
                          }
                        },
                        const SingleActivator(
                          LogicalKeyboardKey.enter,
                          control: true,
                        ): () {
                          if (active &&
                              !_busy &&
                              _message.value.composing.isCollapsed) {
                            unawaited(_send());
                          }
                        },
                      },
                      child: TextField(
                        controller: _message,
                        focusNode: _composerFocus,
                        enabled: active && !_busy,
                        minLines: 1,
                        maxLines: 5,
                        onChanged: (_) => setState(() {}),
                        decoration: const InputDecoration(
                          hintText: '输入消息，离线时自动排队',
                          isDense: true,
                        ),
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  FilledButton(
                    onPressed: _busy || !active || _message.text.trim().isEmpty
                        ? null
                        : _send,
                    child: const Text('发送'),
                  ),
                ],
              ),
              Padding(
                padding: const EdgeInsets.only(top: 6, left: 48),
                child: Row(
                  children: [
                    Expanded(
                      child: Text(
                        Platform.isMacOS
                            ? '⌘ + Enter 发送 · Enter 换行'
                            : 'Ctrl + Enter 发送 · Enter 换行',
                        style: theme.textTheme.labelSmall?.copyWith(
                          color: c.onSurfaceVariant,
                          fontSize: 10,
                        ),
                        maxLines: 1,
                        overflow: TextOverflow.ellipsis,
                      ),
                    ),
                    Text(
                      '${utf8.encode(_message.text).length}/4096 B',
                      style: theme.textTheme.labelSmall?.copyWith(
                        color: utf8.encode(_message.text).length > 4096
                            ? c.error
                            : c.onSurfaceVariant,
                        fontSize: 10,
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

  Future<void> _configureStorage() => _action(() async {
    final state = _map(await _call('file_settings'));
    if (!mounted) return;
    final limits = _map(state['Limits']), hard = _map(state['HardLimits']);
    final max = TextEditingController(
      text: '${(limits['maxBytes'] as int) ~/ 1024}',
    );
    final total = TextEditingController(
      text: '${(limits['totalBytes'] as int) ~/ 1024}',
    );
    final count = TextEditingController(text: '${limits['maxFiles']}');
    final route = DialogRoute<Json>(
      context: context,
      builder: (ctx) {
        String? error;
        return StatefulBuilder(
          builder: (ctx, update) => AlertDialog(
            scrollable: true,
            title: const Text('本账户文件存储配额'),
            content: SizedBox(
              width: 460,
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: [
                  Text(
                    '当前预留 ${_sizeLabel(state['ReservedBytes'])} · ${state['ActiveFiles']} 个活跃文件。降低配额不会删除已有内容，只限制新增传输及接力。',
                  ),
                  const SizedBox(height: 12),
                  TextField(
                    controller: max,
                    keyboardType: TextInputType.number,
                    decoration: InputDecoration(
                      labelText: '单文件上限（KiB）',
                      helperText:
                          '协议最大 ${(hard['maxBytes'] as int) ~/ 1024} KiB',
                    ),
                  ),
                  const SizedBox(height: 10),
                  TextField(
                    controller: total,
                    keyboardType: TextInputType.number,
                    decoration: InputDecoration(
                      labelText: '总预留上限（KiB）',
                      helperText:
                          '协议最大 ${(hard['totalBytes'] as int) ~/ 1024} KiB',
                    ),
                  ),
                  const SizedBox(height: 10),
                  TextField(
                    controller: count,
                    keyboardType: TextInputType.number,
                    decoration: InputDecoration(
                      labelText: '活跃文件数上限',
                      helperText: '1–${hard['maxFiles']}',
                    ),
                  ),
                  if (error != null) Text(error!),
                ],
              ),
            ),
            actions: [
              TextButton(
                onPressed: () => Navigator.pop(ctx),
                child: const Text('取消'),
              ),
              FilledButton(
                onPressed: () {
                  final m = int.tryParse(max.text),
                      t = int.tryParse(total.text),
                      n = int.tryParse(count.text);
                  if (m == null ||
                      t == null ||
                      n == null ||
                      m < 1 ||
                      t < m ||
                      n < 1 ||
                      m > (hard['maxBytes'] as int) ~/ 1024 ||
                      t > (hard['totalBytes'] as int) ~/ 1024 ||
                      n > (hard['maxFiles'] as int)) {
                    update(() => error = '请输入符合范围的整数');
                    return;
                  }
                  Navigator.pop(ctx, {
                    'maxBytes': m * 1024,
                    'totalBytes': t * 1024,
                    'maxFiles': n,
                  });
                },
                child: const Text('保存'),
              ),
            ],
          ),
        );
      },
    );
    final selected = await Navigator.of(
      context,
      rootNavigator: true,
    ).push(route);
    await route.completed;
    max.dispose();
    total.dispose();
    count.dispose();
    if (selected == null) return;
    final updated = _map(await _call('file_settings', {'limits': selected}));
    if (mounted) setState(() => _fileSettings = updated);
  });

  Future<void> _purgeFile(Json f) => _action(() async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('清理本地文件？'),
        content: Text(
          '将删除本设备保存的“${f['Name']}”密文分块，保留历史及签名回执。请先另存需要的文件。不会删除其他设备或已导出的文件。',
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx, false),
            child: const Text('取消'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, true),
            child: const Text('确认清理'),
          ),
        ],
      ),
    );
    if (ok != true) return;
    await _call('file_purge', {'peer': f['Peer'], 'transfer': f['ID']});
    await _refresh();
    final storage = _map(await _call('file_settings'));
    if (mounted) setState(() => _fileSettings = storage);
  });

  Widget _filePanel() {
    final files = _files
        .where(
          (f) =>
              (_filePeer == null || f['Peer'] == _filePeer) &&
              ('${f['Name']} ${_contactName(f['Peer'] as String)} ${f['Peer']}')
                  .toLowerCase()
                  .contains(_fileSearch.text.trim().toLowerCase()),
        )
        .where(
          (f) =>
              _fileFilter == 'all' ||
              (_fileFilter == 'incoming' && f['Direction'] == 'incoming') ||
              (_fileFilter == 'outgoing' && f['Direction'] == 'outgoing') ||
              (_fileFilter == 'complete' &&
                  [
                    'confirmed',
                    'received',
                    'delivered',
                    'delivered_all',
                    'purged',
                  ].contains(f['State'])),
        )
        .toList();
    return Column(
      children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(24, 20, 24, 8),
          child: Row(
            children: [
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      '文件管理',
                      style: Theme.of(context).textTheme.headlineSmall
                          ?.copyWith(fontWeight: FontWeight.w700),
                    ),
                    Text(
                      '${_files.length} 个文件 · 按传输状态管理本地内容',
                      style: Theme.of(context).textTheme.bodySmall,
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
        Padding(
          padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 5),
          child: TextField(
            controller: _fileSearch,
            onChanged: (_) => setState(() {}),
            decoration: InputDecoration(
              prefixIcon: const Icon(Icons.search),
              hintText: '搜索文件名或联系人',
              isDense: true,
              suffixIcon: _fileSearch.text.isEmpty
                  ? null
                  : IconButton(
                      tooltip: '清除文件搜索',
                      onPressed: () => setState(_fileSearch.clear),
                      icon: const Icon(Icons.close),
                    ),
            ),
          ),
        ),
        if (_filePeer != null)
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 20, vertical: 3),
            child: Align(
              alignment: Alignment.centerLeft,
              child: InputChip(
                label: Text('联系人：${_contactName(_filePeer!)}'),
                onDeleted: () => setState(() => _filePeer = null),
              ),
            ),
          ),
        Padding(
          padding: const EdgeInsets.all(12),
          child: Row(
            children: [
              Expanded(
                child: Wrap(
                  spacing: 8,
                  runSpacing: 6,
                  children: [
                    for (final item in [
                      ('all', '全部'),
                      ('incoming', '接收'),
                      ('outgoing', '发送'),
                      ('complete', '已完成'),
                    ])
                      ChoiceChip(
                        label: Text(item.$2),
                        selected: _fileFilter == item.$1,
                        onSelected: (_) =>
                            setState(() => _fileFilter = item.$1),
                      ),
                  ],
                ),
              ),
              IconButton(
                tooltip: '文件存储配额',
                onPressed: _busy ? null : _configureStorage,
                icon: const Icon(Icons.storage),
              ),
            ],
          ),
        ),
        if (_fileSettings['Limits'] is Map)
          Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16),
            child: Align(
              alignment: Alignment.centerLeft,
              child: Text(
                '新增文件上限 ${_sizeLabel(_fileSettings['Limits']['maxBytes'])} · 总预留上限 ${_sizeLabel(_fileSettings['Limits']['totalBytes'])}',
              ),
            ),
          ),
        Expanded(
          child: files.isEmpty
              ? const ChatEmptyState(
                  icon: Icons.folder_open_outlined,
                  title: '暂无匹配文件',
                  description: '从聊天窗口发送或接收文件后，传输进度和本地归档将在此显示。',
                )
              : ListView.builder(
                  padding: const EdgeInsets.all(16),
                  itemCount: files.length,
                  itemBuilder: (_, i) {
                    final f = files[i], state = f['State'] as String;
                    final incoming = f['Direction'] == 'incoming';
                    final count = f['Chunks'] as int? ?? 0;
                    final total =
                        f['TotalChunks'] as int? ??
                        (((f['Size'] as int? ?? 0) + 65535) ~/ 65536);
                    return Card(
                      child: Padding(
                        padding: const EdgeInsets.all(12),
                        child: Column(
                          crossAxisAlignment: CrossAxisAlignment.start,
                          children: [
                            Row(
                              children: [
                                const Icon(
                                  Icons.insert_drive_file_outlined,
                                  size: 32,
                                ),
                                const SizedBox(width: 12),
                                Expanded(
                                  child: Column(
                                    crossAxisAlignment:
                                        CrossAxisAlignment.start,
                                    children: [
                                      Text(
                                        f['Name'] as String,
                                        maxLines: 2,
                                        overflow: TextOverflow.ellipsis,
                                        style: Theme.of(
                                          context,
                                        ).textTheme.titleMedium,
                                      ),
                                      Text(
                                        "${incoming ? '接收' : '发送'} · ${_sizeLabel(f['Size'])} · ${_stateLabel(state)}",
                                      ),
                                    ],
                                  ),
                                ),
                                if (incoming &&
                                    ['received', 'confirmed'].contains(state))
                                  IconButton.filledTonal(
                                    tooltip: '另存文件',
                                    onPressed: _busy
                                        ? null
                                        : () => _saveFile(f),
                                    icon: const Icon(Icons.download_outlined),
                                  ),
                                PopupMenuButton<String>(
                                  tooltip: '文件操作',
                                  enabled: !_busy,
                                  onSelected: (v) {
                                    if (v == 'save') unawaited(_saveFile(f));
                                    if (v == 'purge') unawaited(_purgeFile(f));
                                    if (v == 'cancel') {
                                      unawaited(
                                        _action(() async {
                                          await _call('file_cancel', {
                                            'peer': f['Peer'],
                                            'transfer': f['ID'],
                                          });
                                          await _refresh();
                                        }),
                                      );
                                    }
                                    if (v == 'copy') {
                                      unawaited(
                                        Clipboard.setData(
                                          ClipboardData(
                                            text: f['Name'] as String,
                                          ),
                                        ),
                                      );
                                    }
                                  },
                                  itemBuilder: (_) => [
                                    if (incoming &&
                                        [
                                          'received',
                                          'confirmed',
                                        ].contains(state))
                                      const PopupMenuItem(
                                        value: 'save',
                                        child: Text('另存为'),
                                      ),
                                    if (incoming && state == 'confirmed')
                                      const PopupMenuItem(
                                        value: 'purge',
                                        child: Text('清理本地已完成文件'),
                                      ),
                                    if ([
                                      'offered',
                                      'accepted',
                                      'delivered_some',
                                      'caching',
                                    ].contains(state))
                                      const PopupMenuItem(
                                        value: 'cancel',
                                        child: Text('取消传输'),
                                      ),
                                    const PopupMenuItem(
                                      value: 'copy',
                                      child: Text('复制文件名'),
                                    ),
                                  ],
                                ),
                              ],
                            ),
                            if (total > 0 && state != 'purged') ...[
                              const SizedBox(height: 8),
                              LinearProgressIndicator(
                                value: (count / total).clamp(0.0, 1.0),
                              ),
                              Text(
                                '本地分块 $count/$total · 暂存 ${f['StoredReplicas'] ?? 0} 份 · 同账户待取 ${f['SiblingStoredReplicas'] ?? 0} 份 · 接力缓存 ${f['CachedDevices'] ?? 0} 台',
                              ),
                            ],
                            if (f['ExpectedDevices'] != null)
                              Text(
                                '签名文件送达 ${f['DeliveredDevices'] ?? 0}/${f['ExpectedDevices']} 台设备',
                              ),
                          ],
                        ),
                      ),
                    );
                  },
                ),
        ),
      ],
    );
  }

  PreferredSizeWidget? _updateBanner() {
    final newer = _updates?.available;
    if (newer == null) return null;
    final colors = Theme.of(context).colorScheme;
    return PreferredSize(
      preferredSize: const Size.fromHeight(48),
      child: Material(
        color: colors.primaryContainer,
        child: SizedBox(
          height: 48,
          child: Padding(
            padding: const EdgeInsets.symmetric(horizontal: 16),
            child: Row(
              children: [
                Icon(Icons.system_update_alt, color: colors.onPrimaryContainer),
                const SizedBox(width: 10),
                Expanded(
                  child: Text(
                    '发现新版本 ${newer.tag}，建议更新',
                    maxLines: 1,
                    overflow: TextOverflow.ellipsis,
                    style: TextStyle(color: colors.onPrimaryContainer),
                  ),
                ),
                TextButton(onPressed: _showUpdates, child: const Text('查看更新')),
              ],
            ),
          ),
        ),
      ),
    );
  }

  Widget _updateButton() {
    final newer = _updates?.available;
    return IconButton(
      tooltip: newer == null ? '检查更新' : '发现新版本 ${newer.tag}',
      onPressed: _showUpdates,
      icon: Badge(
        isLabelVisible: newer != null,
        child: const Icon(Icons.system_update_alt),
      ),
    );
  }

  String _updateStatusText(UpdateController updates) =>
      switch (updates.status) {
        UpdateStatus.idle => '尚未检查更新',
        UpdateStatus.checking => '正在检查 GitHub 发布版本…',
        UpdateStatus.current => '未发现比当前版本更新的适用版本',
        UpdateStatus.available => '发现新版本 ${updates.available!.tag}',
        UpdateStatus.noRelease => '暂无适用的公开发布版本',
        UpdateStatus.failed => '检查失败，可能是网络不可用或 GitHub 限流。请稍后重试。',
      };

  Future<void> _openReleasePage(Uri uri) async {
    try {
      if (await launchUrl(uri, mode: LaunchMode.externalApplication)) return;
    } catch (_) {}
    await Clipboard.setData(ClipboardData(text: uri.toString()));
    if (mounted) {
      ScaffoldMessenger.of(
        context,
      ).showSnackBar(const SnackBar(content: Text('无法打开浏览器，已复制发布页面链接。')));
    }
  }

  Future<void> _showUpdates() async {
    final updates = _updates;
    if (updates == null) return;
    await showDialog<void>(
      context: context,
      builder: (ctx) => ListenableBuilder(
        listenable: updates,
        builder: (_, _) {
          final newer = updates.available;
          final theme = Theme.of(ctx);
          final checked = updates.lastChecked?.toLocal();
          final checkedText = checked == null
              ? null
              : '${checked.year}-${checked.month.toString().padLeft(2, '0')}-${checked.day.toString().padLeft(2, '0')} '
                    '${checked.hour.toString().padLeft(2, '0')}:${checked.minute.toString().padLeft(2, '0')}';
          return AlertDialog(
            title: const Text('软件更新'),
            content: SizedBox(
              width: 390,
              child: SingleChildScrollView(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      '当前版本  v$meshLetterVersion',
                      style: theme.textTheme.titleMedium,
                    ),
                    const SizedBox(height: 12),
                    if (updates.status == UpdateStatus.checking)
                      const LinearProgressIndicator(),
                    const SizedBox(height: 6),
                    Text(_updateStatusText(updates)),
                    if (newer != null && updates.status == UpdateStatus.failed)
                      Text('上次确认的新版本：${newer.tag}'),
                    if (checkedText != null)
                      Text(
                        '上次检查：$checkedText',
                        style: theme.textTheme.bodySmall,
                      ),
                    if (newer != null) ...[
                      const SizedBox(height: 12),
                      FilledButton.icon(
                        onPressed: () => _openReleasePage(newer.page),
                        icon: const Icon(Icons.open_in_new),
                        label: const Text('查看新版本'),
                      ),
                    ],
                    const SizedBox(height: 10),
                    const Divider(),
                    SwitchListTile(
                      contentPadding: EdgeInsets.zero,
                      title: const Text('自动检查更新'),
                      subtitle: const Text('应用启动时及运行期间每 24 小时检查一次'),
                      value: updates.automatic,
                      onChanged: updates.ready && !updates.saving
                          ? (value) => unawaited(updates.setAutomatic(value))
                          : null,
                    ),
                    if (updates.preferenceError != null)
                      Text(
                        updates.preferenceError!,
                        style: TextStyle(color: theme.colorScheme.error),
                      ),
                    Text(
                      '仅查询公开 GitHub Releases，不发送账户 ID、联系人、消息或密码。不会自动下载或安装。当前为源码预览版，更新请阅读发布说明。',
                      style: theme.textTheme.bodySmall,
                    ),
                  ],
                ),
              ),
            ),
            actions: [
              TextButton(
                onPressed: () => _openReleasePage(
                  Uri.https('github.com', '/FrazeWu/MeshLetter/releases'),
                ),
                child: const Text('发布记录'),
              ),
              TextButton(
                onPressed:
                    updates.ready && updates.status != UpdateStatus.checking
                    ? () => unawaited(updates.check())
                    : null,
                child: const Text('立即检查'),
              ),
              TextButton(
                onPressed: () => Navigator.pop(ctx),
                child: const Text('关闭'),
              ),
            ],
          );
        },
      ),
    );
  }

  Future<void> _showSettings() async {
    final account = _account;
    if (account == null) return;
    final theme = Theme.of(context), c = theme.colorScheme;
    final action = await showDialog<String>(
      context: context,
      builder: (ctx) {
        Widget section(String title) => Padding(
          padding: const EdgeInsets.fromLTRB(16, 18, 16, 5),
          child: Text(
            title,
            style: theme.textTheme.labelMedium?.copyWith(
              color: c.primary,
              fontWeight: FontWeight.w700,
            ),
          ),
        );
        Widget item(
          IconData icon,
          String title,
          String subtitle,
          String value,
        ) => ListTile(
          leading: Icon(icon),
          title: Text(title),
          subtitle: Text(subtitle),
          trailing: const Icon(Icons.chevron_right, size: 19),
          onTap: () => Navigator.pop(ctx, value),
        );
        return Dialog(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 540),
            child: SingleChildScrollView(
              padding: const EdgeInsets.all(16),
              child: Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.stretch,
                children: [
                  Row(
                    children: [
                      Expanded(
                        child: Text(
                          '设置',
                          style: theme.textTheme.headlineSmall?.copyWith(
                            fontWeight: FontWeight.w700,
                          ),
                        ),
                      ),
                      IconButton(
                        tooltip: '关闭设置',
                        onPressed: () => Navigator.pop(ctx),
                        icon: const Icon(Icons.close),
                      ),
                    ],
                  ),
                  const SizedBox(height: 12),
                  ListTile(
                    leading: ChatAvatar(
                      id: account['Peer'] as String,
                      alias: account['DisplayName'] as String? ?? '',
                      size: 48,
                    ),
                    title: Text(account['DisplayName'] as String? ?? '本地账户'),
                    subtitle: Text('已关联 $_deviceCount 台设备'),
                  ),
                  const Divider(),
                  section('外观'),
                  Padding(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 14,
                      vertical: 6,
                    ),
                    child: SegmentedButton<ThemeMode>(
                      segments: const [
                        ButtonSegment(
                          value: ThemeMode.system,
                          label: Text('跟随系统'),
                        ),
                        ButtonSegment(
                          value: ThemeMode.light,
                          label: Text('浅色'),
                        ),
                        ButtonSegment(value: ThemeMode.dark, label: Text('深色')),
                      ],
                      selected: {widget.themeMode},
                      onSelectionChanged: (m) =>
                          Navigator.pop(ctx, 'theme:${m.first.name}'),
                    ),
                  ),
                  section('消息与提醒'),
                  item(
                    Icons.notifications_outlined,
                    '消息通知',
                    _notificationPolicy.dnd
                        ? '勿扰模式已开启'
                        : (_notificationPolicy.enabled ? '系统通知已开启' : '系统通知未开启'),
                    'notifications',
                  ),
                  section('连接与传输'),
                  item(
                    Icons.wifi_find,
                    '快速联网',
                    '局域网自动连接或导入可信节点配置',
                    'quick_network',
                  ),
                  item(Icons.wifi, '网络配置', '监听、可信节点、NAT 穿透', 'network'),
                  item(
                    Icons.monitor_heart_outlined,
                    '实时网络状态',
                    '直连、中继、连接诊断',
                    'diagnostics',
                  ),
                  if (_accountMode)
                    item(
                      Icons.sync,
                      '账户自动同步',
                      _network['autoSync'] == true ? '已开启' : '未开启',
                      'sync',
                    ),
                  if (_accountMode)
                    item(
                      Icons.swap_horiz,
                      '文件接力',
                      _network['fileRelay'] == true ? '已开启' : '未开启',
                      'relay',
                    ),
                  item(
                    Icons.storage_outlined,
                    '文件存储配额',
                    '控制新增文件与本地缓存',
                    'storage',
                  ),
                  section('账户与隐私'),
                  item(
                    Icons.manage_accounts_outlined,
                    '账号管理',
                    '切换、注册或添加本地账号',
                    'accounts',
                  ),
                  item(
                    Icons.person_add_alt,
                    '导入签名邀请',
                    '通过可信渠道核对完整身份',
                    'invite',
                  ),
                  item(Icons.fingerprint, '复制我的 Peer ID', '用于身份核验', 'identity'),
                  if (_accountMode)
                    item(
                      Icons.verified_user_outlined,
                      '设备管理',
                      '已关联 $_deviceCount 台设备',
                      'devices',
                    ),
                  item(Icons.logout, '退出登录', '关闭本地账户会话', 'lock'),
                  if (_updates != null) ...[
                    section('关于'),
                    item(
                      Icons.system_update_alt,
                      '软件更新',
                      _updates!.available == null
                          ? '当前版本 v$meshLetterVersion'
                          : '发现新版本 ${_updates!.available!.tag}',
                      'updates',
                    ),
                  ],
                  const SizedBox(height: 10),
                  Padding(
                    padding: const EdgeInsets.symmetric(horizontal: 16),
                    child: Text(
                      '外观设置在本次应用会话内生效。网络设置和联系人备注按账户保存；关闭应用后不保留未发送草稿。',
                      style: theme.textTheme.labelSmall?.copyWith(
                        color: c.onSurfaceVariant,
                        height: 1.5,
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
        );
      },
    );
    if (!mounted || action == null) return;
    if (action.startsWith('theme:')) {
      widget.onThemeChanged?.call(
        ThemeMode.values.firstWhere((m) => m.name == action.substring(6)),
      );
      return;
    }
    switch (action) {
      case 'accounts':
        await _manageAccounts();
      case 'notifications':
        await _notificationSettings();
      case 'updates':
        await _showUpdates();
      case 'quick_network':
        await _quickNetwork();
      case 'network':
        await _configure();
      case 'diagnostics':
        await _showNetworkStatus();
      case 'storage':
        await _configureStorage();
      case 'sync':
        await _toggleAutoSync();
      case 'relay':
        await _toggleFileRelay();
      case 'invite':
        await _deviceAction('invite_import');
      case 'devices':
        await _deviceAction('manage_devices');
      case 'mode':
        await _deviceAction('mode');
      case 'identity':
        await Clipboard.setData(
          ClipboardData(
            text:
                (_accountMode ? _deviceMode['Account'] : account['Peer'])
                    as String,
          ),
        );
      case 'lock':
        await _lock();
    }
  }

  Widget _rootDashboard(Json account) => Scaffold(
    appBar: AppBar(
      title: Text('${account['DisplayName']} · 离线根账户'),
      bottom: _updateBanner(),
      actions: [
        if (_updates != null) _updateButton(),
        IconButton(
          tooltip: '账号管理',
          onPressed: _busy ? null : _manageAccounts,
          icon: const Icon(Icons.manage_accounts_outlined),
        ),
        IconButton(
          tooltip: '退出登录',
          onPressed: _busy ? null : _lock,
          icon: const Icon(Icons.lock_outline),
        ),
      ],
    ),
    body: Center(
      child: SingleChildScrollView(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 650),
          child: Padding(
            padding: const EdgeInsets.all(24),
            child: Column(
              crossAxisAlignment: CrossAxisAlignment.stretch,
              children: [
                const Icon(Icons.admin_panel_settings_outlined, size: 48),
                Text(
                  '账户授权中心',
                  style: Theme.of(context).textTheme.headlineSmall,
                  textAlign: TextAlign.center,
                ),
                const SizedBox(height: 10),
                const Text('根密钥仅用于批准设备和好友授权，不参与聊天网络。请妥善保管本账户目录及密码。'),
                const SizedBox(height: 16),
                const Text('我的根账户 Peer ID'),
                SelectableText(account['Peer'] as String),
                Align(
                  alignment: Alignment.centerLeft,
                  child: TextButton.icon(
                    onPressed: () => Clipboard.setData(
                      ClipboardData(text: account['Peer'] as String),
                    ),
                    icon: const Icon(Icons.copy),
                    label: const Text('复制根账户 ID'),
                  ),
                ),
                if (_error != null)
                  Text(
                    _error!,
                    style: TextStyle(
                      color: Theme.of(context).colorScheme.error,
                    ),
                  ),
                if (_busy) const LinearProgressIndicator(),
                const SizedBox(height: 16),
                FilledButton.icon(
                  onPressed: _busy
                      ? null
                      : () => _deviceAction('invite_import'),
                  icon: const Icon(Icons.verified_user_outlined),
                  label: const Text('导入并批准设备 / 好友邀请'),
                ),
                OutlinedButton.icon(
                  onPressed: _busy ? null : () => _deviceAction('friend_code'),
                  icon: const Icon(Icons.person_add_alt),
                  label: const Text('生成好友邀请'),
                ),
                OutlinedButton.icon(
                  onPressed: _busy
                      ? null
                      : () => _deviceAction('registry_code'),
                  icon: const Icon(Icons.ios_share),
                  label: const Text('导出设备注册表邀请'),
                ),
                const SizedBox(height: 16),
                Wrap(
                  spacing: 8,
                  children: [
                    TextButton(
                      onPressed: _busy
                          ? null
                          : () => _deviceAction('manage_devices'),
                      child: const Text('管理已授权设备'),
                    ),
                    TextButton(
                      onPressed: _busy
                          ? null
                          : () => _deviceAction('refresh_code'),
                      child: const Text('刷新注册表有效期'),
                    ),
                  ],
                ),
                const Text('首次使用：复制根账户 ID → 退出登录 → 关联已有账户 → 将请求交回此处批准。'),
              ],
            ),
          ),
        ),
      ),
    ),
  );

  Widget _pendingJoinScreen(Json account) => Scaffold(
    appBar: AppBar(
      title: const Text('关联已有账户'),
      bottom: _updateBanner(),
      actions: [
        if (_updates != null) _updateButton(),
        IconButton(
          tooltip: '账号管理',
          onPressed: _busy ? null : _manageAccounts,
          icon: const Icon(Icons.manage_accounts_outlined),
        ),
        IconButton(
          tooltip: '退出登录',
          onPressed: _busy ? null : _lock,
          icon: const Icon(Icons.logout),
        ),
      ],
    ),
    body: Center(
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(24),
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 500),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.stretch,
            children: [
              const Icon(Icons.devices_other, size: 52),
              const SizedBox(height: 18),
              Text(
                '等待设备授权',
                style: Theme.of(context).textTheme.headlineSmall,
                textAlign: TextAlign.center,
              ),
              const SizedBox(height: 12),
              const Text('在已登录的原设备上导入并确认本设备的配对请求，再将批准后的邀请导入此处。批准前不能聊天或连接网络。'),
              const SizedBox(height: 12),
              SelectableText(_deviceMode['JoinRoot'] as String),
              if (_error != null)
                Text(
                  _error!,
                  style: TextStyle(color: Theme.of(context).colorScheme.error),
                ),
              const SizedBox(height: 18),
              FilledButton.icon(
                onPressed: _busy ? null : () => _deviceAction('pair_code'),
                icon: const Icon(Icons.ios_share),
                label: const Text('生成设备配对邀请'),
              ),
              const SizedBox(height: 10),
              OutlinedButton.icon(
                onPressed: _busy ? null : () => _deviceAction('invite_import'),
                icon: const Icon(Icons.verified_user_outlined),
                label: const Text('导入批准邀请'),
              ),
            ],
          ),
        ),
      ),
    ),
  );

  @override
  Widget build(BuildContext context) {
    final account = _account;
    if (account == null) {
      return Scaffold(
        appBar: _updates == null
            ? null
            : AppBar(actions: [_updateButton()], bottom: _updateBanner()),
        body: _loginScreen(),
      );
    }
    if (_authorityOnly) return _rootDashboard(account);
    if (_pendingJoin) return _pendingJoinScreen(account);
    return DefaultTabController(
      length: 2,
      child: Scaffold(
        appBar: AppBar(
          bottom: _updateBanner(),
          title: Row(
            children: [
              const Text(
                'MeshLetter',
                style: TextStyle(fontSize: 19, fontWeight: FontWeight.w700),
              ),
              const SizedBox(width: 12),
              Flexible(
                child: Text(
                  account['DisplayName'] as String? ?? '',
                  maxLines: 1,
                  overflow: TextOverflow.ellipsis,
                  style: Theme.of(context).textTheme.bodySmall,
                ),
              ),
            ],
          ),
          actions: [
            if (_updates != null) _updateButton(),
            PopupMenuButton<String>(
              tooltip: '账户与设备授权',
              enabled: !_busy,
              onSelected: (value) {
                if (value == 'toggle_sync') {
                  unawaited(_toggleAutoSync());
                } else if (value == 'toggle_relay') {
                  unawaited(_toggleFileRelay());
                } else {
                  unawaited(_deviceAction(value));
                }
              },
              itemBuilder: (_) => [
                const PopupMenuItem(
                  value: 'invite_import',
                  child: Text('导入签名邀请'),
                ),
                if (_accountMode)
                  PopupMenuItem(
                    value: 'manage_devices',
                    child: Text('设备管理（$_deviceCount 台）'),
                  ),
                if (_managedAuthority) ...const [
                  PopupMenuItem(value: 'friend_code', child: Text('生成好友邀请')),
                  PopupMenuItem(value: 'registry_code', child: Text('分享设备授权')),
                  PopupMenuItem(
                    value: 'refresh_code',
                    child: Text('更新设备授权有效期'),
                  ),
                ],
                if (_accountMode) ...[
                  PopupMenuItem(
                    value: 'toggle_sync',
                    child: Text(
                      _network['autoSync'] == true ? '关闭账户自动同步' : '启用账户自动同步',
                    ),
                  ),
                  PopupMenuItem(
                    value: 'toggle_relay',
                    child: Text(
                      _network['fileRelay'] == true ? '关闭文件接力' : '启用文件接力',
                    ),
                  ),
                  const PopupMenuDivider(),
                  const PopupMenuItem(
                    value: 'registry',
                    child: Text('导入账户注册表更新'),
                  ),
                  PopupMenuItem(
                    value: 'registry_export',
                    child: Text('导出已验证注册表'),
                  ),
                  PopupMenuItem(value: 'mail_card', child: Text('生成离线投递卡')),
                  PopupMenuItem(value: 'mail_import', child: Text('导入离线投递卡')),
                  PopupMenuItem(value: 'mail_list', child: Text('查看离线投递卡')),
                  PopupMenuItem(value: 'resync', child: Text('重新同步好友配置')),
                  PopupMenuItem(value: 'mode', child: Text('查看本设备授权状态')),
                ],
              ],
              icon: const Icon(Icons.devices_other),
            ),
            IconButton(
              tooltip: '我的账户名片',
              onPressed: _busy ? null : () => _deviceAction('my_card'),
              icon: const Icon(Icons.qr_code_2),
            ),
            IconButton(
              tooltip: '退出登录',
              onPressed: _busy ? null : _lock,
              icon: const Icon(Icons.lock_outline),
            ),
          ],
        ),
        body: LayoutBuilder(
          builder: (context, constraints) {
            final compact = constraints.maxWidth < 760;
            final wideDetails = constraints.maxWidth >= 1160;
            final colors = Theme.of(context).colorScheme;
            final peer = _peer;
            final active =
                peer != null &&
                _contacts.any(
                  (x) => x['Peer'] == peer && x['Status'] == 'active',
                );
            final content = _chatTabs.index == 1
                ? _filePanel()
                : compact
                ? (peer != null
                      ? _conversation(compact: true)
                      : _sidebar(compact: true))
                : Row(
                    children: [
                      _sidebar(),
                      const VerticalDivider(width: 1),
                      Expanded(child: _conversation(wideDetails: wideDetails)),
                      if (_detailsOpen && wideDetails && peer != null) ...[
                        const VerticalDivider(width: 1),
                        SizedBox(
                          width: 276,
                          child: _conversationDetails(peer, active),
                        ),
                      ],
                    ],
                  );
            final rail = [
              RailItem(
                label: '会话',
                icon: Icons.chat_bubble_outline,
                selected: _chatTabs.index == 0,
                count: _totalUnread,
                onTap: () {
                  if (_busy) return;
                  _chatTabs.index = 0;
                  if (compact && _peer != null) _switchConversation(null);
                },
              ),
              RailItem(
                label: '文件',
                icon: Icons.folder_open_outlined,
                selected: _chatTabs.index == 1,
                onTap: () {
                  if (!_busy) {
                    setState(() => _filePeer = null);
                    _chatTabs.index = 1;
                  }
                },
              ),
            ];
            return Column(
              children: [
                const Divider(),
                if (_managedAuthority &&
                    (_deviceMode['AuthorityWarning'] as String? ?? '')
                        .isNotEmpty)
                  MaterialBanner(
                    content: const Text('本地账户签名密钥或授权状态需要检查。可在设备管理中尝试更新授权。'),
                    actions: [
                      TextButton(
                        onPressed: _busy
                            ? null
                            : () => _deviceAction('refresh_code'),
                        child: const Text('更新授权'),
                      ),
                    ],
                  ),
                if (_accountMode && _deviceMode['Active'] != true)
                  Container(
                    width: double.infinity,
                    padding: const EdgeInsets.symmetric(
                      horizontal: 18,
                      vertical: 9,
                    ),
                    color: colors.errorContainer,
                    child: Text(
                      '本设备授权已失效，请导入最新签名注册表。',
                      style: TextStyle(color: colors.onErrorContainer),
                    ),
                  ),
                if (_error != null)
                  MaterialBanner(
                    content: Text(_error!),
                    actions: [
                      TextButton(
                        onPressed: () => setState(() => _error = null),
                        child: const Text('关闭'),
                      ),
                    ],
                  ),
                if (_busy) const LinearProgressIndicator(minHeight: 2),
                Expanded(
                  child: compact
                      ? content
                      : Row(
                          children: [
                            Container(
                              width: 70,
                              color: colors.surfaceContainerLow,
                              child: Column(
                                children: [
                                  const SizedBox(height: 14),
                                  Tooltip(
                                    message: "${account['DisplayName']} · 账户设备",
                                    child: ChatAvatar(
                                      id: account['Peer'] as String,
                                      alias:
                                          account['DisplayName'] as String? ??
                                          '',
                                      size: 39,
                                    ),
                                  ),
                                  const SizedBox(height: 20),
                                  ...rail.map(
                                    (r) => Padding(
                                      padding: const EdgeInsets.only(bottom: 7),
                                      child: r,
                                    ),
                                  ),
                                  const Spacer(),
                                  RailItem(
                                    label: '设置',
                                    icon: Icons.tune,
                                    selected: false,
                                    onTap: _busy ? null : _showSettings,
                                  ),
                                  const SizedBox(height: 12),
                                ],
                              ),
                            ),
                            const VerticalDivider(width: 1),
                            Expanded(child: content),
                          ],
                        ),
                ),
                if (compact)
                  Container(
                    color: colors.surfaceContainerLow,
                    padding: const EdgeInsets.symmetric(vertical: 4),
                    child: Row(
                      mainAxisAlignment: MainAxisAlignment.spaceEvenly,
                      children: [
                        ...rail,
                        RailItem(
                          label: '设置',
                          icon: Icons.tune,
                          selected: false,
                          onTap: _busy ? null : _showSettings,
                        ),
                      ],
                    ),
                  ),
                const Divider(),
                _networkBar(compact: compact),
              ],
            );
          },
        ),
      ),
    );
  }

  @override
  void dispose() {
    _timer?.cancel();
    _attention.setOpenHandler(null);
    unawaited(_clearAttention());
    _updates?.removeListener(_updatesChanged);
    _updates?.dispose();
    _networkSnapshot.dispose();
    _composerFocus.dispose();
    _chatTabs.dispose();
    final engine = _engine;
    if (engine != null) unawaited(engine.close());
    if (_closingEngine != null && _closingEngine != engine) {
      unawaited(_closingEngine!.close());
    }
    for (final c in [
      _profile,
      _name,
      _display,
      _password,
      _passwordConfirm,
      _joinRoot,
      _message,
      _conversationSearch,
      _messageSearch,
      _fileSearch,
    ]) {
      c.dispose();
    }
    super.dispose();
  }
}
