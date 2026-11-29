import 'dart:math';

import 'package:flutter/services.dart';

typedef AttentionJson = Map<String, dynamic>;

class NotificationPolicy {
  const NotificationPolicy({
    this.enabled = false,
    this.dnd = false,
    this.background = false,
    this.muted = const {},
  });
  final bool enabled, dnd, background;
  final Set<String> muted;

  factory NotificationPolicy.fromJson(Map<String, dynamic> json) =>
      NotificationPolicy(
        enabled: json['enabled'] == true,
        dnd: json['dnd'] == true,
        background: json['background'] == true,
        muted: {
          if (json['muted'] is Map)
            for (final item in (json['muted'] as Map).entries)
              if (item.key is String && item.value == true) item.key as String,
        },
      );
  AttentionJson toJson() => {
    'enabled': enabled,
    'dnd': dnd,
    'background': background,
    'muted': {for (final peer in muted) peer: true},
  };
  NotificationPolicy copyWith({
    bool? enabled,
    bool? dnd,
    bool? background,
    Set<String>? muted,
  }) => NotificationPolicy(
    enabled: enabled ?? this.enabled,
    dnd: dnd ?? this.dnd,
    background: background ?? this.background,
    muted: muted ?? this.muted,
  );
}

String attentionToken() {
  final random = Random.secure();
  return List.generate(
    16,
    (_) => random.nextInt(256).toRadixString(16).padLeft(2, '0'),
  ).join();
}

class AttentionStatus {
  const AttentionStatus({
    this.focused = true,
    this.permission = 'unavailable',
    this.tray = false,
  });
  final bool focused, tray;
  final String permission;
  bool get authorized => permission == 'authorized';
  factory AttentionStatus.fromJson(Map<dynamic, dynamic> m) => AttentionStatus(
    focused: m['focused'] == true,
    permission: m['permission'] as String? ?? 'unavailable',
    tray: m['tray'] == true,
  );
}

abstract interface class DesktopAttentionBridge {
  bool get supported;
  void setOpenHandler(void Function(String token)? callback);
  Future<AttentionStatus> configure(String session, NotificationPolicy policy);
  Future<AttentionStatus> status();
  Future<AttentionStatus> requestPermission();
  Future<bool> post(String session, String token);
  Future<void> remove(String session, List<String> tokens);
  Future<void> badge(String session, int count);
  Future<void> clear();
}

class MacAttentionBridge implements DesktopAttentionBridge {
  static const _channel = MethodChannel('org.meshletter/desktop_attention');
  @override
  bool get supported => true;
  @override
  void setOpenHandler(void Function(String)? callback) {
    _channel.setMethodCallHandler(
      callback == null
          ? null
          : (call) async {
              if (call.method == 'open' && call.arguments is String) {
                callback(call.arguments as String);
              }
            },
    );
  }

  Future<AttentionStatus> _status(String op, [AttentionJson? args]) async =>
      AttentionStatus.fromJson(
        await _channel
                .invokeMapMethod<String, dynamic>(op, args)
                .timeout(Duration(seconds: op == 'permission' ? 120 : 4)) ??
            {},
      );
  @override
  Future<AttentionStatus> configure(
    String session,
    NotificationPolicy policy,
  ) => _status('configure', {
    'session': session,
    'enabled': policy.enabled && !policy.dnd,
    'background': policy.background,
  });
  @override
  Future<AttentionStatus> status() => _status('status');
  @override
  Future<AttentionStatus> requestPermission() => _status('permission');
  @override
  Future<bool> post(String session, String token) async =>
      await _channel
          .invokeMethod<bool>('post', {'session': session, 'token': token})
          .timeout(const Duration(seconds: 4)) ??
      false;
  @override
  Future<void> remove(String session, List<String> tokens) => _channel
      .invokeMethod<void>('remove', {'session': session, 'tokens': tokens})
      .timeout(const Duration(seconds: 4));
  @override
  Future<void> badge(String session, int count) => _channel
      .invokeMethod<void>('badge', {'session': session, 'count': count})
      .timeout(const Duration(seconds: 4));
  @override
  Future<void> clear() =>
      _channel.invokeMethod<void>('clear').timeout(const Duration(seconds: 4));
}

class NoDesktopAttention implements DesktopAttentionBridge {
  @override
  bool get supported => false;
  @override
  void setOpenHandler(void Function(String)? callback) {}
  @override
  Future<AttentionStatus> configure(
    String session,
    NotificationPolicy policy,
  ) async => const AttentionStatus();
  @override
  Future<AttentionStatus> status() async => const AttentionStatus();
  @override
  Future<AttentionStatus> requestPermission() async => const AttentionStatus();
  @override
  Future<bool> post(String session, String token) async => false;
  @override
  Future<void> remove(String session, List<String> tokens) async {}
  @override
  Future<void> badge(String session, int count) async {}
  @override
  Future<void> clear() async {}
}

class AttentionBatch {
  const AttentionBatch(this.post, this.remove, this.badge);
  final List<String> post, remove;
  final int badge;
}

/// Tracks persisted inbound row watermarks, never preview text or arrival time.
/// A fresh login establishes a baseline: old unread messages do not re-alert.
/// Opening a notification uses a random, in-memory token, not a peer ID.
class AttentionLedger {
  final _last = <String, int>{};
  final _tokens = <String, String>{}; // peer -> opaque notification token
  bool _seeded = false;
  void reset() {
    _last.clear();
    _tokens.clear();
    _seeded = false;
  }

  void clearTokens() => _tokens.clear();
  String? take(String token) {
    for (final e in _tokens.entries.toList()) {
      if (e.value == token) {
        _tokens.remove(e.key);
        return e.key;
      }
    }
    return null;
  }

  AttentionBatch observe({
    required Map<String, AttentionJson> index,
    required Set<String> eligible,
    required NotificationPolicy policy,
    required bool permitted,
    String? visiblePeer,
  }) {
    final post = <String>[], remove = <String>[];
    var unread = 0;
    for (final e in _tokens.entries.toList()) {
      final count = index[e.key]?['Unread'] as int? ?? 0;
      if (!eligible.contains(e.key) ||
          count <= 0 ||
          policy.muted.contains(e.key) ||
          !policy.enabled ||
          policy.dnd ||
          !permitted ||
          visiblePeer == e.key) {
        remove.add(e.value);
        _tokens.remove(e.key);
      }
    }
    for (final e in index.entries) {
      final peer = e.key, row = e.value['LastRow'] as int? ?? 0;
      final count = e.value['Unread'] as int? ?? 0;
      final previous = _last[peer] ?? 0;
      _last[peer] = max(previous, row);
      if (!eligible.contains(peer) ||
          policy.muted.contains(peer) ||
          count <= 0) {
        continue;
      }
      unread += count;
      if (!_seeded ||
          row <= previous ||
          !permitted ||
          !policy.enabled ||
          policy.dnd ||
          visiblePeer == peer ||
          post.length >= 3) {
        continue;
      }
      final old = _tokens.remove(peer);
      if (old != null) remove.add(old);
      if (_tokens.length >= 128) continue;
      final token = attentionToken();
      _tokens[peer] = token;
      post.add(token);
    }
    _last.removeWhere((peer, _) => !index.containsKey(peer));
    _seeded = true;
    return AttentionBatch(
      post,
      remove,
      (policy.enabled || policy.background) ? min(unread, 100) : 0,
    );
  }
}
