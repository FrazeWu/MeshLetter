import 'dart:async';
import 'dart:convert';
import 'dart:io';

abstract interface class LocalEngine {
  Future<dynamic> call(String op, [Map<String, dynamic> args = const {}]);
  Future<void> close();
}

class GoRpc implements LocalEngine {
  GoRpc._(this._process) {
    _process.stdout
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .listen(
          _onLine,
          onError: (_) => _fail('Go 核心输出异常'),
          onDone: () => _fail('Go 核心已退出'),
        );
    // Drain diagnostics without logging account/message content.
    _process.stderr.listen((_) {});
    unawaited(_process.exitCode.then((_) => _fail('Go 核心已退出')));
  }

  final Process _process;
  final _pending = <int, Completer<dynamic>>{};
  int _next = 0;
  bool _closed = false;
  Future<void>? _closeFuture;
  Future<void> _writeTail = Future<void>.value();

  static Future<GoRpc> start() async {
    final bundled = File(Platform.resolvedExecutable).parent.path;
    final executable =
        Platform.environment['P2PCHAT_GO_BIN'] ??
        '$bundled${Platform.pathSeparator}p2pchat-go-core${Platform.isWindows ? '.exe' : ''}';
    if (!await File(executable).exists()) {
      throw StateError('找不到 Go 核心程序：$executable');
    }
    final rpc = GoRpc._(
      await Process.start(executable, ['rpc'], runInShell: false),
    );
    try {
      final info = await rpc.call('hello');
      if (info is! Map || info['engine'] != 'go' || info['version'] != 1) {
        throw StateError('Go 核心协议版本不兼容');
      }
      return rpc;
    } catch (_) {
      await rpc.close();
      rethrow;
    }
  }

  void _onLine(String line) {
    try {
      final response = jsonDecode(line) as Map<String, dynamic>;
      final id = response['id'] as int;
      final pending = _pending.remove(id);
      if (pending == null) return;
      final error = response['error'];
      if (error is String && error.isNotEmpty) {
        pending.completeError(StateError(error));
      } else {
        pending.complete(response['result']);
      }
    } catch (_) {
      _fail('Go 核心返回无效协议帧');
      _process.kill();
    }
  }

  void _fail(String reason) {
    _closed = true;
    for (final c in _pending.values) {
      if (!c.isCompleted) c.completeError(StateError(reason));
    }
    _pending.clear();
  }

  @override
  Future<dynamic> call(
    String op, [
    Map<String, dynamic> args = const {},
  ]) async {
    if (_closed) throw StateError('Go 核心不可用');
    final id = ++_next;
    final completer = Completer<dynamic>();
    _pending[id] = completer;
    // Passwords travel only in the inherited process pipe, never argv/env.
    final line = jsonEncode({...args, 'op': op, 'id': id});
    final write = _writeTail.then((_) async {
      if (_closed) throw StateError('Go 核心不可用');
      _process.stdin.writeln(line);
      await _process.stdin.flush();
    });
    _writeTail = write.catchError((Object error) {
      final p = _pending.remove(id);
      if (p != null && !p.isCompleted) p.completeError(error);
    });
    try {
      return await completer.future.timeout(const Duration(seconds: 30));
    } on TimeoutException {
      // A timed-out mutation may have committed. Stop the session rather
      // than implicitly reissue a non-idempotent send.
      _process.kill();
      _fail('请求超时，请重新解锁并核对状态');
      rethrow;
    } finally {
      _pending.remove(id);
    }
  }

  @override
  Future<void> close() {
    final existing = _closeFuture;
    if (existing != null) return existing;
    final future = _shutdown();
    _closeFuture = future;
    return future;
  }

  Future<void> _shutdown() async {
    try {
      if (!_closed) {
        try {
          await call('lock');
        } catch (_) {}
      }
      _fail('会话已关闭');
      try {
        await _process.stdin.close().timeout(const Duration(seconds: 5));
      } catch (_) {}
      try {
        await _process.exitCode.timeout(const Duration(seconds: 5));
      } on TimeoutException {
        _process.kill();
        try {
          await _process.exitCode.timeout(const Duration(seconds: 5));
        } on TimeoutException {
          if (!Platform.isWindows) _process.kill(ProcessSignal.sigkill);
          await _process.exitCode.timeout(const Duration(seconds: 5));
        }
      }
    } catch (_) {
      // Do not unlock another account until termination of the old child is
      // confirmed. The caller can retry close rather than run two sessions.
      _closeFuture = null;
      rethrow;
    }
  }
}
