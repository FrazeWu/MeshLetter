// Host acceptance: a real terminal subprocess and actual Flutter FRB runtime.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart';
import 'package:p2pchat_client/src/rust/api/simple.dart' as rust;
import 'package:p2pchat_client/src/rust/frb_generated.dart';

class Child {
  Child(this.process) {
    process.stdout
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .listen(logs.add);
    process.stderr
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .listen(logs.add);
  }
  final Process process;
  final List<String> logs = [];
  Future<String> waitLine(bool Function(String) match) async {
    for (var n = 0; n < 300; n++) {
      for (final l in logs) {
        if (match(l)) return l;
      }
      await Future<void>.delayed(const Duration(milliseconds: 100));
    }
    throw StateError('Timeout: ${logs.take(40).join('\n')}');
  }

  void line(String s) {
    process.stdin.writeln(s);
  }

  Future<void> stop() async {
    process.kill(ProcessSignal.sigterm);
    try {
      await process.exitCode.timeout(const Duration(seconds: 5));
    } on TimeoutException {
      process.kill(ProcessSignal.sigkill);
      await process.exitCode;
    }
  }
}

void check(bool ok, String text) {
  if (!ok) throw StateError(text);
}

Future<void> until(Future<bool> Function() predicate) async {
  for (var i = 0; i < 200; i++) {
    if (await predicate()) return;
    await Future<void>.delayed(const Duration(milliseconds: 250));
  }
  throw StateError('Condition did not complete');
}

Future<void> main() async {
  final library = Platform.environment['P2PCHAT_BRIDGE_LIB']!;
  final cli = Platform.environment['P2PCHAT_CLI']!;
  await RustLib.init(externalLibrary: ExternalLibrary.open(library));
  final dir = await Directory.systemTemp.createTemp('p2pchat-cli-frb-');
  final children = <Child>[];
  final guiRoot = '${dir.path}/gui';
  final terminalRoot = '${dir.path}/terminal';
  const ips = <String>[];
  Future<String> invoke(List<String> args, {String? input}) async {
    final p = await Process.start(cli, args);
    if (input != null) p.stdin.write(input);
    await p.stdin.close();
    final out = p.stdout.transform(utf8.decoder).join();
    final err = p.stderr.transform(utf8.decoder).join();
    final code = await p.exitCode;
    final result = await out;
    check(code == 0, await err);
    return result.trim();
  }

  Future<Child> spawn(List<String> args) async {
    final child = Child(await Process.start(cli, args));
    children.add(child);
    return child;
  }

  try {
    final terminal = await invoke([
      'terminal',
      'id',
      '--data-dir',
      terminalRoot,
    ]);
    final gui = await rust.localPeer(root: guiRoot, labIps: ips);
    final terminalHandle = await rust.setUsername(
      root: terminalRoot,
      labIps: ips,
      username: 'terminal-test',
    );
    final guiHandle = await rust.setUsername(
      root: guiRoot,
      labIps: ips,
      username: 'gui-test',
    );
    final boot = await spawn([
      '--identity',
      '${dir.path}/boot.key',
      'dht-serve',
    ]);
    final seed = (await boot.waitLine(
      (l) => l.startsWith('LISTEN '),
    )).substring(7);
    final relay = await spawn([
      '--identity',
      '${dir.path}/relay.key',
      'relay-serve',
      '--allow',
      terminal,
      '--allow',
      gui,
    ]);
    final route = (await relay.waitLine(
      (l) => l.startsWith('RELAY_LISTEN '),
    )).substring(13);
    final mailboxes = <String>[];
    for (var i = 0; i < 2; i++) {
      final node = await spawn([
        '--identity',
        '${dir.path}/mail$i.key',
        'mailbox-serve',
        '--db',
        '${dir.path}/mail$i.db',
        '--recipient',
        terminal,
        '--recipient',
        gui,
        '--allow',
        terminal,
        '--allow',
        gui,
      ]);
      mailboxes.add(
        (await node.waitLine(
          (l) => l.startsWith('MAILBOX_LISTEN '),
        )).substring(15),
      );
    }
    await rust.createDescriptor(
      root: guiRoot,
      labIps: ips,
      mailboxes: mailboxes,
      senders: [terminal],
    );
    final guiCard = await rust.friendCard(root: guiRoot, labIps: ips);
    await invoke([
      'terminal',
      'share',
      '--data-dir',
      terminalRoot,
      for (final m in mailboxes) ...['--mailbox', m],
      '--allow',
      gui,
    ]);
    final terminalCard = await rust.friendCard(root: terminalRoot, labIps: ips);
    await invoke([
      'terminal',
      'add',
      '--data-dir',
      terminalRoot,
      '--peer',
      guiHandle,
    ], input: guiCard);
    await rust.importDescriptor(
      root: guiRoot,
      labIps: ips,
      expectedPeer: terminalHandle,
      descriptor: terminalCard,
    );
    check(
      (await rust.conversations(root: guiRoot, labIps: ips)).single.username ==
          'terminal-test',
      'signed username missing',
    );
    final config = File('${dir.path}/chat.json');
    await config.writeAsString(
      jsonEncode({
        'listen': '/ip4/127.0.0.1/tcp/0',
        'bootstrap': [seed],
        'relay': [route],
        'peer': gui,
      }),
    );
    final shell = await spawn([
      'terminal',
      'chat',
        '--lab-unregistered',
      '--data-dir',
      terminalRoot,
      '--config',
      config.path,
    ]);
    await shell.waitLine((l) => l.contains('CHAT_READY'));
    await rust.startSession(
      root: guiRoot,
      labIps: ips,
      bootstrap: [seed],
      relays: [route],
    );
    await boot.waitLine(
      (l) => l.contains('ROUTE_STORED peer=$gui ') && l.contains('relays=1'),
    );
    await boot.waitLine(
      (l) =>
          l.contains('ROUTE_STORED peer=$terminal ') &&
          l.contains('direct=true'),
    );
    shell.line('/friends');
    await shell.waitLine(
      (l) => l.contains(guiHandle) && l.contains('verified'),
    );
    shell.line('/chat gui-test');
    await shell.waitLine((l) => l.contains('SELECTED_PEER $gui'));
    const toGui = 'terminal-to-flutter-你好';
    const toCli = 'flutter-to-terminal-你好';
    shell.line(toGui);
    final guiId = await rust.prepareMessage(
      root: guiRoot,
      labIps: ips,
      peer: terminal,
      text: toCli,
    );
    await rust.wakeSession(root: guiRoot);
    await shell.waitLine((l) => l.contains('[received] $toCli'));
    await until(
      () async => (await rust.history(
        root: guiRoot,
        labIps: ips,
        peer: terminal,
      )).any((m) => m.text == toGui && !m.outgoing),
    );
    await until(
      () async => (await rust.history(
        root: guiRoot,
        labIps: ips,
        peer: terminal,
      )).any((m) => m.id == guiId && m.state == 'delivered'),
    );
    stdout.writeln(
      'PASS verified friend names, selected conversation, bidirectional text and signed receipt',
    );
    final binary = Uint8List.fromList(List<int>.generate(2048, (i) => i % 251));
    final fixture = File('${dir.path}/fixture.bin');
    await fixture.writeAsBytes(binary);
    shell.line('@${fixture.path}');
    await shell.waitLine(
      (l) => l.contains('Selected') && l.contains('fixture.bin'),
    );
    shell.line('/confirm');
    String? incomingId;
    await until(() async {
      final files = (await rust.history(
        root: guiRoot,
        labIps: ips,
        peer: terminal,
      )).where((m) => !m.outgoing && m.fileName == 'fixture.bin').toList();
      if (files.length != 1) return false;
      incomingId = files.single.id;
      return true;
    });
    final received = await rust.attachmentBytes(
      root: guiRoot,
      labIps: ips,
      peer: terminal,
      id: incomingId!,
    );
    check(
      base64Encode(received) == base64Encode(binary),
      'CLI file bytes mismatch',
    );
    final other = Uint8List.fromList([0, 1, 2, 3, 255, 10, 20]);
    final fileId = await rust.prepareFile(
      root: guiRoot,
      labIps: ips,
      peer: terminal,
      name: 'reply.bin',
      bytes: other,
    );
    await rust.wakeSession(root: guiRoot);
    await shell.waitLine(
      (l) => l.contains(fileId) && l.contains('[file: reply.bin'),
    );
    final saved = File('${dir.path}/saved.bin');
    shell.line('/save $fileId ${saved.path}');
    await shell.waitLine((l) => l.contains('Attachment saved'));
    check(
      base64Encode(await saved.readAsBytes()) == base64Encode(other),
      'GUI file bytes mismatch',
    );
    shell.line('/save $fileId ${saved.path}');
    await shell.waitLine((l) => l.contains('COMMAND_ERROR'));
    check(
      base64Encode(await saved.readAsBytes()) == base64Encode(other),
      'overwrite should be rejected',
    );
    check(
      !shell.logs.any(
        (l) =>
            l.contains('FETCH_COMPLETE') ||
            l.contains('ROUTE_PUT_ACK') ||
            l.contains('RESERVED relay='),
      ),
      'Background diagnostics leaked',
    );
    stdout.writeln(
      'PASS CLI @ selection and confirmation -> Flutter binary attachment -> CLI explicit save; no overwrite or routine logs',
    );
    shell.line('/quit');
    check(
      await shell.process.exitCode.timeout(const Duration(seconds: 10)) == 0,
      'Terminal quit failed',
    );
  } finally {
    await rust.stopSession(root: guiRoot);
    for (final child in children.reversed) {
      await child.stop();
    }
    await dir.delete(recursive: true);
    RustLib.dispose();
  }
}
