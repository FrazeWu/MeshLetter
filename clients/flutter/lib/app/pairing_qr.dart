import 'dart:convert';
import 'dart:io';
import 'package:file_selector/file_selector.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

class PairingQr {
  static const _channel = MethodChannel('org.p2pchat.pairing-qr');
  static bool get supported => Platform.isMacOS;
  static bool fits(String record) => utf8.encode(record).length <= 1900;
  static Future<String?> pickRecord() async {
    final file = await openFile(
      acceptedTypeGroups: [
        const XTypeGroup(
          label: '二维码图片',
          extensions: ['png', 'jpg', 'jpeg', 'heic', 'webp'],
        ),
      ],
    );
    if (file == null) return null;
    if (await file.length() > 8 * 1024 * 1024) throw StateError('二维码图片过大');
    final bytes = await file.readAsBytes();
    return _channel.invokeMethod<String>('decode', bytes);
  }

  static Future<void> show(
    BuildContext context,
    String record, {
    String? fingerprint,
  }) async {
    if (!supported || !fits(record)) throw StateError('当前签名记录不适合单张二维码，请使用文件交换');
    final png = await _channel.invokeMethod<Uint8List>('encode', record);
    if (png == null || !context.mounted) return;
    await showDialog<void>(
      context: context,
      builder: (ctx) => AlertDialog(
        title: const Text('签名配对二维码'),
        content: SizedBox(
          width: 360,
          child: SingleChildScrollView(
            child: Column(
              mainAxisSize: MainAxisSize.min,
              children: [
                Image.memory(
                  png,
                  width: 320,
                  height: 320,
                  filterQuality: FilterQuality.none,
                ),
                const Text('二维码仅包含公开签名记录，不包含密码或私钥。请独立核对设备指纹；另一台设备可导入此二维码图片。'),
                if (fingerprint != null) SelectableText(fingerprint),
              ],
            ),
          ),
        ),
        actions: [
          TextButton(
            onPressed: () => Clipboard.setData(ClipboardData(text: record)),
            child: const Text('复制签名记录'),
          ),
          TextButton(
            onPressed: () async {
              final target = await getSaveLocation(
                suggestedName: 'p2pchat-pairing-qr.png',
              );
              if (target != null) {
                await XFile.fromData(
                  png,
                  mimeType: 'image/png',
                  name: 'p2pchat-pairing-qr.png',
                ).saveTo(target.path);
              }
            },
            child: const Text('保存二维码图片'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('完成'),
          ),
        ],
      ),
    );
  }
}
