import 'dart:io';
import 'package:flutter/services.dart';

/// A device-local user-presence protected credential, not a WebAuthn passkey.
/// No fallback to a weaker native credential store when Keychain refuses.
class SystemKeychain {
  static const _channel = MethodChannel('org.p2pchat.local-auth');
  static Future<bool> available() async {
    if (!Platform.isMacOS) return false;
    try {
      return await _channel.invokeMethod<bool>('available') ?? false;
    } on PlatformException {
      return false;
    } on MissingPluginException {
      return false;
    }
  }

  static Future<Uint8List> credential(String id, {required bool create}) async {
    final data = await _channel.invokeMethod<Uint8List>(
      create ? 'create' : 'read',
      id,
    );
    if (data == null || data.length != 32) {
      throw StateError('系统钥匙串未返回有效的解锁凭据');
    }
    return data;
  }
}
