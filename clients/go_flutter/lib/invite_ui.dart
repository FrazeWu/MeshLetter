import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:file_selector/file_selector.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/material.dart';
import 'package:qr/qr.dart';
import 'package:zxing2/qrcode.dart' as zx;

const contactCardPrefix = 'meshletter:contact:v1:';
const inviteLinkPrefix = 'meshletter:invite:v1:';
const signedInvitePrefix = 'p2pchat:v1:';
const maxInvitationText = 120000;
const maxQrText = 1800;
const maxQrFileBytes = 8 * 1024 * 1024;

bool isSignedInvitation(String text) =>
    text.startsWith(signedInvitePrefix) || text.startsWith(inviteLinkPrefix);
bool isContactCard(String text) => text.startsWith(contactCardPrefix);
bool canShowInviteQr(String text) =>
    text.length <= maxQrText &&
    (isContactCard(text) || text.startsWith(inviteLinkPrefix)) &&
    RegExp(r'^[A-Za-z0-9:_-]+$').hasMatch(text);

// The library encodes the QR matrix; the renderer uses integer-sized
// modules, an opaque white background and a quiet zone of >=4 modules.
// This avoids anti-aliased fractional-pixel artifacts in dense exports.
class _InviteQrPainter extends CustomPainter {
  _InviteQrPainter(String text)
    : matrix = QrImage(
        QrCode.fromData(data: text, errorCorrectLevel: QrErrorCorrectLevel.M),
      );
  final QrImage matrix;
  @override
  void paint(Canvas canvas, Size size) {
    final side = math.min(size.width, size.height);
    final step = (side / (matrix.moduleCount + 8)).floorToDouble();
    canvas.drawRect(Offset.zero & size, Paint()..color = Colors.white);
    if (step < 1) return;
    final x = ((size.width - step * matrix.moduleCount) / 2).floorToDouble();
    final y = ((size.height - step * matrix.moduleCount) / 2).floorToDouble();
    final ink = Paint()
      ..color = Colors.black
      ..isAntiAlias = false;
    for (var row = 0; row < matrix.moduleCount; row++) {
      for (var col = 0; col < matrix.moduleCount; col++) {
        if (matrix.isDark(row, col)) {
          canvas.drawRect(
            Rect.fromLTWH(x + col * step, y + row * step, step, step),
            ink,
          );
        }
      }
    }
  }

  @override
  bool shouldRepaint(_InviteQrPainter oldDelegate) =>
      oldDelegate.matrix != matrix;
}

class InviteQr extends StatelessWidget {
  const InviteQr({super.key, required this.text});
  final String text;
  @override
  Widget build(BuildContext context) {
    if (!canShowInviteQr(text)) return const Text('此邀请较长，请复制完整链接或保存邀请文件。');
    try {
      return Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 344, maxHeight: 344),
          child: AspectRatio(
            aspectRatio: 1,
            child: Semantics(
              label: 'MeshLetter 邀请二维码',
              child: CustomPaint(
                key: const ValueKey('invitation-qr'),
                painter: _InviteQrPainter(text),
              ),
            ),
          ),
        ),
      );
    } catch (_) {
      return const Text('二维码过大，请复制链接或保存文件。');
    }
  }
}

Future<Uint8List> inviteQrPng(String text) async {
  if (!canShowInviteQr(text)) throw const FormatException('邀请过长，无法生成二维码');
  final painter = _InviteQrPainter(text);
  final recorder = ui.PictureRecorder();
  painter.paint(Canvas(recorder), const Size.square(1024));
  final picture = recorder.endRecording();
  try {
    final image = await picture.toImage(1024, 1024);
    try {
      final data = await image.toByteData(format: ui.ImageByteFormat.png);
      if (data == null) throw StateError('二维码生成失败');
      return data.buffer.asUint8List(data.offsetInBytes, data.lengthInBytes);
    } finally {
      image.dispose();
    }
  } finally {
    picture.dispose();
  }
}

String _decodePixels((int, int, Uint8List) input) {
  final (width, height, rgba) = input;
  final pixels = Int32List(width * height);
  for (var i = 0; i < pixels.length; i++) {
    final p = i * 4;
    // Composite transparent pixels onto white before reading luminance.
    final a = rgba[p + 3];
    final r = (rgba[p] * a + 255 * (255 - a)) ~/ 255;
    final g = (rgba[p + 1] * a + 255 * (255 - a)) ~/ 255;
    final b = (rgba[p + 2] * a + 255 * (255 - a)) ~/ 255;
    pixels[i] = (r << 16) | (g << 8) | b;
  }
  final source = zx.RGBLuminanceSource(width, height, pixels);
  final bitmap = zx.BinaryBitmap(zx.HybridBinarizer(source));
  try {
    return zx.QRCodeReader().decode(bitmap).text;
  } catch (_) {
    return zx.QRCodeReader()
        .decode(
          bitmap,
          hints: zx.DecodeHints()..put(zx.DecodeHintType.pureBarcode, null),
        )
        .text;
  }
}

/// Bounded local image input; no camera, cloud scanner or URL loading.
/// Decode in a worker isolate and accept only MeshLetter share formats.
Future<String> decodeInviteQr(Uint8List bytes) async {
  if (bytes.length < 8 || bytes.length > maxQrFileBytes) {
    throw const FormatException('二维码图片大小无效（最大 8 MiB）');
  }
  final png =
      bytes[0] == 137 &&
      bytes[1] == 80 &&
      bytes[2] == 78 &&
      bytes[3] == 71 &&
      bytes[4] == 13 &&
      bytes[5] == 10 &&
      bytes[6] == 26 &&
      bytes[7] == 10;
  final jpeg = bytes[0] == 255 && bytes[1] == 216 && bytes[2] == 255;
  if (!png && !jpeg) throw const FormatException('仅支持 PNG 或 JPEG 二维码图片');
  final buffer = await ui.ImmutableBuffer.fromUint8List(bytes);
  try {
    final descriptor = await ui.ImageDescriptor.encoded(buffer);
    try {
      if (descriptor.width < 1 ||
          descriptor.height < 1 ||
          descriptor.width > 4096 ||
          descriptor.height > 4096 ||
          descriptor.width * descriptor.height > 8000000) {
        throw const FormatException('二维码图片分辨率过大，请裁剪后重试');
      }
      final codec = await descriptor.instantiateCodec();
      try {
        if (codec.frameCount != 1) throw const FormatException('不支持动画图片');
        final frame = await codec.getNextFrame();
        try {
          final rgba = await frame.image.toByteData(
            format: ui.ImageByteFormat.rawStraightRgba,
          );
          if (rgba == null) throw const FormatException('无法读取图片像素');
          String text;
          try {
            text = await compute(_decodePixels, (
              frame.image.width,
              frame.image.height,
              rgba.buffer.asUint8List(rgba.offsetInBytes, rgba.lengthInBytes),
            ));
          } catch (_) {
            throw const FormatException('未识别到二维码，请使用清晰的原图或截图');
          }
          text = text.trim();
          if (text.length > maxInvitationText ||
              (!isContactCard(text) && !isSignedInvitation(text))) {
            throw const FormatException('不是 MeshLetter 名片或邀请二维码');
          }
          return text;
        } finally {
          frame.image.dispose();
        }
      } finally {
        codec.dispose();
      }
    } finally {
      descriptor.dispose();
    }
  } finally {
    buffer.dispose();
  }
}

Future<String?> chooseInviteQr() async {
  final image = await openFile(
    acceptedTypeGroups: const [
      XTypeGroup(
        label: '二维码图片',
        extensions: ['png', 'jpg', 'jpeg'],
        uniformTypeIdentifiers: ['public.png', 'public.jpeg'],
      ),
    ],
  );
  if (image == null) return null;
  if (await image.length() > maxQrFileBytes) {
    throw const FormatException('二维码图片过大');
  }
  final bytes = BytesBuilder(copy: false);
  await for (final chunk in image.openRead(0, maxQrFileBytes + 1)) {
    if (bytes.length + chunk.length > maxQrFileBytes) {
      throw const FormatException('二维码图片过大');
    }
    bytes.add(chunk);
  }
  return decodeInviteQr(bytes.takeBytes());
}

Future<bool> saveInviteQr(String text) async {
  final path = await getSaveLocation(suggestedName: 'MeshLetter-QR.png');
  if (path == null) return false;
  final data = await inviteQrPng(text);
  final file = File(path.path);
  await file.create(exclusive: true);
  await file.writeAsBytes(data, flush: true);
  return true;
}
