import 'dart:io' show Platform;

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

const MethodChannel _qrChannel = MethodChannel('p43/qr_scanner');

/// Whether native camera QR scanning is supported on the current platform.
bool get isQrScannerSupported => Platform.isIOS;

/// Opens the native camera QR scanner and returns the scanned string, or `null`
/// if the user cancels.
Future<String?> scanQrCode(
  BuildContext context, {
  String title = 'Scan QR Code',
}) async {
  if (!isQrScannerSupported) return null;
  try {
    final result = await _qrChannel.invokeMethod<String>('scan', {
      'title': title,
    });
    final trimmed = result?.trim();
    return (trimmed == null || trimmed.isEmpty) ? null : trimmed;
  } on PlatformException catch (e) {
    if (context.mounted) {
      ScaffoldMessenger.of(context).showSnackBar(
        SnackBar(
          content: Text(e.message ?? 'Camera QR scan failed'),
          backgroundColor: const Color(0xFFFF453A),
        ),
      );
    }
    return null;
  }
}
