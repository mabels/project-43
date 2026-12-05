import 'dart:async';
import 'dart:io';

import 'package:flutter/services.dart';
import 'package:p43/src/rust/api/simple.dart' as rust;

/// Flutter-side coordinator for iOS CoreNFC ISO 7816 YubiKey sessions.
///
/// Opens the native NFC sheet via `MethodChannel("p43/nfc_card")`, bridges
/// Rust's `nfcApduStream` ↔ `transceive` ↔ `nfcApduReply`, runs the requested
/// Rust card operation, and closes the NFC session cleanly.
class NfcCardService {
  NfcCardService._();
  static final NfcCardService instance = NfcCardService._();

  static const MethodChannel _channel = MethodChannel('p43/nfc_card');

  Future<bool> isAvailable() async {
    if (!Platform.isIOS) return false;
    try {
      return await _channel.invokeMethod<bool>('isAvailable') ?? false;
    } catch (_) {
      return false;
    }
  }

  /// Connect to an NFC YubiKey, bridge APDU traffic while [operation] runs,
  /// and close the NFC session with a checkmark (or error message).
  Future<T> runWithCard<T>(
    Future<T> Function() operation, {
    String prompt = 'Hold your YubiKey near the top of iPhone',
    String doneMessage = 'YubiKey operation complete',
  }) async {
    await _channel.invokeMethod<bool>('connect', {'message': prompt});

    StreamSubscription<Uint8List>? sub;
    try {
      sub = rust.nfcApduStream().listen((apdu) async {
        try {
          final resp = await _channel.invokeMethod<Uint8List>('transceive', {
            'apdu': apdu,
          });
          await rust.nfcApduReply(resp: resp, error: null);
        } catch (e) {
          await rust.nfcApduReply(resp: null, error: e.toString());
        }
      });

      // Give the stream a microtask to register the Rust bridge cell.
      await Future<void>.delayed(const Duration(milliseconds: 50));

      final result = await operation();
      await _channel.invokeMethod<void>('close', {'message': doneMessage});
      return result;
    } catch (e) {
      try {
        await _channel.invokeMethod<void>('close', {'error': e.toString()});
      } catch (_) {}
      rethrow;
    } finally {
      try {
        await rust.nfcApduReply(resp: null, error: '__nfc_session_closed__');
      } catch (_) {}
      unawaited(sub?.cancel());
    }
  }

  /// Convenience helper: tap a YubiKey and read its AID, cardholder, and slot
  /// fingerprints.
  Future<rust.NfcCardInfo> readCardInfo() {
    return runWithCard(
      () => rust.nfcReadCardInfo(),
      prompt: 'Hold your YubiKey near the top of iPhone to read card info',
      doneMessage: 'YubiKey read successfully',
    );
  }
}
