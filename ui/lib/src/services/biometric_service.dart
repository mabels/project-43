import 'dart:async';
import 'dart:io';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:local_auth/local_auth.dart';

// ── BiometricGate ─────────────────────────────────────────────────────────────

/// Serializes biometric prompts so concurrent requests never collide on the
/// platform's biometric sensor.
class BiometricGate {
  static Future<void> _chain = Future.value();

  static Future<T> run<T>(Future<T> Function() action) {
    final completer = Completer<T>();
    _chain = _chain
        .then((_) async {
          try {
            final res = await action();
            completer.complete(res);
          } catch (e, st) {
            completer.completeError(e, st);
          }
        })
        .catchError((_) {});
    return completer.future;
  }
}

// ── Biometric entry (metadata only, no secret) ────────────────────────────────

/// Metadata for a single saved biometric entry.  The actual credential value
/// is never exposed without a biometric prompt.
class BiometricEntry {
  const BiometricEntry({required this.fingerprint, required this.isCard});

  /// OpenPGP hex fingerprint of the key this entry belongs to.
  final String fingerprint;

  /// True when the saved credential is a YubiKey PIN; false for a passphrase.
  final bool isCard;
}

// ── Saved credential ──────────────────────────────────────────────────────────

/// A credential retrieved from secure storage after successful biometric auth.
class SavedCredential {
  const SavedCredential({
    required this.isCard,
    required this.fingerprint,
    required this.credential,
  });

  /// True when the credential is a YubiKey PIN; false for a soft-key passphrase.
  final bool isCard;

  /// OpenPGP hex fingerprint of the key this credential belongs to.
  final String fingerprint;

  /// The actual PIN or passphrase string.
  final String credential;
}

// ── BiometricService ──────────────────────────────────────────────────────────

/// Singleton that wraps [LocalAuthentication] + [FlutterSecureStorage].
///
/// Credentials are stored under two keys per fingerprint:
///   `biometric_<fp>_credential`  — the PIN or passphrase
///   `biometric_<fp>_type`        — "card" | "soft"
///
/// Writing requires no authentication; reading is gated by [authenticate].
/// Items are accessible only when the device is unlocked
/// ([KeychainAccessibility.whenPasscodeSetThisDeviceOnly] on Apple,
/// EncryptedSharedPreferences on Android).
/// Process-wide user-verification session.
///
/// Any successful biometric or wallet unlock starts (or renews) it; screen
/// lock / app background clears it ([clear]), and callers pass a maximum age
/// after which the biometric must be renewed. While it is active, FIDO2
/// requests that ask for user verification are satisfied without another
/// prompt.
class UserVerificationSession {
  UserVerificationSession._();

  static DateTime? _verifiedAt;

  /// Record a successful verification. [source] is for the log only.
  static void mark(String source) {
    final renewed = _verifiedAt != null;
    _verifiedAt = DateTime.now();
    debugPrint(
      '[p43::uv] session ${renewed ? 'renewed' : 'started'} by $source',
    );
  }

  /// End the session (screen lock, app background, manual lock).
  static void clear(String reason) {
    if (_verifiedAt != null) {
      debugPrint('[p43::uv] session cleared: $reason');
    }
    _verifiedAt = null;
  }

  /// Whether the session is active. [maxAge] `null` = until [clear].
  static bool isActive(Duration? maxAge) {
    final at = _verifiedAt;
    if (at == null) return false;
    return maxAge == null || DateTime.now().difference(at) < maxAge;
  }

  /// Human-readable age for logs.
  static String describeAge() {
    final at = _verifiedAt;
    if (at == null) return 'none';
    final d = DateTime.now().difference(at);
    return d.inSeconds >= 120 ? '${d.inMinutes}min ago' : '${d.inSeconds}s ago';
  }
}

class BiometricService {
  BiometricService._();
  static final BiometricService instance = BiometricService._();

  /// When true, the next macOS biometric `authenticate` call keeps its HUD
  /// open after success so the caller can continue into the YubiKey touch
  /// phase (one combined sign-approval panel). Consumed by
  /// `GateKeyService.unlock`.
  static bool holdForNextUnlock = false;

  final LocalAuthentication _auth = LocalAuthentication();

  // iOS:   passcode              = kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly
  // macOS: unlocked_this_device  = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
  //   macOS runs without app-sandbox so items go into the default user keychain;
  //   no keychain-access-groups entitlement is required.
  static const FlutterSecureStorage _storage = FlutterSecureStorage(
    iOptions: IOSOptions(accessibility: KeychainAccessibility.passcode),
    mOptions: MacOsOptions(
      accessibility: KeychainAccessibility.unlocked_this_device,
    ),
    aOptions: AndroidOptions(),
  );

  // ── Key helpers ─────────────────────────────────────────────────────────────

  static String _credKey(String fp) => 'biometric_${fp}_credential';
  static String _typeKey(String fp) => 'biometric_${fp}_type';

  // ── Availability ─────────────────────────────────────────────────────────────

  /// Returns true when the device supports biometrics or device PIN/passcode.
  ///
  /// This covers Face ID, Touch ID, fingerprint, and device PIN fallback.
  Future<bool> isAvailable() async {
    try {
      return await _auth.canCheckBiometrics || await _auth.isDeviceSupported();
    } catch (_) {
      return false;
    }
  }

  /// Returns a human-readable label for the available authenticator,
  /// e.g. "Face ID", "Touch ID", or "device PIN".
  Future<String> availableMethodLabel() async {
    try {
      final types = await _auth.getAvailableBiometrics();
      if (types.contains(BiometricType.face)) return 'Face ID';
      if (types.contains(BiometricType.fingerprint)) return 'Touch ID';
      if (types.contains(BiometricType.iris)) return 'Iris';
    } catch (_) {}
    return 'device PIN';
  }

  // ── Storage ──────────────────────────────────────────────────────────────────

  /// Returns true when a credential is saved for [fingerprint].
  Future<bool> hasSaved(String fingerprint) async {
    try {
      final v = await _storage.read(key: _credKey(fingerprint));
      return v != null;
    } catch (_) {
      return false;
    }
  }

  /// Persist [credential] for [fingerprint].  No auth required on write.
  Future<void> save({
    required String fingerprint,
    required bool isCard,
    required String credential,
  }) async {
    await _storage.write(key: _credKey(fingerprint), value: credential);
    await _storage.write(
      key: _typeKey(fingerprint),
      value: isCard ? 'card' : 'soft',
    );
  }

  /// Delete the saved credential for [fingerprint].
  Future<void> delete(String fingerprint) async {
    await _storage.delete(key: _credKey(fingerprint));
    await _storage.delete(key: _typeKey(fingerprint));
  }

  /// Return all fingerprints that currently have saved credentials.
  Future<List<String>> savedFingerprints() async {
    try {
      final all = await _storage.readAll();
      return all.keys
          .where((k) => k.startsWith('biometric_') && k.endsWith('_credential'))
          .map(
            (k) => k.substring(
              'biometric_'.length,
              k.length - '_credential'.length,
            ),
          )
          .toList();
    } catch (_) {
      return [];
    }
  }

  /// Return all saved entries as (fingerprint, isCard) pairs — no credential
  /// values, no authentication required.  Safe to call from a settings screen.
  Future<List<BiometricEntry>> savedEntries() async {
    try {
      final all = await _storage.readAll();
      return all.keys
          .where((k) => k.startsWith('biometric_') && k.endsWith('_credential'))
          .map((k) {
            final fp = k.substring(
              'biometric_'.length,
              k.length - '_credential'.length,
            );
            final type = all['biometric_${fp}_type'];
            return BiometricEntry(fingerprint: fp, isCard: type == 'card');
          })
          .toList();
    } catch (_) {
      return [];
    }
  }

  // ── Authentication ────────────────────────────────────────────────────────────

  /// Verify the user (Touch ID / Face ID / fingerprint) without reading any
  /// stored credential. Used for FIDO2 user verification (`uv=true`).
  ///
  /// Returns false when cancelled, failed, or biometrics are unavailable.
  Future<bool> verifyUser({String reason = 'Verify it is you'}) async {
    try {
      final ok = await BiometricGate.run(() async {
        if (Platform.isMacOS) {
          const channel = MethodChannel('p43/native_touch_id');
          return await channel.invokeMethod<bool>('authenticate', {
                'reason': reason,
              }) ??
              false;
        }
        return await _auth.authenticate(
          localizedReason: reason,
          biometricOnly: true,
        );
      });
      if (ok) UserVerificationSession.mark('biometric ($reason)');
      return ok;
    } catch (_) {
      return false;
    }
  }

  /// Prompt the user (Face ID / Touch ID / device PIN) and on success return
  /// the saved credential for [fingerprint].
  ///
  /// Returns null if:
  ///   - no credential is saved for this fingerprint
  ///   - the auth prompt is cancelled or fails
  ///   - biometrics are unavailable
  Future<SavedCredential?> authenticate(
    String fingerprint, {
    String reason = 'Unlock p43 session',
  }) async {
    try {
      final bool ok = await BiometricGate.run(() async {
        if (Platform.isMacOS) {
          const channel = MethodChannel('p43/native_touch_id');
          return await channel.invokeMethod<bool>('authenticate', {
                'reason': reason,
              }) ??
              false;
        } else {
          return await _auth.authenticate(
            localizedReason: reason,
            biometricOnly: true,
          );
        }
      });
      if (!ok) return null;
      UserVerificationSession.mark('biometric ($reason)');
      final cred = await _storage.read(key: _credKey(fingerprint));
      if (cred == null) return null;
      final type = await _storage.read(key: _typeKey(fingerprint));
      return SavedCredential(
        isCard: type == 'card',
        fingerprint: fingerprint,
        credential: cred,
      );
    } catch (_) {
      return null;
    }
  }
}
