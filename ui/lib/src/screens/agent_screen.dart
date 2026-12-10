import 'dart:async';
import 'dart:io' show Platform;
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:p43/src/rust/api/simple.dart';
import '../services/biometric_service.dart';
import '../services/nfc_card_service.dart';
import '../services/notification_service.dart';
import '../services/settings_service.dart';
import '../services/window_service.dart';
import 'agent/agent_widgets.dart';
import 'agent/request_model.dart';
import 'key_helpers.dart';

class AgentScreen extends StatefulWidget {
  const AgentScreen({
    super.key,
    this.onSignRequest,
    this.agentStream,
    this.onRoomChanged,
    this.walletMasterHex,
    this.onWalletUnlock,
  });

  /// Called when an `ssh.sign_request` arrives so the shell can switch to
  /// the Agent tab if it is not already in focus.
  final VoidCallback? onSignRequest;

  /// Broadcast stream of agent events routed by the root shell's single
  /// [mxListenAll] subscription.  When provided, this screen never calls
  /// [mxListenAgent] itself — one sync loop for the whole app.
  final Stream<AgentRequest>? agentStream;

  /// Called when the user picks a different agent room, so the root shell
  /// can restart the unified [mxListenAll] listener with the new room.
  final void Function(String roomId)? onRoomChanged;

  /// Wallet master secret (non-null = unlocked).  When set, list-keys and
  /// sign requests are satisfied from the wallet without any dialogs.
  final String? walletMasterHex;

  /// Triggers the wallet unlock flow from within the widget tree.
  /// Called when a sign request arrives and the wallet is locked.
  final Future<String?> Function()? onWalletUnlock;

  @override
  State<AgentScreen> createState() => _AgentScreenState();
}

class _AgentScreenState extends State<AgentScreen> {
  String? _agentRoom;
  final List<RequestEntry> _log = [];
  bool _listening = false;
  StreamSubscription<AgentRequest>? _agentSub;

  /// Per-fingerprint credential gate.
  ///
  /// Completes (void) once the first sign request for a given key has
  /// successfully acquired the credential AND it is hot in the Rust cache.
  /// Subsequent sign requests for the same key await this gate, then call the
  /// *_cached Rust variant directly — the credential is guaranteed present.
  ///
  /// Completes with an error if acquisition was cancelled or failed; all
  /// waiters then reject their respective requests without showing a dialog.
  final Map<String, Completer<void>> _fingerprintGate = {};

  /// Native (macOS) channel used for the Touch ID HUD; also carries the
  /// floating "touch your YubiKey" panel so it appears over all apps.
  static const _nativeTouchChannel = MethodChannel('p43/native_touch_id');

  /// Modal shown while a hardware FIDO2 assertion is waiting for a touch.
  BuildContext? _touchDialogCtx;
  bool _touchDialogRequested = false;
  VoidCallback? _touchSkip;

  /// Set when Skip/Escape is pressed during the unlock phase, before the sign
  /// flow has registered its touch callback.
  bool _touchSkippedEarly = false;

  /// Card label for the current hardware-FIDO sign (shown in the HUD).
  String? _activeCardLabel;

  /// Cache mapping SSH `SHA256:...` fingerprint → wallet key label.
  final Map<String, String> _walletKeyNames = {};

  Future<String?> _resolveWalletKeyName(String fp) async {
    if (fp.isEmpty) return null;
    final cached = _walletKeyNames[fp];
    if (cached != null) return cached;
    final masterHex = widget.walletMasterHex;
    if (masterHex == null) return null;
    try {
      final entries = await walletListWithIds(masterHex: masterHex);
      for (final e in entries) {
        final detail = await walletGetCredential(
          masterHex: masterHex,
          chainName: e.chainName,
        );
        final label = e.label.isNotEmpty ? e.label : detail.label;
        if (detail.displayId.isNotEmpty && label.isNotEmpty) {
          _walletKeyNames[detail.displayId] = label;
        }
        if (detail.displayId == fp && label.isNotEmpty) {
          return label;
        }
      }
    } catch (_) {}
    return null;
  }

  /// Shows the "press the YubiKey button" prompt.
  ///
  /// Styled/positioned like the macOS Touch ID panel (compact card near the
  /// top of the window) so the two approval prompts feel the same. Supports
  /// Escape and an explicit Skip button.
  void _showTouchDialog({
    VoidCallback? onSkip,
    String? cardLabel,
    String phase = 'touch',
  }) {
    if (!mounted) return;
    _touchSkip = onSkip;

    // macOS: use a native floating HUD (same mechanism/placement as the
    // Touch ID prompt) so it sits above other apps, not inside the window.
    // Re-invoking with a different phase reuses the same panel
    // (connect → touch).
    if (Platform.isMacOS) {
      _touchDialogRequested = true;
      _nativeTouchChannel.invokeMethod('showTouchPrompt', {
        'reason': 'Approve SSH sign request',
        'card': cardLabel,
        'phase': phase,
      });
      return;
    }

    if (_touchDialogRequested) return;
    _touchDialogRequested = true;

    showGeneralDialog<void>(
      context: context,
      barrierDismissible: false,
      barrierLabel: 'YubiKey touch',
      barrierColor: const Color(0x22000000),
      transitionDuration: const Duration(milliseconds: 120),
      pageBuilder: (ctx, _, __) {
        _touchDialogCtx = ctx;

        void skip() {
          final cb = _touchSkip;
          _hideTouchDialog();
          cb?.call();
        }

        if (!_touchDialogRequested) {
          // The assertion already returned before the dialog mounted.
          WidgetsBinding.instance.addPostFrameCallback((_) {
            if (ctx.mounted) Navigator.of(ctx, rootNavigator: true).pop();
          });
        }

        return SafeArea(
          child: Align(
            alignment: Alignment.topCenter,
            child: Padding(
              padding: const EdgeInsets.fromLTRB(16, 24, 16, 0),
              child: CallbackShortcuts(
                bindings: {
                  const SingleActivator(LogicalKeyboardKey.escape): skip,
                },
                child: Focus(
                  autofocus: true,
                  child: Material(
                    color: Colors.transparent,
                    child: Container(
                      width: 420,
                      padding: const EdgeInsets.all(20),
                      decoration: BoxDecoration(
                        color: const Color(0xFF2C2C2E),
                        borderRadius: BorderRadius.circular(16),
                        border: Border.all(color: const Color(0xFF3A3A3C)),
                        boxShadow: const [
                          BoxShadow(
                            color: Colors.black54,
                            blurRadius: 24,
                            offset: Offset(0, 8),
                          ),
                        ],
                      ),
                      child: Column(
                        mainAxisSize: MainAxisSize.min,
                        children: [
                          Row(
                            children: [
                              const Icon(
                                Icons.shield_outlined,
                                color: Color(0xFF64D2FF),
                                size: 26,
                              ),
                              const SizedBox(width: 12),
                              const Expanded(
                                child: Column(
                                  crossAxisAlignment: CrossAxisAlignment.start,
                                  children: [
                                    Text(
                                      'p43',
                                      style: TextStyle(
                                        fontSize: 15,
                                        fontWeight: FontWeight.w600,
                                      ),
                                    ),
                                    SizedBox(height: 2),
                                    Text(
                                      'Approve SSH sign request',
                                      style: TextStyle(
                                        fontSize: 12,
                                        color: Color(0xFFAEAEB2),
                                      ),
                                    ),
                                  ],
                                ),
                              ),
                              const Icon(
                                Icons.fingerprint,
                                size: 40,
                                color: Color(0xFF64D2FF),
                              ),
                            ],
                          ),
                          const SizedBox(height: 18),
                          const Row(
                            children: [
                              SizedBox(
                                width: 16,
                                height: 16,
                                child: CircularProgressIndicator(
                                  strokeWidth: 2,
                                  color: Color(0xFF64D2FF),
                                ),
                              ),
                              SizedBox(width: 10),
                              Expanded(
                                child: Text(
                                  'Press the button on your YubiKey to '
                                  'approve.',
                                  style: TextStyle(
                                    fontSize: 13,
                                    color: Color(0xFFAEAEB2),
                                  ),
                                ),
                              ),
                            ],
                          ),
                          const SizedBox(height: 10),
                          Row(
                            mainAxisAlignment: MainAxisAlignment.end,
                            children: [
                              TextButton(
                                onPressed: skip,
                                child: const Text('Skip'),
                              ),
                            ],
                          ),
                        ],
                      ),
                    ),
                  ),
                ),
              ),
            ),
          ),
        );
      },
    ).whenComplete(() {
      _touchDialogCtx = null;
      _touchDialogRequested = false;
      _touchSkip = null;
    });
  }

  /// Dismisses the touch dialog once the assertion returns.
  void _hideTouchDialog() {
    if (Platform.isMacOS) {
      _touchSkip = null;
      _touchDialogRequested = false;
      _nativeTouchChannel.invokeMethod('hideTouchPrompt');
      return;
    }
    _touchDialogRequested = false;
    final ctx = _touchDialogCtx;
    _touchDialogCtx = null;
    _touchSkip = null;
    if (ctx != null && ctx.mounted) {
      Navigator.of(ctx, rootNavigator: true).pop();
    }
  }

  @override
  void initState() {
    super.initState();
    _loadAgentRoom();
    _subscribeToStream();
    if (Platform.isMacOS) {
      fidoSeizeHardware().catchError((_) => null);
    }

    // Native macOS touch panel: Skip / Escape closes it and reports back.
    _nativeTouchChannel.setMethodCallHandler((call) async {
      if (call.method == 'touchPromptSkipped') {
        _touchSkippedEarly = true;
        final cb = _touchSkip;
        _touchSkip = null;
        _touchDialogRequested = false;
        cb?.call();
      }
    });
  }

  @override
  void dispose() {
    _agentSub?.cancel();
    _nativeTouchChannel.setMethodCallHandler(null);
    if (Platform.isMacOS) {
      fidoReleaseHardware().catchError((_) {});
    }
    super.dispose();
  }

  Future<void> _loadAgentRoom() async {
    final room = await mxGetAgentRoom();
    if (!mounted) return;
    if (room != _agentRoom) {
      setState(() => _agentRoom = room);
    }
  }

  // ── Stream subscription ───────────────────────────────────────────────────

  void _subscribeToStream() {
    final stream = widget.agentStream;
    if (stream == null) return;
    _agentSub = stream.listen(
      (event) {
        if (!mounted) return;
        if (event is AgentRequest_ListKeys) {
          _handleListKeysEvent(event);
        } else if (event is AgentRequest_Sign) {
          // Fire-and-forget: sign events are serialised per fingerprint via
          // _fingerprintGate; different fingerprints process concurrently.
          _handleSignEvent(event);
        } else if (event is AgentRequest_Fido) {
          _handleFidoEvent(event);
        }
        if (_log.length > 50) _log.removeLast();
      },
      onError: (_) {},
      onDone: () {},
    );
    if (mounted) setState(() => _listening = true);
  }

  // ── List-keys handling ────────────────────────────────────────────────────

  void _handleListKeysEvent(AgentRequest_ListKeys event) {
    setState(
      () => _log.insert(
        0,
        RequestEntry(
          type: 'ssh.list_keys_request',
          requestId: event.requestId,
          description: null,
          fingerprint: null,
          status: RequestStatus.responding,
        ),
      ),
    );
    final room = _agentRoom;
    if (room != null) _autoRespondListKeys(room, event.requestId);
  }

  Future<void> _autoRespondListKeys(String roomId, String requestId) async {
    try {
      await mxRespondListKeys(
        roomId: roomId,
        requestId: requestId,
        masterHex: widget.walletMasterHex,
      );
      _updateStatus(requestId, RequestStatus.done);
    } catch (e) {
      _updateStatusWithError(requestId, e);
    }
  }

  // ── FIDO2 / passkey handling ──────────────────────────────────────────────

  /// How long a user verification (any biometric / wallet unlock) satisfies
  /// FIDO2 `uv=true` requests: the credential-cache timeout setting
  /// (`null` = until the wallet is locked). Screen lock always ends it.
  Duration? get _uvSessionMaxAge {
    final m = SettingsService.instance.settings.cacheTimeoutMinutes;
    return (m == null || m <= 0) ? null : Duration(minutes: m);
  }

  String get _uvSessionLimit {
    final max = _uvSessionMaxAge;
    return max == null ? 'until lock' : '${max.inMinutes}min';
  }

  /// `[p43::fido] <id8> <action>: <msg>` — one line per decision, so the log
  /// explains every biometric / passphrase / Activate prompt.
  void _fidoLog(AgentRequest_Fido event, String msg) {
    final id = event.requestId.length > 8
        ? event.requestId.substring(0, 8)
        : event.requestId;
    final kind = event.silent ? '${event.action}(silent)' : event.action;
    debugPrint('[p43::fido] $id $kind: $msg');
  }

  Future<bool> _hasDisabledOnlyFidoKeys(String masterHex) async {
    try {
      final entries = await walletListWithIds(masterHex: masterHex);
      final fidoKeys = entries.where(
        (e) => e.kind == 'fido2-key' || e.kind == 'yubikey-fido',
      );
      return fidoKeys.isNotEmpty && !fidoKeys.any((e) => e.enabled);
    } catch (_) {
      return false;
    }
  }

  /// A desktop virtual authenticator wants to create a passkey or sign in.
  ///
  /// * Silent probes (`up=false`) are answered without a prompt; the result
  ///   never claims user presence.
  /// * Creating a passkey always asks; signing in asks only when the
  ///   "ask before signing in" policy is on.
  /// * When the request asks for user verification, the user must be
  ///   verified for this request (wallet unlock or Touch ID); otherwise it is
  ///   denied. Only then is the UV flag reported.
  Future<void> _handleFidoEvent(AgentRequest_Fido event) async {
    if (!mounted) return;

    Future<void> respond({
      required bool approved,
      String? masterHex,
      bool userVerified = false,
    }) async {
      final room = _agentRoom;
      if (room == null) return;
      String? backendKind;
      String? backendFingerprint;
      if (approved && masterHex != null) {
        try {
          final entries = await walletListWithIds(masterHex: masterHex);
          final enabledSoft = entries.any(
            (e) => e.kind == 'fido2-key' && e.enabled,
          );
          final enabledYk = entries.where(
            (e) => e.kind == 'yubikey-fido' && e.enabled,
          );
          if (!enabledSoft && enabledYk.isNotEmpty) {
            final yk = enabledYk.first;
            const suffix = '-yubikey-fido';
            if (yk.chainName.endsWith(suffix)) {
              backendKind = 'yubikey-fido';
              backendFingerprint = yk.chainName.substring(
                0,
                yk.chainName.length - suffix.length,
              );
            }
          }
        } catch (_) {}
      }
      await mxRespondFido(
        roomId: room,
        requestId: event.requestId,
        approved: approved,
        masterHex: masterHex,
        userVerified: userVerified,
        backendKind: backendKind,
        backendFingerprint: backendFingerprint,
      );
    }

    // If the wallet is already unlocked and all FIDO2 keys are disabled,
    // silently ignore the message (no UI pop-up, no error, no bus response —
    // another device on the bus may handle it).
    String? masterHex = widget.walletMasterHex;
    bool verifiedNow = false;
    _fidoLog(
      event,
      'received rp=${event.rpId} from=${event.deviceLabel} '
      'uvRequested=${event.uvRequested} '
      'wallet=${masterHex == null ? 'LOCKED' : 'unlocked'} '
      'uvSession=${UserVerificationSession.describeAge()} '
      '(valid $_uvSessionLimit)',
    );
    if (masterHex != null) {
      if (await _hasDisabledOnlyFidoKeys(masterHex)) {
        _fidoLog(
          event,
          'all FIDO keys disabled → left pending (enable a key + Activate)',
        );
        return;
      }
      if (!mounted) return;
    }

    // Unlock the wallet (biometrics / passphrase) if it is currently locked.
    // Unlocking for this request counts as user verification.
    if (masterHex == null && widget.onWalletUnlock != null) {
      _fidoLog(
        event,
        'PROMPT wallet unlock (biometric → passphrase): the wallet is locked '
        'and its key is needed to unseal the passkey store'
        '${event.silent ? ' (triggered by a silent probe)' : ''}',
      );
      WindowService.instance.bringToFront();
      masterHex = await widget.onWalletUnlock!();
      if (!mounted) return;
      if (masterHex == null) {
        _fidoLog(event, 'wallet unlock cancelled/failed → deny');
        // User cancelled unlock — deny the passkey request.
        try {
          await respond(approved: false);
        } catch (_) {}
        return;
      }
      verifiedNow = true;
      _fidoLog(
        event,
        'wallet unlocked → user verified (session valid $_uvSessionLimit)',
      );
      // Re-check after unlock: if all FIDO2 keys are disabled, silently ignore.
      if (await _hasDisabledOnlyFidoKeys(masterHex)) {
        _fidoLog(
          event,
          'all FIDO keys disabled → left pending (enable a key + Activate)',
        );
        return;
      }
      if (!mounted) return;
    }

    if (event.silent) {
      // Probe (e.g. exclude-list check): no prompt, no log entry.
      try {
        await respond(approved: true, masterHex: masterHex);
        _fidoLog(event, 'answered without prompt (UP=0)');
      } catch (e) {
        _fidoLog(event, 'probe failed: $e');
      }
      return;
    }

    if (!Platform.isMacOS) {
      widget.onSignRequest?.call();
      WindowService.instance.bringToFront();
    }

    setState(
      () => _log.insert(
        0,
        RequestEntry(
          type: 'fido2.${event.action}',
          requestId: event.requestId,
          description: event.description,
          fingerprint: null,
          status: RequestStatus.responding,
          sourceLabel: event.deviceLabel,
          sourceDeviceId: event.deviceId,
          meta: event.meta,
        ),
      ),
    );

    NotificationService.instance.show(
      title: 'Passkey request',
      body: event.description,
      stableId: event.requestId,
      channelId: 'p43_fido_requests',
      channelName: 'Passkey requests',
      channelDescription: 'Notifications for incoming passkey requests',
    );

    // Determine whether this passkey request requires manual Activate/Approve
    // or can complete automatically once the wallet is unlocked.
    final bool requireManual =
        event.action != 'getAssertion' || await fidoLoginRequiresActivation();
    if (!mounted) return;
    _fidoLog(
      event,
      requireManual
          ? (event.action == 'getAssertion'
                ? 'PROMPT Activate: "ask before signing in" is on'
                : 'PROMPT Activate: creating a passkey always asks')
          : 'no Activate prompt: automatic sign-in policy',
    );

    bool approved;
    if (!requireManual) {
      approved = true;
    } else if (Platform.isMacOS) {
      approved =
          await _nativeTouchChannel.invokeMethod<bool>('showFidoPrompt', {
            'title': 'Passkey request',
            'description': event.description,
            'rpId': event.rpId,
            'deviceLabel': event.deviceLabel,
          }) ??
          false;
      if (!mounted) return;
    } else {
      approved =
          await showDialog<bool>(
            context: context,
            barrierDismissible: false,
            builder: (ctx) => AlertDialog(
              title: const Text('Passkey request'),
              content: Text(
                '${event.description}\n\n'
                'RP: ${event.rpId}'
                '${event.deviceLabel.isNotEmpty ? '\nFrom: ${event.deviceLabel}' : ''}',
              ),
              actions: [
                TextButton(
                  onPressed: () => Navigator.of(ctx).pop(false),
                  child: const Text('Deny'),
                ),
                FilledButton(
                  onPressed: () => Navigator.of(ctx).pop(true),
                  child: const Text('Activate'),
                ),
              ],
            ),
          ) ??
          false;
      if (!mounted) return;
    }
    if (requireManual) {
      _fidoLog(event, 'Activate prompt → ${approved ? 'approved' : 'denied'}');
    }

    // User verification: required by the RP → reuse a verification from
    // earlier in this ceremony (e.g. the unlock a silent probe triggered),
    // otherwise verify now.
    if (approved && event.uvRequested && !verifiedNow) {
      verifiedNow = UserVerificationSession.isActive(_uvSessionMaxAge);
      if (verifiedNow) {
        _fidoLog(
          event,
          'uv requested → verification session active '
          '(${UserVerificationSession.describeAge()}, valid $_uvSessionLimit), '
          'no prompt',
        );
      } else {
        _fidoLog(
          event,
          'PROMPT biometric (verifyUser): the site requested user '
          'verification (uv=true) and there is no active verification session '
          '(last ${UserVerificationSession.describeAge()}, valid $_uvSessionLimit)',
        );
        verifiedNow = await BiometricService.instance.verifyUser(
          reason: event.description,
        );
        if (!mounted) return;
        _fidoLog(
          event,
          'verifyUser → ${verifiedNow ? 'verified' : 'failed/cancelled → deny'}',
        );
      }
      if (!verifiedNow) approved = false;
    } else if (approved && event.uvRequested) {
      _fidoLog(event, 'uv requested → satisfied by this request\'s unlock');
    } else if (approved) {
      _fidoLog(event, 'uv not requested → no verification needed');
    }

    try {
      await respond(
        approved: approved,
        masterHex: masterHex,
        userVerified: approved && verifiedNow,
      );
      _fidoLog(
        event,
        'responded approved=$approved userVerified=${approved && verifiedNow}',
      );
      _updateStatus(
        event.requestId,
        approved ? RequestStatus.done : RequestStatus.error,
      );
    } catch (e) {
      _fidoLog(event, 'respond failed: $e');
      _updateStatusWithError(event.requestId, e);
    }
  }

  // ── Sign handling ─────────────────────────────────────────────────────────

  Future<void> _handleSignEvent(AgentRequest_Sign event) async {
    if (!mounted) return;
    final fp = event.fingerprint;

    widget.onSignRequest?.call();
    WindowService.instance.bringToFront();

    final SshKeyDetails? details = fp.isNotEmpty
        ? await getSshKeyDetails(fingerprint: fp)
        : null;
    if (!mounted) return;
    final String? resolvedKeyName =
        (details?.name != null && details!.name.isNotEmpty)
            ? details.name
            : await _resolveWalletKeyName(fp);
    if (!mounted) return;

    // Notification.
    {
      final label = keyLabel(details?.name ?? '', details?.cardIdents ?? []);
      final algo = details?.algo ?? '';
      final keyPart = label.isNotEmpty
          ? (algo.isNotEmpty ? '$label ($algo)' : label)
          : fp;
      final srcLabel = event.deviceLabel;
      final srcId = event.deviceId;
      final srcPart = srcLabel.isNotEmpty
          ? srcLabel
          : (srcId.isNotEmpty ? srcId : null);

      // Build meta suffix: hostname + first IP from the live snapshot.
      final metaMap = Map<String, String>.from(event.meta);
      final hostname = metaMap['hostname'] ?? '';
      final ip =
          metaMap.entries
              .where((e) => e.key.startsWith('net.') && e.key.endsWith('.ip'))
              .map((e) => e.value)
              .firstOrNull ??
          '';
      final metaSuffix = [hostname, ip].where((s) => s.isNotEmpty).join(' · ');

      final fromPart = [
        srcPart,
        if (metaSuffix.isNotEmpty) metaSuffix,
      ].nonNulls.join(' @ ');
      final body = fromPart.isNotEmpty ? '$keyPart · $fromPart' : keyPart;
      NotificationService.instance.show(
        title: 'Sign request',
        body: body,
        stableId: fp,
        channelId: 'p43_sign_requests',
        channelName: 'Sign requests',
        channelDescription: 'Notifications for incoming SSH sign requests',
      );
    }

    // Load the cert's registration-time meta for comparison.
    final certMeta = event.deviceId.isNotEmpty
        ? await busGetPeerMeta(deviceId: event.deviceId)
        : <String, String>{};

    // Decide whether to auto-process this request immediately:
    //
    //   • wallet unlocked (masterHex in hand) → auto-sign silently right now.
    //   • wallet locked → show as "pending" and wait for the user to tap
    //     Approve, which calls _processSignRequest from a Flutter gesture
    //     context.  Dialogs and local_auth on macOS require a gesture-initiated
    //     call stack; triggering them from a background stream listener callback
    //     causes the dialog to be suppressed silently.
    final walletUnlocked = widget.walletMasterHex != null;
    final autoApprove = SettingsService.instance.settings.autoApproveWhenCached;

    final entry = RequestEntry(
      type: 'ssh.sign_request',
      requestId: event.requestId,
      description: event.description,
      fingerprint: fp,
      keyName: resolvedKeyName,
      keyAlgo: details?.algo,
      cardIdents: details?.cardIdents ?? const [],
      // Responding = we will auto-sign right now.
      // Pending    = user must tap Approve (unlocks + signs).
      status: (walletUnlocked && autoApprove)
          ? RequestStatus.responding
          : RequestStatus.pending,
      sourceLabel: event.deviceLabel,
      sourceDeviceId: event.deviceId,
      meta: Map<String, String>.from(event.meta),
      certMeta: Map<String, String>.from(certMeta),
    );
    setState(() => _log.insert(0, entry));

    // Only auto-process when the wallet is already open AND auto-approve is on.
    // All other cases keep the request pending — the Approve button triggers
    // _processSignRequest from a user-gesture call stack.
    if (walletUnlocked && autoApprove) {
      await _processSignRequest(entry);
    }
  }

  /// Process a sign request — called from the auto-approve path or user tap.
  ///
  /// Gate semantics:
  ///   • First caller for a fingerprint acquires the credential (cache →
  ///     biometric → dialog) and completes the gate when the credential is
  ///     hot in the Rust cache.
  ///   • Every subsequent caller for the same fingerprint waits on the gate
  ///     and then calls the *_cached Rust variant directly — no dialog shown.
  ///   • If acquisition fails or the dialog is cancelled the gate completes
  ///     with an error and all waiters reject their requests.
  Future<void> _processSignRequest(RequestEntry entry) async {
    final roomId = _agentRoom;
    if (roomId == null) return;
    final fp = entry.fingerprint ?? '';
    final isCardKey = entry.cardIdents.isNotEmpty;

    // ── Waiter path ────────────────────────────────────────────────────────
    final existing = _fingerprintGate[fp];
    if (existing != null) {
      try {
        // Block until the gate holder has credential hot in the Rust cache.
        await existing.future;
        _updateStatus(entry.requestId, RequestStatus.responding);
        await _signCached(roomId, entry.requestId, isCardKey);
        SettingsService.instance.resetCacheTimer();
        _updateStatus(entry.requestId, RequestStatus.done);
        unawaited(WindowService.instance.restorePreviousApp());
      } catch (e) {
        debugPrint('[p43::agent] waiter error  ${entry.requestId}: $e');
        // Gate holder was cancelled or failed — reject this request too.
        try {
          await mxRejectSign(roomId: roomId, requestId: entry.requestId);
        } catch (rejectErr) {
          debugPrint(
            '[p43::agent] reject error ${entry.requestId}: $rejectErr',
          );
        }
        _updateStatus(entry.requestId, RequestStatus.error);
      }
      return;
    }

    // ── Gate-holder path ───────────────────────────────────────────────────
    final gate = Completer<void>();
    _fingerprintGate[fp] = gate;
    // If this gate fails with no waiter attached, don't surface an unhandled
    // async error (which would crash the Flutter zone); waiters still observe
    // the error through their own `await`.
    unawaited(gate.future.catchError((_) {}));

    try {
      await _acquireAndSign(roomId, entry, isCardKey, fp);
      SettingsService.instance.resetCacheTimer();
      _updateStatus(entry.requestId, RequestStatus.done);
      gate.complete();
      unawaited(WindowService.instance.restorePreviousApp());
    } catch (e) {
      debugPrint('[p43::agent] gate-holder error ${entry.requestId}: $e');
      if (!gate.isCompleted) gate.completeError(e);
      if (e.toString() == 'cancelled') {
        _updateStatus(entry.requestId, RequestStatus.error);
      } else {
        _updateStatusWithError(entry.requestId, e);
      }
    } finally {
      _fingerprintGate.remove(fp);
      if (!gate.isCompleted) gate.completeError('disposed');
      unawaited(WindowService.instance.restorePreviousApp());
    }
  }

  /// Acquire the signing credential for [fp] and sign [entry]'s request.
  ///
  /// Try order:
  ///   0. Wallet (PIN / private key stored in the sealed wallet — no dialog).
  ///   1. Rust credential cache (no Dart string needed).
  ///   2. Biometric secure store (Face ID / Touch ID / device PIN).
  ///   3. PIN / passphrase dialog — result auto-saved to biometric store.
  ///
  /// Throws the string `'cancelled'` when the user dismisses the dialog.
  Future<void> _acquireAndSign(
    String roomId,
    RequestEntry entry,
    bool isCardKey,
    String fp,
  ) async {
    final requestId = entry.requestId;

    // ── 0. Wallet path (preferred) ────────────────────────────────────────
    // If wallet is locked, trigger unlock from within the widget context
    // (required for biometric to work on macOS — needs key window context).
    String? masterHex = widget.walletMasterHex;
    if (masterHex == null && widget.onWalletUnlock != null) {
      // Re-bring window to front — the notification shown earlier may have
      // stolen macOS focus between the start of _handleSignEvent and here.
      WindowService.instance.bringToFront();
      // Keep the biometric HUD open after unlock so it can continue into the
      // YubiKey touch phase as one combined prompt.
      BiometricService.holdForNextUnlock = true;
      masterHex = await widget.onWalletUnlock!();
    }
    if (_touchSkippedEarly) {
      _touchSkippedEarly = false;
      _hideTouchDialog();
      throw 'cancelled';
    }
    if (masterHex != null) {
      try {
        debugPrint('[p43::agent] path=wallet  $requestId');
        _updateStatus(requestId, RequestStatus.responding);
        final needsTouch = await walletSignNeedsTouch(
          fingerprint: fp,
          masterHex: masterHex,
        );
        if (needsTouch) {
          final cardId = await walletFidoCardId(
            fingerprint: fp,
            masterHex: masterHex,
          );
          final cardName = cardId == null
              ? null
              : SettingsService.instance.cardName(cardId);
          final cardLabel = cardId == null
              ? null
              : ((cardName == null || cardName.isEmpty)
                    ? cardId
                    : '$cardName · $cardId');

          _activeCardLabel = cardLabel;

          if (Platform.isMacOS) {
            // Wait until at least one authenticator is connected.
            while (true) {
              final paths = await fidoDevicePaths();
              if (paths.isNotEmpty) break;
              _showTouchDialog(
                phase: 'connect',
                cardLabel: cardLabel,
                onSkip: () {
                  unawaited(_rejectSign(requestId));
                },
              );
              if (_touchSkippedEarly) {
                _touchSkippedEarly = false;
                _hideTouchDialog();
                throw 'cancelled';
              }
              await Future.delayed(const Duration(milliseconds: 500));
            }
            if (_touchSkippedEarly) {
              _touchSkippedEarly = false;
              _hideTouchDialog();
              throw 'cancelled';
            }

            // The signer first probes each connected key without a touch. Only
            // switch to the "press" prompt once the real assertion is actually
            // waiting — otherwise an early press fires the key's OTP slot.
            _showTouchDialog(
              phase: 'preparing',
              cardLabel: cardLabel,
              onSkip: () {
                unawaited(_rejectSign(requestId));
              },
            );
            final poll = Timer.periodic(const Duration(milliseconds: 150), (
              _,
            ) async {
              if (!_touchSkippedEarly && await fidoTouchPending()) {
                _showTouchDialog(
                  phase: 'touch',
                  cardLabel: cardLabel,
                  onSkip: () {
                    unawaited(_rejectSign(requestId));
                  },
                );
              }
            });
            try {
              await mxRespondSignWallet(
                roomId: roomId,
                requestId: requestId,
                masterHex: masterHex,
              );
            } finally {
              poll.cancel();
              _hideTouchDialog();
            }
            return;
          }

          // Non-macOS fallback (hardware FIDO signing is macOS-only today).
          _showTouchDialog(
            cardLabel: cardLabel,
            onSkip: () {
              unawaited(_rejectSign(requestId));
            },
          );
          try {
            await mxRespondSignWallet(
              roomId: roomId,
              requestId: requestId,
              masterHex: masterHex,
            );
          } finally {
            _hideTouchDialog();
          }
          return;
        }

        // No touch needed (software / OpenPGP key): sign directly.
        _hideTouchDialog();
        await mxRespondSignWallet(
          roomId: roomId,
          requestId: requestId,
          masterHex: masterHex,
        );
        return;
      } catch (e) {
        _hideTouchDialog();
        final msg = e.toString();
        if (msg.contains('YUBIKEY_WRONG_KEY') ||
            msg.contains('YUBIKEY_NOT_CONNECTED') ||
            msg.contains('YUBIKEY_AMBIGUOUS')) {
          // Hardware FIDO failure — do NOT fall through to passphrase/biometric.
          debugPrint('[p43::agent] hardware FIDO error: $e');
          _showTouchDialog(
            phase: msg.contains('YUBIKEY_WRONG_KEY') ? 'wrong' : 'connect',
            cardLabel: _activeCardLabel,
            onSkip: () {
              unawaited(_rejectSign(requestId));
            },
          );
          _updateStatusWithError(requestId, e);
          return;
        }
        if (Platform.isIOS &&
            e.toString().contains('NFC APDU stream is not active')) {
          debugPrint('[p43::agent] path=wallet+nfc  $requestId');
          await NfcCardService.instance.runWithCard(
            () => mxRespondSignWallet(
              roomId: roomId,
              requestId: requestId,
              masterHex: masterHex!,
            ),
            prompt: 'Hold your YubiKey near the top of your iPhone to sign SSH',
            doneMessage: 'SSH request signed',
          );
          return;
        }
        // Key not in wallet (e.g. key imported only into old key store) —
        // fall through to the credential-cache / dialog paths.
        debugPrint('[p43::agent] wallet miss for $fp, falling through: $e');
        _updateStatus(requestId, RequestStatus.pending);
      }
    }
    final cardIdents = entry.cardIdents;

    debugPrint('[p43::agent] acquire  $requestId  fp=$fp  card=$isCardKey');

    // ── 1. Rust cache hit ─────────────────────────────────────────────────
    if (isCardKey) {
      for (final id in cardIdents) {
        if (await hasCachedCardPin(cardIdent: id)) {
          debugPrint('[p43::agent] path=rust-cache  $requestId');
          _updateStatus(requestId, RequestStatus.responding);
          await mxRespondSignCardCached(roomId: roomId, requestId: requestId);
          return; // credential stays hot for waiters
        }
      }
    } else if (fp.isNotEmpty && await hasCachedPassphrase(fingerprint: fp)) {
      debugPrint('[p43::agent] path=rust-cache  $requestId');
      _updateStatus(requestId, RequestStatus.responding);
      await mxRespondSignCached(roomId: roomId, requestId: requestId);
      return;
    }

    // ── 2. Biometric secure store ─────────────────────────────────────────
    if (fp.isNotEmpty && await BiometricService.instance.hasSaved(fp)) {
      debugPrint('[p43::agent] path=biometric  $requestId');
      WindowService.instance.bringToFront();
      final saved = await BiometricService.instance.authenticate(
        fp,
        reason: 'Approve SSH sign request',
      );
      if (!mounted) throw 'cancelled';
      if (saved != null) {
        debugPrint('[p43::agent] biometric ok  $requestId');
        _updateStatus(requestId, RequestStatus.responding);
        if (isCardKey) {
          await mxRespondSignCard(
            roomId: roomId,
            requestId: requestId,
            pin: saved.credential,
          );
        } else {
          await mxRespondSign(
            roomId: roomId,
            requestId: requestId,
            passphrase: saved.credential,
          );
        }
        return; // Rust also caches the credential for waiters
      }
      debugPrint(
        '[p43::agent] biometric cancelled/failed  $requestId  → dialog',
      );
      // Biometric cancelled / failed — fall through to dialog.
    }

    // ── 3. Dialog ─────────────────────────────────────────────────────────
    // Gate guarantees only one dialog is open at a time for this fingerprint.
    debugPrint('[p43::agent] path=dialog  $requestId');
    _updateStatus(requestId, RequestStatus.pending);
    WindowService.instance.bringToFront();

    final String? credential = isCardKey
        ? await _promptPin(entry)
        : await _promptPassphrase(entry);

    if (credential == null) {
      debugPrint('[p43::agent] dialog cancelled  $requestId');
      throw 'cancelled';
    }

    // Auto-save to biometric store — next request uses Face ID / Touch ID.
    if (fp.isNotEmpty) {
      try {
        await BiometricService.instance.save(
          fingerprint: fp,
          isCard: isCardKey,
          credential: credential,
        );
        debugPrint('[p43::agent] biometric saved  $requestId');
      } catch (e) {
        debugPrint('[p43::agent] biometric save failed  $requestId: $e');
        // Saving failed (device has no passcode, etc.) — continue without it.
      }
    }

    debugPrint('[p43::agent] signing via dialog credential  $requestId');
    _updateStatus(requestId, RequestStatus.responding);
    if (isCardKey) {
      await mxRespondSignCard(
        roomId: roomId,
        requestId: requestId,
        pin: credential,
      );
    } else {
      await mxRespondSign(
        roomId: roomId,
        requestId: requestId,
        passphrase: credential,
      );
    }
    // Rust caches the credential; waiters call *_cached variants.
  }

  /// Call the Rust cached-sign variant for a waiter (gate already complete).
  ///
  /// Wallet-backed keys (soft keys and hardware `yubikey-fido`) have no
  /// passphrase cache, so when the wallet is unlocked we re-sign through it.
  /// Legacy key-store keys fall back to `mxRespondSignCached`.
  Future<void> _signCached(
    String roomId,
    String requestId,
    bool isCardKey,
  ) async {
    final masterHex = widget.walletMasterHex;
    if (masterHex != null) {
      try {
        await mxRespondSignWallet(
          roomId: roomId,
          requestId: requestId,
          masterHex: masterHex,
        );
        return;
      } catch (e) {
        debugPrint(
          '[p43::agent] wallet re-sign miss $requestId, falling back: $e',
        );
      }
    }
    if (isCardKey) {
      await mxRespondSignCardCached(roomId: roomId, requestId: requestId);
    } else {
      await mxRespondSignCached(roomId: roomId, requestId: requestId);
    }
  }

  // ── Reject ────────────────────────────────────────────────────────────────

  Future<void> _rejectSign(String requestId) async {
    final roomId = _agentRoom;
    if (roomId == null) return;
    _updateStatus(requestId, RequestStatus.error);
    try {
      await mxRejectSign(roomId: roomId, requestId: requestId);
    } catch (_) {}
    unawaited(WindowService.instance.restorePreviousApp());
  }

  // ── Status helpers ────────────────────────────────────────────────────────

  void _updateStatus(String requestId, RequestStatus status) {
    if (!mounted) return;
    setState(() {
      final idx = _log.indexWhere((e) => e.requestId == requestId);
      if (idx != -1) _log[idx] = _log[idx].copyWith(status: status);
    });
  }

  void _updateStatusWithError(String requestId, Object error) {
    if (!mounted) return;
    setState(() {
      final idx = _log.indexWhere((e) => e.requestId == requestId);
      if (idx != -1) {
        _log[idx] = _log[idx].copyWith(
          status: RequestStatus.error,
          errorMessage: error.toString(),
        );
      }
    });
  }

  // ── Dialogs ───────────────────────────────────────────────────────────────

  Future<String?> _promptPassphrase(RequestEntry entry) async {
    final fp = entry.fingerprint ?? '';
    final details = (entry.keyName != null)
        ? SshKeyDetails(
            name: entry.keyName!,
            algo: entry.keyAlgo ?? '',
            cardIdents: entry.cardIdents,
          )
        : (fp.isNotEmpty ? await getSshKeyDetails(fingerprint: fp) : null);

    if (!mounted) return null;

    final ctrl = TextEditingController();
    var obscure = true;
    Timer? obscureTimer;

    void toggleObscure(StateSetter setLocal) {
      obscureTimer?.cancel();
      if (obscure) {
        setLocal(() => obscure = false);
        obscureTimer = Timer(const Duration(seconds: 10), () {
          setLocal(() => obscure = true);
        });
      } else {
        obscureTimer = null;
        setLocal(() => obscure = true);
      }
    }

    final result = await showDialog<String>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setLocal) => AlertDialog(
          backgroundColor: const Color(0xFF2C2C2E),
          title: const Text('Key passphrase'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Container(
                width: double.infinity,
                padding: const EdgeInsets.symmetric(
                  horizontal: 10,
                  vertical: 8,
                ),
                margin: const EdgeInsets.only(bottom: 14),
                decoration: BoxDecoration(
                  color: const Color(0xFF1C1C1E),
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(color: const Color(0xFF3A3A3C)),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    if (details != null && details.name.isNotEmpty) ...[
                      Row(
                        children: [
                          Expanded(
                            child: Text(
                              keyLabel(details.name, details.cardIdents),
                              style: const TextStyle(
                                fontSize: 13,
                                fontWeight: FontWeight.w600,
                                color: Color(0xFFE5E5EA),
                              ),
                              overflow: TextOverflow.ellipsis,
                            ),
                          ),
                          if (details.algo.isNotEmpty) ...[
                            const SizedBox(width: 6),
                            Container(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 5,
                                vertical: 2,
                              ),
                              decoration: BoxDecoration(
                                color: const Color(0xFF3A3A3C),
                                borderRadius: BorderRadius.circular(4),
                              ),
                              child: Text(
                                details.algo,
                                style: const TextStyle(
                                  fontSize: 10,
                                  fontFamily: 'monospace',
                                  color: Color(0xFF8E8E93),
                                ),
                              ),
                            ),
                          ],
                        ],
                      ),
                      const SizedBox(height: 4),
                    ],
                    if (fp.isNotEmpty)
                      Text(
                        fp,
                        style: const TextStyle(
                          fontSize: 10,
                          fontFamily: 'monospace',
                          color: Color(0xFF636366),
                        ),
                        overflow: TextOverflow.ellipsis,
                      ),
                    if (entry.description != null &&
                        entry.description!.isNotEmpty) ...[
                      const SizedBox(height: 6),
                      Text(
                        entry.description!,
                        style: const TextStyle(
                          fontSize: 11,
                          color: Color(0xFF8E8E93),
                        ),
                      ),
                    ],
                  ],
                ),
              ),
              if (entry.meta.isNotEmpty) ...[
                const SizedBox(height: 10),
                MetaSection(
                  meta: entry.meta,
                  certMeta: entry.certMeta.isNotEmpty ? entry.certMeta : null,
                ),
                const SizedBox(height: 4),
              ],
              TextField(
                controller: ctrl,
                obscureText: obscure,
                autofocus: true,
                decoration: InputDecoration(
                  hintText: 'Enter passphrase',
                  border: const OutlineInputBorder(),
                  suffixIcon: IconButton(
                    icon: Icon(
                      obscure
                          ? Icons.visibility_outlined
                          : Icons.visibility_off_outlined,
                      size: 18,
                      color: const Color(0xFF8E8E93),
                    ),
                    onPressed: () => toggleObscure(setLocal),
                  ),
                ),
                onSubmitted: (_) {
                  obscureTimer?.cancel();
                  Navigator.pop(ctx, ctrl.text);
                },
              ),
            ],
          ),
          actions: [
            TextButton(
              onPressed: () {
                obscureTimer?.cancel();
                Navigator.pop(ctx);
              },
              child: const Text('Cancel'),
            ),
            FilledButton(
              onPressed: () {
                obscureTimer?.cancel();
                Navigator.pop(ctx, ctrl.text);
              },
              child: const Text('Sign'),
            ),
          ],
        ),
      ),
    );
    obscureTimer?.cancel();
    return result;
  }

  Future<String?> _promptPin(RequestEntry entry) async {
    final fp = entry.fingerprint ?? '';
    final firstIdent = entry.cardIdents.isNotEmpty
        ? entry.cardIdents.first
        : null;

    final futures = await Future.wait([
      (entry.keyName != null)
          ? Future<SshKeyDetails?>.value(
              SshKeyDetails(
                name: entry.keyName!,
                algo: entry.keyAlgo ?? '',
                cardIdents: entry.cardIdents,
              ),
            )
          : (fp.isNotEmpty
                ? getSshKeyDetails(fingerprint: fp)
                : Future<SshKeyDetails?>.value(null)),
      if (firstIdent != null)
        getCardPinRetries(
          cardIdent: firstIdent,
        ).then<int?>((v) => v).catchError((_) => null as int?)
      else
        Future<int?>.value(null),
    ]);

    if (!mounted) return null;

    final details = futures[0] as SshKeyDetails?;
    final pinRetries = futures[1] as int?;

    final ctrl = TextEditingController();
    var obscure = true;
    Timer? obscureTimer;

    void toggleObscure(StateSetter setLocal) {
      obscureTimer?.cancel();
      if (obscure) {
        setLocal(() => obscure = false);
        obscureTimer = Timer(const Duration(seconds: 10), () {
          setLocal(() => obscure = true);
        });
      } else {
        obscureTimer = null;
        setLocal(() => obscure = true);
      }
    }

    final result = await showDialog<String>(
      context: context,
      barrierDismissible: false,
      builder: (ctx) => StatefulBuilder(
        builder: (ctx, setLocal) => AlertDialog(
          backgroundColor: const Color(0xFF2C2C2E),
          title: const Text('Card PIN'),
          content: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Container(
                width: double.infinity,
                padding: const EdgeInsets.symmetric(
                  horizontal: 10,
                  vertical: 8,
                ),
                margin: const EdgeInsets.only(bottom: 14),
                decoration: BoxDecoration(
                  color: const Color(0xFF1C1C1E),
                  borderRadius: BorderRadius.circular(8),
                  border: Border.all(color: const Color(0xFF3A3A3C)),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    if (details != null && details.name.isNotEmpty) ...[
                      Row(
                        children: [
                          Expanded(
                            child: Text(
                              keyLabel(details.name, details.cardIdents),
                              style: const TextStyle(
                                fontSize: 13,
                                fontWeight: FontWeight.w600,
                                color: Color(0xFFE5E5EA),
                              ),
                              overflow: TextOverflow.ellipsis,
                            ),
                          ),
                          if (details.algo.isNotEmpty) ...[
                            const SizedBox(width: 6),
                            Container(
                              padding: const EdgeInsets.symmetric(
                                horizontal: 5,
                                vertical: 2,
                              ),
                              decoration: BoxDecoration(
                                color: const Color(0xFF3A3A3C),
                                borderRadius: BorderRadius.circular(4),
                              ),
                              child: Text(
                                details.algo,
                                style: const TextStyle(
                                  fontSize: 10,
                                  fontFamily: 'monospace',
                                  color: Color(0xFF8E8E93),
                                ),
                              ),
                            ),
                          ],
                        ],
                      ),
                      const SizedBox(height: 4),
                    ],
                    if (fp.isNotEmpty)
                      Text(
                        fp,
                        style: const TextStyle(
                          fontSize: 10,
                          fontFamily: 'monospace',
                          color: Color(0xFF636366),
                        ),
                        overflow: TextOverflow.ellipsis,
                      ),
                    if (entry.description != null &&
                        entry.description!.isNotEmpty) ...[
                      const SizedBox(height: 6),
                      Text(
                        entry.description!,
                        style: const TextStyle(
                          fontSize: 11,
                          color: Color(0xFF8E8E93),
                        ),
                      ),
                    ],
                  ],
                ),
              ),
              if (pinRetries != null) ...[
                Row(
                  children: [
                    Icon(
                      pinRetries <= 1
                          ? Icons.warning_amber_rounded
                          : Icons.pin_outlined,
                      size: 14,
                      color: pinRetries <= 1
                          ? const Color(0xFFFF9F0A)
                          : const Color(0xFF636366),
                    ),
                    const SizedBox(width: 6),
                    Text(
                      '$pinRetries attempt${pinRetries == 1 ? '' : 's'} remaining',
                      style: TextStyle(
                        fontSize: 12,
                        color: pinRetries <= 1
                            ? const Color(0xFFFF9F0A)
                            : const Color(0xFF8E8E93),
                        fontWeight: pinRetries <= 1
                            ? FontWeight.w600
                            : FontWeight.normal,
                      ),
                    ),
                  ],
                ),
                const SizedBox(height: 10),
              ],
              if (entry.meta.isNotEmpty) ...[
                MetaSection(
                  meta: entry.meta,
                  certMeta: entry.certMeta.isNotEmpty ? entry.certMeta : null,
                ),
                const SizedBox(height: 10),
              ],
              TextField(
                controller: ctrl,
                obscureText: obscure,
                autofocus: true,
                keyboardType: TextInputType.number,
                decoration: InputDecoration(
                  hintText: '4–8 digit PIN',
                  border: const OutlineInputBorder(),
                  suffixIcon: IconButton(
                    icon: Icon(
                      obscure
                          ? Icons.visibility_outlined
                          : Icons.visibility_off_outlined,
                      size: 18,
                      color: const Color(0xFF8E8E93),
                    ),
                    onPressed: () => toggleObscure(setLocal),
                  ),
                ),
                onSubmitted: (_) {
                  obscureTimer?.cancel();
                  Navigator.pop(ctx, ctrl.text);
                },
              ),
            ],
          ),
          actions: [
            TextButton(
              onPressed: () {
                obscureTimer?.cancel();
                Navigator.pop(ctx);
              },
              child: const Text('Cancel'),
            ),
            FilledButton(
              onPressed: () {
                obscureTimer?.cancel();
                Navigator.pop(ctx, ctrl.text);
              },
              child: const Text('Sign'),
            ),
          ],
        ),
      ),
    );
    obscureTimer?.cancel();
    return result;
  }

  // ── Room picker ───────────────────────────────────────────────────────────

  Future<void> _pickRoom() async {
    final rooms = await mxListRooms();
    if (!mounted) return;
    if (rooms.isEmpty) {
      ScaffoldMessenger.of(
        context,
      ).showSnackBar(const SnackBar(content: Text('No rooms joined yet.')));
      return;
    }
    final picked = await showModalBottomSheet<MxRoomInfo>(
      context: context,
      builder: (ctx) => ListView(
        children: [
          const Padding(
            padding: EdgeInsets.fromLTRB(16, 16, 16, 8),
            child: Text(
              'Select agent room',
              style: TextStyle(fontWeight: FontWeight.w600, fontSize: 15),
            ),
          ),
          ...rooms.map(
            (r) => ListTile(
              leading: r.isEncrypted
                  ? const Icon(Icons.lock, size: 18, color: Color(0xFF30D158))
                  : const Icon(Icons.chat_bubble_outline, size: 18),
              title: Text(r.name, style: const TextStyle(fontSize: 14)),
              subtitle: Text(
                r.roomId,
                style: const TextStyle(fontSize: 10, fontFamily: 'monospace'),
                overflow: TextOverflow.ellipsis,
              ),
              onTap: () => Navigator.pop(ctx, r),
            ),
          ),
        ],
      ),
    );
    if (picked == null) return;

    try {
      await mxSetAgentRoom(roomId: picked.roomId);
      if (!mounted) return;
      setState(() {
        _agentRoom = picked.roomId;
        _log.clear();
      });
      widget.onRoomChanged?.call(picked.roomId);
    } catch (e) {
      if (mounted) {
        ScaffoldMessenger.of(
          context,
        ).showSnackBar(SnackBar(content: Text('Failed to set agent room: $e')));
      }
    }
  }

  // ── Build ─────────────────────────────────────────────────────────────────

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return Scaffold(
      appBar: AppBar(
        backgroundColor: const Color(0xFF1C1C1E),
        title: const Text('SSH Agent'),
        actions: [
          IconButton(
            icon: const Icon(Icons.swap_horiz),
            tooltip: 'Change room',
            onPressed: _pickRoom,
          ),
        ],
      ),
      body: Column(
        crossAxisAlignment: CrossAxisAlignment.stretch,
        children: [
          AgentRoomBanner(
            roomId: _agentRoom,
            listening: _listening,
            onPick: _pickRoom,
          ),
          const Divider(height: 1),
          Expanded(
            child: _log.isEmpty
                ? Center(
                    child: Text(
                      _agentRoom == null
                          ? 'Select a room to start listening.'
                          : 'Waiting for requests…',
                      style: TextStyle(
                        color: cs.onSurface.withValues(alpha: 0.45),
                      ),
                    ),
                  )
                : ListView.builder(
                    padding: const EdgeInsets.symmetric(vertical: 8),
                    itemCount: _log.length,
                    itemBuilder: (context, i) => AgentLogTile(
                      entry: _log[i],
                      onApprove: _log[i].status == RequestStatus.pending
                          ? () => _processSignRequest(_log[i])
                          : null,
                      onReject: _log[i].status == RequestStatus.pending
                          ? () => _rejectSign(_log[i].requestId)
                          : null,
                    ),
                  ),
          ),
        ],
      ),
    );
  }
}
