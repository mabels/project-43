import 'dart:async';
import 'dart:io';
import 'package:flutter/material.dart';
import 'package:flutter_rust_bridge/flutter_rust_bridge_for_generated.dart'
    show ExternalLibrary;
import 'package:p43/src/rust/api/simple.dart';
import 'package:p43/src/rust/frb_generated.dart';
import 'package:path/path.dart' as p;
import 'package:path_provider/path_provider.dart';
import 'src/screens/agent_screen.dart';
import 'src/screens/devices_screen.dart';
import 'src/screens/gate_key_setup_screen.dart';
import 'src/screens/key_list_screen.dart';
import 'src/screens/settings_screen.dart';
import 'src/services/gate_key_service.dart';
import 'src/services/notification_service.dart';
import 'src/services/biometric_service.dart';
import 'src/services/settings_service.dart';
import 'src/services/telemetry_service.dart';
import 'src/services/window_service.dart';

/// Resolve the store root directory and whether it was explicitly overridden.
///
/// Override precedence (enables running multiple independent instances):
/// 1. CLI argument: `--store <path>` or `--store=<path>`
/// 2. Environment variable: `P43_STORE_DIR`
/// 3. Compile-time define: `--dart-define=P43_STORE_DIR=<path>`
///
/// Otherwise, on macOS and Linux the CLI uses `~/.config/project-43/`, so the
/// desktop app uses the same path so that both share keys, Matrix session, and
/// bus data without duplication or bundle-ID-sensitive paths.
///
/// On iOS and Android `getApplicationSupportDirectory()` is the right choice
/// because there is no shared CLI.
Future<({String path, bool isOverride})> _resolveStoreDir(
  List<String> args,
) async {
  String? override;
  for (var i = 0; i < args.length; i++) {
    final arg = args[i];
    if (arg == '--store' && i + 1 < args.length) {
      override = args[i + 1];
      break;
    } else if (arg.startsWith('--store=')) {
      override = arg.substring('--store='.length);
      break;
    }
  }
  override ??= Platform.environment['P43_STORE_DIR'];
  if (override == null || override.isEmpty) {
    const defined = String.fromEnvironment('P43_STORE_DIR');
    if (defined.isNotEmpty) {
      override = defined;
    }
  }
  if (override != null && override.isNotEmpty) {
    var resolved = override;
    if (resolved == '~' || resolved.startsWith('~/')) {
      final home = Platform.environment['HOME'];
      if (home != null && home.isNotEmpty) {
        resolved = resolved == '~' ? home : p.join(home, resolved.substring(2));
      }
    }
    await Directory(resolved).create(recursive: true);
    return (path: resolved, isOverride: true);
  }

  if (Platform.isMacOS || Platform.isLinux) {
    final home = Platform.environment['HOME'];
    if (home != null && home.isNotEmpty) {
      return (path: p.join(home, '.config', 'project-43'), isOverride: false);
    }
  }
  final appDir = await getApplicationSupportDirectory();
  return (path: appDir.path, isOverride: false);
}

/// Load the Rust library.
///
/// With CocoaPods, cargokit builds `rust_lib_p43.framework`, which
/// [RustLib.init] opens by default. With Swift Package Manager the Rust
/// static library is force-loaded into the app executable instead (see
/// `rust_builder/macos/rust_lib_p43/Package.swift`), so on Apple platforms
/// prefer the current process when it already exports the bridge symbols.
Future<void> _initRustLib() async {
  if (Platform.isMacOS || Platform.isIOS) {
    final process = ExternalLibrary.process(iKnowHowToUseIt: true);
    if (process.ffiDynamicLibrary.providesSymbol('frb_get_rust_content_hash')) {
      await RustLib.init(externalLibrary: process);
      return;
    }
  }
  if (Platform.isAndroid) {
    await RustLib.init(
      externalLibrary: ExternalLibrary.open('librust_lib_p43.so'),
    );
    return;
  }
  await RustLib.init();
}

Future<void> main(List<String> args) async {
  WidgetsFlutterBinding.ensureInitialized();
  await _initRustLib();
  final store = await _resolveStoreDir(args);
  await setStoreDir(dir: store.path);
  // Load persisted settings before the UI starts.
  await SettingsService.instance.load(
    settingsDir: store.isOverride ? store.path : null,
  );
  // Initialise telemetry using the persisted endpoint.
  // Empty string → local/no-op mode (no network).  Non-empty → OTLP export.
  await TelemetryService.instance.init(
    endpoint: SettingsService.instance.settings.otelEndpoint,
  );
  // Initialise notification service (requests OS permission on first run).
  await NotificationService.instance.init();
  // Initialise window management (desktop only — no-op on mobile).
  final storeDirOverride = store.isOverride ? store.path : null;
  final appTitle = storeDirOverride != null ? 'p43 — $storeDirOverride' : 'p43';
  await WindowService.instance.init(title: appTitle);
  // Attempt to restore a previously saved Matrix session.
  var loggedIn = false;
  try {
    loggedIn = await mxRestore();
  } catch (e) {
    debugPrint('Matrix session restore failed: $e');
    if (e.toString().contains('M_UNKNOWN_TOKEN')) {
      try {
        await mxLogout();
      } catch (_) {}
    }
  }
  final gateKeyConfigured = await GateKeyService.instance.isConfigured();
  runApp(
    P43App(
      initiallyLoggedIn: loggedIn,
      gateKeyConfigured: gateKeyConfigured,
      storeDirOverride: storeDirOverride,
    ),
  );
}

class P43App extends StatefulWidget {
  const P43App({
    super.key,
    required this.initiallyLoggedIn,
    required this.gateKeyConfigured,
    this.storeDirOverride,
  });

  final bool initiallyLoggedIn;
  final bool gateKeyConfigured;
  final String? storeDirOverride;

  @override
  State<P43App> createState() => _P43AppState();
}

class _P43AppState extends State<P43App> {
  late bool _gateKeyConfigured;

  @override
  void initState() {
    super.initState();
    _gateKeyConfigured = widget.gateKeyConfigured;
  }

  @override
  Widget build(BuildContext context) {
    final override = widget.storeDirOverride;
    final appTitle = override != null ? 'p43 — $override' : 'p43';
    return MaterialApp(
      title: appTitle,
      debugShowCheckedModeBanner: false,
      theme: ThemeData(
        colorScheme: ColorScheme.fromSeed(
          seedColor: const Color(0xFF0A84FF),
          brightness: Brightness.dark,
        ),
        useMaterial3: true,
        scaffoldBackgroundColor: const Color(0xFF1C1C1E),
        cardColor: const Color(0xFF2C2C2E),
        dividerColor: const Color(0xFF3A3A3C),
        fontFamily: '.AppleSystemUIFont',
      ),
      builder: override == null
          ? null
          : (context, child) => DecoratedBox(
              position: DecorationPosition.foreground,
              decoration: BoxDecoration(
                border: Border.all(color: const Color(0xFFFF3B30), width: 3),
              ),
              child: child ?? const SizedBox.shrink(),
            ),
      home: _gateKeyConfigured
          ? _RootShell(initiallyLoggedIn: widget.initiallyLoggedIn)
          : GateKeySetupScreen(
              onSetupComplete: () => setState(() => _gateKeyConfigured = true),
            ),
    );
  }
}

class _RootShell extends StatefulWidget {
  const _RootShell({required this.initiallyLoggedIn});

  final bool initiallyLoggedIn;

  @override
  State<_RootShell> createState() => _RootShellState();
}

class _RootShellState extends State<_RootShell> with WidgetsBindingObserver {
  int _tabIndex = 0;
  int _keysRefreshToken = 0;
  late bool _loggedIn;
  bool _sessionUnlocked = false; // bus/authority session
  String? _walletMasterHex; // wallet master secret (null = locked)

  static const _tabTitles = ['Keys', 'Agent', 'Devices', 'Settings'];

  // ── Unified Matrix listener ───────────────────────────────────────────────
  // A single mxListenAll subscription fans out to two broadcast controllers.
  // One sync loop = every message delivered exactly once.
  final StreamController<AgentRequest> _agentCtrl =
      StreamController<AgentRequest>.broadcast();
  final StreamController<BusCsrEvent> _busCtrl =
      StreamController<BusCsrEvent>.broadcast();
  final StreamController<BusKeyTransferEvent> _transferCtrl =
      StreamController<BusKeyTransferEvent>.broadcast();
  final StreamController<void> _sessionLockCtrl =
      StreamController<void>.broadcast();

  /// Emitted when the user taps the AppBar lock icon while locked.
  /// Consumed by [DevicesScreen] to navigate to the Authority sub-tab and open
  /// the unlock dialog without showing an OS notification.
  final StreamController<void> _unlockRequestCtrl =
      StreamController<void>.broadcast();

  /// Emitted whenever the session is locked (AppBar button or lifecycle event).
  /// Forwarded to [SessionUnlockTile] so its visual stays in sync.
  final StreamController<void> _externalLockCtrl =
      StreamController<void>.broadcast();
  StreamSubscription<AppMessage>? _allSub;
  Timer? _purgeTimer;
  // Set to true when paused/hidden; cleared after the reconnect fires.
  // Guards against macOS firing `resumed` on every window-focus event.
  bool _wasBackground = false;

  @override
  void initState() {
    super.initState();
    _loggedIn = widget.initiallyLoggedIn;
    WidgetsBinding.instance.addObserver(this);
    _initListener();
    _refreshLockState();
    _startPurgeTimer();
  }

  void _startPurgeTimer() {
    _purgeTimer?.cancel();
    _purgeTimer = Timer.periodic(const Duration(hours: 1), (_) async {
      try {
        final room = await mxGetAgentRoom();
        if (room != null) {
          final maxAge = SettingsService.instance.settings.messageMaxAgeHours;
          await mxPurgeRoomHistory(
            roomId: room,
            olderThanHours: BigInt.from(maxAge),
          );
        }
      } catch (_) {}
    });
  }

  @override
  void dispose() {
    _purgeTimer?.cancel();
    _allSub?.cancel();
    _agentCtrl.close();
    _busCtrl.close();
    _transferCtrl.close();
    _sessionLockCtrl.close();
    _unlockRequestCtrl.close();
    _externalLockCtrl.close();
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  Future<void> _refreshLockState() async {
    try {
      final v = await busIsSessionUnlocked();
      if (mounted) {
        setState(() {
          _sessionUnlocked = v;
          if (!v) {
            _walletMasterHex = null;
          }
        });
      }
    } catch (_) {}
  }

  void _lockAll() {
    lockAll();
    UserVerificationSession.clear('wallet locked');
    SettingsService.instance.invalidateCache();
    GateKeyService.instance.clearCache();
    _externalLockCtrl.add(null);
    setState(() {
      _sessionUnlocked = false;
      _walletMasterHex = null;
    });
  }

  bool _unlocking = false;

  /// Unlock the wallet: try biometric first, fall back to passphrase prompt.
  /// On success, also triggers the bus session unlock flow.
  /// Returns the master hex on success, null on cancel / error.
  Future<String?> _openUnlockDialog() async {
    if (_unlocking) {
      // A second caller (e.g. a passkey request) gets null here and treats it
      // as "cancelled" — log it, it explains unexpected denials.
      debugPrint(
        '[p43::unlock] already in progress → returning null to caller',
      );
      return null;
    }
    debugPrint(
      '[p43::unlock] wallet unlock requested (biometric first, then passphrase)',
    );
    _unlocking = true;
    try {
      final masterHex = await GateKeyService.instance.unlock(
        passphraseProvider: () => _promptWalletPassphrase(),
      );
      if (mounted) {
        setState(() {
          _walletMasterHex = masterHex;
          _sessionUnlocked = true;
        });
        // Auto-unlock the authority session from the wallet.
        try {
          await walletUnlockSession(masterHex: masterHex);
        } catch (e) {
          debugPrint('walletUnlockSession failed: $e');
        }
      }
      return masterHex;
    } catch (e) {
      debugPrint('[p43::unlock] failed: $e');
      // User cancelled or wrong passphrase — also surface bus unlock on Devices tab.
      if (mounted) {
        if (!e.toString().contains('Passphrase not provided')) {
          ScaffoldMessenger.of(context).showSnackBar(
            SnackBar(
              content: Text('Unlock failed: $e'),
              behavior: SnackBarBehavior.floating,
            ),
          );
        }
        if (_tabIndex != 2) setState(() => _tabIndex = 2);
        _unlockRequestCtrl.add(null);
      }
      return null;
    } finally {
      _unlocking = false;
    }
  }

  /// Show a passphrase input dialog and return the entered value.
  Future<String?> _promptWalletPassphrase() {
    final ctrl = TextEditingController();
    return showDialog<String>(
      context: context,
      useRootNavigator: true,
      builder: (ctx) => AlertDialog(
        backgroundColor: const Color(0xFF2C2C2E),
        title: const Text(
          'Wallet passphrase',
          style: TextStyle(fontSize: 15, fontWeight: FontWeight.w600),
        ),
        content: TextField(
          controller: ctrl,
          obscureText: true,
          autofocus: true,
          decoration: const InputDecoration(
            hintText: 'Enter passphrase',
            filled: true,
            fillColor: Color(0xFF3A3A3C),
          ),
          onSubmitted: (_) => Navigator.pop(ctx, ctrl.text),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('Cancel'),
          ),
          TextButton(
            onPressed: () => Navigator.pop(ctx, ctrl.text),
            child: const Text('Unlock'),
          ),
        ],
      ),
    );
  }

  Future<void> _initListener() async {
    try {
      final room = await mxGetAgentRoom();
      if (room != null) _startAllListening(room);
    } catch (_) {}
  }

  Future<void> _maybeAutoStartAgent() async {
    if (!Platform.isMacOS && !Platform.isLinux) return;
    final s = SettingsService.instance.settings;
    if (!s.desktopAgentEnabled) return;
    try {
      final running = await sshAgentIsRunning();
      if (!running) {
        await sshAgentStart(
          label: s.desktopAgentLabel,
          socketPath: s.desktopAgentSocketPath,
        );
      }
    } catch (_) {}
  }

  void _startAllListening(String roomId) {
    _allSub?.cancel();
    unawaited(_maybeAutoStartAgent());
    _allSub = mxListenAll(roomId: roomId).listen(
      (msg) async {
        if (msg is AppMessage_AgentEvent) {
          _agentCtrl.add(msg.event);
        } else if (msg is AppMessage_BusEvent) {
          _busCtrl.add(msg.event);
        } else if (msg is AppMessage_KeyTransferEvent) {
          _transferCtrl.add(msg.event);
        } else if (msg is AppMessage_SessionLockRequired) {
          _externalLockCtrl.add(null);
          WindowService.instance.bringToFront();
          if (mounted) {
            setState(() {
              _sessionUnlocked = false;
              _walletMasterHex = null;
            });
            // Automatically prompt for unlock (Touch ID / biometric first)
            // so the incoming request is unblocked without needing a manual click.
            debugPrint(
              '[p43::unlock] reason: bus message arrived while the session '
              'is locked (SessionLockRequired)',
            );
            _openUnlockDialog();
          }
        }
      },
      onError: (_) => _scheduleReconnect(roomId),
      onDone: () => _scheduleReconnect(roomId),
    );
  }

  /// Reconnects the Matrix listener after a short delay.
  ///
  /// Called from both [onDone] (server closed the sync connection — normal
  /// after a long idle) and [onError] (network blip).  The 5 s delay avoids
  /// tight retry loops when the server is transiently unavailable.
  void _scheduleReconnect(String roomId) {
    Future.delayed(const Duration(seconds: 5), () {
      if (mounted) _startAllListening(roomId);
    });
  }

  /// Called by [AgentScreen] when the user selects a different agent room.
  void _onAgentRoomChanged(String roomId) {
    _startAllListening(roomId);
  }

  /// Clear credential caches when the screen locks or the app goes to the
  /// background.  On mobile [paused] fires on screen-lock; on macOS/desktop
  /// [hidden] fires when the window is hidden (including screen-saver lock).
  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    if (state == AppLifecycleState.paused ||
        state == AppLifecycleState.hidden) {
      _wasBackground = true;
      debugPrint(
        '[p43::unlock] wallet LOCKED: app lifecycle → ${state.name} '
        '(next passkey request will need an unlock)',
      );
      _lockAll();
    } else if (state == AppLifecycleState.resumed) {
      _refreshLockState();
      if (_wasBackground) {
        _wasBackground = false;
        // Stop the Matrix listener so it reconnects immediately with the
        // latest persisted pointer.  Messages that arrived while the app
        // was backgrounded are caught up in the fresh sync.
        // Teardown fires onDone → _scheduleReconnect → new listen call.
        unawaited(mxForceReconnect());
      }
    }
  }

  void _onLoggedIn() {
    setState(() => _loggedIn = true);
    _initListener();
  }

  void _onLoggedOut() {
    _allSub?.cancel();
    _allSub = null;
    setState(() => _loggedIn = false);
  }

  bool get _isUnlocked => _walletMasterHex != null && _sessionUnlocked;

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(
        backgroundColor: const Color(0xFF1C1C1E),
        elevation: 0,
        scrolledUnderElevation: 0,
        centerTitle: false,
        title: Text(
          _tabTitles[_tabIndex],
          style: const TextStyle(fontSize: 17, fontWeight: FontWeight.w600),
        ),
        actions: [
          IconButton(
            tooltip: _isUnlocked ? 'Lock wallet + session' : 'Unlock wallet',
            icon: Icon(
              _isUnlocked ? Icons.lock_open_outlined : Icons.lock_outlined,
            ),
            color: _isUnlocked
                ? const Color(0xFF30D158) // green — wallet open
                : Colors.grey,
            onPressed: _isUnlocked ? _lockAll : _openUnlockDialog,
          ),
          const SizedBox(width: 4),
        ],
      ),
      body: IndexedStack(
        index: _tabIndex,
        children: [
          KeyListScreen(
            key: ValueKey('keys-$_keysRefreshToken'),
            walletMasterHex: _walletMasterHex,
          ),
          AgentScreen(
            agentStream: _agentCtrl.stream,
            onSignRequest: () {
              if (_tabIndex != 1) setState(() => _tabIndex = 1);
            },
            onRoomChanged: _onAgentRoomChanged,
            walletMasterHex: _walletMasterHex,
            onWalletUnlock: _openUnlockDialog,
          ),
          DevicesScreen(
            busStream: _busCtrl.stream,
            transferStream: _transferCtrl.stream,
            sessionLockStream: _sessionLockCtrl.stream,
            unlockRequestStream: _unlockRequestCtrl.stream,
            externalLockStream: _externalLockCtrl.stream,
            onCsrRequest: () {
              if (_tabIndex != 2) setState(() => _tabIndex = 2);
            },
            onSessionUnlocked: () {
              setState(() => _keysRefreshToken++);
              _refreshLockState();
            },
            walletMasterHex: _walletMasterHex,
            getWalletMasterHex: () => _walletMasterHex,
            onWalletUnlock: _openUnlockDialog,
          ),
          SettingsScreen(
            loggedIn: _loggedIn,
            onLoggedIn: _onLoggedIn,
            onLoggedOut: _onLoggedOut,
            walletMasterHex: _walletMasterHex,
          ),
        ],
      ),
      bottomNavigationBar: NavigationBar(
        backgroundColor: const Color(0xFF1C1C1E),
        selectedIndex: _tabIndex,
        onDestinationSelected: (i) {
          setState(() => _tabIndex = i);
          // Refresh lock icon when navigating — the user may have just
          // unlocked the session from the Devices tab.
          _refreshLockState();
        },
        destinations: const [
          NavigationDestination(
            icon: Icon(Icons.key_outlined),
            selectedIcon: Icon(Icons.key),
            label: 'Keys',
          ),
          NavigationDestination(
            icon: Icon(Icons.terminal_outlined),
            selectedIcon: Icon(Icons.terminal),
            label: 'Agent',
          ),
          NavigationDestination(
            icon: Icon(Icons.devices_outlined),
            selectedIcon: Icon(Icons.devices),
            label: 'Devices',
          ),
          NavigationDestination(
            icon: Icon(Icons.settings_outlined),
            selectedIcon: Icon(Icons.settings),
            label: 'Settings',
          ),
        ],
      ),
    );
  }
}
