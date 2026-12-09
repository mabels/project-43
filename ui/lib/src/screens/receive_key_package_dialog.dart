import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:p43/src/rust/api/simple.dart' as rust;
import 'package:p43/src/screens/qr_scanner_dialog.dart';

/// Dialog shown on the recipient device when an encrypted
/// [rust.BusKeyTransferEvent] arrives over the bus.
class ReceiveKeyPackageDialog extends StatefulWidget {
  const ReceiveKeyPackageDialog({
    super.key,
    required this.event,
    required this.roomId,
    this.getWalletMasterHex,
    this.onWalletUnlock,
  });

  final rust.BusKeyTransferEvent event;
  final String roomId;
  final String? Function()? getWalletMasterHex;
  final Future<void> Function()? onWalletUnlock;

  @override
  State<ReceiveKeyPackageDialog> createState() =>
      _ReceiveKeyPackageDialogState();
}

class _ReceiveKeyPackageDialogState extends State<ReceiveKeyPackageDialog> {
  final _transferKeyCtrl = TextEditingController();
  final _passphraseCtrl = TextEditingController();
  bool _installing = false;
  String? _error;

  rust.KeyInfo? _matchedKey;
  bool _hasWalletYubikey = false;
  bool _checkedLocalKeys = false;

  bool get _needsQrKey => widget.event.cekProtector.contains('qr_once');
  bool get _needsOpenPgp => widget.event.cekProtector.contains('openpgp:');

  String? get _requiredKeyFp {
    final p = widget.event.cekProtector;
    final idx = p.indexOf('openpgp:');
    if (idx == -1) return null;
    return p.substring(idx + 'openpgp:'.length).trim();
  }

  static String _shortFp(String fp) =>
      fp.length > 16 ? fp.substring(fp.length - 16) : fp;

  @override
  void initState() {
    super.initState();
    if (_needsOpenPgp) {
      _checkLocalKey();
    }
  }

  Future<void> _checkLocalKey() async {
    final fp = _requiredKeyFp;
    if (fp == null) return;
    try {
      var masterHex = widget.getWalletMasterHex?.call();
      if ((masterHex == null || masterHex.isEmpty) &&
          widget.onWalletUnlock != null) {
        await widget.onWalletUnlock!.call();
        if (!mounted) return;
        masterHex = widget.getWalletMasterHex?.call();
      }
      var hasWalletYk = false;
      if (masterHex != null && masterHex.isNotEmpty) {
        try {
          final entries = await rust.walletListWithIds(masterHex: masterHex);
          hasWalletYk = entries.any((e) => e.kind == 'yubikey-gpg');
        } catch (_) {}
      }
      final keys = await rust.listKeys();
      final match = keys
          .where((k) => k.fingerprint.toLowerCase() == fp.toLowerCase())
          .firstOrNull;
      if (mounted) {
        setState(() {
          _matchedKey = match;
          _hasWalletYubikey = hasWalletYk;
          _checkedLocalKeys = true;
        });
      }
    } catch (_) {
      if (mounted) setState(() => _checkedLocalKeys = true);
    }
  }

  @override
  void dispose() {
    _transferKeyCtrl.dispose();
    _passphraseCtrl.dispose();
    super.dispose();
  }

  static String _cleanError(Object error) {
    var msg = error.toString().trim();
    if (msg.startsWith('AnyhowException(') && msg.endsWith(')')) {
      msg = msg.substring('AnyhowException('.length, msg.length - 1).trim();
    }
    final btIdx = msg.indexOf('Stack backtrace:');
    if (btIdx != -1) msg = msg.substring(0, btIdx).trim();
    return msg;
  }

  Future<void> _pasteTransferKey() async {
    final data = await Clipboard.getData(Clipboard.kTextPlain);
    final text = data?.text?.trim();
    if (text != null && text.isNotEmpty) {
      setState(() => _transferKeyCtrl.text = text);
    }
  }

  Future<void> _install() async {
    setState(() {
      _installing = true;
      _error = null;
    });
    try {
      var masterHex = widget.getWalletMasterHex?.call();
      if ((masterHex == null || masterHex.isEmpty) &&
          widget.onWalletUnlock != null) {
        await widget.onWalletUnlock!.call();
        if (!mounted) return;
        masterHex = widget.getWalletMasterHex?.call();
      }
      final res = await rust.busAcceptKeyPackage(
        roomId: widget.roomId,
        transferId: widget.event.transferId,
        transferKeyB64: _needsQrKey ? _transferKeyCtrl.text.trim() : null,
        openpgpPassphrase: _needsOpenPgp ? _passphraseCtrl.text : null,
        walletMasterHex: masterHex,
      );
      if (mounted) Navigator.pop(context, res);
    } catch (e) {
      if (mounted) {
        setState(() {
          _error = _cleanError(e);
          _installing = false;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final ev = widget.event;
    return AlertDialog(
      title: const Text('Incoming Key Package'),
      content: SizedBox(
        width: 420,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Text(
                'From: ${ev.senderDeviceId}',
                style: const TextStyle(
                  fontSize: 11,
                  fontFamily: 'monospace',
                  color: Color(0xFF8E8E93),
                ),
              ),
              const SizedBox(height: 12),
              Container(
                width: double.infinity,
                padding: const EdgeInsets.all(10),
                decoration: BoxDecoration(
                  color: const Color(0xFF2C2C2E),
                  borderRadius: BorderRadius.circular(8),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    if (ev.includeAuthority)
                      const Text(
                        '• Authority (key + cert + pub)',
                        style: TextStyle(fontSize: 13),
                      ),
                    if (ev.peerCount > 0)
                      Text(
                        '• ${ev.peerCount} registered device(s)',
                        style: const TextStyle(fontSize: 13),
                      ),
                    for (final label in ev.keyLabels)
                      Text(
                        '• Key: $label',
                        style: const TextStyle(fontSize: 13),
                        overflow: TextOverflow.ellipsis,
                      ),
                  ],
                ),
              ),
              if (_needsQrKey) ...[
                const SizedBox(height: 16),
                Row(
                  children: [
                    Expanded(
                      child: TextField(
                        controller: _transferKeyCtrl,
                        autofocus: true,
                        decoration: const InputDecoration(
                          labelText: 'One-time transfer key (CEK)',
                          hintText: 'Paste key from sender',
                          border: OutlineInputBorder(),
                          isDense: true,
                        ),
                      ),
                    ),
                    const SizedBox(width: 4),
                    if (isQrScannerSupported)
                      IconButton(
                        icon: const Icon(Icons.qr_code_scanner, size: 20),
                        tooltip: 'Scan transfer key QR',
                        onPressed: () async {
                          final scanned = await scanQrCode(
                            context,
                            title: 'Scan Transfer Key',
                          );
                          if (scanned != null && mounted) {
                            setState(() => _transferKeyCtrl.text = scanned);
                          }
                        },
                      ),
                    IconButton(
                      icon: const Icon(Icons.paste, size: 20),
                      tooltip: 'Paste from clipboard',
                      onPressed: _pasteTransferKey,
                    ),
                  ],
                ),
              ],
              if (_needsOpenPgp) ...[
                const SizedBox(height: 12),
                if (_checkedLocalKeys && _hasWalletYubikey) ...[
                  const Row(
                    children: [
                      Icon(Icons.usb, size: 16, color: Color(0xFF30D158)),
                      SizedBox(width: 6),
                      Expanded(
                        child: Text(
                          'Using YubiKey PIN from your wallet — plug in the YubiKey and tap Install.',
                          style: TextStyle(
                            fontSize: 12,
                            color: Color(0xFF30D158),
                          ),
                        ),
                      ),
                    ],
                  ),
                ] else ...[
                  if (_checkedLocalKeys && _matchedKey != null) ...[
                    Row(
                      children: [
                        Icon(
                          _matchedKey!.cardIdents.isNotEmpty
                              ? Icons.usb
                              : Icons.key,
                          size: 16,
                          color: const Color(0xFF30D158),
                        ),
                        const SizedBox(width: 6),
                        Expanded(
                          child: Text(
                            'CEK Key: ${_matchedKey!.uid.isNotEmpty ? _matchedKey!.uid : _shortFp(_matchedKey!.fingerprint)}'
                            '${_matchedKey!.cardIdents.isNotEmpty ? ' (YubiKey)' : ''}',
                            style: const TextStyle(
                              fontSize: 12,
                              color: Color(0xFF30D158),
                            ),
                            overflow: TextOverflow.ellipsis,
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 8),
                  ] else if (_checkedLocalKeys) ...[
                    Container(
                      padding: const EdgeInsets.all(8),
                      decoration: BoxDecoration(
                        color: const Color(0xFF3A2A1A),
                        borderRadius: BorderRadius.circular(8),
                      ),
                      child: Row(
                        children: [
                          const Icon(
                            Icons.usb,
                            size: 18,
                            color: Color(0xFF0A84FF),
                          ),
                          const SizedBox(width: 8),
                          Expanded(
                            child: Text(
                              'CEK key ${_shortFp(_requiredKeyFp ?? '')} — '
                              'plug in the YubiKey and enter its PIN (or passphrase if local).',
                              style: const TextStyle(
                                fontSize: 11,
                                color: Color(0xFFE5E5EA),
                              ),
                            ),
                          ),
                        ],
                      ),
                    ),
                    const SizedBox(height: 8),
                  ],
                  TextField(
                    controller: _passphraseCtrl,
                    obscureText: true,
                    decoration: InputDecoration(
                      labelText: _matchedKey?.cardIdents.isNotEmpty == true
                          ? 'YubiKey PIN'
                          : 'YubiKey PIN / OpenPGP passphrase',
                      border: const OutlineInputBorder(),
                      isDense: true,
                    ),
                  ),
                ],
              ],
              if (_error != null) ...[
                const SizedBox(height: 12),
                Text(
                  _error!,
                  style: const TextStyle(
                    color: Color(0xFFFF453A),
                    fontSize: 12,
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: _installing ? null : () => Navigator.pop(context),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: _installing ? null : _install,
          child: _installing
              ? const SizedBox(
                  width: 16,
                  height: 16,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Text('Install Package'),
        ),
      ],
    );
  }
}

/// Dialog for importing an offline copy/pasted key-transfer package JSON.
class ImportOfflineKeyPackageDialog extends StatefulWidget {
  const ImportOfflineKeyPackageDialog({
    super.key,
    this.getWalletMasterHex,
    this.onWalletUnlock,
  });

  final String? Function()? getWalletMasterHex;
  final Future<void> Function()? onWalletUnlock;

  @override
  State<ImportOfflineKeyPackageDialog> createState() =>
      _ImportOfflineKeyPackageDialogState();
}

class _ImportOfflineKeyPackageDialogState
    extends State<ImportOfflineKeyPackageDialog> {
  final _packageCtrl = TextEditingController();
  final _transferKeyCtrl = TextEditingController();
  final _passphraseCtrl = TextEditingController();
  bool _installing = false;
  String? _error;

  @override
  void dispose() {
    _packageCtrl.dispose();
    _transferKeyCtrl.dispose();
    _passphraseCtrl.dispose();
    super.dispose();
  }

  static String _cleanError(Object error) {
    var msg = error.toString().trim();
    if (msg.startsWith('AnyhowException(') && msg.endsWith(')')) {
      msg = msg.substring('AnyhowException('.length, msg.length - 1).trim();
    }
    final btIdx = msg.indexOf('Stack backtrace:');
    if (btIdx != -1) msg = msg.substring(0, btIdx).trim();
    return msg;
  }

  Future<void> _pasteInto(TextEditingController ctrl) async {
    final data = await Clipboard.getData(Clipboard.kTextPlain);
    final text = data?.text?.trim();
    if (text != null && text.isNotEmpty) {
      setState(() => ctrl.text = text);
    }
  }

  Future<void> _install() async {
    setState(() {
      _installing = true;
      _error = null;
    });
    try {
      var masterHex = widget.getWalletMasterHex?.call();
      if ((masterHex == null || masterHex.isEmpty) &&
          widget.onWalletUnlock != null) {
        await widget.onWalletUnlock!.call();
        if (!mounted) return;
        masterHex = widget.getWalletMasterHex?.call();
      }
      final keyText = _transferKeyCtrl.text.trim();
      final pwText = _passphraseCtrl.text;
      final res = await rust.busImportOfflineKeyPackage(
        packageJson: _packageCtrl.text.trim(),
        transferKeyB64: keyText.isEmpty ? null : keyText,
        openpgpPassphrase: pwText.isEmpty ? null : pwText,
        walletMasterHex: masterHex,
      );
      if (mounted) Navigator.pop(context, res);
    } catch (e) {
      if (mounted) {
        setState(() {
          _error = _cleanError(e);
          _installing = false;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    return AlertDialog(
      title: const Text('Import Offline Key Package'),
      content: SizedBox(
        width: 440,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Row(
                children: [
                  Expanded(
                    child: TextField(
                      controller: _packageCtrl,
                      maxLines: 3,
                      decoration: const InputDecoration(
                        labelText: 'Encrypted package JSON',
                        hintText: 'Paste copied key package',
                        border: OutlineInputBorder(),
                        isDense: true,
                      ),
                    ),
                  ),
                  const SizedBox(width: 8),
                  IconButton(
                    icon: const Icon(Icons.paste, size: 20),
                    tooltip: 'Paste package',
                    onPressed: () => _pasteInto(_packageCtrl),
                  ),
                ],
              ),
              const SizedBox(height: 12),
              Row(
                children: [
                  Expanded(
                    child: TextField(
                      controller: _transferKeyCtrl,
                      decoration: const InputDecoration(
                        labelText: 'One-time transfer key (if QR/Clipboard)',
                        border: OutlineInputBorder(),
                        isDense: true,
                      ),
                    ),
                  ),
                  const SizedBox(width: 4),
                  if (isQrScannerSupported)
                    IconButton(
                      icon: const Icon(Icons.qr_code_scanner, size: 20),
                      tooltip: 'Scan transfer key QR',
                      onPressed: () async {
                        final scanned = await scanQrCode(
                          context,
                          title: 'Scan Transfer Key',
                        );
                        if (scanned != null && mounted) {
                          setState(() => _transferKeyCtrl.text = scanned);
                        }
                      },
                    ),
                  IconButton(
                    icon: const Icon(Icons.paste, size: 20),
                    tooltip: 'Paste transfer key',
                    onPressed: () => _pasteInto(_transferKeyCtrl),
                  ),
                ],
              ),
              const SizedBox(height: 12),
              TextField(
                controller: _passphraseCtrl,
                obscureText: true,
                decoration: const InputDecoration(
                  labelText: 'OpenPGP key passphrase (if OpenPGP CEK)',
                  border: OutlineInputBorder(),
                  isDense: true,
                ),
              ),
              if (_error != null) ...[
                const SizedBox(height: 12),
                Text(
                  _error!,
                  style: const TextStyle(
                    color: Color(0xFFFF453A),
                    fontSize: 12,
                  ),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: _installing ? null : () => Navigator.pop(context),
          child: const Text('Cancel'),
        ),
        FilledButton(
          onPressed: _installing ? null : _install,
          child: _installing
              ? const SizedBox(
                  width: 16,
                  height: 16,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Text('Install Package'),
        ),
      ],
    );
  }
}
