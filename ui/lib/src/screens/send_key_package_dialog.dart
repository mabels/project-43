import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:p43/src/rust/api/simple.dart' as rust;
import 'package:qr_flutter/qr_flutter.dart';

/// Dialog for selecting authority/keys and a CEK protector, then sending an
/// encrypted key-transfer package to a registered peer over the bus.
class SendKeyPackageDialog extends StatefulWidget {
  const SendKeyPackageDialog({
    super.key,
    required this.peer,
    required this.roomId,
    this.getWalletMasterHex,
    this.onWalletUnlock,
  });

  final rust.BusPeer peer;
  final String roomId;
  final String? Function()? getWalletMasterHex;
  final Future<void> Function()? onWalletUnlock;

  @override
  State<SendKeyPackageDialog> createState() => _SendKeyPackageDialogState();
}

class _SendKeyPackageDialogState extends State<SendKeyPackageDialog> {
  List<rust.KeyInfo> _keys = [];
  List<rust.WalletEntry> _walletEntries = [];
  bool _loading = true;
  bool _sending = false;
  String? _error;

  bool _includeAuthority = true;
  bool _includePeers = true;
  final Set<String> _selectedKeyFps = {};
  final Set<String> _selectedWalletSpecs = {};
  String _cekMode = 'qr_once';
  String? _cekKeyFp;

  rust.KeyTransferSendResult? _result;
  rust.OfflineKeyPackageResult? _offlineResult;

  @override
  void initState() {
    super.initState();
    _loadKeys();
  }

  Future<void> _loadKeys() async {
    try {
      var masterHex = widget.getWalletMasterHex?.call();
      if ((masterHex == null || masterHex.isEmpty) &&
          widget.onWalletUnlock != null) {
        await widget.onWalletUnlock!.call();
        if (!mounted) return;
        masterHex = widget.getWalletMasterHex?.call();
      }
      final keys = await rust.listKeys();
      List<rust.WalletEntry> walletEntries = [];
      if (masterHex != null && masterHex.isNotEmpty) {
        try {
          walletEntries = await rust.walletListWithIds(masterHex: masterHex);
        } catch (_) {}
      }
      if (!mounted) return;
      setState(() {
        _keys = keys;
        _walletEntries = walletEntries;
        if (keys.isNotEmpty) {
          final yk = keys.where((k) => k.cardIdents.isNotEmpty).firstOrNull;
          _cekKeyFp = (yk ?? keys.first).fingerprint;
        }
        _loading = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = e.toString();
        _loading = false;
      });
    }
  }

  static String _shortFp(String fp) =>
      fp.length > 16 ? fp.substring(fp.length - 16) : fp;

  static String _cleanError(Object error) {
    var msg = error.toString().trim();
    if (msg.startsWith('AnyhowException(') && msg.endsWith(')')) {
      msg = msg.substring('AnyhowException('.length, msg.length - 1).trim();
    }
    final btIdx = msg.indexOf('Stack backtrace:');
    if (btIdx != -1) msg = msg.substring(0, btIdx).trim();
    return msg;
  }

  Future<void> _send() async {
    setState(() {
      _sending = true;
      _error = null;
    });
    try {
      final unlocked = await rust.busIsSessionUnlocked();
      if (!unlocked) {
        await widget.onWalletUnlock?.call();
        if (!mounted) return;
        final nowUnlocked = await rust.busIsSessionUnlocked();
        if (!nowUnlocked) {
          setState(() {
            _error = 'Wallet unlock cancelled.';
            _sending = false;
          });
          return;
        }
      }
      final res = await rust.busSendKeyPackage(
        roomId: widget.roomId,
        peerDeviceId: widget.peer.deviceId,
        includeAuthority: _includeAuthority,
        includePeers: _includePeers,
        keyFingerprints: _selectedKeyFps.toList(),
        walletChainSpecs: _selectedWalletSpecs.toList(),
        walletMasterHex: widget.getWalletMasterHex?.call(),
        cekMode: _cekMode,
        cekKeyFingerprint: _cekMode == 'qr_once' ? null : _cekKeyFp,
      );
      if (!mounted) return;
      setState(() {
        _result = res;
        _sending = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = _cleanError(e);
        _sending = false;
      });
    }
  }

  Future<void> _exportOffline() async {
    setState(() {
      _sending = true;
      _error = null;
    });
    try {
      final res = await rust.busExportOfflineKeyPackage(
        includeAuthority: _includeAuthority,
        includePeers: _includePeers,
        keyFingerprints: _selectedKeyFps.toList(),
        walletChainSpecs: _selectedWalletSpecs.toList(),
        walletMasterHex: widget.getWalletMasterHex?.call(),
        cekMode: _cekMode,
        cekKeyFingerprint: _cekMode == 'qr_once' ? null : _cekKeyFp,
      );
      if (!mounted) return;
      setState(() {
        _offlineResult = res;
        _sending = false;
      });
    } catch (e) {
      if (!mounted) return;
      setState(() {
        _error = _cleanError(e);
        _sending = false;
      });
    }
  }

  @override
  Widget build(BuildContext context) {
    if (_result != null) {
      return _buildSentDialog(
        context,
        transferId: _result!.transferId,
        keyB64: _result!.transferKeyB64,
        packageJson: null,
      );
    }
    if (_offlineResult != null) {
      return _buildSentDialog(
        context,
        transferId: _offlineResult!.transferId,
        keyB64: _offlineResult!.transferKeyB64,
        packageJson: _offlineResult!.packageJson,
      );
    }
    final canSend =
        !_loading &&
        !_sending &&
        (_includeAuthority ||
            _includePeers ||
            _selectedKeyFps.isNotEmpty ||
            _selectedWalletSpecs.isNotEmpty) &&
        (_cekMode == 'qr_once' || _cekKeyFp != null);

    return AlertDialog(
      title: Text(
        'Send Keys to ${widget.peer.label.isNotEmpty ? widget.peer.label : widget.peer.deviceId}',
      ),
      content: SizedBox(
        width: 440,
        child: _loading
            ? const Padding(
                padding: EdgeInsets.all(24),
                child: Center(child: CircularProgressIndicator()),
              )
            : SingleChildScrollView(
                child: Column(
                  mainAxisSize: MainAxisSize.min,
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      'Target ID: ${widget.peer.deviceId}',
                      style: const TextStyle(
                        fontSize: 11,
                        fontFamily: 'monospace',
                        color: Color(0xFF8E8E93),
                      ),
                    ),
                    const SizedBox(height: 16),
                    const Text(
                      'Items to include in package',
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w600,
                        color: Color(0xFF8E8E93),
                      ),
                    ),
                    const SizedBox(height: 4),
                    CheckboxListTile(
                      dense: true,
                      contentPadding: EdgeInsets.zero,
                      value: _includeAuthority,
                      onChanged: (v) =>
                          setState(() => _includeAuthority = v ?? false),
                      title: const Text(
                        'Authority (key + cert + pub)',
                        style: TextStyle(fontSize: 13),
                      ),
                    ),
                    CheckboxListTile(
                      dense: true,
                      contentPadding: EdgeInsets.zero,
                      value: _includePeers,
                      onChanged: (v) =>
                          setState(() => _includePeers = v ?? false),
                      title: const Text(
                        'Registered devices (peer certs)',
                        style: TextStyle(fontSize: 13),
                      ),
                    ),
                    if (_walletEntries.isNotEmpty) ...[
                      const SizedBox(height: 8),
                      const Text(
                        'p43 Wallet entries',
                        style: TextStyle(
                          fontSize: 11,
                          fontWeight: FontWeight.w600,
                          color: Color(0xFF0A84FF),
                        ),
                      ),
                      for (final w in _walletEntries) ...[
                        Builder(
                          builder: (_) {
                            final suffix = '-${w.kind}';
                            final fp = w.chainName.endsWith(suffix)
                                ? w.chainName.substring(
                                    0,
                                    w.chainName.length - suffix.length,
                                  )
                                : w.chainName;
                            final spec = '$fp|${w.kind}';
                            return CheckboxListTile(
                              dense: true,
                              contentPadding: EdgeInsets.zero,
                              value: _selectedWalletSpecs.contains(spec),
                              onChanged: (v) {
                                setState(() {
                                  if (v == true) {
                                    _selectedWalletSpecs.add(spec);
                                  } else {
                                    _selectedWalletSpecs.remove(spec);
                                  }
                                });
                              },
                              title: Text(
                                w.label.isNotEmpty ? w.label : fp,
                                style: const TextStyle(fontSize: 13),
                                overflow: TextOverflow.ellipsis,
                              ),
                              subtitle: Text(
                                '${w.kind} · ${_shortFp(fp)}',
                                style: const TextStyle(
                                  fontSize: 10,
                                  fontFamily: 'monospace',
                                  color: Color(0xFF8E8E93),
                                ),
                              ),
                            );
                          },
                        ),
                      ],
                    ],
                    const Divider(height: 24),
                    const Text(
                      'CEK Transfer Key Protector',
                      style: TextStyle(
                        fontSize: 12,
                        fontWeight: FontWeight.w600,
                        color: Color(0xFF8E8E93),
                      ),
                    ),
                    const SizedBox(height: 8),
                    DropdownButtonFormField<String>(
                      initialValue: _cekMode,
                      isExpanded: true,
                      decoration: const InputDecoration(
                        border: OutlineInputBorder(),
                        isDense: true,
                      ),
                      items: const [
                        DropdownMenuItem(
                          value: 'qr_once',
                          child: Text('One-time QR / Clipboard key'),
                        ),
                        DropdownMenuItem(
                          value: 'openpgp',
                          child: Text('OpenPGP / YubiKey'),
                        ),
                        DropdownMenuItem(
                          value: 'qr_and_openpgp',
                          child: Text(
                            'Both: QR / Clipboard + OpenPGP / YubiKey',
                          ),
                        ),
                      ],
                      onChanged: (v) {
                        if (v != null) setState(() => _cekMode = v);
                      },
                    ),
                    if (_cekMode != 'qr_once') ...[
                      const SizedBox(height: 12),
                      DropdownButtonFormField<String>(
                        initialValue: _cekKeyFp,
                        isExpanded: true,
                        decoration: const InputDecoration(
                          labelText: 'Key used to wrap CEK',
                          border: OutlineInputBorder(),
                          isDense: true,
                        ),
                        items: [
                          for (final k in _keys)
                            DropdownMenuItem(
                              value: k.fingerprint,
                              child: Text(
                                '${k.uid.isNotEmpty ? k.uid : _shortFp(k.fingerprint)}'
                                '${k.cardIdents.isNotEmpty ? ' (YubiKey)' : ''}',
                                overflow: TextOverflow.ellipsis,
                              ),
                            ),
                        ],
                        onChanged: (v) => setState(() => _cekKeyFp = v),
                      ),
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
          onPressed: _sending ? null : () => Navigator.pop(context),
          child: const Text('Cancel'),
        ),
        OutlinedButton.icon(
          onPressed: canSend ? _exportOffline : null,
          icon: const Icon(Icons.copy_all, size: 16),
          label: const Text('Copy Offline'),
        ),
        FilledButton(
          onPressed: canSend ? _send : null,
          child: _sending
              ? const SizedBox(
                  width: 16,
                  height: 16,
                  child: CircularProgressIndicator(strokeWidth: 2),
                )
              : const Text('Send Package'),
        ),
      ],
    );
  }

  Widget _buildSentDialog(
    BuildContext context, {
    required String transferId,
    required String? keyB64,
    required String? packageJson,
  }) {
    return AlertDialog(
      title: Row(
        children: [
          const Icon(Icons.check_circle, color: Color(0xFF30D158), size: 22),
          const SizedBox(width: 8),
          Text(packageJson != null ? 'Offline Package Ready' : 'Package Sent'),
        ],
      ),
      content: SizedBox(
        width: 360,
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            children: [
              Text(
                'Transfer ID: $transferId',
                style: const TextStyle(
                  fontSize: 11,
                  fontFamily: 'monospace',
                  color: Color(0xFF8E8E93),
                ),
              ),
              if (packageJson != null) ...[
                const SizedBox(height: 12),
                FilledButton.tonalIcon(
                  icon: const Icon(Icons.copy, size: 16),
                  label: const Text('Copy Encrypted Package'),
                  onPressed: () {
                    Clipboard.setData(ClipboardData(text: packageJson));
                    ScaffoldMessenger.of(context).showSnackBar(
                      const SnackBar(
                        content: Text('Encrypted key package copied'),
                        behavior: SnackBarBehavior.floating,
                      ),
                    );
                  },
                ),
              ],
              const SizedBox(height: 12),
              if (keyB64 != null) ...[
                const Text(
                  'Share this one-time transfer key with the target device via QR or Clipboard:',
                  style: TextStyle(fontSize: 12),
                  textAlign: TextAlign.center,
                ),
                const SizedBox(height: 12),
                Container(
                  padding: const EdgeInsets.all(12),
                  decoration: BoxDecoration(
                    color: Colors.white,
                    borderRadius: BorderRadius.circular(10),
                  ),
                  child: QrImageView(
                    data: keyB64,
                    version: QrVersions.auto,
                    size: 180,
                  ),
                ),
                const SizedBox(height: 12),
                OutlinedButton.icon(
                  icon: const Icon(Icons.copy, size: 16),
                  label: const Text('Copy Transfer Key'),
                  onPressed: () {
                    Clipboard.setData(ClipboardData(text: keyB64));
                    ScaffoldMessenger.of(context).showSnackBar(
                      const SnackBar(
                        content: Text('One-time transfer key copied'),
                        behavior: SnackBarBehavior.floating,
                      ),
                    );
                  },
                ),
              ] else
                const Text(
                  'CEK was wrapped with the selected OpenPGP / YubiKey. '
                  'No QR key is needed — the target device can unwrap using that key.',
                  style: TextStyle(fontSize: 12),
                  textAlign: TextAlign.center,
                ),
            ],
          ),
        ),
      ),
      actions: [
        FilledButton(
          onPressed: () => Navigator.pop(context),
          child: const Text('Done'),
        ),
      ],
    );
  }
}
