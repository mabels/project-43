import 'dart:io';
import 'dart:typed_data';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:p43/src/rust/api/simple.dart' as rust;

enum AddCredentialKind { yubikeyGpg, yubikeyFido, sshKey, fido2 }

/// Bottom sheet for adding a new wallet credential.
/// [initialKind] skips the picker and opens that sub-sheet directly.
class AddCredentialSheet extends StatelessWidget {
  final String walletMasterHex;
  final VoidCallback onAdded;

  /// Parent context (from the route/scaffold above this sheet) used for
  /// showing sub-sheets after an async file-picker gap, when this sheet's
  /// own context may no longer be mounted.
  final BuildContext parentContext;
  final AddCredentialKind? initialKind;

  const AddCredentialSheet({
    super.key,
    required this.walletMasterHex,
    required this.parentContext,
    required this.onAdded,
    this.initialKind,
  });

  /// Called directly from the Keys page action buttons — skips the picker
  /// sheet and opens the SSH file picker immediately.
  static Future<void> pickAndImportSshKey({
    required BuildContext parentContext,
    required String walletMasterHex,
    required VoidCallback onAdded,
  }) async {
    final file = await FilePicker.pickFile(type: FileType.any);
    if (file == null) return;
    final path = file.path;
    if (path == null) return;
    if (!parentContext.mounted) return;
    showModalBottomSheet(
      context: parentContext,
      isScrollControlled: true,
      backgroundColor: const Color(0xFF1C1C1E),
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(16)),
      ),
      builder: (_) => _AddSshKeySheet(
        walletMasterHex: walletMasterHex,
        filePath: path,
        onAdded: onAdded,
      ),
    );
  }

  @override
  Widget build(BuildContext context) {
    // When opened directly from an action button, skip the picker.
    if (initialKind == AddCredentialKind.yubikeyGpg) {
      return _AddYubikeySheet(
        walletMasterHex: walletMasterHex,
        onAdded: onAdded,
        fido: false,
      );
    }

    if (initialKind == AddCredentialKind.yubikeyFido) {
      return _AddYubikeySheet(
        walletMasterHex: walletMasterHex,
        onAdded: onAdded,
        fido: true,
      );
    }

    if (initialKind == AddCredentialKind.fido2) {
      return _AddSoftwareFido2Sheet(
        walletMasterHex: walletMasterHex,
        onAdded: onAdded,
      );
    }

    return SafeArea(
      child: Column(
        mainAxisSize: MainAxisSize.min,
        children: [
          const SizedBox(height: 8),
          Container(
            width: 36,
            height: 4,
            decoration: BoxDecoration(
              color: const Color(0xFF8E8E93),
              borderRadius: BorderRadius.circular(2),
            ),
          ),
          const SizedBox(height: 16),
          const Text(
            'Add credential',
            style: TextStyle(fontSize: 17, fontWeight: FontWeight.w600),
          ),
          const SizedBox(height: 8),
          ListTile(
            leading: const Icon(
              Icons.credit_card_outlined,
              color: Color(0xFF0A84FF),
            ),
            title: const Text('YubiKey GPG reference'),
            subtitle: const Text(
              'Store card fingerprint + PIN from a connected YubiKey',
              style: TextStyle(fontSize: 12, color: Color(0xFF8E8E93)),
            ),
            onTap: () {
              Navigator.pop(context);
              showModalBottomSheet(
                context: context,
                isScrollControlled: true,
                backgroundColor: const Color(0xFF1C1C1E),
                shape: const RoundedRectangleBorder(
                  borderRadius: BorderRadius.vertical(top: Radius.circular(16)),
                ),
                builder: (_) => _AddYubikeySheet(
                  walletMasterHex: walletMasterHex,
                  onAdded: onAdded,
                  fido: false,
                ),
              );
            },
          ),
          ListTile(
            leading: const Icon(Icons.contactless, color: Color(0xFF0A84FF)),
            title: const Text('YubiKey FIDO reference'),
            subtitle: const Text(
              'Store card AID + FIDO2 PIN (hardware signing not enabled yet)',
              style: TextStyle(fontSize: 12, color: Color(0xFF8E8E93)),
            ),
            onTap: () {
              Navigator.pop(context);
              showModalBottomSheet(
                context: context,
                isScrollControlled: true,
                backgroundColor: const Color(0xFF1C1C1E),
                shape: const RoundedRectangleBorder(
                  borderRadius: BorderRadius.vertical(top: Radius.circular(16)),
                ),
                builder: (_) => _AddYubikeySheet(
                  walletMasterHex: walletMasterHex,
                  onAdded: onAdded,
                  fido: true,
                ),
              );
            },
          ),
          ListTile(
            leading: const Icon(Icons.key_outlined, color: Color(0xFF0A84FF)),
            title: const Text('SSH private key'),
            subtitle: const Text(
              'Import an OpenSSH private key file',
              style: TextStyle(fontSize: 12, color: Color(0xFF8E8E93)),
            ),
            onTap: () {
              // Don't pop yet — we need this context alive while the file
              // picker is open.  _importSshKey pops the sheet itself after
              // a file is chosen, then uses parentContext for the next sheet.
              _importSshKey(context);
            },
          ),
          ListTile(
            leading: const Icon(Icons.fingerprint, color: Color(0xFF0A84FF)),
            title: const Text('Software FIDO device'),
            subtitle: const Text(
              'Create a software sk-ssh-ed25519 test credential',
              style: TextStyle(fontSize: 12, color: Color(0xFF8E8E93)),
            ),
            onTap: () {
              Navigator.pop(context);
              showModalBottomSheet(
                context: context,
                isScrollControlled: true,
                backgroundColor: const Color(0xFF1C1C1E),
                shape: const RoundedRectangleBorder(
                  borderRadius: BorderRadius.vertical(top: Radius.circular(16)),
                ),
                builder: (_) => _AddSoftwareFido2Sheet(
                  walletMasterHex: walletMasterHex,
                  onAdded: onAdded,
                ),
              );
            },
          ),
          const SizedBox(height: 8),
        ],
      ),
    );
  }

  Future<void> _importSshKey(BuildContext sheetContext) async {
    final file = await FilePicker.pickFile(type: FileType.any);
    if (file == null) return;
    final path = file.path;
    if (path == null) return;

    // Close this sheet first (sheetContext may still be mounted here because
    // we didn't pop it before the await).
    if (sheetContext.mounted) Navigator.pop(sheetContext);

    // Use parentContext (from the route above) to show the SSH sheet — it
    // remains valid across the async gap.
    if (!parentContext.mounted) return;
    showModalBottomSheet(
      context: parentContext,
      isScrollControlled: true,
      backgroundColor: const Color(0xFF1C1C1E),
      shape: const RoundedRectangleBorder(
        borderRadius: BorderRadius.vertical(top: Radius.circular(16)),
      ),
      builder: (_) => _AddSshKeySheet(
        walletMasterHex: walletMasterHex,
        filePath: path,
        onAdded: onAdded,
      ),
    );
  }
}

// ── YubiKey import sheet ──────────────────────────────────────────────────────

class _AddYubikeySheet extends StatefulWidget {
  final String walletMasterHex;
  final VoidCallback onAdded;

  /// `true` = FIDO2 reference, `false` = OpenPGP (GPG) reference.
  final bool fido;

  const _AddYubikeySheet({
    required this.walletMasterHex,
    required this.onAdded,
    required this.fido,
  });

  @override
  State<_AddYubikeySheet> createState() => _AddYubikeySheetState();
}

class _AddYubikeySheetState extends State<_AddYubikeySheet> {
  final _labelCtrl = TextEditingController();
  final _pinCtrl = TextEditingController();
  final _skPassCtrl = TextEditingController();
  List<rust.ConnectedCardInfo> _cards = [];
  rust.ConnectedCardInfo? _selected;
  String? _skPath;
  Uint8List? _skBytes;
  bool _busy = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _loadCards();
  }

  Future<void> _loadCards() async {
    try {
      final cards = await rust.listConnectedCards();
      if (mounted) {
        setState(() {
          _cards = cards;
          _selected = cards.isNotEmpty ? cards.first : null;
          if (_selected != null && _labelCtrl.text.isEmpty) {
            _labelCtrl.text = _selected!.cardholderName.isNotEmpty
                ? _selected!.cardholderName
                : _selected!.ident;
          }
        });
      }
    } catch (e) {
      if (mounted) setState(() => _error = e.toString());
    }
  }

  Future<void> _pickSkFile() async {
    final file = await FilePicker.pickFile(type: FileType.any);
    final path = file?.path;
    if (path == null) return;
    final bytes = await File(path).readAsBytes();
    if (!mounted) return;
    setState(() {
      _skPath = path;
      _skBytes = bytes;
      _error = null;
    });
  }

  Future<void> _enroll() async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final label = _labelCtrl.text.trim().isEmpty
          ? 'YubiKey FIDO'
          : _labelCtrl.text.trim();
      await rust.walletEnrollYubikeyFido(
        masterHex: widget.walletMasterHex,
        label: label,
        pin: _pinCtrl.text.isEmpty ? null : _pinCtrl.text,
        cardIdent: _selected?.ident,
      );
      widget.onAdded();
      if (mounted) Navigator.pop(context);
    } catch (e) {
      if (mounted)
        setState(() {
          _busy = false;
          _error = e.toString();
        });
    }
  }

  Future<void> _save() async {
    final importing = widget.fido && _skBytes != null;
    if (!importing && _selected == null) return;
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final cardIdent = _selected?.ident;
      final label = _labelCtrl.text.trim().isEmpty
          ? (cardIdent ?? '')
          : _labelCtrl.text.trim();
      if (importing) {
        await rust.walletImportYubikeyFidoSk(
          masterHex: widget.walletMasterHex,
          privateKeyBytes: _skBytes!,
          keyPassphrase: _skPassCtrl.text.isEmpty ? null : _skPassCtrl.text,
          fidoPin: _pinCtrl.text.isEmpty ? null : _pinCtrl.text,
          cardIdent: cardIdent,
          label: label,
        );
      } else if (widget.fido) {
        await rust.walletAddYubikeyFidoRef(
          masterHex: widget.walletMasterHex,
          label: label,
          pin: _pinCtrl.text,
          cardIdent: cardIdent!,
        );
      } else {
        await rust.walletAddYubikeyGpgRef(
          masterHex: widget.walletMasterHex,
          label: label,
          pin: _pinCtrl.text,
          cardIdent: cardIdent!,
        );
      }
      widget.onAdded();
      if (mounted) Navigator.pop(context);
    } catch (e) {
      if (mounted)
        setState(() {
          _busy = false;
          _error = e.toString();
        });
    }
  }

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: EdgeInsets.only(
        bottom: MediaQuery.of(context).viewInsets.bottom,
      ),
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(24),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          mainAxisSize: MainAxisSize.min,
          children: [
            Text(
              widget.fido
                  ? 'Add YubiKey FIDO reference'
                  : 'Add YubiKey GPG reference',
              style: const TextStyle(fontSize: 17, fontWeight: FontWeight.w600),
            ),
            const SizedBox(height: 16),
            if (_cards.isEmpty)
              const Text(
                'No card connected',
                style: TextStyle(color: Color(0xFF8E8E93)),
              )
            else if (_cards.length == 1)
              Text(
                'Card: ${_selected!.ident}',
                style: const TextStyle(fontSize: 13, color: Color(0xFF8E8E93)),
              )
            else
              DropdownButton<rust.ConnectedCardInfo>(
                value: _selected,
                items: _cards
                    .map(
                      (c) => DropdownMenuItem(value: c, child: Text(c.ident)),
                    )
                    .toList(),
                onChanged: (v) => setState(() => _selected = v),
              ),
            const SizedBox(height: 12),
            TextField(
              controller: _labelCtrl,
              decoration: const InputDecoration(
                labelText: 'Label',
                filled: true,
                fillColor: Color(0xFF2C2C2E),
              ),
            ),
            const SizedBox(height: 12),
            TextField(
              controller: _pinCtrl,
              obscureText: true,
              onChanged: (_) => setState(() {}),
              decoration: InputDecoration(
                labelText: widget.fido
                    ? 'FIDO2 PIN (needed for alwaysUv keys)'
                    : 'Card PIN',
                filled: true,
                fillColor: const Color(0xFF2C2C2E),
              ),
            ),
            if (widget.fido) ...[
              const SizedBox(height: 8),
              const Text(
                'New keys need the FIDO2 PIN, then a touch. The PIN is stored '
                'sealed in the wallet so signing can satisfy user verification.',
                style: TextStyle(fontSize: 11, color: Color(0xFF8E8E93)),
              ),
              const SizedBox(height: 12),
              OutlinedButton.icon(
                onPressed: (_busy || _pinCtrl.text.trim().isEmpty)
                    ? null
                    : _enroll,
                icon: const Icon(Icons.add_moderator_outlined, size: 18),
                label: const Text('Enroll new key (touch YubiKey to approve)'),
              ),
              if (_busy) ...[
                const SizedBox(height: 8),
                Row(
                  children: const [
                    SizedBox(
                      width: 14,
                      height: 14,
                      child: CircularProgressIndicator(
                        strokeWidth: 2,
                        color: Color(0xFF64D2FF),
                      ),
                    ),
                    SizedBox(width: 8),
                    Expanded(
                      child: Text(
                        'Waiting for YubiKey — touch the sensor to approve.',
                        style: TextStyle(
                          fontSize: 12,
                          color: Color(0xFF64D2FF),
                        ),
                      ),
                    ),
                  ],
                ),
              ],
              const SizedBox(height: 8),
              const Row(
                children: [
                  Expanded(child: Divider(color: Color(0xFF3A3A3C))),
                  Padding(
                    padding: EdgeInsets.symmetric(horizontal: 8),
                    child: Text(
                      'or import existing',
                      style: TextStyle(fontSize: 11, color: Color(0xFF8E8E93)),
                    ),
                  ),
                  Expanded(child: Divider(color: Color(0xFF3A3A3C))),
                ],
              ),
              const SizedBox(height: 8),
              OutlinedButton.icon(
                onPressed: _busy ? null : _pickSkFile,
                icon: const Icon(Icons.upload_file, size: 18),
                label: Text(
                  _skPath == null
                      ? 'Choose id_*_sk key file (enables signing)'
                      : _skPath!.split('/').last,
                ),
              ),
              if (_skBytes != null) ...[
                const SizedBox(height: 8),
                const Text(
                  'Imports the credential handle from your existing SSH '
                  'security key; the private key never leaves the YubiKey.',
                  style: TextStyle(fontSize: 11, color: Color(0xFF8E8E93)),
                ),
                const SizedBox(height: 12),
                TextField(
                  controller: _skPassCtrl,
                  obscureText: true,
                  decoration: const InputDecoration(
                    labelText: 'Key passphrase (if protected)',
                    filled: true,
                    fillColor: Color(0xFF2C2C2E),
                  ),
                ),
                const SizedBox(height: 12),
                FilledButton(
                  onPressed: _busy ? null : _save,
                  child: _busy
                      ? const SizedBox(
                          height: 18,
                          width: 18,
                          child: CircularProgressIndicator(
                            strokeWidth: 2,
                            color: Colors.white,
                          ),
                        )
                      : const Text('Import key'),
                ),
              ],
            ],
            if (_error != null) ...[
              const SizedBox(height: 8),
              Text(
                _error!,
                style: const TextStyle(color: Color(0xFFFF453A), fontSize: 12),
              ),
            ],
            if (!widget.fido) ...[
              const SizedBox(height: 16),
              FilledButton(
                onPressed: (_busy || _selected == null) ? null : _save,
                child: _busy
                    ? const SizedBox(
                        height: 18,
                        width: 18,
                        child: CircularProgressIndicator(
                          strokeWidth: 2,
                          color: Colors.white,
                        ),
                      )
                    : const Text('Save'),
              ),
            ],
          ],
        ),
      ),
    );
  }
}

// ── SSH key import sheet ──────────────────────────────────────────────────────

class _AddSshKeySheet extends StatefulWidget {
  final String walletMasterHex;
  final String filePath;
  final VoidCallback onAdded;
  const _AddSshKeySheet({
    required this.walletMasterHex,
    required this.filePath,
    required this.onAdded,
  });

  @override
  State<_AddSshKeySheet> createState() => _AddSshKeySheetState();
}

class _AddSshKeySheetState extends State<_AddSshKeySheet> {
  final _passphraseCtrl = TextEditingController();
  bool _needsPassphrase = false;
  bool _busy = false;
  String? _error;

  @override
  void initState() {
    super.initState();
    _checkKey();
  }

  Future<void> _checkKey() async {
    // Peek at the file to see if it looks encrypted.
    try {
      final content = await File(widget.filePath).readAsString();
      setState(() => _needsPassphrase = content.contains('ENCRYPTED'));
    } catch (_) {}
  }

  Future<void> _save() async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      final bytes = await File(widget.filePath).readAsBytes();
      await rust.walletAddSshKey(
        masterHex: widget.walletMasterHex,
        privateKeyBytes: bytes,
        sshPassphrase: _needsPassphrase && _passphraseCtrl.text.isNotEmpty
            ? _passphraseCtrl.text
            : null,
        comment: null,
      );
      widget.onAdded();
      if (mounted) Navigator.pop(context);
    } catch (e) {
      final msg = e.toString();
      if (msg.contains('passphrase') || msg.contains('decrypt')) {
        setState(() {
          _busy = false;
          _needsPassphrase = true;
          _error = 'Key is passphrase-protected — enter the passphrase.';
        });
      } else {
        setState(() {
          _busy = false;
          _error = msg;
        });
      }
    }
  }

  @override
  Widget build(BuildContext context) {
    final filename = widget.filePath.split('/').last;
    return Padding(
      padding: EdgeInsets.only(
        bottom: MediaQuery.of(context).viewInsets.bottom,
      ),
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(24),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          mainAxisSize: MainAxisSize.min,
          children: [
            const Text(
              'Import SSH key',
              style: TextStyle(fontSize: 17, fontWeight: FontWeight.w600),
            ),
            const SizedBox(height: 8),
            Text(
              filename,
              style: const TextStyle(fontSize: 13, color: Color(0xFF8E8E93)),
            ),
            if (_needsPassphrase) ...[
              const SizedBox(height: 12),
              TextField(
                controller: _passphraseCtrl,
                obscureText: true,
                autofocus: true,
                decoration: const InputDecoration(
                  labelText: 'Key passphrase',
                  filled: true,
                  fillColor: Color(0xFF2C2C2E),
                ),
              ),
            ],
            if (_error != null) ...[
              const SizedBox(height: 8),
              Text(
                _error!,
                style: const TextStyle(color: Color(0xFFFF453A), fontSize: 12),
              ),
            ],
            const SizedBox(height: 16),
            FilledButton(
              onPressed: _busy ? null : _save,
              child: _busy
                  ? const SizedBox(
                      height: 18,
                      width: 18,
                      child: CircularProgressIndicator(
                        strokeWidth: 2,
                        color: Colors.white,
                      ),
                    )
                  : const Text('Import'),
            ),
          ],
        ),
      ),
    );
  }
}

// ── Software FIDO device sheet ───────────────────────────────────────────────

class _AddSoftwareFido2Sheet extends StatefulWidget {
  final String walletMasterHex;
  final VoidCallback onAdded;
  const _AddSoftwareFido2Sheet({
    required this.walletMasterHex,
    required this.onAdded,
  });

  @override
  State<_AddSoftwareFido2Sheet> createState() => _AddSoftwareFido2SheetState();
}

class _AddSoftwareFido2SheetState extends State<_AddSoftwareFido2Sheet> {
  final _labelCtrl = TextEditingController();
  bool _busy = false;
  String? _error;

  Future<void> _save() async {
    setState(() {
      _busy = true;
      _error = null;
    });
    try {
      await rust.walletAddSoftwareFido2(
        masterHex: widget.walletMasterHex,
        label: _labelCtrl.text.trim(),
      );
      widget.onAdded();
      if (mounted) Navigator.pop(context);
    } catch (e) {
      if (mounted)
        setState(() {
          _busy = false;
          _error = e.toString();
        });
    }
  }

  @override
  Widget build(BuildContext context) {
    return Padding(
      padding: EdgeInsets.only(
        bottom: MediaQuery.of(context).viewInsets.bottom,
      ),
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(24),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          mainAxisSize: MainAxisSize.min,
          children: [
            const Text(
              'Add software FIDO device',
              style: TextStyle(fontSize: 17, fontWeight: FontWeight.w600),
            ),
            const SizedBox(height: 8),
            const Text(
              'Creates a software sk-ssh-ed25519 credential for testing the '
              'FIDO2 signing path. Private key material is sealed by the wallet.',
              style: TextStyle(fontSize: 12, color: Color(0xFF8E8E93)),
            ),
            const SizedBox(height: 16),
            TextField(
              controller: _labelCtrl,
              decoration: const InputDecoration(
                labelText: 'Label (optional)',
                filled: true,
                fillColor: Color(0xFF2C2C2E),
              ),
            ),
            if (_error != null) ...[
              const SizedBox(height: 8),
              Text(
                _error!,
                style: const TextStyle(color: Color(0xFFFF453A), fontSize: 12),
              ),
            ],
            const SizedBox(height: 16),
            FilledButton(
              onPressed: _busy ? null : _save,
              child: _busy
                  ? const SizedBox(
                      height: 18,
                      width: 18,
                      child: CircularProgressIndicator(
                        strokeWidth: 2,
                        color: Colors.white,
                      ),
                    )
                  : const Text('Create'),
            ),
          ],
        ),
      ),
    );
  }
}
