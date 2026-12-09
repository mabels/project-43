import 'dart:io' show Platform;
import 'package:flutter/material.dart';
import 'package:p43/src/rust/api/simple.dart' as rust;
import '../../services/settings_service.dart';

/// Settings section listing known YubiKey card AIDs so the user can give each
/// one a friendly name (shown in key details and the touch prompt).
class CardNamesSection extends StatefulWidget {
  const CardNamesSection({super.key, this.walletMasterHex});

  final String? walletMasterHex;

  @override
  State<CardNamesSection> createState() => _CardNamesSectionState();
}

class _CardNamesSectionState extends State<CardNamesSection> {
  List<String>? _cards;

  @override
  void initState() {
    super.initState();
    _load();
  }

  @override
  void didUpdateWidget(CardNamesSection old) {
    super.didUpdateWidget(old);
    if (old.walletMasterHex != widget.walletMasterHex) _load();
  }

  Future<void> _load() async {
    final ids = <String>{};
    final master = widget.walletMasterHex;
    if (master != null) {
      try {
        final entries = await rust.walletListWithIds(masterHex: master);
        for (final e in entries) {
          final id = e.cardId;
          if (id != null && id.isNotEmpty) ids.add(id);
        }
      } catch (_) {
        // Wallet locked/changed — fall back to the known/connected lists.
      }
    }
    if (Platform.isMacOS || Platform.isLinux) {
      try {
        final cards = await rust.listConnectedCards();
        for (final c in cards) {
          if (c.ident.isNotEmpty) ids.add(c.ident);
        }
      } catch (_) {}
    }
    ids.addAll(SettingsService.instance.settings.cardNames.keys);
    if (!mounted) return;
    setState(() => _cards = ids.toList()..sort());
  }

  Future<void> _rename(String id) async {
    final ctrl = TextEditingController(
      text: SettingsService.instance.cardName(id) ?? '',
    );
    final name = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: const Color(0xFF2C2C2E),
        title: const Text('Name YubiKey card'),
        content: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            Text(
              id,
              style: const TextStyle(
                fontSize: 12,
                fontFamily: 'monospace',
                color: Color(0xFF8E8E93),
              ),
            ),
            const SizedBox(height: 12),
            TextField(
              controller: ctrl,
              autofocus: true,
              decoration: const InputDecoration(
                labelText: 'Name',
                filled: true,
                fillColor: Color(0xFF1C1C1E),
              ),
            ),
          ],
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: const Text('Cancel'),
          ),
          FilledButton(
            onPressed: () => Navigator.pop(ctx, ctrl.text),
            child: const Text('Save'),
          ),
        ],
      ),
    );
    if (name == null) return;
    await SettingsService.instance.setCardName(id, name);
    await _load();
  }

  @override
  Widget build(BuildContext context) {
    final cards = _cards;
    if (cards == null) {
      return const Padding(
        padding: EdgeInsets.all(16),
        child: Center(child: CircularProgressIndicator()),
      );
    }
    if (cards.isEmpty) {
      return const Padding(
        padding: EdgeInsets.fromLTRB(16, 8, 16, 16),
        child: Text(
          'No YubiKey cards known yet. Plug one in or open a YubiKey key.',
          style: TextStyle(fontSize: 12, color: Color(0xFF8E8E93)),
        ),
      );
    }
    return Column(
      children: [
        for (final id in cards)
          ListTile(
            tileColor: const Color(0xFF2C2C2E),
            leading: const Icon(
              Icons.credit_card_outlined,
              color: Color(0xFF30D158),
            ),
            title: Text(
              SettingsService.instance.cardName(id) ?? 'Unnamed card',
            ),
            subtitle: Text(
              id,
              style: const TextStyle(fontFamily: 'monospace', fontSize: 11),
            ),
            trailing: const Icon(Icons.edit_outlined, size: 18),
            onTap: () => _rename(id),
          ),
      ],
    );
  }
}
