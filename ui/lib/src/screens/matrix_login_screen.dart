import 'package:flutter/material.dart';
import 'package:p43/src/rust/api/simple.dart';

class MatrixLoginScreen extends StatefulWidget {
  const MatrixLoginScreen({super.key, required this.onLoggedIn});

  final VoidCallback onLoggedIn;

  @override
  State<MatrixLoginScreen> createState() => _MatrixLoginScreenState();
}

class _MatrixLoginScreenState extends State<MatrixLoginScreen> {
  final _homeserverCtrl = TextEditingController(text: 'https://matrix.org');
  final _usernameCtrl = TextEditingController();
  final _passwordCtrl = TextEditingController();
  bool _loading = false;
  String? _error;

  @override
  void dispose() {
    _homeserverCtrl.dispose();
    _usernameCtrl.dispose();
    _passwordCtrl.dispose();
    super.dispose();
  }

  /// Extracts a concise, human-readable message from a Rust/Anyhow exception.
  static String _formatError(Object error) {
    var msg = error.toString().trim();
    if (msg.startsWith('AnyhowException(') && msg.endsWith(')')) {
      msg = msg.substring('AnyhowException('.length, msg.length - 1).trim();
    }
    final btIdx = msg.indexOf('Stack backtrace:');
    if (btIdx != -1) {
      msg = msg.substring(0, btIdx).trim();
    }
    // Prefer the innermost "Caused by:" line when present.
    final causedByIdx = msg.lastIndexOf('Caused by:');
    if (causedByIdx != -1) {
      final cause = msg.substring(causedByIdx + 'Caused by:'.length).trim();
      if (cause.isNotEmpty) {
        msg = cause.split('\n').first.trim();
      }
    }
    // Strip noisy matrix-sdk prefix if present, e.g.
    // "the server returned an error: [403 / M_FORBIDDEN] Invalid username or password"
    const serverPrefix = 'the server returned an error:';
    if (msg.toLowerCase().startsWith(serverPrefix)) {
      msg = msg.substring(serverPrefix.length).trim();
    }
    return msg.isEmpty ? 'Login failed. Please check your credentials.' : msg;
  }

  Future<void> _login() async {
    setState(() {
      _loading = true;
      _error = null;
    });
    try {
      final rawUsername = _usernameCtrl.text.trim();
      final username = rawUsername.startsWith('@')
          ? rawUsername.substring(1)
          : rawUsername;
      await mxLogin(
        homeserver: _homeserverCtrl.text.trim(),
        username: username,
        password: _passwordCtrl.text,
      );
      if (mounted) {
        ScaffoldMessenger.of(context).showSnackBar(
          const SnackBar(
            content: Row(
              children: [
                Icon(Icons.check_circle, color: Color(0xFF30D158), size: 18),
                SizedBox(width: 8),
                Text('Logged in to Matrix'),
              ],
            ),
            behavior: SnackBarBehavior.floating,
          ),
        );
      }
      widget.onLoggedIn();
    } catch (e) {
      if (mounted) {
        setState(() => _error = _formatError(e));
      }
    } finally {
      if (mounted) setState(() => _loading = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final cs = Theme.of(context).colorScheme;
    return Scaffold(
      appBar: AppBar(
        backgroundColor: const Color(0xFF1C1C1E),
        title: const Text('Matrix Login'),
      ),
      body: SingleChildScrollView(
        padding: const EdgeInsets.all(24),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.stretch,
          children: [
            const SizedBox(height: 16),
            _Field(
              controller: _homeserverCtrl,
              label: 'Homeserver',
              hint: 'https://matrix.org',
            ),
            const SizedBox(height: 12),
            _Field(
              controller: _usernameCtrl,
              label: 'Username',
              hint: '@alice:matrix.org',
            ),
            const SizedBox(height: 12),
            _Field(controller: _passwordCtrl, label: 'Password', obscure: true),
            if (_error != null) ...[
              const SizedBox(height: 16),
              Container(
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: const Color(0xFF3A1A1A),
                  borderRadius: BorderRadius.circular(10),
                  border: Border.all(
                    color: const Color(0xFFFF453A).withValues(alpha: 0.6),
                  ),
                ),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    const Icon(
                      Icons.error_outline,
                      color: Color(0xFFFF453A),
                      size: 20,
                    ),
                    const SizedBox(width: 10),
                    Expanded(
                      child: Text(
                        _error!,
                        style: const TextStyle(
                          color: Color(0xFFFFB4AB),
                          fontSize: 13,
                          height: 1.35,
                        ),
                      ),
                    ),
                  ],
                ),
              ),
            ],
            const SizedBox(height: 24),
            FilledButton(
              onPressed: _loading ? null : _login,
              child: _loading
                  ? const SizedBox(
                      height: 18,
                      width: 18,
                      child: CircularProgressIndicator(strokeWidth: 2),
                    )
                  : const Text('Login'),
            ),
            const SizedBox(height: 12),
            Text(
              'Your credentials are used only to authenticate with your homeserver '
              'and are never sent elsewhere.',
              style: TextStyle(
                fontSize: 11,
                color: cs.onSurface.withValues(alpha: 0.4),
              ),
              textAlign: TextAlign.center,
            ),
          ],
        ),
      ),
    );
  }
}

class _Field extends StatelessWidget {
  const _Field({
    required this.controller,
    required this.label,
    this.hint,
    this.obscure = false,
  });

  final TextEditingController controller;
  final String label;
  final String? hint;
  final bool obscure;

  @override
  Widget build(BuildContext context) {
    return TextField(
      controller: controller,
      obscureText: obscure,
      decoration: InputDecoration(
        labelText: label,
        hintText: hint,
        border: const OutlineInputBorder(),
      ),
    );
  }
}
