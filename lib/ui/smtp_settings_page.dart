import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:material_symbols_icons/symbols.dart';

import '../models/settings.dart';
import '../services/smtp_worker_api.dart';
import '../services/vpn_channel.dart';
import '../state/app_state.dart';
import 'prefs.dart';
import 'theme.dart';

/// SMTP tunnel endpoint and credentials: the smtp-tunnel-proxy server (usually
/// imported from its client zip) and the Cloudflare Worker bridge in front of it.
class SmtpSettingsPage extends StatefulWidget {
  const SmtpSettingsPage({super.key});

  @override
  State<SmtpSettingsPage> createState() => _SmtpSettingsPageState();
}

class _SmtpSettingsPageState extends State<SmtpSettingsPage> {
  final _formKey = GlobalKey<FormState>();
  late final SmtpSettings _initial;
  late final TextEditingController _host;
  late final TextEditingController _port;
  late final TextEditingController _user;
  late final TextEditingController _secret;
  late final TextEditingController _workerUrl;
  late final TextEditingController _workerKey;
  late final TextEditingController _cfToken;
  late final TextEditingController _cfAccountId;
  late String _caCertPem;
  late final String _initialCfToken;
  late final String _initialCfAccountId;
  bool _dirty = false;
  bool _showSecret = false;
  bool _showToken = false;
  bool _busy = false;

  @override
  void initState() {
    super.initState();
    final state = AppScope.read(context);
    _initial = state.profile.smtp;
    // Prefill the Cloudflare credentials from a saved account when there is one.
    final account = state.cfAccounts.firstOrNull;
    _initialCfToken = _initial.cfToken.isNotEmpty
        ? _initial.cfToken
        : (account?.token ?? '');
    _initialCfAccountId = _initial.cfAccountId.isNotEmpty
        ? _initial.cfAccountId
        : (account?.id ?? '');
    _caCertPem = _initial.caCertPem;
    _host = TextEditingController(text: _initial.serverHost)
      ..addListener(_updateDirty);
    _port = TextEditingController(text: '${_initial.serverPort}')
      ..addListener(_updateDirty);
    _user = TextEditingController(text: _initial.username)
      ..addListener(_updateDirty);
    _secret = TextEditingController(text: _initial.secret)
      ..addListener(_updateDirty);
    _workerUrl = TextEditingController(text: _initial.workerUrl)
      ..addListener(_updateDirty);
    _workerKey = TextEditingController(text: _initial.workerKey)
      ..addListener(_updateDirty);
    _cfToken = TextEditingController(text: _initialCfToken)
      ..addListener(_updateDirty);
    _cfAccountId = TextEditingController(text: _initialCfAccountId)
      ..addListener(_updateDirty);
  }

  @override
  void dispose() {
    _host.dispose();
    _port.dispose();
    _user.dispose();
    _secret.dispose();
    _workerUrl.dispose();
    _workerKey.dispose();
    _cfToken.dispose();
    _cfAccountId.dispose();
    super.dispose();
  }

  void _save() {
    if (!_formKey.currentState!.validate()) return;
    final state = AppScope.read(context);
    state.write('smtp.serverHost', _host.text.trim());
    state.write('smtp.serverPort', int.parse(_port.text));
    state.write('smtp.username', _user.text.trim());
    state.write('smtp.secret', _secret.text);
    state.write('smtp.caCertPem', _caCertPem);
    state.write('smtp.workerUrl', _workerUrl.text.trim());
    state.write('smtp.workerKey', _workerKey.text.trim());
    state.write('smtp.cfToken', _cfToken.text.trim());
    state.write('smtp.cfAccountId', _cfAccountId.text.trim());
    if (mounted) setState(() => _dirty = false);
    Navigator.of(context).pop();
  }

  void _updateDirty() {
    final dirty =
        _host.text.trim() != _initial.serverHost ||
        _port.text != '${_initial.serverPort}' ||
        _user.text.trim() != _initial.username ||
        _secret.text != _initial.secret ||
        _caCertPem != _initial.caCertPem ||
        _workerUrl.text.trim() != _initial.workerUrl ||
        _workerKey.text.trim() != _initial.workerKey ||
        _cfToken.text.trim() != _initialCfToken ||
        _cfAccountId.text.trim() != _initialCfAccountId;
    if (_dirty != dirty && mounted) setState(() => _dirty = dirty);
  }

  Future<void> _importZip() async {
    try {
      final imported = await VpnChannel.importSmtpZip();
      if (imported == null || !mounted) return;
      setState(() {
        if ((imported['serverHost'] ?? '').isNotEmpty) {
          _host.text = imported['serverHost']!;
        }
        if ((imported['serverPort'] ?? '').isNotEmpty) {
          _port.text = imported['serverPort']!;
        }
        if ((imported['username'] ?? '').isNotEmpty) {
          _user.text = imported['username']!;
        }
        if ((imported['secret'] ?? '').isNotEmpty) {
          _secret.text = imported['secret']!;
        }
        if ((imported['caCertPem'] ?? '').isNotEmpty) {
          _caCertPem = imported['caCertPem']!;
        }
      });
      _updateDirty();
      _showMessage('Client zip imported');
    } on PlatformException catch (e) {
      _showMessage(e.message ?? 'Could not import that file');
    } catch (e) {
      _showMessage('$e');
    }
  }

  Future<void> _deployWorker() async {
    setState(() => _busy = true);
    try {
      final api = SmtpWorkerApi(_cfToken.text.trim());
      try {
        final deployed = await api.deploy(_cfAccountId.text.trim());
        if (!mounted) return;
        setState(() {
          _workerUrl.text = deployed.url;
          _workerKey.text = deployed.key;
        });
        _updateDirty();
        _showMessage('Bridge worker deployed');
      } finally {
        api.close();
      }
    } catch (e) {
      _showMessage('$e');
    } finally {
      if (mounted) setState(() => _busy = false);
    }
  }

  void _showMessage(String message) {
    if (!mounted) return;
    ScaffoldMessenger.of(
      context,
    ).showSnackBar(SnackBar(content: Text(message)));
  }

  Future<void> _confirmLeave() async {
    final choice = await showDialog<_LeaveChoice>(
      context: context,
      builder: (context) => AlertDialog(
        title: const Text('Save changes?'),
        content: const Text('You have unsaved SMTP settings.'),
        actions: [
          TextButton(
            onPressed: () => Navigator.of(context).pop(_LeaveChoice.cancel),
            child: const Text('Keep editing'),
          ),
          TextButton(
            onPressed: () => Navigator.of(context).pop(_LeaveChoice.discard),
            child: const Text('Discard'),
          ),
          FilledButton(
            onPressed: () => Navigator.of(context).pop(_LeaveChoice.save),
            child: const Text('Save'),
          ),
        ],
      ),
    );
    if (!mounted) return;
    switch (choice) {
      case _LeaveChoice.save:
        _save();
        break;
      case _LeaveChoice.discard:
        setState(() => _dirty = false);
        Navigator.of(context).pop();
        break;
      case _LeaveChoice.cancel:
      case null:
        break;
    }
  }

  @override
  Widget build(BuildContext context) {
    final theme = Theme.of(context);
    final scheme = theme.colorScheme;
    return PopScope(
      canPop: !_dirty,
      onPopInvokedWithResult: (didPop, _) async {
        if (!didPop && _dirty) await _confirmLeave();
      },
      child: Scaffold(
        appBar: AppBar(
          title: const Text('SMTP settings'),
          actions: [TextButton(onPressed: _save, child: const Text('Save'))],
        ),
        body: Form(
          key: _formKey,
          child: ListView(
            padding: const EdgeInsets.only(bottom: 24),
            children: [
              const SectionHeader('Server'),
              Card(
                margin: const EdgeInsets.symmetric(horizontal: 12),
                shape: roundedShape(
                  kHeroRadius,
                  side: BorderSide(
                    color: scheme.outlineVariant.withValues(alpha: 0.75),
                    width: 0.75,
                  ),
                ),
                elevation: 0,
                clipBehavior: Clip.antiAlias,
                child: Padding(
                  padding: const EdgeInsets.all(24),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    spacing: 16,
                    children: [
                      FilledButton.tonalIcon(
                        onPressed: _busy ? null : _importZip,
                        icon: const Icon(Symbols.upload_file_rounded),
                        label: const Text('Import client zip'),
                      ),
                      Text(
                        _caCertPem.trim().isEmpty
                            ? 'CA certificate: not imported yet'
                            : 'CA certificate: imported',
                        style: theme.textTheme.bodySmall,
                      ),
                      TextFormField(
                        controller: _host,
                        decoration: const InputDecoration(
                          labelText: 'Server hostname',
                          helperText: 'From the client zip (also the TLS name).',
                        ),
                        validator: _required,
                      ),
                      TextFormField(
                        controller: _port,
                        decoration: const InputDecoration(
                          labelText: 'Server port',
                          helperText:
                              'The public port of the tunnel server (587 by default).',
                        ),
                        keyboardType: TextInputType.number,
                        validator: (value) => _number(value, 1, 65535),
                      ),
                      TextFormField(
                        controller: _user,
                        decoration: const InputDecoration(
                          labelText: 'Username',
                        ),
                        validator: _required,
                      ),
                      TextFormField(
                        controller: _secret,
                        decoration: InputDecoration(
                          labelText: 'Secret',
                          suffixIcon: _visibilityButton(
                            _showSecret,
                            () =>
                                setState(() => _showSecret = !_showSecret),
                          ),
                        ),
                        obscureText: !_showSecret,
                        validator: _required,
                      ),
                    ],
                  ),
                ),
              ),
              const SectionHeader('Cloudflare bridge'),
              Card(
                margin: const EdgeInsets.symmetric(horizontal: 12),
                shape: roundedShape(
                  kHeroRadius,
                  side: BorderSide(
                    color: scheme.outlineVariant.withValues(alpha: 0.75),
                    width: 0.75,
                  ),
                ),
                elevation: 0,
                clipBehavior: Clip.antiAlias,
                child: Padding(
                  padding: const EdgeInsets.all(24),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.stretch,
                    spacing: 16,
                    children: [
                      TextFormField(
                        controller: _cfToken,
                        decoration: InputDecoration(
                          labelText: 'Cloudflare API token',
                          helperText:
                              'Only used to deploy the bridge worker. Prefilled from a saved account when there is one.',
                          suffixIcon: _visibilityButton(
                            _showToken,
                            () => setState(() => _showToken = !_showToken),
                          ),
                        ),
                        obscureText: !_showToken,
                      ),
                      TextFormField(
                        controller: _cfAccountId,
                        decoration: const InputDecoration(
                          labelText: 'Cloudflare Account ID',
                        ),
                      ),
                      FilledButton.tonalIcon(
                        onPressed: _busy ? null : _deployWorker,
                        icon: const Icon(Symbols.cloud_upload_rounded),
                        label: Text(
                          _busy ? 'Deploying…' : 'Deploy bridge worker',
                        ),
                      ),
                      TextFormField(
                        controller: _workerUrl,
                        decoration: const InputDecoration(
                          labelText: 'Worker URL',
                          helperText:
                              'Filled in by Deploy, or paste a worker URL you deployed yourself.',
                        ),
                        validator: _required,
                      ),
                      TextFormField(
                        controller: _workerKey,
                        decoration: const InputDecoration(
                          labelText: 'Worker key',
                          helperText: 'The key embedded in the bridge worker.',
                        ),
                      ),
                    ],
                  ),
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }

  String? _required(String? value) =>
      value == null || value.trim().isEmpty ? 'Required' : null;

  /// The eye button of a hidden field.
  Widget _visibilityButton(bool shown, VoidCallback toggle) => IconButton(
    tooltip: shown ? 'Hide' : 'Show',
    onPressed: toggle,
    icon: Icon(
      shown ? Symbols.visibility_off_rounded : Symbols.visibility_rounded,
    ),
  );

  String? _number(String? value, int min, int max) {
    final number = int.tryParse(value ?? '');
    return number == null || number < min || number > max
        ? 'Enter a value from $min to $max'
        : null;
  }
}

enum _LeaveChoice { save, discard, cancel }
