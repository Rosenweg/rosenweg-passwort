// SPDX-License-Identifier: GPL-3.0-or-later
//
// Geteilte Rosenweg-Telefone: die persönliche PIN aus Rosenweg Gerät hier einrichten.
import 'package:material_ui/material_ui.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import '../dienste/geteilt.dart';
import '../dienste/tresor_dienst.dart';

/// Fragt die PIN zweimal und richtet sie ein. [ersetzen]: Das Telefon hat schon
/// eine PIN (neue PIN in Rosenweg Gerät); dann fragt authentik vorher nochmals.
/// true = eingerichtet.
Future<bool> pinEinrichtenDialog(BuildContext context, TresorDienst d, {bool ersetzen = false}) async {
  final ok = await showDialog<bool>(context: context, builder: (_) => _PinDialog(d: d, ersetzen: ersetzen));
  return ok == true;
}

class _PinDialog extends StatefulWidget {
  const _PinDialog({required this.d, required this.ersetzen});
  final TresorDienst d;
  final bool ersetzen;

  @override
  State<_PinDialog> createState() => _PinDialogState();
}

class _PinDialogState extends State<_PinDialog> {
  final _pin = TextEditingController();
  final _nochmals = TextEditingController();
  bool _arbeitet = false;
  String? _fehler;

  @override
  void dispose() {
    _pin.dispose();
    _nochmals.dispose();
    super.dispose();
  }

  Future<void> _einrichten() async {
    final p = _pin.text.trim();
    if (!GeteiltKrypto.pinGueltig(p)) return setState(() => _fehler = 'Die PIN hat 4 bis 12 Ziffern.');
    if (p != _nochmals.text.trim()) return setState(() => _fehler = 'Die beiden PINs sind nicht gleich.');
    setState(() {
      _arbeitet = true;
      _fehler = null;
    });
    try {
      await widget.d.pinEinrichten(p);
      if (mounted) Navigator.pop(context, true);
    } catch (e) {
      if (mounted) {
        setState(() {
          _arbeitet = false;
          _fehler = TresorDienst.fehlerText(e);
        });
      }
    }
  }

  InputDecoration _feld(String text) => InputDecoration(labelText: text, counterText: '');

  @override
  Widget build(BuildContext context) => AlertDialog(
        title: Text(widget.ersetzen ? 'Neue PIN einrichten' : 'PIN einrichten'),
        content: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          Text(widget.ersetzen
              ? 'Haben Sie Ihre PIN in Rosenweg Gerät geändert? Geben Sie hier die neue ein. Zur Sicherheit melden Sie sich '
                  'danach einmal mit Ihrem Rosenweg-Konto an. Bis dahin gilt hier die alte PIN.'
              : 'Geben Sie Ihre persönliche PIN aus Rosenweg Gerät ein. Danach entsperren Sie den Tresor auf diesem Telefon mit ihr. '
                  'Nach 5 falschen Versuchen brauchen Sie Ihr Rosenweg-Konto.'),
          const SizedBox(height: 12),
          TextField(
            key: const Key('pin-neu'),
            controller: _pin,
            autofocus: true,
            obscureText: true,
            keyboardType: TextInputType.number,
            maxLength: 12,
            decoration: _feld('PIN'),
          ),
          TextField(
            key: const Key('pin-neu-nochmals'),
            controller: _nochmals,
            obscureText: true,
            keyboardType: TextInputType.number,
            maxLength: 12,
            decoration: _feld('PIN nochmals'),
            onSubmitted: (_) => _arbeitet ? null : _einrichten(),
          ),
          if (_fehler != null) ...[const SizedBox(height: 12), Hinweis(_fehler!, art: HinweisArt.fehler)],
        ]),
        actions: [
          TextButton(onPressed: _arbeitet ? null : () => Navigator.pop(context, false), child: const Text('Abbrechen')),
          FilledButton(
            key: const Key('pin-einrichten-ok'),
            onPressed: _arbeitet ? null : _einrichten,
            child: Text(_arbeitet ? 'Wird eingerichtet …' : 'Einrichten'),
          ),
        ],
      );
}
