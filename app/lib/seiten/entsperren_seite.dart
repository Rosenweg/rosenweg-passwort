// SPDX-License-Identifier: GPL-3.0-or-later
import 'package:material_ui/material_ui.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import '../dienste/passkey.dart';
import '../dienste/tresor_dienst.dart';
import 'anmelden_seite.dart';

class EntsperrenSeite extends StatefulWidget {
  const EntsperrenSeite({super.key, required this.dienst});
  final TresorDienst dienst;

  @override
  State<EntsperrenSeite> createState() => _EntsperrenSeiteState();
}

class _EntsperrenSeiteState extends State<EntsperrenSeite> {
  bool _mitCode = false;
  bool _arbeitet = false;
  String? _fehler;
  final _code = TextEditingController();

  TresorDienst get d => widget.dienst;

  @override
  void dispose() {
    _code.dispose();
    super.dispose();
  }

  Future<void> _los(Future<void> Function() f) async {
    setState(() {
      _arbeitet = true;
      _fehler = null;
    });
    await Future<void>.delayed(const Duration(milliseconds: 50));
    try {
      await f();
    } on FormatFehler catch (e) {
      _fehler = e.meldung;
    } on KryptoFehler catch (e) {
      _fehler = e.meldung.startsWith('Der') ? e.meldung : 'Entsperren fehlgeschlagen.';
    } on PasskeyFehler catch (e) {
      _fehler = e.meldung;
    } catch (e) {
      _fehler = TresorDienst.fehlerText(e);
    }
    if (mounted) setState(() => _arbeitet = false);
  }

  @override
  Widget build(BuildContext context) {
    final passkey = d.passkeyGeraete.isNotEmpty && d.passkeys.verfuegbar;
    final code = _mitCode || !passkey;
    return Karte(titel: 'Tresor gesperrt', kinder: [
      Text('Angemeldet als ${d.nutzerName}.', textAlign: TextAlign.center),
      const SizedBox(height: 24),
      if (passkey && !code) ...[
        FilledButton.icon(
          key: const Key('mit-passkey'),
          onPressed: _arbeitet ? null : () => _los(d.mitPasskeyEntsperren),
          icon: const Icon(Icons.fingerprint),
          label: const Text('Mit Passkey entsperren'),
        ),
        TextButton(onPressed: () => setState(() => _mitCode = true), child: const Text('Wiederherstellungscode verwenden')),
      ],
      if (code) ...[
        if (!passkey)
          const Padding(
            padding: EdgeInsets.only(bottom: 12),
            child: Text('Gib deinen Wiederherstellungscode ein. Danach kannst du einen Passkey einrichten, '
                'damit du ihn nicht mehr brauchst.'),
          ),
        TextField(
          key: const Key('code-eingabe'),
          controller: _code,
          autofocus: true,
          autocorrect: false,
          enableSuggestions: false,
          style: const TextStyle(fontFamily: 'monospace', letterSpacing: 1),
          decoration: const InputDecoration(labelText: 'Wiederherstellungscode', hintText: 'XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX'),
          onSubmitted: (_) => _los(() => d.mitCodeEntsperren(_code.text)),
        ),
        const SizedBox(height: 16),
        FilledButton(
          key: const Key('mit-code'),
          onPressed: _arbeitet ? null : () => _los(() => d.mitCodeEntsperren(_code.text)),
          child: Text(_arbeitet ? 'Wird geprüft …' : 'Entsperren'),
        ),
        if (passkey) TextButton(onPressed: () => setState(() => _mitCode = false), child: const Text('Doch mit Passkey')),
      ],
      if (_fehler != null) ...[const SizedBox(height: 16), Hinweis(_fehler!, art: HinweisArt.fehler)],
      const SizedBox(height: 24),
      TextButton(onPressed: _zuruecksetzen, child: const Text('Code und Passkeys verloren?')),
      TextButton(onPressed: d.abmelden, child: const Text('Abmelden')),
    ]);
  }

  /// Konto zurücksetzen: neue Schlüssel, neuer Code. Der persönliche Tresor
  /// ist dann verloren; Gruppentresore schaltet ein anderes Mitglied neu frei.
  Future<void> _zuruecksetzen() async {
    final eingabe = TextEditingController();
    final ok = await showDialog<bool>(
      context: context,
      builder: (c) => StatefulBuilder(
        builder: (c, setState) => AlertDialog(
          title: const Text('Konto zurücksetzen?'),
          content: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            const Text('Nur wenn du den Wiederherstellungscode UND alle Passkeys verloren hast.'),
            const SizedBox(height: 12),
            const Hinweis('Dein persönlicher Tresor lässt sich danach nicht mehr öffnen – niemand kann ihn wiederherstellen. '
                'Gruppentresore bekommst du zurück, sobald ein anderes Mitglied dich neu freischaltet.', art: HinweisArt.warnung),
            const SizedBox(height: 12),
            TextField(
              controller: eingabe,
              decoration: const InputDecoration(labelText: 'Zum Bestätigen ZURÜCKSETZEN eintippen'),
              onChanged: (_) => setState(() {}),
            ),
          ]),
          actions: [
            TextButton(onPressed: () => Navigator.pop(c, false), child: const Text('Abbrechen')),
            FilledButton(
              style: FilledButton.styleFrom(backgroundColor: Theme.of(c).colorScheme.error),
              onPressed: eingabe.text.trim().toUpperCase() == 'ZURÜCKSETZEN' ? () => Navigator.pop(c, true) : null,
              child: const Text('Zurücksetzen'),
            ),
          ],
        ),
      ),
    );
    eingabe.dispose();
    if (ok == true) d.zuruecksetzenStarten();
  }
}
