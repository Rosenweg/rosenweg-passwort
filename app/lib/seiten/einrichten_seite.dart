// SPDX-License-Identifier: GPL-3.0-or-later
import 'package:material_ui/material_ui.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import '../dienste/tresor_dienst.dart';
import 'anmelden_seite.dart';
import 'code_pdf.dart';

/// Einrichtung: Schlüssel im Browser erzeugen, Wiederherstellungscode zeigen,
/// zwei Gruppen davon bestätigen lassen, dann erst das Konto anlegen.
class EinrichtenSeite extends StatefulWidget {
  const EinrichtenSeite({super.key, required this.dienst});
  final TresorDienst dienst;

  @override
  State<EinrichtenSeite> createState() => _EinrichtenSeiteState();
}

class _EinrichtenSeiteState extends State<EinrichtenSeite> {
  int _schritt = 0;
  String? _code;
  bool _arbeitet = false;
  String? _fehler;
  final _a = TextEditingController(), _b = TextEditingController();

  TresorDienst get d => widget.dienst;

  @override
  void dispose() {
    _a.dispose();
    _b.dispose();
    super.dispose();
  }

  Future<void> _arbeiten(Future<void> Function() f) async {
    setState(() {
      _arbeitet = true;
      _fehler = null;
    });
    // Einen Frame zeichnen lassen, bevor Argon2 rechnet.
    await Future<void>.delayed(const Duration(milliseconds: 50));
    try {
      await f();
    } catch (e) {
      if (mounted) setState(() => _fehler = TresorDienst.fehlerText(e));
    } finally {
      if (mounted) setState(() => _arbeitet = false);
    }
  }

  @override
  Widget build(BuildContext context) {
    final g = TresorDienst.bestaetigungsGruppen;
    return Karte(
      titel: switch (_schritt) { 0 => 'Willkommen', 1 => 'Ihr Wiederherstellungscode', _ => 'Code bestätigen' },
      kinder: [
        if (_schritt == 0) ...[
          if (d.zuruecksetzen) ...[
            const Hinweis('Konto zurücksetzen: Sie bekommen neue Schlüssel, einen neuen Code und einen neuen, leeren persönlichen Tresor. '
                'Gruppentresore warten danach auf Freischaltung.', art: HinweisArt.warnung),
            const SizedBox(height: 12),
            const Hinweis(TresorDienst.zuruecksetzenHinweisVerwaltet, key: Key('zuruecksetzen-verwaltet'), art: HinweisArt.warnung),
            const SizedBox(height: 12),
          ] else ...[
            Text('Hallo ${d.nutzerName}. Ihr persönlicher Tresor wird jetzt eingerichtet.'),
            const SizedBox(height: 12),
          ],
          const Text('Sie brauchen kein neues Passwort. Sie bekommen einen Wiederherstellungscode zum Ausdrucken. '
              'Er ist nur nötig, wenn Sie keinen anderen Weg mehr haben, den Tresor zu öffnen.'),
          const SizedBox(height: 24),
          FilledButton(
            key: const Key('code-erstellen'),
            onPressed: _arbeitet
                ? null
                : () => _arbeiten(() async {
                    _code = d.einrichtungVorbereiten();
                    setState(() => _schritt = 1);
                  }),
            child: Text(_arbeitet ? 'Schlüssel werden erzeugt …' : d.zuruecksetzen ? 'Neu einrichten' : 'Tresor einrichten'),
          ),
          if (d.zuruecksetzen) TextButton(onPressed: d.zuruecksetzenAbbrechen, child: const Text('Abbrechen')),
        ],
        if (_schritt == 1) ...[
          const Text('Drucken Sie diesen Code aus oder schreiben Sie ihn ab und bewahren Sie ihn sicher auf. '
              'Niemand im Rosenweg kann ihn wiederherstellen.'),
          const SizedBox(height: 16),
          Container(
            padding: const EdgeInsets.all(16),
            decoration: BoxDecoration(
              border: Border.all(color: Theme.of(context).colorScheme.outline, width: 2),
              borderRadius: BorderRadius.circular(8),
            ),
            // Eigenes Label: SelectableText erscheint sonst nicht in den Bedienungshilfen.
            child: Semantics(
              label: 'Wiederherstellungscode: ${_code!}',
              child: ExcludeSemantics(
                child: SelectableText(_code!, key: const Key('code'), textAlign: TextAlign.center,
                    style: const TextStyle(fontFamily: 'monospace', fontSize: 20, letterSpacing: 1, fontWeight: FontWeight.bold)),
              ),
            ),
          ),
          const SizedBox(height: 16),
          OutlinedButton.icon(
            onPressed: () async {
              final pdf = await codeBlatt(code: _code!, name: d.nutzerName, datum: DateTime.now());
              if (context.mounted) await dateiSpeichern(context, DateiDaten(name: 'Rosenweg-Passwort-Wiederherstellungscode.pdf', bytes: pdf));
            },
            icon: const Icon(Icons.print_outlined),
            label: const Text('Als PDF zum Ausdrucken'),
          ),
          const SizedBox(height: 12),
          FilledButton(key: const Key('code-weiter'), onPressed: () => setState(() => _schritt = 2), child: const Text('Ich habe den Code aufbewahrt')),
        ],
        if (_schritt == 2) ...[
          Text('Zur Sicherheit: Tippen Sie die Gruppen ${g[0]} und ${g[1]} Ihres Codes ein.'),
          const SizedBox(height: 16),
          Row(children: [
            Expanded(child: TextField(key: const Key('gruppe-a'), controller: _a, decoration: InputDecoration(labelText: 'Gruppe ${g[0]}'), maxLength: 4)),
            const SizedBox(width: 16),
            Expanded(child: TextField(key: const Key('gruppe-b'), controller: _b, decoration: InputDecoration(labelText: 'Gruppe ${g[1]}'), maxLength: 4)),
          ]),
          if (_fehler != null) ...[Hinweis(_fehler!, art: HinweisArt.fehler), const SizedBox(height: 12)],
          FilledButton(
            key: const Key('einrichten-fertig'),
            onPressed: _arbeitet
                ? null
                : () {
                    if (!d.bestaetigungPasst(_a.text, _b.text)) {
                      setState(() => _fehler = 'Das passt nicht zum Code. Schauen Sie nochmals auf Ihr Blatt.');
                      return;
                    }
                    _arbeiten(d.einrichtungAbschliessen);
                  },
            child: Text(_arbeitet ? 'Wird eingerichtet …' : 'Fertig'),
          ),
          TextButton(onPressed: () => setState(() => _schritt = 1), child: const Text('Code nochmals zeigen')),
        ],
        if (_fehler != null && _schritt != 2) Hinweis(_fehler!, art: HinweisArt.fehler),
      ],
    );
  }
}
