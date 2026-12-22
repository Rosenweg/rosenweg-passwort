// SPDX-License-Identifier: GPL-3.0-or-later
import 'package:material_ui/material_ui.dart';

import '../dienste/generator.dart';
import '../dienste/passwort_staerke.dart';
import '../werkzeuge.dart';

/// Balken und Text zur geschätzten Stärke von [passwort].
class StaerkeAnzeige extends StatelessWidget {
  const StaerkeAnzeige({super.key, required this.passwort, this.eigene = const []});
  final String passwort;
  final List<String> eigene;

  static Color farbe(BuildContext context, int punkte) => switch (punkte) {
    0 || 1 => Theme.of(context).colorScheme.error,
    2 => Colors.orange.shade700,
    _ => Colors.green.shade700,
  };

  @override
  Widget build(BuildContext context) {
    final s = staerkeSchaetzen(passwort, eigene: eigene);
    final f = farbe(context, s.punkte);
    return Column(crossAxisAlignment: CrossAxisAlignment.start, mainAxisSize: MainAxisSize.min, children: [
      LinearProgressIndicator(
        key: const Key('staerke-balken'),
        value: (s.punkte + 1) / 5,
        color: f,
        backgroundColor: f.withValues(alpha: 0.15),
        minHeight: 4,
        borderRadius: BorderRadius.circular(2),
      ),
      const SizedBox(height: 4),
      Text(
        'Stärke: ${s.text}${s.hinweis != null && s.punkte < 3 ? ' (${s.hinweis})' : ''}',
        key: const Key('staerke-text'),
        style: Theme.of(context).textTheme.bodySmall?.copyWith(color: f),
      ),
    ]);
  }
}

/// Generator öffnen. Mit [uebernehmen] gibt es «Übernehmen» (Rückgabe = Passwort),
/// sonst nur «Kopieren».
Future<String?> generatorZeigen(BuildContext context, Zufall zufall, {bool uebernehmen = false}) =>
    showDialog<String>(context: context, builder: (_) => GeneratorDialog(zufall: zufall, uebernehmen: uebernehmen));

class GeneratorDialog extends StatefulWidget {
  const GeneratorDialog({super.key, required this.zufall, this.uebernehmen = false});
  final Zufall zufall;
  final bool uebernehmen;

  @override
  State<GeneratorDialog> createState() => _GeneratorDialogState();
}

class _GeneratorDialogState extends State<GeneratorDialog> {
  final GeneratorWahl _w = GeneratorWahl.zuletzt;
  late String _wert = erzeugen(_w, widget.zufall);

  void _neu() => setState(() => _wert = erzeugen(_w, widget.zufall));

  void _aendern(void Function() f) {
    f();
    _neu();
  }

  Widget _schalter(String text, bool wert, void Function(bool) setzen, {Key? key}) => CheckboxListTile(
    key: key,
    dense: true,
    contentPadding: EdgeInsets.zero,
    controlAffinity: ListTileControlAffinity.leading,
    title: Text(text),
    value: wert,
    onChanged: (v) => _aendern(() => setzen(v ?? false)),
  );

  @override
  Widget build(BuildContext context) {
    final passphrase = _w.art == GeneratorArt.passphrase;
    final zeichenarten = [_w.klein, _w.gross, _w.ziffern, _w.sonderzeichen].where((b) => b).length;
    return AlertDialog(
      title: const Text('Passwort erzeugen'),
      content: SizedBox(
        width: 480,
        child: SingleChildScrollView(
          child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            SegmentedButton<GeneratorArt>(
              segments: const [
                ButtonSegment(value: GeneratorArt.passwort, label: Text('Passwort'), icon: Icon(Icons.password)),
                ButtonSegment(value: GeneratorArt.passphrase, label: Text('Passphrase'), icon: Icon(Icons.short_text)),
              ],
              selected: {_w.art},
              onSelectionChanged: (s) => _aendern(() => _w.art = s.first),
            ),
            const SizedBox(height: 16),
            Container(
              padding: const EdgeInsets.all(12),
              decoration: BoxDecoration(
                color: Theme.of(context).colorScheme.surfaceContainerHighest,
                borderRadius: BorderRadius.circular(8),
              ),
              child: Row(children: [
                Expanded(
                  child: SelectableText(_wert, key: const Key('generator-wert'), style: const TextStyle(fontFamily: 'monospace', fontSize: 18)),
                ),
                IconButton(key: const Key('generator-neu'), tooltip: 'Neu erzeugen', icon: const Icon(Icons.refresh), onPressed: _neu),
              ]),
            ),
            const SizedBox(height: 8),
            StaerkeAnzeige(passwort: _wert),
            Text('${zufallsBits(_w).round()} Bit Zufall', style: Theme.of(context).textTheme.bodySmall),
            const SizedBox(height: 12),
            if (!passphrase) ...[
              Text('Länge: ${_w.laenge}'),
              Slider(
                key: const Key('generator-laenge'),
                value: _w.laenge.toDouble(),
                min: GeneratorWahl.laengeMin.toDouble(),
                max: GeneratorWahl.laengeMax.toDouble(),
                divisions: GeneratorWahl.laengeMax - GeneratorWahl.laengeMin,
                label: '${_w.laenge}',
                onChanged: (v) => _aendern(() => _w.laenge = v.round()),
              ),
              // die letzte gewählte Zeichenart lässt sich nicht abwählen
              _schalter('Kleinbuchstaben (a–z)', _w.klein, (v) => _w.klein = v || zeichenarten == 1 && _w.klein),
              _schalter('Grossbuchstaben (A–Z)', _w.gross, (v) => _w.gross = v || zeichenarten == 1 && _w.gross),
              _schalter('Ziffern (2–9)', _w.ziffern, (v) => _w.ziffern = v || zeichenarten == 1 && _w.ziffern),
              _schalter('Sonderzeichen (-_.!?+*#%@=)', _w.sonderzeichen, (v) => _w.sonderzeichen = v || zeichenarten == 1 && _w.sonderzeichen,
                  key: const Key('generator-sonderzeichen')),
            ] else ...[
              Text('Wörter: ${_w.woerter}'),
              Slider(
                key: const Key('generator-woerter'),
                value: _w.woerter.toDouble(),
                min: GeneratorWahl.woerterMin.toDouble(),
                max: GeneratorWahl.woerterMax.toDouble(),
                divisions: GeneratorWahl.woerterMax - GeneratorWahl.woerterMin,
                label: '${_w.woerter}',
                onChanged: (v) => _aendern(() => _w.woerter = v.round()),
              ),
              Row(children: [
                const Text('Trennzeichen'),
                const SizedBox(width: 12),
                DropdownButton<String>(
                  value: _w.trenner,
                  items: const [
                    DropdownMenuItem(value: '-', child: Text('Strich  -')),
                    DropdownMenuItem(value: '.', child: Text('Punkt  .')),
                    DropdownMenuItem(value: '_', child: Text('Unterstrich  _')),
                    DropdownMenuItem(value: ' ', child: Text('Leerzeichen')),
                  ],
                  onChanged: (v) => _aendern(() => _w.trenner = v ?? '-'),
                ),
              ]),
              _schalter('Wörter gross beginnen', _w.grossAnfang, (v) => _w.grossAnfang = v),
              _schalter('Eine Ziffer anhängen', _w.mitZahl, (v) => _w.mitZahl = v),
            ],
          ]),
        ),
      ),
      actions: [
        TextButton(onPressed: () => Navigator.pop(context), child: const Text('Schliessen')),
        if (widget.uebernehmen)
          FilledButton(key: const Key('generator-uebernehmen'), onPressed: () => Navigator.pop(context, _wert), child: const Text('Übernehmen'))
        else
          FilledButton.icon(
            key: const Key('generator-kopieren'),
            onPressed: () async {
              await kopieren(context, _wert, 'Passwort');
              if (context.mounted) Navigator.pop(context);
            },
            icon: const Icon(Icons.copy),
            label: const Text('Kopieren'),
          ),
      ],
    );
  }
}
