// SPDX-License-Identifier: GPL-3.0-or-later
//
// Offenes Gerät: ein neues Gerät desselben Kontos bittet um Freigabe. Die
// App antwortet mit eigenem Zufall, wartet auf den Schlüssel des neuen Geräts
// und zeigt den Prüfcode. Erst wenn die Person bestätigt, dass er mit dem Code
// auf dem neuen Gerät übereinstimmt, geht das Kontogeheimnis (versiegelt) hin.
import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import '../dienste/konto.dart';
import '../dienste/tresor_dienst.dart';
import '../werkzeuge.dart';

Future<void> freigabeDialog(BuildContext context, TresorDienst d, FreigabeAnfrage f) async {
  final ergebnis = await showDialog<String>(
    context: context,
    barrierDismissible: false,
    builder: (_) => _FreigabeDialog(dienst: d, anfrage: f),
  );
  if (ergebnis != null && context.mounted) zeigeMeldung(context, ergebnis);
}

class _FreigabeDialog extends StatefulWidget {
  const _FreigabeDialog({required this.dienst, required this.anfrage});
  final TresorDienst dienst;
  final FreigabeAnfrage anfrage;

  @override
  State<_FreigabeDialog> createState() => _FreigabeDialogState();
}

class _FreigabeDialogState extends State<_FreigabeDialog> {
  String? _code;
  String? _fehler;
  bool _freigegeben = false;
  bool _arbeitet = false;
  Timer? _timer;

  TresorDienst get d => widget.dienst;
  String get _id => widget.anfrage.id;

  @override
  void initState() {
    super.initState();
    _starten();
  }

  @override
  void dispose() {
    _timer?.cancel();
    d.freigabeSignal.removeListener(_nachsehen);
    super.dispose();
  }

  Future<void> _starten() async {
    try {
      await d.freigabeBeantworten(_id);
    } catch (e) {
      if (mounted) setState(() => _fehler = _text(e));
      return;
    }
    // Alle 2 s nachsehen; mit Signal-Strom alle 10 s und sofort bei jedem Signal zur Freigabe.
    var takt = 0;
    d.freigabeSignal.addListener(_nachsehen);
    _timer = Timer.periodic(const Duration(seconds: 2), (_) {
      if (d.signaleLive && ++takt % 5 != 0) return;
      _nachsehen();
    });
  }

  bool _laeuft = false;

  void _nachsehen() => unawaited(_nachsehenJetzt());

  Future<void> _nachsehenJetzt() async {
    if (_laeuft || _code != null || _fehler != null || !mounted) return;
    _laeuft = true;
    try {
      final c = await d.freigabeCode(_id);
      if (c != null) {
        _timer?.cancel();
        if (mounted) setState(() => _code = c);
      }
    } catch (e) {
      _timer?.cancel();
      if (mounted) setState(() => _fehler = _text(e));
    } finally {
      _laeuft = false;
    }
  }

  static String _text(Object e) => switch (e) {
    StateError(:final message) => message,
    KryptoFehler(:final meldung) => meldung,
    _ => TresorDienst.fehlerText(e),
  };

  Future<void> _freigeben() async {
    setState(() => _arbeitet = true);
    try {
      await d.freigeben(_id);
      // F1: Jetzt den eigenen Prüfcode zeigen; das neue Gerät bleibt gesperrt, bis er dort bestätigt ist.
      if (mounted) setState(() => _freigegeben = true);
    } catch (e) {
      if (mounted) setState(() => _fehler = _text(e));
    } finally {
      if (mounted) setState(() => _arbeitet = false);
    }
  }

  Future<void> _ablehnen() async {
    _timer?.cancel();
    await d.freigabeAblehnen(_id);
    if (mounted) Navigator.pop(context, 'Anfrage abgelehnt.');
  }

  @override
  Widget build(BuildContext context) => AlertDialog(
    title: const Text('Neues Gerät freigeben'),
    content: ConstrainedBox(
      constraints: const BoxConstraints(maxWidth: 420),
      child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
        Text('«${widget.anfrage.name}» möchte Ihren Tresor öffnen (angefragt ${datumZeit(widget.anfrage.erstellt)}).'),
        const SizedBox(height: 12),
        if (_fehler != null)
          Hinweis(_fehler!, art: HinweisArt.fehler)
        else if (_freigegeben) ...[
          const Text('Freigegeben. Das neue Gerät zeigt jetzt den Prüfcode Ihres Kontos. Vergleichen Sie ihn mit diesem:'),
          const SizedBox(height: 12),
          Semantics(
            label: 'Prüfcode: ${d.meinPruefcode}',
            child: ExcludeSemantics(
              child: SelectableText(d.meinPruefcode, key: const Key('freigabe-kontocode-offen'), textAlign: TextAlign.center,
                  style: const TextStyle(fontFamily: 'monospace', fontSize: 20, fontWeight: FontWeight.bold, letterSpacing: 1)),
            ),
          ),
          const SizedBox(height: 12),
          const Hinweis('Stimmt er auf dem neuen Gerät nicht überein, dort «Stimmt nicht überein» wählen und die Technik '
              'informieren. Das neue Gerät speichert nichts, bevor Sie ihn dort bestätigt haben.', art: HinweisArt.warnung),
        ] else if (_code == null) ...[
          const Text('Warte auf das neue Gerät …'),
          const SizedBox(height: 16),
          const Center(child: CircularProgressIndicator()),
        ] else ...[
          const Text('Stimmt dieser Prüfcode mit dem Code auf dem neuen Gerät überein?'),
          const SizedBox(height: 12),
          Semantics(
            label: 'Prüfcode ${_code!.split('').join(' ')}',
            child: ExcludeSemantics(
              child: SelectableText(_code!, key: const Key('freigabe-code-offen'), textAlign: TextAlign.center,
                  style: const TextStyle(fontFamily: 'monospace', fontSize: 32, fontWeight: FontWeight.bold, letterSpacing: 4)),
            ),
          ),
          const SizedBox(height: 12),
          const Hinweis('Geben Sie nur frei, wenn Sie das neue Gerät selbst vor sich haben und die Codes gleich sind. '
              'Das Gerät kann danach alle Ihre Tresore öffnen.', art: HinweisArt.warnung),
        ],
      ]),
    ),
    actions: [
      if (_freigegeben && _fehler == null)
        FilledButton(key: const Key('freigabe-fertig'), onPressed: () => Navigator.pop(context, '«${widget.anfrage.name}» ist freigegeben.'),
            child: const Text('Fertig'))
      else if (_fehler != null)
        TextButton(onPressed: () => Navigator.pop(context), child: const Text('Schliessen'))
      else
        TextButton(key: const Key('freigabe-ablehnen'), onPressed: _arbeitet ? null : _ablehnen, child: const Text('Ablehnen')),
      if (_code != null && _fehler == null && !_freigegeben)
        FilledButton(key: const Key('freigabe-bestaetigen'), onPressed: _arbeitet ? null : _freigeben,
            child: const Text('Stimmt überein – freigeben')),
    ],
  );
}
