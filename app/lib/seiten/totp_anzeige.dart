// SPDX-License-Identifier: GPL-3.0-or-later
import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import '../dienste/totp.dart';
import '../werkzeuge.dart';

/// Aktueller Einmalcode mit Restzeit; zählt jede Sekunde nach.
class TotpAnzeige extends StatefulWidget {
  const TotpAnzeige({super.key, required this.totp, this.uhr});
  final Totp totp;

  /// Für Tests: feste Zeit.
  final DateTime Function()? uhr;

  @override
  State<TotpAnzeige> createState() => _TotpAnzeigeState();
}

class _TotpAnzeigeState extends State<TotpAnzeige> {
  Timer? _takt;

  DateTime get _jetzt => (widget.uhr ?? DateTime.now)();

  @override
  void initState() {
    super.initState();
    _takt = Timer.periodic(const Duration(seconds: 1), (_) {
      if (mounted) setState(() {});
    });
  }

  @override
  void dispose() {
    _takt?.cancel();
    super.dispose();
  }

  @override
  Widget build(BuildContext context) {
    final t = widget.totp;
    final jetzt = _jetzt;
    final code = t.code(jetzt);
    final rest = t.restSekunden(jetzt);
    final farbe = Theme.of(context).colorScheme;
    final knapp = rest <= 5;
    return Card(
      margin: EdgeInsets.zero,
      child: Padding(
        padding: const EdgeInsets.fromLTRB(16, 8, 8, 8),
        child: Row(children: [
          Expanded(
            child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
              Text(
                ['Einmalcode', if (t.aussteller.isNotEmpty) t.aussteller].join(' · '),
                style: Theme.of(context).textTheme.labelMedium,
              ),
              SelectableText(
                codeGruppiert(code),
                key: const Key('totp-code'),
                style: Theme.of(context).textTheme.headlineSmall?.copyWith(
                  fontFamily: 'monospace',
                  letterSpacing: 2,
                  color: knapp ? farbe.error : null,
                ),
              ),
            ]),
          ),
          Tooltip(
            message: 'Gilt noch $rest Sekunden',
            child: SizedBox(
              width: 36,
              height: 36,
              child: Stack(alignment: Alignment.center, children: [
                CircularProgressIndicator(
                  value: rest / t.periode,
                  strokeWidth: 3,
                  color: knapp ? farbe.error : null,
                ),
                Text('$rest', style: Theme.of(context).textTheme.labelSmall),
              ]),
            ),
          ),
          IconButton(
            key: const Key('totp-kopieren'),
            tooltip: 'Einmalcode kopieren',
            icon: const Icon(Icons.copy),
            onPressed: () => kopieren(context, t.code(_jetzt), 'Einmalcode'),
          ),
        ]),
      ),
    );
  }
}

/// Kopiert den aktuellen Einmalcode von [e] (mit Meldung); false, wenn das Feld nicht lesbar ist.
Future<bool> totpKopieren(BuildContext context, Eintrag e) async {
  final t = Totp.versuchen(e.totp);
  if (t == null) {
    zeigeMeldung(context, 'Das Feld für Einmalcodes lässt sich nicht lesen.', fehler: true);
    return false;
  }
  await kopieren(context, t.code(DateTime.now()), 'Einmalcode');
  return true;
}
