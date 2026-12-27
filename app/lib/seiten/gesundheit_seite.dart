// SPDX-License-Identifier: GPL-3.0-or-later
//
// Passwort-Gesundheit: doppelte, schwache und alte Passwörter im angezeigten
// Tresor oder in allen offenen Tresoren. Geprüft wird nur auf diesem Gerät.
import 'package:material_ui/material_ui.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import '../dienste/gesundheit.dart';
import '../dienste/tresor_dienst.dart';
import 'eintrag_seite.dart';
import '../werkzeuge.dart';
import 'generator_dialog.dart';

class GesundheitSeite extends StatefulWidget {
  const GesundheitSeite({super.key, required this.dienst, this.jetzt});
  final TresorDienst dienst;

  /// Für Tests: feste Zeit.
  final DateTime? jetzt;

  @override
  State<GesundheitSeite> createState() => _GesundheitSeiteState();
}

class _GesundheitSeiteState extends State<GesundheitSeite> {
  bool _alle = false;
  Gesundheit? _befund;
  String? _fehler;
  int _lauf = 0;

  TresorDienst get d => widget.dienst;

  @override
  void initState() {
    super.initState();
    _pruefen();
  }

  Future<void> _pruefen() async {
    final lauf = ++_lauf;
    setState(() {
      _befund = null;
      _fehler = null;
    });
    try {
      final liste = _alle ? await d.eintraegeAllerTresore() : d.eintraegeDiesesTresors();
      final b = gesundheitPruefen(liste, jetzt: widget.jetzt);
      if (mounted && lauf == _lauf) setState(() => _befund = b);
    } catch (e) {
      if (mounted && lauf == _lauf) setState(() => _fehler = TresorDienst.fehlerText(e));
    }
  }

  Future<void> _oeffnen(TresorEintrag t) async {
    try {
      if (t.tresorId != d.tresorId) await d.tresorWaehlen(t.tresorId);
    } catch (e) {
      if (mounted) zeigeMeldung(context, TresorDienst.fehlerText(e), fehler: true);
      return;
    }
    final z = d.eintraege().where((e) => e.id == t.zustand.id).firstOrNull;
    if (z == null || !mounted) return;
    await Navigator.push(context, MaterialPageRoute<void>(
        builder: (_) => EintragSeite(dienst: d, zustand: z, nurLesen: !d.rolle.darfSchreiben)));
    if (mounted) await _pruefen();
  }

  Widget _zeile(TresorEintrag t, {String? zusatz}) {
    final e = t.zustand.eintrag!;
    return ListTile(
      key: Key('gesundheit-${t.zustand.id}'),
      leading: CircleAvatar(child: Text(e.titel.isEmpty ? '?' : e.titel.characters.first.toUpperCase())),
      title: Text(e.titel),
      subtitle: Text([
        if (e.benutzer.isNotEmpty) e.benutzer,
        if (_alle) t.tresorName,
        ?zusatz,
      ].join(' · ')),
      trailing: const Icon(Icons.chevron_right),
      onTap: () => _oeffnen(t),
    );
  }

  Widget _kopf(String titel, int anzahl, IconData symbol, String erklaerung) => Padding(
    padding: const EdgeInsets.fromLTRB(16, 20, 16, 4),
    child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
      Row(children: [
        Icon(symbol, size: 20),
        const SizedBox(width: 8),
        Text('$titel ($anzahl)', style: Theme.of(context).textTheme.titleMedium),
      ]),
      const SizedBox(height: 4),
      Text(erklaerung, style: Theme.of(context).textTheme.bodySmall),
    ]),
  );

  static String _datum(DateTime d) => '${d.day}.${d.month}.${d.year}';

  List<Widget> _inhalt(Gesundheit b) {
    final jetzt = widget.jetzt ?? DateTime.now();
    return [
      Padding(
        padding: const EdgeInsets.fromLTRB(16, 12, 16, 0),
        child: b.allesGut
            ? Hinweis(
                b.geprueft == 0
                    ? 'Keine Einträge mit Passwort.'
                    : '${b.geprueft} ${b.geprueft == 1 ? 'Passwort' : 'Passwörter'} geprüft: nichts gefunden.',
                art: HinweisArt.info)
            : Text(
                key: const Key('gesundheit-zusammenfassung'),
                '${b.geprueft} ${b.geprueft == 1 ? 'Passwort' : 'Passwörter'} geprüft: '
                '${b.doppeltEintraege} doppelt, ${b.schwach.length} schwach, ${b.alt.length} alt.'),
      ),
      if (b.doppelt.isNotEmpty) ...[
        _kopf('Doppelt verwendet', b.doppeltEintraege, Icons.content_copy,
            'Wird eines davon bekannt, sind die anderen auch offen. Geben Sie jedem Zugang ein eigenes Passwort.'),
        for (final g in b.doppelt) ...[
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 8, 16, 0),
            child: Text('Dasselbe Passwort in ${g.length} Einträgen', style: Theme.of(context).textTheme.labelLarge),
          ),
          for (final t in g) _zeile(t),
        ],
      ],
      if (b.schwach.isNotEmpty) ...[
        _kopf('Schwach', b.schwach.length, Icons.warning_amber,
            'Leicht zu erraten (Schätzung auf diesem Gerät, ohne Abfrage im Internet). Mit dem Generator ein neues erzeugen.'),
        for (final s in b.schwach)
          _zeile(s.eintrag, zusatz: [s.staerke.text, ?s.staerke.hinweis].join(', ')),
      ],
      if (b.alt.isNotEmpty) ...[
        _kopf('Alt', b.alt.length, Icons.history,
            'Seit über einem Jahr nicht geändert. Bei Einträgen von vor App 0.6 zählt die letzte Änderung des Eintrags.'),
        for (final a in b.alt)
          _zeile(a.eintrag, zusatz: 'seit ${_datum(a.seit)} (${jetzt.difference(a.seit).inDays ~/ 365} J.)'),
      ],
      if (b.codeMitPasswort.isNotEmpty) ...[
        _kopf('Code und Passwort im selben Tresor', b.codeMitPasswort.length, Icons.info_outline,
            'Nur ein Hinweis, kein Mangel: In verwalteten AD-Tresoren können alle Mitglieder der Gruppe beides sehen, '
            'Passwort und Einmalcode. Die zweite Anmeldestufe schützt dann nicht gegen jemanden mit Zugang zum Tresor. '
            'Wenn das stört: den Einmalcode in einem persönlichen Tresor aufbewahren.'),
        for (final t in b.codeMitPasswort) _zeile(t, zusatz: 'Einmalcode im Eintrag'),
      ],
      const SizedBox(height: 24),
    ];
  }

  @override
  Widget build(BuildContext context) {
    final b = _befund;
    return Scaffold(
      appBar: AppBar(
        title: const Text('Passwort-Gesundheit'),
        actions: [
          IconButton(
            key: const Key('gesundheit-generator'),
            tooltip: 'Passwort erzeugen',
            icon: const Icon(Icons.casino_outlined),
            onPressed: () => generatorZeigen(context, sodiumZufall(d.krypto)),
          ),
        ],
      ),
      body: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 840),
          child: ListView(children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 16, 16, 0),
              child: SegmentedButton<bool>(
                segments: [
                  ButtonSegment(value: false, label: Text(d.tresorName.isEmpty ? 'Dieser Tresor' : d.tresorName, overflow: TextOverflow.ellipsis)),
                  const ButtonSegment(value: true, label: Text('Alle offenen Tresore')),
                ],
                selected: {_alle},
                onSelectionChanged: (s) {
                  _alle = s.first;
                  _pruefen();
                },
              ),
            ),
            const Padding(
              padding: EdgeInsets.fromLTRB(16, 8, 16, 0),
              child: Text('Geprüft wird nur auf diesem Gerät. Es geht nichts an den Server oder an andere Dienste.',
                  style: TextStyle(fontSize: 12)),
            ),
            if (_fehler != null)
              Padding(padding: const EdgeInsets.all(16), child: Hinweis(_fehler!, art: HinweisArt.fehler))
            else if (b == null)
              const Padding(padding: EdgeInsets.all(32), child: Center(child: CircularProgressIndicator()))
            else
              ..._inhalt(b),
          ]),
        ),
      ),
    );
  }
}
