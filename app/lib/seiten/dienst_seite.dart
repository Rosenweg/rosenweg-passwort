// SPDX-License-Identifier: GPL-3.0-or-later
//
// Tresor-Dienst (nur Admins): Stand des Dienstes, verwaltete AD-Tresore und
// Bestätigungen. Bestätigen heisst: Fingerabdruck mit der Ausgabe des Dienstes
// (oder mit der betroffenen Person) vergleichen, frisch bei authentik
// anmelden, dann signiert die App die Schlüssel mit dem eigenen Kontoschlüssel.
import 'package:material_ui/material_ui.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import '../dienste/gruppen.dart';
import '../dienste/tresor_dienst.dart';
import '../werkzeuge.dart';
import 'gruppen_dialoge.dart';

class DienstSeite extends StatefulWidget {
  const DienstSeite({super.key, required this.dienst});
  final TresorDienst dienst;

  @override
  State<DienstSeite> createState() => _DienstSeiteState();
}

class _DienstSeiteState extends State<DienstSeite> {
  TresorDienst get d => widget.dienst;

  ({Map<String, dynamic> daten, String fingerabdruck})? _dienst;
  List<Map<String, dynamic>>? _verwaltet;
  List<Bestaetigung>? _bestaetigungen;
  String? _fehler;
  bool _arbeitet = false;

  @override
  void initState() {
    super.initState();
    _laden();
  }

  Future<void> _laden() async {
    try {
      final r = await Future.wait([d.dienstLaden(), d.verwalteteLaden(), d.bestaetigungenLaden()]);
      if (!mounted) return;
      setState(() {
        _dienst = r[0] as ({Map<String, dynamic> daten, String fingerabdruck})?;
        _verwaltet = r[1] as List<Map<String, dynamic>>;
        _bestaetigungen = r[2] as List<Bestaetigung>;
        _fehler = null;
      });
    } catch (e) {
      if (mounted) setState(() => _fehler = TresorDienst.fehlerText(e));
    }
  }

  Future<void> _bestaetigen(Bestaetigung b) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (c) => AlertDialog(
        title: Text(b.dienst
            ? 'Tresor-Dienst bestätigen'
            : b.grund == 'neues_mitglied'
            ? 'Schlüssel von ${b.name} bestätigen'
            : 'Neuen Schlüssel von ${b.name} bestätigen'),
        content: SizedBox(
          width: 460,
          child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            Text(b.dienst
                ? 'Vergleiche diesen Fingerabdruck mit der Ausgabe des Tresor-Dienstes auf seinem Container '
                    '(«node tresor-dienst.js pruefcode»). Nur wenn alles übereinstimmt, bestätigen.'
                : b.grund == 'neues_mitglied'
                ? '${b.name} ist neu in einer AD-Gruppe mit verwaltetem Tresor. Der Tresor-Dienst gibt Zugang erst, '
                    'wenn du den Schlüssel bestätigst. Vergleiche den Fingerabdruck mit der Person selbst – persönlich '
                    'oder am Telefon, nicht per Mail (sie sieht ihn in der App unter Einstellungen, «Mein Prüfcode»). Stimmt er nicht, ablehnen '
                    'und die Technik informieren.'
                : '${b.name} hat einen neuen Kontoschlüssel (Konto zurückgesetzt?). Vergleiche den Fingerabdruck '
                    'mit der Person selbst – persönlich oder am Telefon, nicht per Mail. Hat sie das Konto nicht selbst '
                    'zurückgesetzt, ablehnen und die Technik informieren.'),
            const SizedBox(height: 12),
            PruefcodeAnzeige(d.fingerabdruckVon(b)),
            const SizedBox(height: 12),
            const Text('Danach meldest du dich bei authentik nochmals an (Passwort; an einer Rosenweg-Station '
                'automatisch mit der Anmeldung der Station) und entsperrst die App. '
                'Die App signiert die Schlüssel dann mit deinem Kontoschlüssel.'),
          ]),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(c, false), child: const Text('Abbrechen')),
          FilledButton(key: const Key('bestaetigen-weiter'), onPressed: () => Navigator.pop(c, true), child: const Text('Stimmt überein')),
        ],
      ),
    );
    if (ok != true) return;
    setState(() => _arbeitet = true);
    try {
      await d.bestaetigenStarten(b); // verlässt im Browser die Seite
    } catch (e) {
      if (mounted) zeigeMeldung(context, TresorDienst.fehlerText(e), fehler: true);
    } finally {
      if (mounted) setState(() => _arbeitet = false);
    }
    // App: zurück von authentik. Neu laden, sonst steht die eben bestätigte
    // Bestätigung weiter als «wartet» mit dem Knopf da.
    if (mounted && d.anmeldung.bleibtInApp) await _laden();
  }

  Future<void> _widerrufen(Bestaetigung b) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (c) => AlertDialog(
        title: Text(b.dienst ? 'Tresor-Dienst widerrufen?' : 'Schlüssel ablehnen?'),
        content: SizedBox(
          width: 440,
          child: Text(b.dienst
              ? 'Die Apps nehmen danach nichts mehr vom Tresor-Dienst an: Neue Mitglieder bekommen keinen Zugang, '
                  'bis der Dienst neu eingerichtet und wieder bestätigt ist (siehe Betriebsanleitung).'
              : '${b.name} bekommt mit diesem Schlüssel keinen Zugang zu den verwalteten Tresoren.'),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(c, false), child: const Text('Abbrechen')),
          FilledButton(onPressed: () => Navigator.pop(c, true), child: Text(b.dienst ? 'Widerrufen' : 'Ablehnen')),
        ],
      ),
    );
    if (ok != true) return;
    setState(() => _arbeitet = true);
    try {
      await d.bestaetigungWiderrufen(b);
      await _laden();
    } catch (e) {
      if (mounted) zeigeMeldung(context, TresorDienst.fehlerText(e), fehler: true);
    } finally {
      if (mounted) setState(() => _arbeitet = false);
    }
  }

  Widget _bestaetigungZeile(Bestaetigung b) {
    final status = b.widerrufen != null
        ? StatusSchild(b.dienst ? 'widerrufen' : 'abgelehnt', art: StatusArt.schlecht)
        : b.bestaetigt != null
        ? StatusSchild('bestätigt${b.vonName == null ? '' : ' von ${b.vonName}'}', art: StatusArt.gut)
        : const StatusSchild('wartet auf Bestätigung', art: StatusArt.warn);
    return ListTile(
      key: Key('bestaetigung-${b.kontoId}'),
      leading: Icon(b.dienst ? Icons.smart_toy_outlined : Icons.person_outline),
      title: Text(b.dienst
          ? 'Schlüssel des Tresor-Dienstes'
          : b.grund == 'neues_mitglied'
          ? '${b.name}: neues Mitglied'
          : '${b.name}: neuer Kontoschlüssel'),
      subtitle: Wrap(spacing: 6, runSpacing: 4, crossAxisAlignment: WrapCrossAlignment.center, children: [
        status,
        if (b.angefragt != null) Text('angefragt ${datumZeit(b.angefragt!)}'),
        if (b.gruppen.isNotEmpty && !b.dienst) Text('AD-Gruppen: ${b.gruppen.join(', ')}'),
        if (b.offen && b.selbst) const Text('Betrifft dich: ein anderer Admin muss bestätigen.'),
      ]),
      trailing: Wrap(spacing: 8, children: [
        if (b.offen && !b.selbst)
          FilledButton(
            key: Key('bestaetigen-${b.kontoId}'),
            onPressed: _arbeitet || d.anmeldungLaeuft ? null : () => _bestaetigen(b),
            child: const Text('Bestätigen'),
          ),
        if (b.widerrufen == null && !(b.selbst && b.offen))
          TextButton(
            onPressed: _arbeitet ? null : () => _widerrufen(b),
            child: Text(b.dienst ? 'Widerrufen' : 'Ablehnen'),
          ),
      ]),
    );
  }

  @override
  Widget build(BuildContext context) {
    final b = _bestaetigungen;
    final v = _verwaltet;
    final dienst = _dienst;
    final textTheme = Theme.of(context).textTheme;
    return ListenableBuilder(
      listenable: d,
      builder: (context, _) => Scaffold(
        appBar: AppBar(
          title: const Text('Tresor-Dienst'),
          actions: [IconButton(tooltip: 'Aktualisieren', icon: const Icon(Icons.sync), onPressed: _laden)],
        ),
        body: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 840),
            child: RefreshIndicator(
              onRefresh: _laden,
              child: ListView(padding: const EdgeInsets.fromLTRB(16, 12, 16, 48), children: [
                const Hinweis('Der Tresor-Dienst verwaltet die AD-Tresore: Er hält deren Schlüssel, gibt neuen Mitgliedern '
                    'der AD-Gruppe Zugang und wechselt den Schlüssel, wenn jemand austritt. Er kann diese Tresore lesen. '
                    'Persönliche Tresore und Gruppentresore mit eigener Mitgliederliste sieht er nie.'),
                const SizedBox(height: 12),
                if (d.dienstMeldung != null) ...[
                  Hinweis(d.dienstMeldung!, art: HinweisArt.info),
                  const SizedBox(height: 12),
                ],
                if (_fehler != null) Hinweis(_fehler!, art: HinweisArt.fehler),
                if (b == null && _fehler == null) const Padding(padding: EdgeInsets.all(24), child: LadeAnzeige()),
                if (b != null) ...[
                  Text('Dienst', style: textTheme.titleMedium),
                  const SizedBox(height: 4),
                  Card(
                    child: dienst == null
                        ? const ListTile(
                            leading: Icon(Icons.info_outline),
                            title: Text('Noch nicht eingerichtet'),
                            subtitle: Text('Siehe betrieb/AUSROLLEN.md, Abschnitt Tresor-Dienst.'),
                          )
                        : ListTile(
                            leading: const Icon(Icons.smart_toy_outlined),
                            title: Text(dienst.daten['widerrufen'] != null
                                ? 'Widerrufen'
                                : dienst.daten['bestaetigt'] != null
                                ? 'Bestätigt und aktiv'
                                : 'Wartet auf die Bestätigung eines Admins'),
                            subtitle: Text('Fingerabdruck: ${dienst.fingerabdruck}'),
                          ),
                  ),
                  const SizedBox(height: 16),
                  Text('Bestätigungen', style: textTheme.titleMedium),
                  const SizedBox(height: 4),
                  Card(
                    child: Column(children: [
                      if (b.isEmpty) const ListTile(title: Text('Keine.')),
                      for (final x in b) _bestaetigungZeile(x),
                    ]),
                  ),
                  const SizedBox(height: 16),
                  Text('Verwaltete AD-Tresore', style: textTheme.titleMedium),
                  const SizedBox(height: 4),
                  Card(
                    child: Column(children: [
                      if (v == null || v.isEmpty) const ListTile(title: Text('Noch keine.')),
                      for (final t in v ?? const <Map<String, dynamic>>[])
                        ListTile(
                          leading: const Icon(Icons.domain),
                          title: Text('AD-Gruppe ${t['adGruppe']}'),
                          subtitle: Text(t['eingerichtet'] == true
                              ? '${t['aktiv']} Mitglieder mit Zugang · Schlüsselversion ${t['schluesselVersion']}'
                              : 'Wartet darauf, dass der Tresor-Dienst ihn einrichtet'),
                        ),
                    ]),
                  ),
                  const SizedBox(height: 12),
                  Align(
                    alignment: Alignment.centerLeft,
                    child: TextButton.icon(
                      onPressed: () async {
                        if (await verwaltetAnlegenDialog(context, d)) await _laden();
                      },
                      icon: const Icon(Icons.domain_add),
                      label: const Text('Verwalteten AD-Tresor anlegen'),
                    ),
                  ),
                ],
              ]),
            ),
          ),
        ),
      ),
    );
  }
}
