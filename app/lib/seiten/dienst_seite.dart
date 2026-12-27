// SPDX-License-Identifier: GPL-3.0-or-later
//
// Tresor-Dienst (nur Admins): eigener Admin-Schlüssel beim Dienst (automatisch
// geprüft), Stand des Dienstes, verwaltete AD-Tresore und Bestätigungen.
// Bestätigen heisst: Prüfcode des Tresor-Dienstes mit der Ausgabe auf dem Server
// (bzw. den Prüfcode einer Person mit deren eigenem Prüfcode) vergleichen, frisch
// bei authentik anmelden, dann signiert die App die Schlüssel mit dem eigenen
// Kontoschlüssel.
import 'package:material_ui/material_ui.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import '../dienste/admin_liste.dart';
import '../dienste/bindung.dart';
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
  AdminPruefung? _adminPruefung;
  String? _adminFehler;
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
      return;
    }
    // Eigener Admin-Schlüssel beim Dienst: signierte Liste des Dienstes, selbst geprüft.
    try {
      final p = await d.adminPruefungLaden(_dienst?.daten);
      if (mounted) {
        setState(() {
          _adminPruefung = p;
          _adminFehler = null;
        });
      }
    } catch (e) {
      if (mounted) {
        setState(() {
          _adminPruefung = null;
          _adminFehler = TresorDienst.fehlerText(e);
        });
      }
    }
  }

  /// Abschnitt «Ihr Admin-Schlüssel»: grün/rot aus der signierten Liste des Dienstes,
  /// dazu die verankerten Admins mit Namen (ohne Codes).
  List<Widget> _adminAbschnitt(TextTheme textTheme) {
    final p = _adminPruefung;
    return [
      Text('Ihr Admin-Schlüssel', style: textTheme.titleMedium),
      const SizedBox(height: 4),
      if (p == null && _adminFehler == null) const Padding(padding: EdgeInsets.all(12), child: LadeAnzeige()),
      if (_adminFehler != null)
        Hinweis('Die Liste der Admin-Schlüssel liess sich nicht laden: $_adminFehler', art: HinweisArt.fehler),
      if (p != null)
        KeyedSubtree(
          key: Key('admin-pruefung-${p.stand.name}'),
          child: Hinweis(p.text, art: p.gut ? HinweisArt.gut : p.stand == AdminPruefStand.gesperrt ? HinweisArt.info : HinweisArt.fehler),
        ),
      const SizedBox(height: 4),
      Text('Die App prüft das selbst: Der Tresor-Dienst veröffentlicht die Admin-Schlüssel, die er kennt, mit seiner '
          'Signatur. Sie müssen dafür keine Codes vergleichen.', style: textTheme.bodySmall),
      if (p != null && p.admins.isNotEmpty) ...[
        const SizedBox(height: 8),
        Card(
          child: Column(children: [
            ListTile(
              dense: true,
              title: const Text('Beim Tresor-Dienst hinterlegte Admins'),
              subtitle: p.zeit == null ? null : Text('Stand ${datumZeit(DateTime.parse(p.zeit!).toLocal())}'),
            ),
            for (final a in p.admins)
              ListTile(
                key: Key('verankert-${a.kontoId}'),
                leading: Icon(a.kontoId == d.kontoId ? Icons.verified_user_outlined : Icons.admin_panel_settings_outlined),
                title: Text('${a.name ?? 'Unbekanntes Konto'}${a.kontoId == d.kontoId ? ' (Sie)' : ''}'),
                subtitle: a.ich && a.kontoId != d.kontoId ? const Text('Für Sie, aber mit einem anderen Konto') : null,
              ),
          ]),
        ),
      ],
    ];
  }

  Future<void> _bestaetigen(Bestaetigung b) async {
    // Sechste Prüfung: Wer die Person ist, sagt authentik (selbst geprüfte Bindung), nicht der Server.
    final Future<BindungInfo>? pruefung = b.dienst || b.bindung == null ? null : d.bindungPruefen(b);
    final ok = await showDialog<bool>(
      context: context,
      builder: (c) => FutureBuilder<BindungInfo>(
        future: pruefung,
        builder: (c, bindung) {
        // Siebte Prüfung: Name nur aus dem geprüften Token (authentik), nie der vom Server (b.name).
        final i = bindung.data;
        final name = i == null ? null : (i.name ?? i.benutzername ?? i.sub);
        final wer = name ?? 'Die Person';
        final von = name ?? 'dieser Person';
        return AlertDialog(
        title: Text(b.dienst
            ? 'Tresor-Dienst bestätigen'
            : b.grund == 'neues_mitglied'
            ? (name == null ? 'Schlüssel bestätigen' : 'Schlüssel von $name bestätigen')
            : (name == null ? 'Neuen Schlüssel bestätigen' : 'Neuen Schlüssel von $name bestätigen')),
        content: SizedBox(
          width: 460,
          child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            Text(b.dienst
                ? 'Vergleichen Sie den Prüfcode des Tresor-Dienstes unten mit der Ausgabe auf seinem Server '
                    '(«node tresor-dienst.js pruefcode», Zeile «Prüfcode des Tresor-Dienstes»). Nicht mit Ihrem eigenen '
                    'Prüfcode. Nur wenn alles übereinstimmt, bestätigen.'
                : b.grund == 'neues_mitglied'
                ? '$wer ist neu in einer AD-Gruppe mit verwaltetem Tresor. Der Tresor-Dienst gibt Zugang erst, '
                    'wenn Sie den Schlüssel bestätigen. Vergleichen Sie den Prüfcode von $von unten mit dem eigenen Prüfcode '
                    'dieser Person – persönlich oder am Telefon, nicht per Mail. Sie findet ihn in ihrer App unter '
                    'Einstellungen → «Mein Prüfcode». Stimmt er nicht, ablehnen und die Technik informieren.'
                : '$wer hat einen neuen Kontoschlüssel (Konto zurückgesetzt?). Vergleichen Sie den Prüfcode von $von '
                    'unten mit dem eigenen Prüfcode dieser Person (ihre App: Einstellungen → «Mein Prüfcode») – persönlich '
                    'oder am Telefon, nicht per Mail. Hat sie das Konto nicht selbst zurückgesetzt, ablehnen und die '
                    'Technik informieren.'),
            const SizedBox(height: 12),
            Text(b.dienst ? 'Prüfcode des Tresor-Dienstes' : 'Prüfcode von $von', style: Theme.of(c).textTheme.labelLarge),
            const SizedBox(height: 4),
            PruefcodeAnzeige(d.fingerabdruckVon(b)),
            if (!b.dienst) ...[
              const SizedBox(height: 12),
              _personAusAuthentik(c, b, pruefung, bindung),
            ],
            if (b.dienst) ...[
              const SizedBox(height: 8),
              d.dienstPasstSchluessel(b.schluessel)
                  ? const Hinweis('Stimmt mit dem in die App eingebauten Code des Tresor-Dienstes überein.', art: HinweisArt.gut)
                  : const Hinweis('Stimmt NICHT mit dem in die App eingebauten Code des Tresor-Dienstes überein – nicht bestätigen.',
                      art: HinweisArt.fehler),
            ],
            const SizedBox(height: 12),
            const Text('Danach melden Sie sich bei authentik nochmals an (Passwort; an einer Rosenweg-Station '
                'automatisch mit der Anmeldung der Station) und entsperren die App. '
                'Die App signiert die Schlüssel dann mit Ihrem Kontoschlüssel.'),
          ]),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(c, false), child: const Text('Abbrechen')),
          FilledButton(
            key: const Key('bestaetigen-weiter'),
            // Personen nur mit gültiger Bindung durch authentik.
            onPressed: b.dienst || bindung.hasData ? () => Navigator.pop(c, true) : null,
            child: const Text('Stimmt überein'),
          ),
        ],
      );
        },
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

  /// Wer die Person laut authentik ist (aus der geprüften Bindung), gross; sonst warum nicht bestätigbar.
  Widget _personAusAuthentik(BuildContext c, Bestaetigung b, Future<BindungInfo>? pruefung, AsyncSnapshot<BindungInfo> s) {
    final t = Theme.of(c).textTheme;
    if (pruefung == null) return const Hinweis(TresorDienst.ohneBindungText, art: HinweisArt.fehler, key: Key('ohne-bindung'));
    if (s.hasError) {
      return Hinweis(
        s.error is BindungFehler && (s.error! as BindungFehler).netz
            ? '${s.error} Ohne diese Prüfung lässt sich nicht bestätigen.'
            : '${s.error} Nicht bestätigen – die Technik informieren.',
        art: HinweisArt.fehler,
        key: const Key('bindung-fehler'),
      );
    }
    if (!s.hasData) return const LinearProgressIndicator();
    final p = s.data!;
    return Card(
      key: const Key('bindung-person'),
      child: Padding(
        padding: const EdgeInsets.all(12),
        child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
          Text('Laut authentik gehört dieses Konto:', style: t.labelLarge),
          const SizedBox(height: 4),
          Text(p.name ?? p.benutzername ?? p.sub, style: t.headlineSmall),
          if (p.benutzername != null) Text('Benutzername: ${p.benutzername}', style: t.titleMedium),
          if (p.email != null) Text('E-Mail: ${p.email}', style: t.titleMedium),
          const SizedBox(height: 4),
          Text('authentik-Kennung: ${p.sub}', style: t.bodySmall),
          if (b.name != (p.name ?? '') && b.name.isNotEmpty)
            Text('(Der Server nennt «${b.name}» – massgebend ist authentik.)', style: t.bodySmall),
          const SizedBox(height: 4),
          Text('Bestätigen Sie nur, wenn genau diese Person Ihnen ihren Prüfcode gezeigt hat.', style: t.bodySmall),
        ]),
      ),
    );
  }

  /// Widerrufen/Ablehnen bzw. ([zurueck]) einen Widerruf des Tresor-Dienstes zurücknehmen.
  /// Seit der achten Prüfung mit frischer Anmeldung und Signatur (wie Bestätigen).
  Future<void> _widerrufen(Bestaetigung b, {bool zurueck = false}) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (c) => AlertDialog(
        title: Text(zurueck ? 'Widerruf zurücknehmen?' : (b.dienst ? 'Tresor-Dienst widerrufen?' : 'Schlüssel ablehnen?')),
        content: SizedBox(
          width: 440,
          child: Text('${zurueck
              ? 'Der Tresor-Dienst arbeitet danach wieder mit der früheren Bestätigung. Nur zurücknehmen, wenn der '
                  'Widerruf ein Versehen war – nicht, wenn der Dienst-LXC übernommen sein könnte.'
              : b.dienst
              ? 'Die Apps nehmen danach nichts mehr vom Tresor-Dienst an: Neue Mitglieder bekommen keinen Zugang, '
                  'bis der Dienst neu eingerichtet und wieder bestätigt ist (siehe Betriebsanleitung).'
              : '${b.name} bekommt mit diesem Schlüssel keinen Zugang zu den verwalteten Tresoren.'}\n\n'
              'Dafür melden Sie sich bei authentik nochmals an; die App signiert dann mit Ihrem Kontoschlüssel.'),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(c, false), child: const Text('Abbrechen')),
          FilledButton(
            key: Key(zurueck ? 'zuruecknehmen-weiter' : 'widerrufen-weiter'),
            onPressed: () => Navigator.pop(c, true),
            child: Text(zurueck ? 'Zurücknehmen' : (b.dienst ? 'Widerrufen' : 'Ablehnen')),
          ),
        ],
      ),
    );
    if (ok != true) return;
    setState(() => _arbeitet = true);
    try {
      await d.widerrufenStarten(b, zurueck: zurueck); // verlässt im Browser die Seite
    } catch (e) {
      if (mounted) zeigeMeldung(context, TresorDienst.fehlerText(e), fehler: true);
    } finally {
      if (mounted) setState(() => _arbeitet = false);
    }
    if (mounted && d.anmeldung.bleibtInApp) await _laden();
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
        if (!b.dienst && b.offen && b.bindung == null) const Text('nicht mit authentik verbunden (App zu alt)'),
        if (b.offen && b.selbst) const Text('Betrifft Sie: ein anderer Admin muss bestätigen.'),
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
            key: Key('widerrufen-${b.kontoId}'),
            onPressed: _arbeitet || d.anmeldungLaeuft ? null : () => _widerrufen(b),
            child: Text(b.dienst ? 'Widerrufen' : 'Ablehnen'),
          ),
        // Achte Prüfung: einen Widerruf des Dienstes zurücknehmen (frische Anmeldung, Signatur).
        if (b.dienst && b.widerrufen != null)
          TextButton(
            key: Key('zuruecknehmen-${b.kontoId}'),
            onPressed: _arbeitet || d.anmeldungLaeuft ? null : () => _widerrufen(b, zurueck: true),
            child: const Text('Widerruf zurücknehmen'),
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
                  ..._adminAbschnitt(textTheme),
                  const SizedBox(height: 16),
                  Text('Tresor-Dienst', style: textTheme.titleMedium),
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
                            subtitle: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
                              const SizedBox(height: 4),
                              d.dienstPasst(dienst.daten)
                                  ? const StatusSchild('passt zum in die App eingebauten Tresor-Dienst', art: StatusArt.gut,
                                      key: Key('dienst-pin-gut'))
                                  : const StatusSchild('nicht der in die App eingebaute Tresor-Dienst – melden',
                                      art: StatusArt.schlecht, key: Key('dienst-pin-falsch')),
                              const SizedBox(height: 8),
                              Text('Code des Tresor-Dienstes – nur beim Einrichten des Dienstes mit der Ausgabe auf dem '
                                  'Server vergleichen (nicht Ihr eigener Prüfcode):', style: textTheme.bodySmall),
                              SelectableText(dienst.fingerabdruck, style: textTheme.bodySmall?.copyWith(fontFamily: 'monospace')),
                            ]),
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
