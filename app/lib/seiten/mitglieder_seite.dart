// SPDX-License-Identifier: GPL-3.0-or-later
//
// Mitglieder eines Gruppentresors: Rollen, Freischalten, Entfernen (mit
// anschliessendem Schlüsselwechsel), AD-Gruppe, Prüfcodes, Protokoll.
import 'package:material_ui/material_ui.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import '../dienste/gruppen.dart';
import '../dienste/tresor_dienst.dart';
import '../werkzeuge.dart';
import 'gruppen_dialoge.dart';

class MitgliederSeite extends StatefulWidget {
  const MitgliederSeite({super.key, required this.dienst, required this.tresorId});
  final TresorDienst dienst;
  final String tresorId;

  @override
  State<MitgliederSeite> createState() => _MitgliederSeiteState();
}

class _MitgliederSeiteState extends State<MitgliederSeite> {
  List<Mitglied>? _mitglieder;
  List<Map<String, dynamic>> _entfernt = const [];
  String? _fehler;
  bool _arbeitet = false;

  TresorDienst get d => widget.dienst;
  TresorInfo? get t => d.tresore.where((x) => x.id == widget.tresorId).firstOrNull;

  @override
  void initState() {
    super.initState();
    _laden();
  }

  Future<void> _laden() async {
    try {
      final r = await d.mitgliederLaden(widget.tresorId);
      if (!mounted) return;
      setState(() {
        _mitglieder = (r['mitglieder'] as List).cast<Map<String, dynamic>>().map(Mitglied.ausJson).toList();
        _entfernt = ((r['tresor'] as Map)['entfernt'] as List).cast<Map<String, dynamic>>();
        _fehler = null;
      });
    } catch (e) {
      if (mounted) setState(() => _fehler = TresorDienst.fehlerText(e));
    }
  }

  Future<void> _los(Future<void> Function() f) async {
    setState(() => _arbeitet = true);
    try {
      await f();
    } catch (e) {
      if (mounted) zeigeMeldung(context, TresorDienst.fehlerText(e), fehler: true);
    }
    await _laden();
    if (mounted) setState(() => _arbeitet = false);
  }

  Future<void> _entfernen(Mitglied m) async {
    final selbst = m.kontoId == d.kontoId;
    final ok = await frage(
      context,
      selbst ? 'Austreten?' : '${m.name} entfernen?',
      selbst
          ? 'Sie verlieren sofort den Zugriff auf «${t?.anzeigeName}». Danach wechselt ein anderes Mitglied den Schlüssel.'
          : '${m.name} verliert sofort den Zugriff. Danach wechselt die App den Tresorschlüssel und zeigt Ihnen, '
                'welche Passwörter die Person gesehen haben könnte.',
      ja: selbst ? 'Austreten' : 'Entfernen',
      gefaehrlich: true,
    );
    if (!ok || !mounted) return;
    if (selbst) {
      await _los(() async {
        await d.austreten(widget.tresorId);
        if (mounted) Navigator.pop(context);
      });
      return;
    }
    WechselErgebnis? e;
    await _los(() async => e = await d.mitgliedEntfernen(widget.tresorId, m.kontoId));
    if (e != null && mounted) await zuAendernZeigen(context, d, e!);
  }

  Future<void> _pruefcode(Mitglied m) async {
    final stand = d.schluesselStand(m);
    final ok = await showDialog<bool>(
      context: context,
      builder: (c) => AlertDialog(
        title: Text('Prüfcode von ${m.name}'),
        content: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
          if (stand == SchluesselStand.geaendert)
            const Hinweis('Dieser Schlüssel passt nicht zu dem, den die App schon kennt!', art: HinweisArt.fehler)
          else
            Text(stand == SchluesselStand.geprueft
                ? 'Sie haben diesen Prüfcode schon verglichen.'
                : 'Vergleichen Sie ihn mit ${m.name} («Einstellungen», Abschnitt «Mein Prüfcode»).'),
          const SizedBox(height: 12),
          PruefcodeAnzeige(d.pruefcodeVon(m)),
        ]),
        actions: [
          TextButton(onPressed: () => Navigator.pop(c, false), child: const Text('Schliessen')),
          if (stand == SchluesselStand.gesehen || stand == SchluesselStand.unbekannt)
            FilledButton(onPressed: () => Navigator.pop(c, true), child: const Text('Stimmt überein')),
        ],
      ),
    );
    if (ok == true) await _los(() => d.schluesselBestaetigen(m));
  }

  @override
  Widget build(BuildContext context) {
    final t = this.t;
    if (t == null) return const Scaffold(body: SizedBox.shrink());
    // Verwaltete AD-Tresore: Mitglieder und Rollen bestimmt authentik, nicht die App.
    final verwalten = t.rolle.darfVerwalten && !t.verwaltet;
    final liste = _mitglieder;
    final warnung = verwalterWarnung(t);
    return ListenableBuilder(
      listenable: d,
      builder: (context, _) => Scaffold(
        appBar: AppBar(
          title: Text('Mitglieder · ${t.anzeigeName}'),
          actions: [
            IconButton(
              tooltip: 'Protokoll',
              icon: const Icon(Icons.history),
              onPressed: () => Navigator.push(context, MaterialPageRoute<void>(builder: (_) => TresorProtokollSeite(dienst: d, tresor: t))),
            ),
            if (verwalten)
              PopupMenuButton<String>(
                onSelected: (w) async {
                  switch (w) {
                    case 'umbenennen':
                      await _umbenennen(t);
                    case 'ad':
                      if (await adGruppeLoesenDialog(context, d, t)) await _laden();
                  }
                },
                itemBuilder: (_) => [
                  const PopupMenuItem(value: 'umbenennen', child: Text('Umbenennen')),
                  // Neue AD-Verknüpfungen nur als verwaltete Tresore; alte lassen sich lösen.
                  if (d.admin && t.art == 'ad') const PopupMenuItem(value: 'ad', child: Text('AD-Verknüpfung lösen')),
                ],
              ),
          ],
        ),
        floatingActionButton: verwalten
            ? FloatingActionButton.extended(
                key: const Key('person-hinzufuegen'),
                onPressed: _arbeitet || liste == null
                    ? null
                    : () async {
                        if (await personHinzufuegenDialog(context, d, t, {for (final m in liste) m.kontoId})) {
                          await _laden();
                          if (context.mounted && d.wartende.isNotEmpty) await wartendeFreischalten(context, d);
                          await _laden();
                        }
                      },
                icon: const Icon(Icons.person_add_alt),
                label: const Text('Person hinzufügen'),
              )
            : null,
        body: Center(
          child: ConstrainedBox(
            constraints: const BoxConstraints(maxWidth: 840),
            child: RefreshIndicator(
              onRefresh: _laden,
              child: ListView(padding: const EdgeInsets.fromLTRB(16, 12, 16, 96), children: [
                Text(t.artText, style: Theme.of(context).textTheme.titleMedium),
                Text('Ihre Rolle: ${t.rolle.text} · Schlüsselversion ${t.schluesselVersion}', style: Theme.of(context).textTheme.bodySmall),
                const SizedBox(height: 12),
                if (warnung != null) ...[WarnKarte(titel: 'Zu wenige Verwalter', text: warnung), const SizedBox(height: 12)],
                if (_entfernt.isNotEmpty) ...[
                  WarnKarte(
                    titel: 'Schlüsselwechsel ausstehend',
                    text: '${_entfernt.map((e) => e['name']).join(', ')} '
                        '${_entfernt.length == 1 ? 'ist' : 'sind'} nicht mehr Mitglied. Der Tresorschlüssel muss gewechselt werden.',
                    aktion: t.rolle.darfSchreiben
                        ? FilledButton(
                            onPressed: _arbeitet
                                ? null
                                : () async {
                                    WechselErgebnis? e;
                                    await _los(() async => e = await d.schluesselWechseln(t.id));
                                    if (e != null && context.mounted) await zuAendernZeigen(context, d, e!);
                                  },
                            child: const Text('Jetzt wechseln'),
                          )
                        : null,
                  ),
                  const SizedBox(height: 12),
                ],
                if (t.verwaltet) ...[
                  Hinweis('Verwaltet durch Rosenweg (AD-Gruppe «${t.adGruppe}»). Mitglieder sind die Personen der AD-Gruppe '
                      'in authentik; der Tresor-Dienst gibt ihnen Zugang und wechselt den Schlüssel, wenn jemand austritt. '
                      'Diesen Tresor kann der Tresor-Dienst lesen.'),
                  const SizedBox(height: 12),
                ] else if (t.adGruppe != null) ...[
                  const Hinweis('Mitglieder dieses Tresors kommen aus der AD-Gruppe. Hinzufügen und Entfernen geschieht in authentik; '
                      'Rollen vergeben Sie hier.'),
                  const SizedBox(height: 12),
                ],
                if (_fehler != null) Hinweis(_fehler!, art: HinweisArt.fehler),
                if (liste == null && _fehler == null) const Padding(padding: EdgeInsets.all(24), child: LadeAnzeige()),
                if (liste != null)
                  Card(
                    child: Column(children: [
                      for (final m in liste) _zeile(t, m),
                    ]),
                  ),
                const SizedBox(height: 16),
                if (liste != null && t.adGruppe == null && liste.any((m) => m.kontoId == d.kontoId))
                  Align(
                    alignment: Alignment.centerLeft,
                    child: TextButton.icon(
                      onPressed: _arbeitet ? null : () => _entfernen(liste.firstWhere((m) => m.kontoId == d.kontoId)),
                      icon: const Icon(Icons.logout),
                      label: const Text('Aus diesem Tresor austreten'),
                    ),
                  ),
              ]),
            ),
          ),
        ),
      ),
    );
  }

  Widget _zeile(TresorInfo t, Mitglied m) {
    final ich = m.kontoId == d.kontoId;
    final stand = d.schluesselStand(m);
    final verwalten = t.rolle.darfVerwalten && !t.verwaltet;
    if (m.istDienst) {
      return ListTile(
        leading: const CircleAvatar(child: Icon(Icons.smart_toy_outlined)),
        title: const Text('Rosenweg Tresor-Dienst'),
        subtitle: Wrap(spacing: 6, runSpacing: 4, children: [
          const StatusSchild('hält den Schlüssel', art: StatusArt.info),
          if (!m.aktiv) const StatusSchild('neuer Dienstschlüssel, wartet', art: StatusArt.warn),
        ]),
      );
    }
    return ListTile(
      leading: CircleAvatar(child: Text(m.name.isEmpty ? '?' : m.name.characters.first.toUpperCase())),
      title: Text(ich ? '${m.name} (Sie)' : m.name),
      subtitle: Wrap(spacing: 6, runSpacing: 4, children: [
        StatusSchild(m.rolle.text, art: m.rolle == Rolle.verwalten ? StatusArt.info : StatusArt.grau),
        if (!m.aktiv) StatusSchild(t.verwaltet ? 'wartet auf den Tresor-Dienst' : 'wartet auf Freischaltung', art: StatusArt.warn),
        if (m.ausAd) const StatusSchild('AD', art: StatusArt.grau),
        if (!ich && stand == SchluesselStand.geprueft) const StatusSchild('Prüfcode verglichen', art: StatusArt.gut),
        if (stand == SchluesselStand.geaendert) const StatusSchild('Schlüssel geändert!', art: StatusArt.schlecht),
      ]),
      onTap: ich ? null : () => _pruefcode(m),
      trailing: !verwalten
          ? null
          : PopupMenuButton<String>(
              tooltip: 'Mitglied bearbeiten',
              enabled: !_arbeitet,
              onSelected: (w) async {
                if (w == 'entfernen') return _entfernen(m);
                if (w == 'pruefcode') return _pruefcode(m);
                final r = Rolle.values.byName(w);
                await _los(() => d.rolleAendern(t.id, m.kontoId, r));
              },
              itemBuilder: (_) => [
                for (final r in Rolle.values)
                  CheckedPopupMenuItem(value: r.name, checked: m.rolle == r, child: Text('Rolle: ${r.text}')),
                const PopupMenuDivider(),
                if (!ich) const PopupMenuItem(value: 'pruefcode', child: Text('Prüfcode ansehen')),
                if (!m.ausAd && !ich) PopupMenuItem(value: 'entfernen', child: Text('${m.name} entfernen')),
              ],
            ),
    );
  }

  Future<void> _umbenennen(TresorInfo t) async {
    final c = TextEditingController(text: t.name ?? '');
    final neu = await showDialog<String>(
      context: context,
      builder: (k) => AlertDialog(
        title: const Text('Tresor umbenennen'),
        content: TextField(controller: c, autofocus: true, decoration: const InputDecoration(labelText: 'Name')),
        actions: [
          TextButton(onPressed: () => Navigator.pop(k), child: const Text('Abbrechen')),
          FilledButton(onPressed: () => Navigator.pop(k, c.text.trim()), child: const Text('Speichern')),
        ],
      ),
    );
    c.dispose();
    if (neu != null && neu.isNotEmpty) await _los(() => d.umbenennen(t.id, neu));
  }
}

const _aktionen = {
  'tresor_angelegt': 'Tresor angelegt',
  'tresor_umbenannt': 'Tresor umbenannt',
  'mitglied_hinzugefuegt': 'Mitglied hinzugefügt',
  'mitglied_entfernt': 'Mitglied entfernt',
  'rolle_geaendert': 'Rolle geändert',
  'freigeschaltet': 'Freigeschaltet',
  'schluessel_gewechselt': 'Schlüssel gewechselt',
  'ad_gruppe_geaendert': 'AD-Gruppe geändert',
  'letzter_verwalter_behalten': 'Letzter Verwalter bleibt',
  'eintrag_angelegt': 'Eintrag angelegt',
  'eintrag_geaendert': 'Eintrag geändert',
  'eintrag_geloescht': 'Eintrag in den Papierkorb',
  'eintrag_wiederhergestellt': 'Eintrag wiederhergestellt',
  'konto_eingerichtet': 'Tresor eingerichtet',
  'tresor_eingerichtet': 'Vom Tresor-Dienst eingerichtet',
  'automatisch_freigegeben': 'Automatisch freigegeben (Tresor-Dienst)',
  'schluessel_bestaetigt': 'Schlüssel von einem Admin bestätigt',
};

const _gruende = {
  'entfernt': 'entfernt',
  'ausgetreten': 'ausgetreten',
  'ad_gruppe': 'nicht mehr in der AD-Gruppe',
  'ad_konto': 'Konto deaktiviert',
  'zurueckgesetzt': 'Konto zurückgesetzt',
  'dienst_neu': 'neuer Schlüssel des Tresor-Dienstes',
  'schluessel_geaendert': 'Schlüssel geändert, von einem Admin bestätigt',
  'bestaetigt': 'Schlüssel von einem Admin bestätigt',
  'neues_mitglied': 'neues Mitglied, Schlüssel von einem Admin zu bestätigen',
};

/// Protokoll eines Tresors: wer hat wann was getan (ohne Inhalte).
class TresorProtokollSeite extends StatefulWidget {
  const TresorProtokollSeite({super.key, required this.dienst, required this.tresor});
  final TresorDienst dienst;
  final TresorInfo tresor;

  @override
  State<TresorProtokollSeite> createState() => _TresorProtokollSeiteState();
}

class _TresorProtokollSeiteState extends State<TresorProtokollSeite> {
  Map<String, dynamic>? _daten;
  String? _fehler;

  @override
  void initState() {
    super.initState();
    widget.dienst.tresorProtokoll(widget.tresor.id).then(
      (r) => mounted ? setState(() => _daten = r) : null,
      onError: (Object e) => mounted ? setState(() => _fehler = TresorDienst.fehlerText(e)) : null,
    );
  }

  String _beschreibung(Map<String, dynamic> e, Map<String, dynamic> namen) {
    final d = (e['details'] as Map?)?.cast<String, dynamic>() ?? const {};
    final wer = d['konto'] == null ? null : namen[d['konto']] as String? ?? 'unbekannt';
    final eintrag = e['eintragId'] == null ? null : widget.dienst.titelVon(e['eintragId'] as String);
    return switch (e['aktion']) {
      'mitglied_hinzugefuegt' => '$wer · ${d['rolle'] ?? ''}${d['quelle'] == 'ad' ? ' (AD)' : ''}',
      'mitglied_entfernt' => '$wer · ${_gruende[d['grund']] ?? d['grund']}',
      'letzter_verwalter_behalten' =>
        '$wer · ${_gruende[d['grund']] ?? d['grund']}, bleibt aber als einziger Verwalter – bitte einen weiteren bestimmen',
      'rolle_geaendert' => '$wer · von ${d['von']} zu ${d['zu']}',
      'freigeschaltet' => '$wer',
      'automatisch_freigegeben' => '$wer · Version ${d['version']}${d['grund'] == 'bestaetigt' ? ' · Schlüssel von einem Admin bestätigt' : ''}',
      'schluessel_bestaetigt' => d['zweck'] == 'dienst' ? 'Schlüssel des Tresor-Dienstes' : '$wer',
      'tresor_eingerichtet' => 'AD-Gruppe ${d['adGruppe'] ?? ''}',
      'schluessel_gewechselt' => 'Version ${d['version']} · ${(d['eintraege'] as List?)?.length ?? 0} Passwörter zu ändern',
      'ad_gruppe_geaendert' => 'von ${d['von'] ?? '–'} zu ${d['zu'] ?? '–'}',
      _ => eintrag ?? '',
    };
  }

  @override
  Widget build(BuildContext context) {
    final p = (_daten?['protokoll'] as List?)?.cast<Map<String, dynamic>>();
    final namen = (_daten?['namen'] as Map?)?.cast<String, dynamic>() ?? const {};
    return Scaffold(
      appBar: AppBar(title: Text('Protokoll · ${widget.tresor.anzeigeName}')),
      body: _fehler != null
          ? FehlerAnzeige(text: _fehler!)
          : p == null
          ? const LadeAnzeige()
          : ListView(children: [
              for (final e in p)
                () {
                  final d = (e['details'] as Map?)?.cast<String, dynamic>() ?? const {};
                  final ids = (d['eintraege'] as List?)?.cast<String>() ?? const [];
                  final kopf = ListTile(
                    title: Text(_aktionen[e['aktion']] ?? e['aktion'] as String),
                    subtitle: Text([
                      datumZeit(DateTime.parse(e['zeit'] as String).toLocal()),
                      e['name'] as String? ?? (e['kontoId'] == null ? 'AD-Abgleich' : ''),
                      _beschreibung(e, namen),
                    ].where((s) => s.isNotEmpty).join(' · ')),
                  );
                  if (e['aktion'] != 'schluessel_gewechselt' || ids.isEmpty) return kopf;
                  return ExpansionTile(
                    title: kopf.title!,
                    subtitle: kopf.subtitle,
                    children: [
                      for (final id in ids)
                        ListTile(dense: true, leading: const Icon(Icons.key_outlined), title: Text(widget.dienst.titelVon(id) ?? '(gelöscht oder anderer Tresor)')),
                    ],
                  );
                }(),
            ]),
    );
  }
}
