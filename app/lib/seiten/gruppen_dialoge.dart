// SPDX-License-Identifier: GPL-3.0-or-later
//
// Dialoge für Gruppentresore: Freischalten mit Prüfcode, «diese Passwörter
// ändern», Tresor anlegen, AD-Gruppe wählen, Person hinzufügen.
import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import '../dienste/gruppen.dart';
import '../dienste/tresor_dienst.dart';

/// Prüfcode gross und vorlesbar.
class PruefcodeAnzeige extends StatelessWidget {
  const PruefcodeAnzeige(this.code, {super.key});
  final String code;

  @override
  Widget build(BuildContext context) => Semantics(
    label: 'Prüfcode: $code',
    child: ExcludeSemantics(
      child: Container(
        padding: const EdgeInsets.symmetric(vertical: 12, horizontal: 16),
        decoration: BoxDecoration(
          border: Border.all(color: Theme.of(context).colorScheme.outline, width: 2),
          borderRadius: BorderRadius.circular(8),
        ),
        child: SelectableText(code, textAlign: TextAlign.center,
            style: const TextStyle(fontFamily: 'monospace', fontSize: 20, letterSpacing: 1, fontWeight: FontWeight.bold)),
      ),
    ),
  );
}

/// Alle Wartenden nacheinander: Prüfcode vergleichen und freischalten.
Future<void> wartendeFreischalten(BuildContext context, TresorDienst d) async {
  for (final w in [...d.wartende]) {
    if (!context.mounted) return;
    final gesperrt = w.entscheid == Freischaltung.sperren;
    final warnung = w.entscheid == Freischaltung.warnungNeuerSchluessel;
    final ok = await showDialog<bool>(
      context: context,
      builder: (c) => AlertDialog(
        title: Text(gesperrt ? 'Schlüssel stimmt nicht' : '${w.mitglied.name} freischalten?'),
        content: SingleChildScrollView(
          child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            Text('${w.mitglied.name} wartet auf Zugriff zum Tresor «${w.tresor.anzeigeName}».'),
            const SizedBox(height: 12),
            if (gesperrt)
              const Hinweis('Der Schlüssel dieser Person passt nicht zu dem, den die App schon kennt, oder ist ungültig. '
                  'Das darf nicht vorkommen – bitte Technik melden. Nicht freischalten.', art: HinweisArt.fehler)
            else ...[
              if (warnung) ...[
                const Hinweis('Achtung: Diese Person hat einen neuen Schlüssel (Konto zurückgesetzt). Frage sie persönlich '
                    'oder am Telefon, ob das stimmt, bevor du freischaltest.', art: HinweisArt.warnung),
                const SizedBox(height: 12),
              ],
              Text('Vergleiche diesen Prüfcode mit ${w.mitglied.name} (persönlich oder am Telefon). '
                  'Die Person findet ihn in Rosenweg Passwort unter «Einstellungen», Abschnitt «Mein Prüfcode».'),
              const SizedBox(height: 12),
              PruefcodeAnzeige(w.pruefcode),
              const SizedBox(height: 12),
              const Text('Stimmt er nicht überein, schalte nicht frei – sonst könnte jemand anderes mitlesen.'),
            ],
          ]),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(c, false), child: Text(gesperrt ? 'Schliessen' : 'Später')),
          if (!gesperrt)
            FilledButton(onPressed: () => Navigator.pop(c, true), child: const Text('Prüfcode stimmt – freischalten')),
        ],
      ),
    );
    try {
      if (ok == true) {
        await d.freischalten(w);
        if (context.mounted) zeigeMeldung(context, '${w.mitglied.name} ist freigeschaltet.');
      } else {
        d.spaeter(w);
      }
    } catch (e) {
      if (context.mounted) zeigeMeldung(context, TresorDienst.fehlerText(e), fehler: true);
      return;
    }
  }
}

/// Nach einem Schlüsselwechsel: welche Passwörter die entfernte Person gesehen haben könnte.
Future<void> zuAendernZeigen(BuildContext context, TresorDienst d, WechselErgebnis e, {void Function(String id)? oeffnen}) =>
    showDialog<void>(
      context: context,
      builder: (c) => AlertDialog(
        title: const Text('Diese Passwörter ändern'),
        content: SizedBox(
          width: 480,
          child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            Text('Der Schlüssel von «${e.tresorName}» ist gewechselt'
                '${e.entfernte.isEmpty ? '' : ', weil ${e.entfernte.join(', ')} nicht mehr Mitglied ist'}. '
                'Neue Einträge sind damit geschützt. Die folgenden Passwörter könnte die Person aber schon gesehen haben – '
                'ändere sie beim jeweiligen Dienst und danach hier.'),
            const SizedBox(height: 12),
            if (e.zuAendern.isEmpty) const Text('Keine – im Tresor waren noch keine Einträge.'),
            Flexible(
              child: ListView(shrinkWrap: true, children: [
                for (final (id, titel) in e.zuAendern)
                  ListTile(
                    dense: true,
                    leading: const Icon(Icons.key_outlined),
                    title: Text(titel.isEmpty ? '(ohne Titel)' : titel),
                    onTap: oeffnen == null || d.tresorId != e.tresorId
                        ? null
                        : () {
                            Navigator.pop(c);
                            oeffnen(id);
                          },
                  ),
              ]),
            ),
          ]),
        ),
        actions: [
          FilledButton(
            onPressed: () {
              d.wechselGesehen(e);
              Navigator.pop(c);
            },
            child: const Text('Verstanden'),
          ),
        ],
      ),
    );

/// Gruppentresor anlegen (Admin): Name, eigene Gruppe oder AD-Gruppe.
Future<void> tresorAnlegenDialog(BuildContext context, TresorDienst d) async {
  final name = TextEditingController();
  final gruppeText = TextEditingController();
  var ad = false;
  String? gruppe;
  List<String>? gruppen;
  String? gruppenFehler;
  var arbeitet = false;
  String? fehler;
  unawaited(d.adGruppen().then((g) => gruppen = g).catchError((Object e) {
    gruppenFehler = 'AD-Gruppen lassen sich nicht laden (${TresorDienst.fehlerText(e)}). Gruppe von Hand eintragen.';
    return <String>[];
  }));
  await showDialog<void>(
    context: context,
    builder: (c) => StatefulBuilder(
      builder: (c, setState) => AlertDialog(
        title: const Text('Gruppentresor anlegen'),
        content: SizedBox(
          width: 440,
          child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            TextField(
              key: const Key('tresor-name'),
              controller: name,
              autofocus: true,
              decoration: const InputDecoration(labelText: 'Name des Tresors', hintText: 'z. B. Technik, Verwaltung'),
            ),
            const SizedBox(height: 16),
            SegmentedButton<bool>(
              segments: const [
                ButtonSegment(value: false, label: Text('Eigene Gruppe'), icon: Icon(Icons.group_outlined)),
                ButtonSegment(value: true, label: Text('AD-Gruppe'), icon: Icon(Icons.domain)),
              ],
              selected: {ad},
              onSelectionChanged: (v) => setState(() => ad = v.first),
            ),
            const SizedBox(height: 12),
            Text(ad
                ? 'Mitglieder kommen aus der authentik-Gruppe. Neue warten auf Freischaltung; Rollen vergibst du in der App (Standard Bearbeiten).'
                : 'Du pflegst die Mitglieder selbst in der App.'),
            if (ad) ...[
              const SizedBox(height: 12),
              if (gruppen != null && gruppen!.isNotEmpty)
                DropdownButtonFormField<String>(
                  initialValue: gruppe,
                  decoration: const InputDecoration(labelText: 'AD-Gruppe'),
                  items: [for (final g in gruppen!) DropdownMenuItem(value: g, child: Text(g))],
                  onChanged: (v) => setState(() => gruppe = v),
                )
              else ...[
                if (gruppenFehler != null) Hinweis(gruppenFehler!, art: HinweisArt.warnung),
                TextField(controller: gruppeText, decoration: const InputDecoration(labelText: 'AD-Gruppe (Name in authentik)')),
              ],
            ],
            if (fehler != null) ...[const SizedBox(height: 12), Hinweis(fehler!, art: HinweisArt.fehler)],
          ]),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(c), child: const Text('Abbrechen')),
          FilledButton(
            key: const Key('tresor-anlegen'),
            onPressed: arbeitet
                ? null
                : () async {
                    final n = name.text.trim();
                    final g = ad ? (gruppe ?? gruppeText.text.trim()) : null;
                    if (n.isEmpty || (ad && (g == null || g.isEmpty))) {
                      setState(() => fehler = ad ? 'Bitte Name und AD-Gruppe angeben.' : 'Bitte einen Namen angeben.');
                      return;
                    }
                    setState(() => arbeitet = true);
                    try {
                      await d.tresorAnlegen(n, adGruppe: g);
                      if (c.mounted) Navigator.pop(c);
                    } catch (e) {
                      setState(() {
                        arbeitet = false;
                        fehler = TresorDienst.fehlerText(e);
                      });
                    }
                  },
            child: const Text('Anlegen'),
          ),
        ],
      ),
    ),
  );
  name.dispose();
  gruppeText.dispose();
}

/// AD-Gruppe verknüpfen, ändern oder lösen (Admin). Liefert true bei Änderung.
Future<bool> adGruppeDialog(BuildContext context, TresorDienst d, TresorInfo t) async {
  List<String> gruppen = const [];
  String? hinweis;
  try {
    gruppen = await d.adGruppen();
  } catch (e) {
    hinweis = 'AD-Gruppen lassen sich nicht laden (${TresorDienst.fehlerText(e)}). Gruppe von Hand eintragen.';
  }
  if (!context.mounted) return false;
  final text = TextEditingController(text: t.adGruppe ?? '');
  String? wahl = gruppen.contains(t.adGruppe) ? t.adGruppe : null;
  final r = await showDialog<(bool, String?)>(
    context: context,
    builder: (c) => StatefulBuilder(
      builder: (c, setState) => AlertDialog(
        title: const Text('AD-Gruppe verknüpfen'),
        content: SizedBox(
          width: 420,
          child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            const Text('Wer in der Gruppe ist, wird Mitglied (wartet auf Freischaltung). Wer die Gruppe verlässt, '
                'verliert den Zugriff; danach wird der Schlüssel gewechselt.'),
            const SizedBox(height: 12),
            if (hinweis != null) ...[Hinweis(hinweis, art: HinweisArt.warnung), const SizedBox(height: 8)],
            if (gruppen.isNotEmpty)
              DropdownButtonFormField<String>(
                initialValue: wahl,
                decoration: const InputDecoration(labelText: 'AD-Gruppe'),
                items: [for (final g in gruppen) DropdownMenuItem(value: g, child: Text(g))],
                onChanged: (v) => setState(() => wahl = v),
              )
            else
              TextField(controller: text, decoration: const InputDecoration(labelText: 'AD-Gruppe (Name in authentik)')),
          ]),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(c), child: const Text('Abbrechen')),
          if (t.adGruppe != null)
            TextButton(onPressed: () => Navigator.pop(c, (true, null)), child: const Text('Verknüpfung lösen')),
          FilledButton(
            onPressed: () {
              final g = gruppen.isNotEmpty ? wahl : text.text.trim();
              if (g != null && g.isNotEmpty) Navigator.pop(c, (true, g));
            },
            child: const Text('Verknüpfen'),
          ),
        ],
      ),
    ),
  );
  text.dispose();
  if (r == null || !context.mounted) return false;
  try {
    await d.adGruppeSetzen(t.id, r.$2);
    if (context.mounted) zeigeMeldung(context, r.$2 == null ? 'Verknüpfung gelöst.' : 'Mit «${r.$2}» verknüpft. Der Abgleich läuft.');
    return true;
  } catch (e) {
    if (context.mounted) zeigeMeldung(context, TresorDienst.fehlerText(e), fehler: true);
    return false;
  }
}

/// Person suchen und mit Rolle hinzufügen. Liefert true bei Erfolg.
Future<bool> personHinzufuegenDialog(BuildContext context, TresorDienst d, TresorInfo t, Set<String> schonDa) async {
  final suche = TextEditingController();
  var treffer = <Map<String, dynamic>>[];
  var rolle = Rolle.bearbeiten;
  Timer? warten;
  var arbeitet = false;
  String? fehler;
  final ok = await showDialog<bool>(
    context: context,
    builder: (c) => StatefulBuilder(
      builder: (c, setState) {
        Future<void> hinzufuegen(Map<String, dynamic> k) async {
          setState(() => arbeitet = true);
          try {
            await d.mitgliedHinzufuegen(t.id, k['id'] as String, rolle);
            if (c.mounted) Navigator.pop(c, true);
          } catch (e) {
            setState(() {
              arbeitet = false;
              fehler = TresorDienst.fehlerText(e);
            });
          }
        }

        return AlertDialog(
          title: const Text('Person hinzufügen'),
          content: SizedBox(
            width: 440,
            child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
              TextField(
                key: const Key('person-suche'),
                controller: suche,
                autofocus: true,
                decoration: const InputDecoration(labelText: 'Name suchen', prefixIcon: Icon(Icons.search)),
                onChanged: (v) {
                  warten?.cancel();
                  warten = Timer(const Duration(milliseconds: 300), () async {
                    try {
                      final r = await d.kontenSuchen(v.trim());
                      setState(() => treffer = r.where((k) => !schonDa.contains(k['id'])).toList());
                    } catch (e) {
                      setState(() => fehler = TresorDienst.fehlerText(e));
                    }
                  });
                },
              ),
              const SizedBox(height: 8),
              const Text('Nur Personen, die Rosenweg Passwort schon eingerichtet haben.'),
              const SizedBox(height: 12),
              DropdownButtonFormField<Rolle>(
                initialValue: rolle,
                decoration: const InputDecoration(labelText: 'Rolle'),
                items: [for (final r in Rolle.values) DropdownMenuItem(value: r, child: Text(r.text))],
                onChanged: (v) => setState(() => rolle = v ?? rolle),
              ),
              const SizedBox(height: 8),
              for (final k in treffer.take(8))
                ListTile(
                  leading: const Icon(Icons.person_outline),
                  title: Text(k['name'] as String? ?? ''),
                  trailing: FilledButton.tonal(onPressed: arbeitet ? null : () => hinzufuegen(k), child: const Text('Hinzufügen')),
                ),
              if (suche.text.trim().length >= 2 && treffer.isEmpty) const Text('Niemand gefunden.'),
              if (fehler != null) ...[const SizedBox(height: 8), Hinweis(fehler!, art: HinweisArt.fehler)],
            ]),
          ),
          actions: [TextButton(onPressed: () => Navigator.pop(c, false), child: const Text('Schliessen'))],
        );
      },
    ),
  );
  warten?.cancel();
  suche.dispose();
  return ok == true;
}
