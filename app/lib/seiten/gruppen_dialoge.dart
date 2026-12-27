// SPDX-License-Identifier: GPL-3.0-or-later
//
// Dialoge für Gruppentresore: Freischalten mit Prüfcode, «diese Passwörter
// ändern», Tresor anlegen (eigene Gruppe, verwalteter AD-Tresor), alte
// AD-Verknüpfung lösen, Person hinzufügen.
import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import '../dienste/api.dart';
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
    final entfernt = w.entscheid == Freischaltung.entfernt;
    final gesperrt = w.entscheid == Freischaltung.sperren || entfernt;
    final warnung = w.entscheid == Freischaltung.warnungNeuerSchluessel;
    final ok = await showDialog<bool>(
      context: context,
      builder: (c) => AlertDialog(
        title: Text(entfernt
            ? 'Von Ihnen entfernt'
            : gesperrt
            ? 'Schlüssel stimmt nicht'
            : '${w.mitglied.name} freischalten?'),
        content: SingleChildScrollView(
          child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            Text('${w.mitglied.name} wartet auf Zugriff zum Tresor «${w.tresor.anzeigeName}».'),
            const SizedBox(height: 12),
            if (entfernt)
              const Hinweis('Sie haben diese Person (oder diesen Schlüssel) selbst aus dem Tresor entfernt. Der Server meldet sie '
                  'trotzdem wieder als wartend – das kann ein Angriff sein. Nicht freischalten. Soll sie wirklich wieder hinein: '
                  'in der Mitgliederliste entfernen und neu hinzufügen (das stellt eine neue Einladung aus).', art: HinweisArt.fehler)
            else if (gesperrt)
              const Hinweis('Der Schlüssel dieser Person passt nicht zu dem, den die App schon kennt, oder ist ungültig. '
                  'Das darf nicht vorkommen – bitte Technik melden. Nicht freischalten.', art: HinweisArt.fehler)
            else ...[
              if (w.eingeladen == null) ...[
                const Hinweis('Niemand, dem die App in diesem Tresor vertraut, hat diese Person eingeladen. Fragen Sie bei den '
                    'Verwaltern nach, ob sie wirklich in diesen Tresor gehört, bevor Sie freischalten.', art: HinweisArt.warnung),
                const SizedBox(height: 12),
              ] else ...[
                Text('Eingeladen von ${w.eingeladen!.isEmpty ? 'einem Verwalter' : w.eingeladen}.'),
                const SizedBox(height: 12),
              ],
              if (warnung) ...[
                const Hinweis('Achtung: Diese Person hat einen neuen Schlüssel (Konto zurückgesetzt). Fragen Sie sie persönlich '
                    'oder am Telefon, ob das stimmt, bevor Sie freischalten.', art: HinweisArt.warnung),
                const SizedBox(height: 12),
              ],
              Text('Vergleichen Sie diesen Prüfcode mit ${w.mitglied.name} (persönlich oder am Telefon). '
                  'Die Person findet ihn in Rosenweg Passwort unter «Einstellungen», Abschnitt «Mein Prüfcode».'),
              const SizedBox(height: 12),
              PruefcodeAnzeige(w.pruefcode),
              const SizedBox(height: 12),
              const Text('Stimmt er nicht überein, schalten Sie nicht frei – sonst könnte jemand anderes mitlesen.'),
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
            if (e.serverWiderspruch != null) ...[const SizedBox(height: 12), Hinweis(e.serverWiderspruch!, art: HinweisArt.warnung)],
            if (e.verworfen.isNotEmpty) ...[
              const SizedBox(height: 12),
              Hinweis(
                'Beim Wechsel liess sich mit dem alten Schlüssel nicht alles öffnen. Verworfen (unlesbare Einträge liegen im Papierkorb, '
                'ältere lesbare Fassungen bleiben): ${e.verworfen.join('; ')}',
                art: HinweisArt.fehler,
              ),
            ],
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

/// Gruppentresor mit eigener Mitgliederliste anlegen (Admin).
Future<void> tresorAnlegenDialog(BuildContext context, TresorDienst d) async {
  final name = TextEditingController();
  var arbeitet = false;
  String? fehler;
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
              decoration: const InputDecoration(labelText: 'Name des Tresors', hintText: 'z. B. Vorstand, Feriendienst'),
            ),
            const SizedBox(height: 12),
            const Text('Sie pflegen die Mitglieder selbst in der App. Niemand sonst – auch kein Dienst – kann diesen Tresor lesen. '
                'Für eine AD-Gruppe: «Verwalteten AD-Tresor anlegen».'),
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
                    if (n.isEmpty) {
                      setState(() => fehler = 'Bitte einen Namen angeben.');
                      return;
                    }
                    setState(() => arbeitet = true);
                    try {
                      await d.tresorAnlegen(n);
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
}

/// Verwalteten AD-Tresor anlegen (Admin): nur die AD-Gruppe. Den Schlüssel
/// erzeugt der Tresor-Dienst; wer anlegt, wird dadurch nicht Mitglied.
Future<bool> verwaltetAnlegenDialog(BuildContext context, TresorDienst d) async {
  final gruppeText = TextEditingController();
  String? gruppe;
  List<String>? gruppen;
  String? gruppenFehler;
  var arbeitet = false;
  String? fehler;
  final ok = await showDialog<bool>(
    context: context,
    builder: (c) => StatefulBuilder(
      builder: (c, setState) {
        if (gruppen == null && gruppenFehler == null) {
          d.adGruppen().then((g) {
            if (c.mounted) setState(() => gruppen = g);
          }).catchError((Object e) {
            if (c.mounted) {
              setState(() => gruppenFehler = 'AD-Gruppen lassen sich nicht laden (${TresorDienst.fehlerText(e)}). Gruppe von Hand eintragen.');
            }
          });
          gruppen = const [];
        }
        return AlertDialog(
          title: const Text('Verwalteten AD-Tresor anlegen'),
          content: SizedBox(
            width: 460,
            child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
              const Text('Mitglieder sind alle Personen der AD-Gruppe in authentik (Rolle Bearbeiten). Der Tresor-Dienst '
                  'erzeugt den Schlüssel, gibt neuen Mitgliedern Zugang und wechselt den Schlüssel, wenn jemand austritt.'),
              const SizedBox(height: 8),
              const Hinweis('Diesen Tresor kann der Tresor-Dienst lesen. Für Passwörter, die nur bestimmte Personen sehen '
                  'dürfen, einen Gruppentresor mit eigener Mitgliederliste verwenden.', art: HinweisArt.warnung),
              const SizedBox(height: 12),
              if (gruppen != null && gruppen!.isNotEmpty)
                DropdownButtonFormField<String>(
                  key: const Key('verwaltet-gruppe'),
                  initialValue: gruppe,
                  decoration: const InputDecoration(labelText: 'AD-Gruppe'),
                  items: [for (final g in gruppen!) DropdownMenuItem(value: g, child: Text(g))],
                  onChanged: (v) => setState(() => gruppe = v),
                )
              else ...[
                if (gruppenFehler != null) Hinweis(gruppenFehler!, art: HinweisArt.warnung),
                TextField(
                  key: const Key('verwaltet-gruppe-text'),
                  controller: gruppeText,
                  decoration: const InputDecoration(labelText: 'AD-Gruppe (Name in authentik)'),
                ),
              ],
              const SizedBox(height: 8),
              const Text('Sie werden dadurch nicht Mitglied (ausser Sie sind in der Gruppe).'),
              if (fehler != null) ...[const SizedBox(height: 12), Hinweis(fehler!, art: HinweisArt.fehler)],
            ]),
          ),
          actions: [
            TextButton(onPressed: () => Navigator.pop(c, false), child: const Text('Abbrechen')),
            FilledButton(
              key: const Key('verwaltet-anlegen'),
              onPressed: arbeitet
                  ? null
                  : () async {
                      final g = (gruppe ?? gruppeText.text).trim();
                      if (g.isEmpty) {
                        setState(() => fehler = 'Bitte die AD-Gruppe angeben.');
                        return;
                      }
                      setState(() => arbeitet = true);
                      try {
                        await d.verwaltetAnlegen(g);
                        if (c.mounted) Navigator.pop(c, true);
                      } catch (e) {
                        setState(() {
                          arbeitet = false;
                          fehler = e is AntwortFehler && e.fehler == 'gruppe_vergeben'
                              ? 'Für diese AD-Gruppe gibt es schon einen verwalteten Tresor.'
                              : TresorDienst.fehlerText(e);
                        });
                      }
                    },
              child: const Text('Anlegen'),
            ),
          ],
        );
      },
    ),
  );
  gruppeText.dispose();
  return ok == true;
}

/// Alte AD-Verknüpfung (Etappe 2) lösen (Admin). Neue AD-Verknüpfungen gibt es
/// nur noch als verwaltete Tresore. Liefert true bei Änderung.
Future<bool> adGruppeLoesenDialog(BuildContext context, TresorDienst d, TresorInfo t) async {
  final ok = await showDialog<bool>(
    context: context,
    builder: (c) => AlertDialog(
      title: const Text('AD-Verknüpfung lösen'),
      content: SizedBox(
        width: 420,
        child: Text('Der Tresor ist mit der AD-Gruppe «${t.adGruppe}» verknüpft. Neue AD-Tresore verwaltet der '
            'Tresor-Dienst; diese Verknüpfung lässt sich nur noch lösen. Danach pflegen Sie die Mitglieder selbst – '
            'wer jetzt drin ist, bleibt drin.'),
      ),
      actions: [
        TextButton(onPressed: () => Navigator.pop(c, false), child: const Text('Abbrechen')),
        FilledButton(onPressed: () => Navigator.pop(c, true), child: const Text('Verknüpfung lösen')),
      ],
    ),
  );
  if (ok != true || !context.mounted) return false;
  try {
    await d.adGruppeLoesen(t.id);
    if (context.mounted) zeigeMeldung(context, 'Verknüpfung gelöst.');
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
