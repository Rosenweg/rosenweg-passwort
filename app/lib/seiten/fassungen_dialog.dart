// SPDX-License-Identifier: GPL-3.0-or-later
import 'package:material_ui/material_ui.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import '../dienste/tresor_dienst.dart';
import '../werkzeuge.dart';

/// Frühere Fassungen eines Eintrags zeigen und eine davon wiederherstellen.
/// Gibt true zurück, wenn eine Fassung wiederhergestellt wurde.
Future<bool> fassungenZeigen(BuildContext context, TresorDienst d, EintragZustand z) async {
  final List<Fassung> liste;
  try {
    liste = await d.fassungen(z);
  } catch (f) {
    if (context.mounted) zeigeMeldung(context, TresorDienst.fehlerText(f), fehler: true);
    return false;
  }
  if (!context.mounted) return false;
  final gewaehlt = await showDialog<Fassung>(
    context: context,
    builder: (c) => AlertDialog(
      title: const Text('Frühere Fassungen'),
      content: SizedBox(
        width: 420,
        child: liste.isEmpty
            ? const Text('Es gibt keine früheren Fassungen, die sich öffnen lassen.')
            : ListView(shrinkWrap: true, children: [
                for (final f in liste)
                  ListTile(
                    key: Key('fassung-${f.version}'),
                    title: Text(f.eintrag.titel.isEmpty ? '(ohne Titel)' : f.eintrag.titel),
                    subtitle: Text([
                      if (f.eintrag.benutzer.isNotEmpty) f.eintrag.benutzer,
                      'gültig bis ${datumZeit(f.ersetzt)}',
                    ].join(' · ')),
                    trailing: !d.rolle.darfSchreiben
                        ? null
                        : TextButton(onPressed: () => Navigator.pop(c, f), child: const Text('Wiederherstellen')),
                  ),
              ]),
      ),
      actions: [TextButton(onPressed: () => Navigator.pop(c), child: const Text('Schliessen'))],
    ),
  );
  if (gewaehlt == null || !context.mounted) return false;
  try {
    final r = await d.fassungWiederherstellen(z, gewaehlt);
    if (context.mounted) {
      zeigeMeldung(context, r == Gespeichert.alsKopie
          ? 'Der Eintrag wurde inzwischen geändert; die frühere Fassung ist als Kopie gespeichert.'
          : 'Frühere Fassung wiederhergestellt.');
    }
    return true;
  } catch (f) {
    if (context.mounted) zeigeMeldung(context, TresorDienst.fehlerText(f), fehler: true);
    return false;
  }
}
