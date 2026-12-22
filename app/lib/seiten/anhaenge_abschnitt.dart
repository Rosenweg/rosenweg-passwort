// SPDX-License-Identifier: GPL-3.0-or-later
//
// Anhänge eines Eintrags (Etappe 4b): Liste, hinzufügen, öffnen, speichern,
// löschen (Papierkorb, zurückholen, endgültig löschen). Ver- und entschlüsselt wird im TresorDienst; hier liegt die Datei
// nur im Speicher, bis sie angezeigt oder an das System übergeben ist.
import 'package:material_ui/material_ui.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import '../dienste/anhaenge.dart';
import '../dienste/tresor_dienst.dart';
import '../werkzeuge.dart';

class AnhaengeAbschnitt extends StatefulWidget {
  const AnhaengeAbschnitt({super.key, required this.dienst, required this.zustand, this.nurLesen = false});
  final TresorDienst dienst;
  final EintragZustand zustand;
  final bool nurLesen;

  @override
  State<AnhaengeAbschnitt> createState() => _AnhaengeAbschnittState();
}

class _AnhaengeAbschnittState extends State<AnhaengeAbschnitt> {
  /// Läuft gerade etwas (Anhang-ID bzw. «neu»)?
  String? _arbeitet;

  TresorDienst get d => widget.dienst;

  @override
  void initState() {
    super.initState();
    d.addListener(_neu);
  }

  @override
  void dispose() {
    d.removeListener(_neu);
    super.dispose();
  }

  void _neu() {
    if (mounted) setState(() {});
  }

  Future<void> _mit(String was, Future<void> Function() f) async {
    setState(() => _arbeitet = was);
    try {
      await f();
    } catch (e) {
      if (mounted) zeigeMeldung(context, TresorDienst.fehlerText(e), fehler: true);
    } finally {
      if (mounted) setState(() => _arbeitet = null);
    }
  }

  Future<void> _hinzufuegen() async {
    final dateien = await dateienWaehlen(context, mehrere: true, hoechstens: d.anhangMax, titel: 'Anhang wählen');
    if (dateien.isEmpty || !mounted) return;
    await _mit('neu', () async {
      for (final f in dateien) {
        await d.anhangHochladen(widget.zustand, name: f.name, typ: f.typ, datei: f.bytes);
      }
      if (mounted) zeigeMeldung(context, dateien.length == 1 ? '«${dateien.first.name}» angehängt.' : '${dateien.length} Dateien angehängt.');
    });
  }

  Future<void> _oeffnen(AnhangKopf a) => _mit(a.id, () async {
    final bytes = await d.anhangLaden(a);
    if (!mounted) return;
    final datei = DateiDaten(name: a.name, bytes: bytes, typ: a.typ);
    if (a.bild) {
      await _bildZeigen(datei);
    } else {
      await dateiOeffnen(context, datei);
    }
  });

  Future<void> _speichern(AnhangKopf a) => _mit(a.id, () async {
    final bytes = await d.anhangLaden(a);
    if (mounted) await dateiSpeichern(context, DateiDaten(name: a.name, bytes: bytes, typ: a.typ));
  });

  Future<void> _loeschen(AnhangKopf a) => _mit(a.id, () async {
    await d.anhangLoeschen(a);
    if (mounted) zeigeMeldung(context, '«${a.name}» liegt im Papierkorb (${d.anhangPapierkorbTage} Tage).');
  });

  Future<void> _wiederherstellen(AnhangKopf a) => _mit(a.id, () => d.anhangWiederherstellen(a));

  Future<void> _endgueltig(AnhangKopf a) async {
    if (!await frage(context, 'Endgültig löschen?', '«${a.name}» wird für alle Mitglieder des Tresors gelöscht. Das lässt sich nicht rückgängig machen.',
        ja: 'Endgültig löschen', gefaehrlich: true)) {
      return;
    }
    await _mit(a.id, () => d.anhangEndgueltigLoeschen(a));
  }

  /// Tage bis zum endgültigen Löschen durch den Server.
  String _bleibt(AnhangKopf a) {
    final rest = d.anhangPapierkorbTage - DateTime.now().difference(a.geloescht!).inDays;
    return rest <= 1 ? 'wird bald endgültig gelöscht' : 'noch $rest Tage';
  }

  /// Bilder direkt in der App zeigen (ohne Umweg über eine Datei im Cache).
  Future<void> _bildZeigen(DateiDaten datei) => showDialog<void>(
    context: context,
    builder: (c) => Dialog(
      child: Column(mainAxisSize: MainAxisSize.min, children: [
        ListTile(
          title: Text(datei.name, overflow: TextOverflow.ellipsis),
          trailing: Row(mainAxisSize: MainAxisSize.min, children: [
            IconButton(tooltip: 'Speichern', icon: const Icon(Icons.download_outlined), onPressed: () => dateiSpeichern(c, datei)),
            IconButton(tooltip: 'Schliessen', icon: const Icon(Icons.close), onPressed: () => Navigator.pop(c)),
          ]),
        ),
        Flexible(
          child: InteractiveViewer(
            child: Image.memory(datei.bytes, fit: BoxFit.contain,
                errorBuilder: (_, _, _) => const Padding(padding: EdgeInsets.all(24), child: Text('Das Bild lässt sich nicht anzeigen.'))),
          ),
        ),
      ]),
    ),
  );

  IconData _symbol(AnhangKopf a) => a.kaputt
      ? Icons.broken_image_outlined
      : a.bild
          ? Icons.image_outlined
          : a.typ == 'application/pdf'
              ? Icons.picture_as_pdf_outlined
              : Icons.insert_drive_file_outlined;

  @override
  Widget build(BuildContext context) {
    if (!d.anhaengeMoeglich) return const SizedBox.shrink();
    final liste = d.anhaengeVon(widget.zustand.id);
    final papierkorb = d.anhaengeImPapierkorb(widget.zustand.id);
    final darf = !widget.nurLesen && widget.zustand.geloescht == null;
    if (liste.isEmpty && papierkorb.isEmpty && !darf) return const SizedBox.shrink();
    return Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
      const SizedBox(height: 20),
      Row(children: [
        Expanded(child: Text(liste.isEmpty ? 'Anhänge' : 'Anhänge (${liste.length})', style: Theme.of(context).textTheme.titleMedium)),
        if (darf)
          TextButton.icon(
            key: const Key('anhang-hinzufuegen'),
            onPressed: _arbeitet != null || liste.length >= TresorDienst.anhaengeJeEintrag ? null : _hinzufuegen,
            icon: _arbeitet == 'neu'
                ? const SizedBox.square(dimension: 18, child: CircularProgressIndicator(strokeWidth: 2))
                : const Icon(Icons.attach_file),
            label: const Text('Datei anhängen'),
          ),
      ]),
      if (liste.isEmpty)
        Padding(
          padding: const EdgeInsets.only(top: 4),
          child: Text('Dateien wie Ausweis-Scans oder Verträge, Ende-zu-Ende verschlüsselt (höchstens ${groesseText(d.anhangMax)} je Datei).',
              style: Theme.of(context).textTheme.bodySmall),
        ),
      for (final a in liste)
        ListTile(
          key: Key('anhang-${a.id}'),
          contentPadding: EdgeInsets.zero,
          leading: Icon(_symbol(a)),
          title: Text(a.name, overflow: TextOverflow.ellipsis),
          subtitle: Text([
            if (!a.kaputt) groesseText(a.groesse),
            if (a.erstellt != null) datumZeit(a.erstellt!),
          ].join(' · ')),
          onTap: a.kaputt || _arbeitet != null ? null : () => _oeffnen(a),
          trailing: _arbeitet == a.id
              ? const SizedBox.square(dimension: 24, child: CircularProgressIndicator(strokeWidth: 2))
              : Row(mainAxisSize: MainAxisSize.min, children: [
                  if (!a.kaputt)
                    IconButton(tooltip: 'Speichern', icon: const Icon(Icons.download_outlined), onPressed: _arbeitet != null ? null : () => _speichern(a)),
                  if (darf || (!widget.nurLesen && a.kaputt))
                    IconButton(
                      key: Key('anhang-loeschen-${a.id}'),
                      tooltip: 'Löschen',
                      icon: const Icon(Icons.delete_outline),
                      onPressed: _arbeitet != null ? null : () => _loeschen(a),
                    ),
                ]),
        ),
      if (papierkorb.isNotEmpty)
        ExpansionTile(
          key: const Key('anhang-papierkorb'),
          tilePadding: EdgeInsets.zero,
          leading: const Icon(Icons.delete_sweep_outlined),
          title: Text('Papierkorb (${papierkorb.length})'),
          subtitle: Text('Nach ${d.anhangPapierkorbTage} Tagen endgültig gelöscht; zählt bis dahin zum belegten Platz.'),
          children: [
            for (final a in papierkorb)
              ListTile(
                key: Key('anhang-geloescht-${a.id}'),
                contentPadding: EdgeInsets.zero,
                leading: Icon(_symbol(a)),
                title: Text(a.name, overflow: TextOverflow.ellipsis),
                subtitle: Text(['gelöscht ${datumZeit(a.geloescht!)}', _bleibt(a)].join(' · ')),
                trailing: widget.nurLesen
                    ? null
                    : _arbeitet == a.id
                    ? const SizedBox.square(dimension: 24, child: CircularProgressIndicator(strokeWidth: 2))
                    : Row(mainAxisSize: MainAxisSize.min, children: [
                        if (darf && !a.kaputt)
                          IconButton(
                            key: Key('anhang-zurueck-${a.id}'),
                            tooltip: 'Zurückholen',
                            icon: const Icon(Icons.restore_from_trash_outlined),
                            onPressed: _arbeitet != null ? null : () => _wiederherstellen(a),
                          ),
                        IconButton(
                          key: Key('anhang-endgueltig-${a.id}'),
                          tooltip: 'Endgültig löschen',
                          icon: const Icon(Icons.delete_forever_outlined),
                          onPressed: _arbeitet != null ? null : () => _endgueltig(a),
                        ),
                      ]),
              ),
          ],
        ),
      if (darf && (liste.isNotEmpty || papierkorb.isNotEmpty))
        Text('Belegt im Tresor: ${groesseText(d.anhangBelegt)} von ${groesseText(d.anhangQuote)}', style: Theme.of(context).textTheme.bodySmall),
    ]);
  }
}
