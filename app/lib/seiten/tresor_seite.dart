// SPDX-License-Identifier: GPL-3.0-or-later
import 'package:material_ui/material_ui.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import '../app_info.dart';
import '../dienste/tresor_dienst.dart';
import '../werkzeuge.dart';
import 'eintrag_seite.dart';
import 'einstellungen.dart';

class TresorSeite extends StatefulWidget {
  const TresorSeite({super.key, required this.dienst});
  final TresorDienst dienst;

  @override
  State<TresorSeite> createState() => _TresorSeiteState();
}

class _TresorSeiteState extends State<TresorSeite> {
  final _suche = TextEditingController();
  bool _papierkorb = false;

  TresorDienst get d => widget.dienst;

  @override
  void dispose() {
    _suche.dispose();
    super.dispose();
  }

  Future<void> _oeffnen(EintragZustand? z) async {
    await Navigator.push(context, MaterialPageRoute<void>(builder: (_) => EintragSeite(dienst: d, zustand: z)));
    if (mounted) setState(() {});
  }

  Future<void> _sync() async {
    try {
      await d.synchronisieren();
    } catch (e) {
      if (mounted) zeigeMeldung(context, TresorDienst.fehlerText(e), fehler: true);
    }
  }

  @override
  Widget build(BuildContext context) {
    final liste = d.eintraege(suche: _suche.text, papierkorb: _papierkorb);
    return Scaffold(
      appBar: AppBar(
        title: Text(_papierkorb ? 'Papierkorb' : d.tresorName),
        actions: [
          IconButton(tooltip: 'Aktualisieren', icon: const Icon(Icons.sync), onPressed: _sync),
          IconButton(
            key: const Key('papierkorb'),
            tooltip: _papierkorb ? 'Zurück zum Tresor' : 'Papierkorb',
            icon: Icon(_papierkorb ? Icons.lock_open : Icons.delete_outline),
            onPressed: () => setState(() => _papierkorb = !_papierkorb),
          ),
          IconButton(key: const Key('sperren'), tooltip: 'Sperren', icon: const Icon(Icons.lock_outline), onPressed: d.sperren),
          PopupMenuButton<String>(
            key: const Key('menue'),
            onSelected: (w) async {
              switch (w) {
                case 'einstellungen':
                  await zeigePasswortEinstellungen(context, d);
                case 'ueber':
                  await zeigeUeber(context, passwortApp);
                case 'abmelden':
                  d.abmelden();
              }
            },
            itemBuilder: (_) => [
              if (d.nutzerName.isNotEmpty) PopupMenuItem(enabled: false, child: Text(d.nutzerName)),
              const PopupMenuItem(value: 'einstellungen', child: Text('Einstellungen')),
              const PopupMenuItem(value: 'ueber', child: Text('Über Rosenweg Passwort')),
              const PopupMenuItem(value: 'abmelden', child: Text('Abmelden')),
            ],
          ),
        ],
      ),
      floatingActionButton: _papierkorb
          ? null
          : FloatingActionButton.extended(
              key: const Key('neu'),
              onPressed: () => _oeffnen(null),
              icon: const Icon(Icons.add),
              label: const Text('Neuer Eintrag'),
            ),
      body: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 840),
          child: Column(children: [
            if (!_papierkorb && d.passkeyGeraete.isEmpty && d.passkeys.verfuegbar)
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 12, 16, 0),
                child: Card(
                  child: ListTile(
                    leading: const Icon(Icons.fingerprint),
                    title: const Text('Passkey einrichten'),
                    subtitle: const Text('Dann entsperrst du den Tresor mit Fingerabdruck, Gesicht oder Geräte-PIN – ohne Code.'),
                    trailing: FilledButton(key: const Key('passkey-einrichten'), onPressed: () => passkeyEinrichten(context, d), child: const Text('Einrichten')),
                  ),
                ),
              ),
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 12, 16, 4),
              child: TextField(
                key: const Key('suche'),
                controller: _suche,
                onChanged: (_) => setState(() {}),
                decoration: InputDecoration(
                  prefixIcon: const Icon(Icons.search),
                  hintText: _papierkorb ? 'Im Papierkorb suchen' : 'Suchen (Titel, Benutzer, Adresse, Notiz)',
                  suffixIcon: _suche.text.isEmpty ? null : IconButton(icon: const Icon(Icons.clear), onPressed: () => setState(_suche.clear)),
                ),
              ),
            ),
            Expanded(
              child: liste.isEmpty
                  ? Center(child: Padding(
                      padding: const EdgeInsets.all(24),
                      child: Text(_suche.text.isNotEmpty ? 'Nichts gefunden.' : _papierkorb ? 'Der Papierkorb ist leer.' : 'Noch keine Einträge. Lege mit «Neuer Eintrag» den ersten an.',
                          textAlign: TextAlign.center),
                    ))
                  : ListView.separated(
                      padding: const EdgeInsets.only(bottom: 88),
                      itemCount: liste.length,
                      separatorBuilder: (_, _) => const Divider(height: 1),
                      itemBuilder: (_, i) => _zeile(liste[i]),
                    ),
            ),
          ]),
        ),
      ),
    );
  }

  Widget _zeile(EintragZustand z) {
    if (z.kaputt) {
      return const ListTile(
        leading: Icon(Icons.error_outline),
        title: Text('Eintrag lässt sich nicht öffnen'),
        subtitle: Text('Er wurde verändert oder gehört zu einem anderen Schlüssel.'),
      );
    }
    final e = z.eintrag!;
    final unter = [if (e.benutzer.isNotEmpty) e.benutzer, if (e.urls.isNotEmpty) Uri.tryParse(e.urls.first)?.host ?? e.urls.first]
        .where((s) => s.isNotEmpty).join(' · ');
    return ListTile(
      leading: CircleAvatar(child: Text(e.titel.isEmpty ? '?' : e.titel.characters.first.toUpperCase())),
      title: Text(e.titel),
      subtitle: unter.isEmpty ? null : Text(unter),
      onTap: _papierkorb ? null : () => _oeffnen(z),
      trailing: _papierkorb
          ? TextButton(
              onPressed: () async {
                try {
                  await d.ausPapierkorb(z);
                } catch (f) {
                  if (mounted) zeigeMeldung(context, TresorDienst.fehlerText(f), fehler: true);
                }
                if (mounted) setState(() {});
              },
              child: const Text('Wiederherstellen'),
            )
          : Row(mainAxisSize: MainAxisSize.min, children: [
              if (e.benutzer.isNotEmpty)
                IconButton(tooltip: 'Benutzername kopieren', icon: const Icon(Icons.person_outline), onPressed: () => kopieren(context, e.benutzer, 'Benutzername')),
              if (e.passwort.isNotEmpty)
                IconButton(tooltip: 'Passwort kopieren', icon: const Icon(Icons.key_outlined), onPressed: () => kopieren(context, e.passwort, 'Passwort')),
            ]),
    );
  }
}
