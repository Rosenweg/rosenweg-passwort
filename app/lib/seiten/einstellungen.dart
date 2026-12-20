// SPDX-License-Identifier: GPL-3.0-or-later
import 'package:material_ui/material_ui.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import '../app_info.dart';
import '../dienste/passkey.dart';
import '../dienste/tresor_dienst.dart';
import '../werkzeuge.dart';
import 'code_pdf.dart';
import 'gruppen_dialoge.dart';

/// Sperrzeit in Minuten (nur für diese Sitzung; Standard 5).
final ValueNotifier<int> sperrMinuten = ValueNotifier(5);

Future<void> passkeyEinrichten(BuildContext context, TresorDienst d) async {
  try {
    await d.passkeyEinrichten('Passkey im Browser');
    if (context.mounted) zeigeMeldung(context, 'Passkey eingerichtet. Ab jetzt entsperrst du damit.');
  } on PasskeyFehler catch (e) {
    if (context.mounted) zeigeMeldung(context, e.meldung, fehler: true);
  } catch (e) {
    if (context.mounted) zeigeMeldung(context, TresorDienst.fehlerText(e), fehler: true);
  }
}

Future<void> zeigePasswortEinstellungen(BuildContext context, TresorDienst d) => Navigator.push(
  context,
  MaterialPageRoute<void>(
    builder: (_) => ListenableBuilder(
      listenable: d,
      builder: (context, _) => RosenwegEinstellungenSeite(app: passwortApp, abschnitte: [
        EinstellungsAbschnitt(
          titel: 'Geräte und Passkeys',
          symbol: Icons.devices,
          erklaerung: 'Damit öffnest du deinen Tresor. Geräte mit «Rosenweg-Konto» entsperren nach einer frischen '
              'Anmeldung bei authentik. Entferne Geräte, die du nicht mehr hast.',
          zeilen: [
            for (final g in d.geraete)
              ListTile(
                key: Key('geraet-${g['id']}'),
                leading: Icon(switch (g['art']) {
                  'passkey' => Icons.fingerprint,
                  'konto' => Icons.computer,
                  _ => Icons.smartphone,
                }),
                title: Text([
                  (g['name'] as String?)?.isNotEmpty == true ? g['name'] as String : 'Gerät',
                  if (g['id'] == d.diesesGeraet) '(dieses Gerät)',
                ].join(' ')),
                subtitle: Text([
                  switch (g['art']) {
                    'passkey' => 'Passkey',
                    'konto' => 'Rosenweg-Konto',
                    _ => 'App',
                  },
                  'zuletzt benutzt ${datumZeit(DateTime.parse(g['zuletztGesehen'] as String).toLocal())}',
                ].join(' · ')),
                trailing: IconButton(
                  tooltip: 'Entfernen',
                  icon: const Icon(Icons.delete_outline),
                  onPressed: () async {
                    final text = g['art'] == 'konto'
                        ? 'Auf diesem Gerät lässt sich der Tresor danach nicht mehr mit dem Rosenweg-Konto entsperren '
                              '(der Server löscht seine Hälfte des Schlüssels).'
                        : 'Mit diesem Passkey bzw. Gerät lässt sich der Tresor danach nicht mehr öffnen.';
                    if (!await frage(context, 'Entfernen?', text, ja: 'Entfernen', gefaehrlich: true)) {
                      return;
                    }
                    try {
                      await d.geraetEntfernen(g['id'] as String);
                    } catch (e) {
                      if (context.mounted) zeigeMeldung(context, TresorDienst.fehlerText(e), fehler: true);
                    }
                  },
                ),
              ),
            if (d.geraeteSchluessel.verfuegbar)
              SwitchListTile(
                key: const Key('geraet-persoenlich'),
                secondary: const Icon(Icons.person_outline),
                title: const Text('Das ist mein persönliches Gerät'),
                subtitle: const Text('Dann entsperrst du in diesem Browser mit deinem Rosenweg-Konto. Auf geteilten '
                    'oder fremden Geräten ausschalten: Die App legt dann hier nichts ab.'),
                value: d.diesesGeraet != null || d.persoenlichesGeraet == true,
                onChanged: (an) async {
                  try {
                    await d.persoenlichSetzen(an);
                    if (an && d.diesesGeraet == null && context.mounted) {
                      zeigeMeldung(context, 'Dieses Gerät liess sich nicht einrichten.', fehler: true);
                    }
                  } catch (e) {
                    if (context.mounted) zeigeMeldung(context, TresorDienst.fehlerText(e), fehler: true);
                  }
                },
              ),
            if (d.geraete.isEmpty) const ListTile(title: Text('Noch keine. Ohne Gerät oder Passkey brauchst du zum Entsperren den Wiederherstellungscode.')),
            if (d.passkeys.verfuegbar)
              EinstellungsLink(titel: 'Passkey hinzufügen', symbol: Icons.add, onTap: () => passkeyEinrichten(context, d)),
          ],
        ),
        EinstellungsAbschnitt(
          titel: 'Mein Prüfcode',
          symbol: Icons.verified_user_outlined,
          erklaerung: 'Wer dich für einen Gruppentresor freischaltet, vergleicht diesen Code mit dir – '
              'persönlich oder am Telefon. So kann niemand einen falschen Schlüssel unterschieben.',
          zeilen: [
            Padding(padding: const EdgeInsets.all(16), child: PruefcodeAnzeige(d.meinPruefcode)),
          ],
        ),
        EinstellungsAbschnitt(
          titel: 'Wiederherstellungscode',
          symbol: Icons.receipt_long_outlined,
          erklaerung: 'Erstellst du einen neuen Code, gilt der alte nicht mehr.',
          zeilen: [
            EinstellungsLink(titel: 'Neuen Code erstellen', symbol: Icons.autorenew, onTap: () => _neuerCode(context, d)),
          ],
        ),
        EinstellungsAbschnitt(
          titel: 'Sicherheit',
          symbol: Icons.lock_clock_outlined,
          zeilen: [
            ValueListenableBuilder(
              valueListenable: sperrMinuten,
              builder: (_, m, _) => EinstellungsAuswahl<int>(
                titel: 'Automatisch sperren',
                untertitel: 'Nach so langer Zeit ohne Bedienung wird der Tresor gesperrt.',
                wert: m,
                optionen: const {1: 'nach 1 Minute', 5: 'nach 5 Minuten', 15: 'nach 15 Minuten', 60: 'nach 1 Stunde'},
                onChanged: (v) => sperrMinuten.value = v,
              ),
            ),
            EinstellungsLink(titel: 'Protokoll', untertitel: 'Was mit deinem Konto passiert ist (ohne Inhalte)', symbol: Icons.history,
                onTap: () => _protokoll(context, d)),
          ],
        ),
      ]),
    ),
  ),
);

Future<void> _neuerCode(BuildContext context, TresorDienst d) async {
  if (!await frage(context, 'Neuer Wiederherstellungscode', 'Der bisherige Code gilt danach nicht mehr. Weiter?', ja: 'Neuen Code erstellen')) return;
  try {
    final code = await d.neuerCode();
    if (!context.mounted) return;
    await showDialog<void>(
      context: context,
      barrierDismissible: false,
      builder: (c) => AlertDialog(
        title: const Text('Dein neuer Code'),
        content: Column(mainAxisSize: MainAxisSize.min, children: [
          const Text('Drucke ihn aus oder schreibe ihn ab. Der alte Code gilt nicht mehr.'),
          const SizedBox(height: 12),
          Semantics(
            label: 'Neuer Wiederherstellungscode: $code',
            child: ExcludeSemantics(
              child: SelectableText(code, key: const Key('neuer-code'),
                  style: const TextStyle(fontFamily: 'monospace', fontSize: 18, fontWeight: FontWeight.bold)),
            ),
          ),
        ]),
        actions: [
          TextButton(
            onPressed: () async {
              final pdf = await codeBlatt(code: code, name: d.nutzerName, datum: DateTime.now());
              if (c.mounted) await dateiSpeichern(c, DateiDaten(name: 'Rosenweg-Passwort-Wiederherstellungscode.pdf', bytes: pdf));
            },
            child: const Text('Als PDF'),
          ),
          FilledButton(onPressed: () => Navigator.pop(c), child: const Text('Aufbewahrt')),
        ],
      ),
    );
  } catch (e) {
    if (context.mounted) zeigeMeldung(context, TresorDienst.fehlerText(e), fehler: true);
  }
}

const _aktionen = {
  'konto_eingerichtet': 'Tresor eingerichtet',
  'geraet_angemeldet': 'Gerät/Passkey hinzugefügt',
  'konto_entsperrt': 'Mit dem Rosenweg-Konto entsperrt',
  'freigabe_angefragt': 'Neues Gerät hat um Freigabe gebeten',
  'freigabe_erteilt': 'Neues Gerät freigegeben',
  'freigabe_abgelehnt': 'Freigabe abgelehnt oder abgebrochen',
  'geraet_entfernt': 'Gerät/Passkey entfernt',
  'wiederherstellungscode_neu': 'Neuer Wiederherstellungscode',
  'eintrag_angelegt': 'Eintrag angelegt',
  'eintrag_geaendert': 'Eintrag geändert',
  'eintrag_geloescht': 'Eintrag in den Papierkorb',
  'eintrag_wiederhergestellt': 'Eintrag wiederhergestellt',
  'konto_zurueckgesetzt': 'Konto zurückgesetzt',
  'tresor_angelegt': 'Gruppentresor angelegt',
  'tresor_umbenannt': 'Tresor umbenannt',
  'mitglied_hinzugefuegt': 'Mitglied hinzugefügt',
  'mitglied_entfernt': 'Mitglied entfernt',
  'rolle_geaendert': 'Rolle geändert',
  'freigeschaltet': 'Jemanden freigeschaltet',
  'schluessel_gewechselt': 'Tresorschlüssel gewechselt',
  'ad_gruppe_geaendert': 'AD-Gruppe geändert',
};

Future<void> _protokoll(BuildContext context, TresorDienst d) async {
  try {
    final p = await d.api.protokoll();
    if (!context.mounted) return;
    await Navigator.push(context, MaterialPageRoute<void>(builder: (_) => Scaffold(
      appBar: AppBar(title: const Text('Protokoll')),
      body: ListView(children: [
        for (final e in p)
          ListTile(
            title: Text(_aktionen[e['aktion']] ?? e['aktion'] as String),
            subtitle: Text(datumZeit(DateTime.parse(e['zeit'] as String).toLocal())),
          ),
      ]),
    )));
  } catch (e) {
    if (context.mounted) zeigeMeldung(context, TresorDienst.fehlerText(e), fehler: true);
  }
}
