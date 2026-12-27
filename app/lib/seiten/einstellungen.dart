// SPDX-License-Identifier: GPL-3.0-or-later
import 'package:material_ui/material_ui.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import '../app_info.dart';
import '../dienste/desktop_umgebung.dart';
import '../dienste/geraet_kanal.dart';
import '../dienste/passkey.dart';
import '../dienste/schnellsuche.dart';
import '../dienste/tresor_dienst.dart';
import 'pin_dialog.dart';
import '../werkzeuge.dart';
import 'code_pdf.dart';
import 'gruppen_dialoge.dart';
import 'passkeys_abschnitt.dart';

/// Sperrzeit ohne Bedienung in Minuten (Standard 5). Im Browser nur für diese
/// Sitzung, in der App gemerkt.
final ValueNotifier<int> sperrMinuten = ValueNotifier(5);

/// App: so lange darf die App im Hintergrund sein, bevor sie sperrt (Minuten,
/// 0 = sofort; Standard 5). Gemerkt.
final ValueNotifier<int> hintergrundMinuten = ValueNotifier(5);

/// App: gemerkte Sperrzeiten laden und Änderungen merken (Android über den
/// Kanal, Computer in der Datei der App-Einstellungen von rosenweg_basis).
Future<void> sperrEinstellungenLaden() async {
  final k = GeraetKanal.android;
  if (k != null) {
    Future<void> verbinden(ValueNotifier<int> n, String schluessel) async {
      n.value = int.tryParse(await k.wert(schluessel) ?? '') ?? n.value;
      n.addListener(() => k.wertSetzen(schluessel, '${n.value}'));
    }

    await verbinden(sperrMinuten, 'sperrMinuten');
    await verbinden(hintergrundMinuten, 'hintergrundMinuten');
    return;
  }
  if (DesktopUmgebung.aktuell == null) return;
  try {
    final a = await AppSpeicher.app();
    Future<void> verbinden(ValueNotifier<int> n, String schluessel) async {
      final w = await a.lesen(schluessel);
      if (w is int) n.value = w;
      n.addListener(() => a.schreiben(schluessel, n.value));
    }

    await verbinden(sperrMinuten, 'sperrMinuten');
    await verbinden(hintergrundMinuten, 'hintergrundMinuten');
  } catch (_) {
    // ohne Ablage: Standardwerte bis zum Programmende
  }
}

Future<void> passkeyEinrichten(BuildContext context, TresorDienst d) async {
  try {
    await d.passkeyEinrichten('Passkey im Browser');
    if (context.mounted) zeigeMeldung(context, 'Passkey eingerichtet. Ab jetzt entsperren Sie damit.');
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
          erklaerung: 'Damit öffnen Sie Ihren Tresor. Geräte mit «Rosenweg-Konto» entsperren nach einer frischen '
              'Anmeldung bei authentik, Handys und Computer mit «App» mit der Abfrage des Systems (Bildschirmsperre, '
              'Touch ID, Windows Hello). Entfernen Sie Geräte, die Sie nicht mehr haben: Diese lassen sich danach nicht mehr entsperren.',
          zeilen: [
            // Sechste Prüfung: Konto mit authentik verbinden (Bindung), sonst gibt der Tresor-Dienst keinen Zugang.
            if (d.bindungFehlt || d.bindungMeldung != null)
              ListTile(
                key: const Key('bindung-holen'),
                leading: const Icon(Icons.link),
                title: Text(d.bindungFehlt ? 'Mit authentik verbinden' : 'Verbindung mit authentik'),
                subtitle: Text([
                  if (d.bindungFehlt)
                    'Ihr Konto ist noch nicht mit Ihrer authentik-Anmeldung verbunden. Ohne diese Verbindung gibt Ihnen '
                        'der Tresor-Dienst keinen Zugang zu neuen AD-Tresoren, und ein Admin kann Ihren Schlüssel nicht bestätigen.'
                        '${d.anmeldung.bleibtInApp ? '' : ' Die Seite wechselt kurz zu authentik; danach entsperren Sie nochmals.'}',
                  ?d.bindungMeldung,
                ].join(' ')),
                onTap: d.bindungFehlt
                    ? () async {
                        try {
                          if (await d.bindungHolen() && context.mounted) zeigeMeldung(context, 'Ihr Konto ist mit authentik verbunden.');
                        } catch (e) {
                          if (context.mounted) zeigeMeldung(context, TresorDienst.fehlerText(e), fehler: true);
                        }
                      }
                    : null,
              ),
            for (final g in d.geraete)
              ListTile(
                key: Key('geraet-${g['id']}'),
                leading: Icon(switch (g['art']) {
                  'passkey' => Icons.fingerprint,
                  'konto' => Icons.computer,
                  'geteilt' => Icons.pin_outlined,
                  _ when g['id'] == d.diesesGeraet && d.worte.computer => Icons.computer,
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
                    'geteilt' => 'Geteiltes Telefon (PIN)${(g['pin'] as Map?)?['gesperrt'] == true ? ', gesperrt' : ''}',
                    _ => 'App (Gerätesperre)',
                  },
                  'zuletzt benutzt ${datumZeit(DateTime.parse(g['zuletztGesehen'] as String).toLocal())}',
                ].join(' · ')),
                // Am geteilten Telefon lassen sich nur PINs geteilter Telefone entfernen (Server prüft es auch).
                trailing: d.geteiltesTelefon && g['art'] != 'geteilt' ? null : IconButton(
                  tooltip: 'Entfernen',
                  icon: const Icon(Icons.delete_outline),
                  onPressed: () async {
                    final text = switch (g['art']) {
                      'konto' => 'Auf diesem Gerät lässt sich der Tresor danach nicht mehr mit dem Rosenweg-Konto entsperren '
                          '(der Server löscht seine Hälfte des Schlüssels).',
                      'geteilt' => 'Auf diesem geteilten Telefon lässt sich der Tresor danach nicht mehr mit Ihrer PIN '
                          'entsperren (der Server löscht seine Hälfte des Schlüssels).',
                      'app' => 'Dieses Gerät lässt sich danach nicht mehr mit seiner Gerätesperre entsperren (der Server '
                          'löscht den Umschlag, den nur der Schlüssel des Geräts öffnet).',
                      _ => 'Mit diesem Passkey bzw. Gerät lässt sich der Tresor danach nicht mehr öffnen.',
                    };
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
            if (d.geteiltesTelefon && d.pinVorhanden)
              EinstellungsLink(
                key: const Key('pin-einrichten-einstellungen'),
                titel: d.pinEntsperrenMoeglich ? 'Neue PIN aus Rosenweg Gerät übernehmen' : 'Mit PIN entsperren (einrichten)',
                symbol: Icons.pin_outlined,
                onTap: () async {
                  if (await pinEinrichtenDialog(context, d, ersetzen: d.pinEntsperrenMoeglich) && context.mounted) {
                    zeigeMeldung(context, 'Ihre PIN gilt jetzt auf diesem Telefon.');
                  }
                },
              ),
            if (d.geteiltesTelefon && !d.pinVorhanden)
              const ListTile(
                key: Key('pin-fehlt'),
                leading: Icon(Icons.pin_outlined),
                title: Text('PIN in Rosenweg Gerät festlegen'),
                subtitle: Text('Mit einer persönlichen PIN in Rosenweg Gerät entsperren Sie den Tresor auf geteilten Telefonen '
                    'mit ihr statt mit dem Wiederherstellungscode.'),
              ),
            if (d.appSchluessel != null && !d.appSperreVorhanden)
              ListTile(
                key: const Key('keine-bildschirmsperre'),
                leading: const Icon(Icons.lock_open),
                title: Text(d.worte.computer ? '${d.worte.sperre} ist hier nicht eingerichtet' : 'Dieses Handy hat keine Bildschirmsperre'),
                subtitle: Text(d.worte.computer
                    ? 'Richten Sie in den Einstellungen des Systems ${d.worte.sperre} ein. Dann entsperren Sie hier '
                        '${d.worte.mitSperre} statt mit dem Wiederherstellungscode.'
                    : 'Richten Sie in den Einstellungen des Handys eine PIN, ein Muster oder einen Fingerabdruck ein. '
                        'Dann entsperren Sie hier mit der Bildschirmsperre statt mit dem Wiederherstellungscode.'),
              ),
            if (d.geraetHinweis != null)
              ListTile(
                key: const Key('geraet-hinweis'),
                leading: const Icon(Icons.info_outline),
                title: const Text('Dieser Computer merkt sich nichts'),
                subtitle: Text(d.geraetHinweis!),
              ),
            if (d.geraetEinrichtbar)
              SwitchListTile(
                key: const Key('geraet-persoenlich'),
                secondary: const Icon(Icons.person_outline),
                title: Text('Das ist mein ${d.worte.persoenlich}'),
                subtitle: Text(d.appSchluessel != null && !d.worte.computer
                    ? 'Dann entsperren Sie hier mit der Bildschirmsperre (Fingerabdruck, Gesicht oder PIN). Auf geteilten '
                        'Handys ausschalten: Die App legt dann hier nichts ab.'
                    : 'Dann entsperren Sie ${d.worte.hier} ${d.worte.mitSperre}. Auf geteilten '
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
            if (d.geraete.isEmpty) const ListTile(title: Text('Noch keine. Ohne Gerät oder Passkey brauchen Sie zum Entsperren den Wiederherstellungscode.')),
            if (d.passkeys.verfuegbar)
              EinstellungsLink(titel: 'Passkey hinzufügen', symbol: Icons.add, onTap: () => passkeyEinrichten(context, d)),
          ],
        ),
        EinstellungsAbschnitt(
          titel: 'Mein Prüfcode',
          symbol: Icons.verified_user_outlined,
          erklaerung: 'Ihr eigener Prüfcode (nicht der des Tresor-Dienstes). Wer Sie für einen Gruppentresor '
              'freischaltet oder Ihren Schlüssel bestätigt, vergleicht diesen Code mit Ihnen – persönlich oder am Telefon. '
              'So kann niemand einen falschen Schlüssel unterschieben.',
          zeilen: [
            Padding(padding: const EdgeInsets.all(16), child: PruefcodeAnzeige(d.meinPruefcode)),
          ],
        ),
        EinstellungsAbschnitt(
          titel: 'Wiederherstellungscode',
          symbol: Icons.receipt_long_outlined,
          erklaerung: 'Wenn Sie einen neuen Code erstellen, gilt der alte nicht mehr.',
          zeilen: [
            EinstellungsLink(titel: 'Neuen Code erstellen', symbol: Icons.autorenew, onTap: () => _neuerCode(context, d)),
          ],
        ),
        if (GeraetKanal.android case final k?)
          EinstellungsAbschnitt(
            titel: 'Ausfüllen in anderen Apps',
            symbol: Icons.password,
            erklaerung: 'Rosenweg Passwort schlägt in Apps und Browsern (Chrome, Firefox, Samsung Internet …) passende '
                'Logins vor und bietet nach dem Anmelden an, neue zu speichern. Vorgeschlagen wird nur, was zur Adresse '
                'bzw. App passt. Entsperrt wird ${d.geteiltesTelefon ? 'mit Ihrer PIN; vorgeschlagen wird nur aus Ihren Tresoren, '
                    'solange Sie in Rosenweg Gerät angemeldet sind' : 'mit der Bildschirmsperre'}. In Chrome zusätzlich: Einstellungen → '
                'Autofill-Dienste → «Autofill mit einem anderen Dienst».',
            zeilen: [AutofillEinstellung(kanal: k, appEntsperren: d.diesesGeraet != null)],
          ),
        if (GeraetKanal.android case final k?)
          EinstellungsAbschnitt(
            titel: 'Passkeys für Webseiten und Apps',
            symbol: Icons.key,
            erklaerung: 'Ab Android 14 kann Rosenweg Passwort Passkeys speichern und damit anmelden – in Chrome, Firefox & Co. '
                'und in Apps, die die Webseite als ihre bestätigt. Der Passkey liegt verschlüsselt im Tresor wie ein Passwort '
                'und ist auf allen Ihren Geräten da. Entsperrt wird wie beim Ausfüllen.',
            zeilen: [PasskeyEinstellung(kanal: k, appEntsperren: d.diesesGeraet != null)],
          ),
        if (schnellsucheKuerzel case final k?)
          EinstellungsAbschnitt(
            titel: 'Schnellsuche',
            symbol: Icons.manage_search,
            erklaerung: 'Ein Tastenkürzel holt Rosenweg Passwort aus jedem Programm nach vorne, mit einer Suche über alle '
                'Tresore. Enter kopiert das Passwort (nach 30 Sekunden wird die Zwischenablage geleert), dann zurück ins '
                'Programm und einfügen. In der App öffnet ${DesktopUmgebung.aktuell?.system == DesktopSystem.macos ? '⌘K' : 'Strg+K'} '
                'die Schnellsuche. Ausfüllen in anderen Programmen gibt es auf dem Computer nicht.',
            zeilen: [SchnellsucheEinstellung(kuerzel: k)],
          ),
        if (d.admin && d.mailHinweisAn != null)
          EinstellungsAbschnitt(
            titel: 'Mail bei offenen Bestätigungen',
            symbol: Icons.mark_email_unread_outlined,
            erklaerung: 'Als Admin bekommen Sie eine kurze Mail, wenn eine Bestätigung wartet (Tresor-Dienst, neues '
                'Mitglied, geänderter Schlüssel), danach höchstens drei Erinnerungen. Die Mail nennt nur die Art und den '
                'Namen der Person – den Prüfcode sehen Sie nur hier in der App.',
            zeilen: [
              SwitchListTile(
                key: const Key('mail-hinweis'),
                secondary: const Icon(Icons.mail_outline),
                title: const Text('Mail bei offenen Bestätigungen'),
                subtitle: d.mailHinweisEingerichtet
                    ? null
                    : const Text('Der Server sendet zurzeit keine Mails (noch nicht eingerichtet). Die Wahl gilt, sobald er es tut.'),
                value: d.mailHinweisAn!,
                onChanged: (an) async {
                  try {
                    await d.mailHinweisSetzen(an);
                  } catch (e) {
                    if (context.mounted) zeigeMeldung(context, TresorDienst.fehlerText(e), fehler: true);
                  }
                },
              ),
            ],
          ),
        EinstellungsAbschnitt(
          titel: 'Sicherheit',
          symbol: Icons.lock_clock_outlined,
          zeilen: [
            if (GeraetKanal.android != null || DesktopUmgebung.aktuell != null)
              ValueListenableBuilder(
                valueListenable: hintergrundMinuten,
                builder: (_, m, _) => EinstellungsAuswahl<int>(
                  key: const Key('hintergrund-sperre'),
                  titel: DesktopUmgebung.aktuell != null ? 'Minimiert sperren' : 'Im Hintergrund sperren',
                  untertitel: DesktopUmgebung.aktuell != null
                      ? 'So lange darf das Fenster minimiert sein, dann ist der Tresor wieder gesperrt.'
                      : 'So lange darf die App im Hintergrund sein, dann ist der Tresor wieder gesperrt.',
                  wert: m,
                  optionen: const {0: 'sofort', 1: 'nach 1 Minute', 5: 'nach 5 Minuten', 15: 'nach 15 Minuten', 30: 'nach 30 Minuten'},
                  onChanged: (v) => hintergrundMinuten.value = v,
                ),
              ),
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
            EinstellungsLink(titel: 'Protokoll', untertitel: 'Was mit Ihrem Konto passiert ist (ohne Inhalte)', symbol: Icons.history,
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
        title: const Text('Ihr neuer Code'),
        content: Column(mainAxisSize: MainAxisSize.min, children: [
          const Text('Drucken Sie ihn aus oder schreiben Sie ihn ab. Der alte Code gilt nicht mehr.'),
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
  'mail_hinweis': 'Mail bei offenen Bestätigungen geändert',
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

/// Stand des Autofill-Dienstes und Knopf zur Systemeinstellung (Android).
class AutofillEinstellung extends StatefulWidget {
  const AutofillEinstellung({super.key, required this.kanal, required this.appEntsperren});
  final GeraetKanal kanal;

  /// Entsperrt dieses Handy mit der Bildschirmsperre? Sonst geht das Ausfüllen nicht.
  final bool appEntsperren;

  @override
  State<AutofillEinstellung> createState() => _AutofillEinstellungState();
}

class _AutofillEinstellungState extends State<AutofillEinstellung> {
  ({bool unterstuetzt, bool aktiv})? _stand;
  AppLifecycleListener? _leben;

  @override
  void initState() {
    super.initState();
    _laden();
    // Zurück aus der Systemeinstellung: Stand neu lesen.
    _leben = AppLifecycleListener(onResume: _laden);
  }

  @override
  void dispose() {
    _leben?.dispose();
    super.dispose();
  }

  Future<void> _laden() async {
    try {
      final s = await widget.kanal.autofillStatus();
      if (mounted) setState(() => _stand = s);
    } catch (_) {
      // ohne Stand: Knopf trotzdem zeigen
    }
  }

  @override
  Widget build(BuildContext context) {
    final s = _stand;
    if (s != null && !s.unterstuetzt) {
      return const ListTile(leading: Icon(Icons.block), title: Text('Dieses Handy unterstützt keine Autofill-Dienste.'));
    }
    final aktiv = s?.aktiv == true;
    return Column(children: [
      if (!widget.appEntsperren)
        const ListTile(
          key: Key('autofill-ohne-geraet'),
          leading: Icon(Icons.info_outline),
          title: Text('Zuerst «Das ist mein persönliches Handy» einschalten'),
          subtitle: Text('Ausfüllen geht nur, wenn dieses Handy mit der Bildschirmsperre entsperrt.'),
        ),
      if (aktiv)
        ListTile(
          key: const Key('autofill-aktiv'),
          leading: const Icon(Icons.check_circle_outline),
          title: const Text('Rosenweg Passwort ist der Autofill-Dienst'),
          trailing: TextButton(
            onPressed: () async {
              await widget.kanal.autofillAusschalten();
              await _laden();
            },
            child: const Text('Ausschalten'),
          ),
        )
      else
        EinstellungsLink(
          key: const Key('autofill-einrichten'),
          titel: 'Als Autofill-Dienst einrichten',
          untertitel: 'Öffnet die Einstellung des Handys; dort «Rosenweg Passwort» wählen.',
          symbol: Icons.settings_suggest_outlined,
          onTap: () async {
            if (!await widget.kanal.autofillEinrichten() && context.mounted) {
              zeigeMeldung(context, 'Die Einstellung liess sich nicht öffnen. Suchen Sie in den Einstellungen des Handys nach «Autofill».',
                  fehler: true);
            }
          },
        ),
    ]);
  }
}

/// Schalter für das Tastenkürzel der Schnellsuche (Computer).
class SchnellsucheEinstellung extends StatelessWidget {
  const SchnellsucheEinstellung({super.key, required this.kuerzel});
  final SchnellsucheKuerzel kuerzel;

  @override
  Widget build(BuildContext context) => ListenableBuilder(
    listenable: kuerzel,
    builder: (context, _) {
      final mac = DesktopUmgebung.aktuell?.system == DesktopSystem.macos;
      return Column(children: [
        SwitchListTile(
          key: const Key('schnellsuche-schalter'),
          secondary: const Icon(Icons.keyboard),
          title: Text('Tastenkürzel ${kuerzelText(mac: mac)}'),
          subtitle: Text(switch (kuerzel.stand) {
            KuerzelStand.aktiv => 'Aktiv: holt die Schnellsuche aus jedem Programm.',
            KuerzelStand.aus => 'Aus.',
            KuerzelStand.nichtMoeglich => 'Geht hier nicht.',
          }),
          value: kuerzel.gewuenscht && kuerzel.stand != KuerzelStand.nichtMoeglich,
          onChanged: kuerzel.wayland ? null : (an) => kuerzel.setzen(an),
        ),
        if (kuerzel.hinweis != null)
          Padding(
            padding: const EdgeInsets.fromLTRB(16, 0, 16, 12),
            child: Hinweis(kuerzel.hinweis!, key: const Key('schnellsuche-hinweis')),
          ),
      ]);
    },
  );
}
