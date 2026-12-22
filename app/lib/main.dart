// SPDX-License-Identifier: GPL-3.0-or-later
import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter/semantics.dart';
import 'package:flutter/services.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import 'app.dart';
import 'app_info.dart';
import 'desktop/einbau.dart';
import 'dienste/ablage_stand.dart';
import 'dienste/anmeldung.dart';
import 'dienste/api.dart';
import 'dienste/app_schluessel.dart';
import 'dienste/autofill_ablauf.dart';
import 'dienste/desktop_umgebung.dart';
import 'dienste/geraet_kanal.dart';
import 'dienste/geteilt.dart';
import 'dienste/passkey.dart';
import 'dienste/passkey_anbieter.dart';
import 'dienste/passkey_verzeichnis.dart';
import 'dienste/push.dart';
import 'dienste/signale.dart';
import 'dienste/tresor_dienst.dart';
import 'seiten/autofill_seite.dart';
import 'seiten/einstellungen.dart';
import 'seiten/passkey_seite.dart';

/// Server: im Browser die eigene Adresse; in der App passwort.rosenweg4303.ch
/// (zum Entwickeln --dart-define=PASSWORT_SERVER=…).
const _server = String.fromEnvironment('PASSWORT_SERVER', defaultValue: 'https://passwort.rosenweg4303.ch');

/// Dienst mit Server-Konfiguration, Anmeldung und Geräteschlüssel (Android:
/// Keystore; Computer: Schlüsselbund, siehe dienste/desktop_umgebung.dart).
Future<TresorDienst> _dienstBauen(GeraetKanal? kanal, {bool nurAutofill = false, DesktopUmgebung? desktop}) async {
  final basis = '${kIsWeb ? Uri.base.origin : _server}/api/v1';
  final sodium = await sodiumLaden();
  final krypto = Krypto(sodium);
  final konf = await PasswortApi.konfiguration(basis);
  // Issuer und Client fest in der App (T6-Nachtrag), nicht aus der Server-Konfiguration.
  // Die Web-Oberfläche kommt ohnehin vom Server (vertraut ihm); dort weiter dessen Angaben.
  final oidc = kIsWeb ? OidcEinstellungen.fromJson(konf['oidc'] as Map<String, dynamic>) : OidcEinstellungen.eingebaut;
  // Geteiltes Rosenweg-Telefon (Rosenweg Gerät installiert): angemeldet über Rosenweg Gerät,
  // entsperrt mit der persönlichen PIN (Etappe 3e). Nicht nur «Authority vorhanden» wie
  // RosenwegPlattform.geraetDa(): Paket und Signatur des Providers müssen passen (achte
  // Prüfung B-2), sonst könnte eine fremde App ein persönliches Handy umschalten.
  final geteilt = kanal != null && await kanal.anlageEcht()
      ? KanalTelefon(kanal, rufen: (m, {arg}) => RosenwegPlattform.geraetRufen(m, arg: arg), personWechsel: _personWechsel())
      : null;
  final Anmeldung anmeldung = geteilt != null
      // Die frische authentik-Anmeldung (PIN freigeben, neue PIN) läuft über die normale
      // App-Anmeldung; ihre Tokens vergisst GeteiltAnmeldung gleich wieder.
      ? GeteiltAnmeldung(geteilt, frisch: Anmeldung(oidc, nurGespeichert: nurAutofill))
      : Anmeldung(oidc, nurGespeichert: nurAutofill);
  final geraet = desktop == null ? null : await desktop.geraetWaehlen(krypto);
  final api = PasswortApi(basis, token: anmeldung.zugangsToken);
  return TresorDienst(
    krypto: krypto,
    api: api,
    anmeldung: anmeldung,
    passkeys: Passkeys(),
    geteilt: geteilt,
    // Lokaler Ablage-Stand (N3): Browser IndexedDB, Android Keystore, Computer Schlüsselbund;
    // geteilte Telefone und Computer ohne Schlüsselbund nur im Arbeitsspeicher.
    ablageStand: kIsWeb
        ? AblageStandSpeicher.browser()
        : geteilt != null
        ? null
        : kanal != null
        ? const AblageStandSicher()
        : desktop != null && desktop.ablage.dauerhaft
        ? AblageStandGeheim(desktop.ablage)
        : null,
    appSchluessel: geteilt != null ? null : kanal != null ? KeystoreSchluessel(kanal) : geraet?.app,
    geraeteSchluessel: geraet?.huelle,
    worte: geraet?.worte,
    geraetHinweis: geraet?.hinweis,
    kontoFrischSekunden: ((konf['konto'] as Map<String, dynamic>?)?['frischSekunden'] as num?)?.toInt() ?? 600,
    freigabeSekunden: ((konf['konto'] as Map<String, dynamic>?)?['freigabeSekunden'] as num?)?.toInt() ?? 600,
    nurAutofill: nurAutofill,
    // Signale (Etappe 3d): Strom, solange die App läuft; Android zusätzlich FCM bzw. MQTT.
    signale: nurAutofill ? null : SignalVerbindung(basis: basis, karteHolen: api.signalKarte),
    // Geteilte Telefone: kein Push (das Telefon gehört nicht der Person).
    push: nurAutofill || kanal == null || geteilt != null ? null : AndroidPush(api),
  );
}

/// An- und Abmeldungen in Rosenweg Gerät (Broadcast, rosenweg_basis GeraetPerson).
Stream<void> _personWechsel() => const EventChannel('ch.rosenweg4303.basis/person')
    .receiveBroadcastStream()
    .map<void>((_) {})
    .handleError((Object _) {}, test: (e) => e is MissingPluginException);

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  // Bedienungshilfen im Browser immer an: Bildschirmleser, Tastatur und die
  // End-to-End-Tests sehen so echte Knöpfe und Eingabefelder.
  if (kIsWeb) SemanticsBinding.instance.ensureSemantics();
  try {
    // Android: Kanal zur App (Keystore, Bildschirmschutz, Rückkehr von authentik)
    final kanal = await GeraetKanal.laden();
    // Computer: Fenster, Schlüsselbund, Station, Systemabfrage
    final desktop = kanal == null ? await desktopVorbereiten() : null;
    await sperrEinstellungenLaden();
    if (kanal != null) AndroidPush.vorbereiten();
    final dienst = await _dienstBauen(kanal, desktop: desktop);
    // Android 14+: lokales Passkey-Verzeichnis für den Passkey-Anbieter nachführen.
    if (kanal != null && kanal.sdk >= 34) PasskeyVerzeichnisPflege(dienst: dienst, speicher: KanalVerzeichnisSpeicher(kanal)).anhaengen();
    // Computer: Updater aus rosenweg_basis (auf Stationen aus, dort aktualisiert os-stationen)
    final aktualisierung = desktop == null ? null : (RosenwegAktualisierung(passwortApp)..starten());
    runApp(PasswortApp(dienst: dienst, aktualisierung: aktualisierung));
    if (desktop != null) unawaited(schnellsucheVorbereiten(desktop));
    if (dienst.geteilt case final t?) {
      // Abmelden oder Personenwechsel in Rosenweg Gerät: sofort sperren, Schlüssel weg.
      t.personWechsel.listen((_) => dienst.personGewechselt());
      if (dienst.anmeldung case final GeteiltAnmeldung g) g.personGewechselt.listen((_) => dienst.personGewechselt());
    }
    await dienst.starten();
  } catch (e) {
    runApp(MaterialApp(
      theme: rosenwegThema(Brightness.light),
      home: Scaffold(body: FehlerAnzeige(text: 'Rosenweg Passwort konnte nicht starten. Ist der Server erreichbar?', details: '$e')),
    ));
  }
}

/// Einstieg für das Ausfüllen in anderen Apps (Android, AutofillActivity): eigene
/// Flutter-Instanz, nur Entsperren mit der Bildschirmsperre, Auswählen und Speichern.
@pragma('vm:entry-point')
Future<void> autofillMain() async {
  WidgetsFlutterBinding.ensureInitialized();
  final bruecke = KanalBruecke();
  try {
    final kanal = await GeraetKanal.laden();
    final dienst = await _dienstBauen(kanal, nurAutofill: true);
    runApp(AutofillApp(ablauf: AutofillAblauf(dienst: dienst, bruecke: bruecke)));
  } catch (e) {
    runApp(AutofillFehlerApp(fehler: e, schliessen: bruecke.schliessen));
  }
}

/// Einstieg für Passkeys (Android 14+, PasskeyActivity): eigene Flutter-Instanz wie beim
/// Ausfüllen – entsperren, Passkey wählen bzw. neuen Passkey in einem Eintrag speichern.
@pragma('vm:entry-point')
Future<void> passkeyMain() async {
  WidgetsFlutterBinding.ensureInitialized();
  final bruecke = PasskeyKanalBruecke();
  try {
    final kanal = await GeraetKanal.laden();
    final dienst = await _dienstBauen(kanal, nurAutofill: true);
    final verzeichnis = kanal != null && kanal.sdk >= 34 ? PasskeyVerzeichnisPflege(dienst: dienst, speicher: KanalVerzeichnisSpeicher(kanal)) : null;
    runApp(PasskeyApp(ablauf: PasskeyAblauf(dienst: dienst, bruecke: bruecke, verzeichnis: verzeichnis)));
  } catch (e) {
    runApp(PasskeyFehlerApp(fehler: e, schliessen: bruecke.schliessen));
  }
}
