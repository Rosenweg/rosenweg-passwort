// SPDX-License-Identifier: GPL-3.0-or-later
//
// Anmeldung über authentik (OIDC). Im Browser ein eigener PKCE-Ablauf mit dem
// Client «passwort» (eigene Adresse passwort.rosenweg4303.ch, strenge CSP –
// darum nicht die Website-Sitzung wie in den anderen Web-Apps). Die Tokens
// liegen nur im Arbeitsspeicher. Android und Computer: derselbe Client mit
// Rücksprung auf die App bzw. auf 127.0.0.1 (anmeldung_app.dart, loopback.dart).
import 'anmeldung_stub.dart' if (dart.library.js_interop) 'anmeldung_web.dart' as plattform;

class OidcEinstellungen {
  const OidcEinstellungen({required this.issuer, required this.clientId, required this.scopes, this.appRuecksprung});
  final String issuer;
  final String clientId;
  final String scopes;

  /// Was der Server als App-Rücksprung meldet (nur noch zur Anzeige/Prüfung).
  /// Android nimmt seit T6 (Prüfung 12/2026) immer [appLink], egal was hier steht.
  final String? appRuecksprung;

  /// Die einzige https-Rücksprungadresse, die die App annimmt (AndroidManifest:
  /// autoVerify für diesen Rechner und Pfad).
  static const appLink = 'https://passwort.rosenweg4303.ch/app-anmeldung';

  /// authentik-Anwendung, fest in der App (dritte Prüfung 12/2026, T6-Nachtrag):
  /// Issuer und Client kommen nicht mehr aus `/konfiguration` des Servers, sonst
  /// könnte ein böswilliger Server die Anmeldung an einen eigenen Anbieter
  /// schicken. Für Tests und andere Installationen per `--dart-define`
  /// (OIDC_ISSUER, OIDC_CLIENT_ID, OIDC_SCOPES) überschreibbar.
  static const eingebaut = OidcEinstellungen(
    issuer: String.fromEnvironment('OIDC_ISSUER', defaultValue: 'https://authentik.rosenweg4303.ch/application/o/passwort/'),
    clientId: String.fromEnvironment('OIDC_CLIENT_ID', defaultValue: 'passwort'),
    scopes: String.fromEnvironment('OIDC_SCOPES', defaultValue: 'openid email profile offline_access'),
    appRuecksprung: appLink,
  );

  factory OidcEinstellungen.fromJson(Map<String, dynamic> j) => OidcEinstellungen(
        issuer: j['issuer'] as String,
        clientId: j['clientId'] as String,
        scopes: j['scopes'] as String,
        appRuecksprung: j['appRuecksprung'] == appLink ? appLink : null,
      );
}

class AnmeldeFehler implements Exception {
  AnmeldeFehler(this.meldung);
  final String meldung;
  @override
  String toString() => meldung;
}

/// Eine Anmeldung, die auf die Rückkehr von authentik wartet und sich abbrechen
/// lässt (App: die Person hat den Browser geschlossen).
abstract class Abbrechbar {
  void abbrechen();
}

/// Eine Anmeldung, die ohne Browser und ohne Eingabe gehen kann (Rosenweg-Station:
/// Kerberos-Ticket der Sitzung). Dann meldet sich die App beim Start von selbst an.
abstract class StillFaehig {
  bool get stillMoeglich;

  /// Nur still versuchen, keinen Browser öffnen (beim Start der App).
  bool nurStill = false;
}

abstract class Anmeldung {
  /// true (App): [anmelden] und [frischAnmelden] kehren nach der Anmeldung
  /// zurück, die App läuft weiter. false (Browser): die Seite wird verlassen,
  /// weiter geht es nach dem Neuladen mit [beimStart].
  bool get bleibtInApp;

  /// Verarbeitet die Rückkehr von authentik. true = angemeldet.
  Future<bool> beimStart();

  /// Zur Anmeldung bei authentik (verlässt im Browser die Seite). [nonce] und
  /// [auftrag] wie bei [frischAnmelden], aber ohne prompt=login. [maxAlter]
  /// (Sekunden, OIDC max_age): Ist die Anmeldung bei authentik älter, fragt
  /// authentik nochmals nach – so ist sie danach sicher frisch genug, um mit
  /// dem Rosenweg-Konto zu entsperren.
  Future<void> anmelden({String? nonce, String? auftrag, int? maxAlter});

  /// Gültiges Access-Token (erneuert bei Bedarf) oder null.
  Future<String?> zugangsToken();

  /// Tokens vergessen.
  void abmelden();

  /// Frische Anmeldung bei authentik (Passwort nochmals eingeben, prompt=login),
  /// z. B. bevor ein Admin einen Schlüssel bestätigt oder um nach dem
  /// automatischen Sperren mit dem Rosenweg-Konto zu entsperren. Auf der
  /// Rosenweg-Station genügt die stille Kerberos-Anmeldung: Sie ist selbst eine
  /// frische Anmeldung (neue authentik-Sitzung, auth_time jetzt). [nonce] bindet das
  /// ID-Token an genau diese Bestätigung; [auftrag] überlebt den Seitenwechsel.
  Future<void> frischAnmelden({required String nonce, required String auftrag});

  /// Nach der Rückkehr von [frischAnmelden] (oder [anmelden] mit Auftrag):
  /// Auftrag und ID-Token (nur einmal).
  ({String auftrag, String idToken})? frischeAnmeldungAbholen();

  /// [nurGespeichert] (Ausfüllen in anderen Apps, Android): nur mit dem gespeicherten
  /// Refresh-Token angemeldet sein, keine Rückkehr von authentik einlösen und eine
  /// laufende Anmeldung der App nicht anfassen.
  factory Anmeldung(OidcEinstellungen e, {bool nurGespeichert = false}) => plattform.erstellen(e, nurGespeichert: nurGespeichert);
}
