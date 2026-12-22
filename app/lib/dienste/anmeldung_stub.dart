// SPDX-License-Identifier: GPL-3.0-or-later
import 'anmeldung.dart';
import 'anmeldung_app.dart';
import 'desktop_schluessel.dart';
import 'desktop_umgebung.dart';
import 'fenster.dart';
import 'geraet_kanal.dart';
import 'loopback.dart';

/// Android: eigener PKCE-Ablauf mit Rücksprung in die App. Computer: derselbe
/// Ablauf mit Rücksprung auf 127.0.0.1 (RFC 8252) und Tokens im Schlüsselbund
/// des Systems (Station: nur im Arbeitsspeicher, dafür still per Kerberos). Sonst (Tests): keine Anmeldung.
Anmeldung erstellen(OidcEinstellungen e, {bool nurGespeichert = false}) {
  final kanal = GeraetKanal.android;
  if (kanal != null) {
    return AppAnmeldung(e,
        // T6 (Prüfung 12/2026): immer der geprüfte App-Link, unabhängig davon, was der
        // Server meldet – sonst könnte ein böser Server die App auf das eigene
        // Schema zurückstufen, das jede andere App auch anmelden kann. Das Schema
        // bleibt im Manifest nur noch für ältere Anmeldungen registriert (nächster Schritt: entfernen).
        rueckweg: KanalRueckweg(kanal, ruecksprung: OidcEinstellungen.appLink),
        ablage: SichereTokenAblage(),
        nurGespeichert: nurGespeichert);
  }
  final d = DesktopUmgebung.aktuell;
  if (d != null) {
    return AppAnmeldung(
      e,
      rueckweg: LoopbackRueckweg(angekommen: () => Fenster.nachVorne?.call()),
      ablage: GeheimTokenAblage(d.tokenAblage),
      oeffnen: standardBrowser,
      abbruchErkennen: false,
      still: d.still,
    );
  }
  return _Fehlt();
}

class _Fehlt implements Anmeldung {
  @override
  bool get bleibtInApp => false;
  @override
  Future<bool> beimStart() async => false;
  @override
  Future<void> anmelden({String? nonce, String? auftrag, int? maxAlter}) async =>
      throw AnmeldeFehler('Auf diesem System gibt es keine Anmeldung. Bitte im Browser öffnen.');
  @override
  Future<String?> zugangsToken() async => null;
  @override
  void abmelden() {}
  @override
  Future<void> frischAnmelden({required String nonce, required String auftrag}) => anmelden();
  @override
  ({String auftrag, String idToken})? frischeAnmeldungAbholen() => null;
}
