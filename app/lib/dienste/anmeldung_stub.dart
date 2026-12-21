// SPDX-License-Identifier: GPL-3.0-or-later
import 'anmeldung.dart';
import 'anmeldung_app.dart';
import 'geraet_kanal.dart';

/// Android: eigener PKCE-Ablauf mit Rücksprung in die App. Sonst (Tests,
/// Desktop bis Etappe 3c): keine Anmeldung.
Anmeldung erstellen(OidcEinstellungen e, {bool nurGespeichert = false}) {
  final kanal = GeraetKanal.android;
  if (kanal != null) return AppAnmeldung(e, rueckweg: KanalRueckweg(kanal), ablage: SichereTokenAblage(), nurGespeichert: nurGespeichert);
  return _Fehlt();
}

class _Fehlt implements Anmeldung {
  @override
  bool get bleibtInApp => false;
  @override
  Future<bool> beimStart() async => false;
  @override
  Future<void> anmelden({String? nonce, String? auftrag, int? maxAlter}) async =>
      throw AnmeldeFehler('Die App für Computer folgt in Etappe 3c. Bitte im Browser öffnen.');
  @override
  Future<String?> zugangsToken() async => null;
  @override
  void abmelden() {}
  @override
  Future<void> frischAnmelden({required String nonce, required String auftrag}) => anmelden();
  @override
  ({String auftrag, String idToken})? frischeAnmeldungAbholen() => null;
}
