// SPDX-License-Identifier: GPL-3.0-or-later
import 'anmeldung.dart';

Anmeldung erstellen(OidcEinstellungen e) => _Fehlt();

class _Fehlt implements Anmeldung {
  @override
  Future<bool> beimStart() async => false;
  @override
  Future<void> anmelden({String? nonce, String? auftrag, int? maxAlter}) async =>
      throw AnmeldeFehler('Die Apps für Android und Computer folgen in Etappe 3. Bitte im Browser öffnen.');
  @override
  Future<String?> zugangsToken() async => null;
  @override
  void abmelden() {}
  @override
  Future<void> frischAnmelden({required String nonce, required String auftrag}) => anmelden();
  @override
  ({String auftrag, String idToken})? frischeAnmeldungAbholen() => null;
}
