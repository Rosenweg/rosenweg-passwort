// SPDX-License-Identifier: GPL-3.0-or-later
//
// Gemeinsame Testhelfer für die Android-App: Keystore und Anmeldung im Speicher.
import 'dart:async';
import 'dart:typed_data';

import 'package:rosenweg_passwort/dienste/anmeldung.dart';
import 'package:rosenweg_passwort/dienste/anmeldung_app.dart';
import 'package:rosenweg_passwort/dienste/app_schluessel.dart';
import 'package:rosenweg_passwort/dienste/geraet_worte.dart';
import 'package:rosenweg_passwort/dienste/geraeteschluessel.dart';

/// Keystore im Speicher: hält den Geräteschlüssel nur «eingeschlossen» und gibt
/// ihn erst nach der (gespielten) Bildschirmsperre heraus.
class TestAppSchluessel implements AppSchluessel {
  TestAppSchluessel({this.vorgabe = true, this.sperre = true});

  /// Antwort auf «persönliches Handy?» für Konten ohne eigene Antwort.
  final bool? vorgabe;
  final Map<String, bool> antworten = {};

  /// Hat das Handy eine Bildschirmsperre?
  bool sperre;

  /// Die nächste Abfrage bricht die Person ab.
  bool abbrechen = false;

  /// Android hat den Schlüssel gelöscht (Bildschirmsperre entfernt).
  bool ungueltig = false;

  int abfragen = 0;
  Uint8List? _wert;
  GespeicherteHuelle? _huelle;

  @override
  String get geraetName => 'Testhandy';
  @override
  GeraetWorte get worte => GeraetWorte.handy;
  @override
  Future<bool> verfuegbar() async => sperre;
  @override
  Future<GespeicherteHuelle?> laden() async => _huelle;

  Future<void> _abfrage() async {
    abfragen++;
    if (abbrechen) {
      abbrechen = false;
      throw AppSchluesselAbgebrochen();
    }
  }

  @override
  Future<void> einschliessen({required String kontoId, required String geraetId, required Uint8List geheimnis}) async {
    await _abfrage();
    _wert = Uint8List.fromList(geheimnis);
    _huelle = GespeicherteHuelle(kontoId: kontoId, geraetId: geraetId);
  }

  @override
  Future<Uint8List> aufschliessen({required String geraetId}) async {
    if (ungueltig) throw GeraeteSchluesselFehler('Der Geräteschlüssel gilt nicht mehr.', ungueltig: true);
    if (_huelle?.geraetId != geraetId || _wert == null) throw GeraeteSchluesselFehler('Kein passender Schlüssel.', ungueltig: true);
    await _abfrage();
    return Uint8List.fromList(_wert!);
  }

  @override
  Future<void> vergessen() async {
    _wert = null;
    _huelle = null;
  }

  @override
  Future<bool?> persoenlich(String kontoId) async => antworten[kontoId] ?? vorgabe;
  @override
  Future<void> persoenlichSetzen(String kontoId, bool wert) async => antworten[kontoId] = wert;
}

/// Anmeldung wie in der App: kehrt nach authentik zurück (kein Neuladen).
class AppTestAnmeldung implements Anmeldung {
  String? art;
  String? nonce;
  String? auftrag;
  ({String auftrag, String idToken})? _frisch;

  @override
  bool get bleibtInApp => true;
  @override
  Future<bool> beimStart() async => true;
  @override
  Future<void> anmelden({String? nonce, String? auftrag, int? maxAlter}) async => art = 'anmelden';
  @override
  Future<void> frischAnmelden({required String nonce, required String auftrag}) async {
    art = 'frisch';
    this.nonce = nonce;
    this.auftrag = auftrag;
    _frisch = (auftrag: auftrag, idToken: 'id-token-$nonce');
  }

  /// Wie nach einer Anmeldung mit nonce (Station: still per Kerberos).
  void frischSetzen(String auftrag, String idToken) => _frisch = (auftrag: auftrag, idToken: idToken);

  @override
  ({String auftrag, String idToken})? frischeAnmeldungAbholen() {
    final f = _frisch;
    _frisch = null;
    return f;
  }

  @override
  Future<String?> zugangsToken() async => 't';
  @override
  void abmelden() {}
}

/// Rückkehr von authentik im Speicher.
class TestRueckweg implements Rueckweg {
  final _c = StreamController<String>.broadcast();
  String? beimNeustart;
  void zurueck(String uri) => _c.add(uri);
  @override
  Stream<String> get rueckkehr => _c.stream;
  @override
  Future<String> vorbereiten({String? state}) async => AppAnmeldung.ruecksprung;
  @override
  Future<void> beenden() async {}
  @override
  Future<String?> abholen() async {
    final r = beimNeustart;
    beimNeustart = null;
    return r;
  }
}

class TestAblage implements TokenAblage {
  final werte = <String, String>{};
  @override
  Future<String?> lesen(String schluessel) async => werte[schluessel];
  @override
  Future<void> schreiben(String schluessel, String wert) async => werte[schluessel] = wert;
  @override
  Future<void> loeschen(String schluessel) async => werte.remove(schluessel);
}
