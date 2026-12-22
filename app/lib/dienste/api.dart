// SPDX-License-Identifier: GPL-3.0-or-later
//
// Client der API /api/v1. Transportiert nur Umschläge (Base64) und IDs.
import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;

import 'signale.dart' show KeineSignale;

class AntwortFehler implements Exception {
  AntwortFehler(this.status, this.body);
  final int status;
  final Map<String, dynamic> body;
  String get fehler => body['fehler'] as String? ?? 'unbekannt';
  @override
  String toString() => 'AntwortFehler $status $body';
}

class AnmeldungAbgelaufen implements Exception {}

class ServerWeg implements Exception {
  ServerWeg(this.grund);
  final Object grund;
}

/// Version dieser App (wie in pubspec.yaml, ohne Build-Nummer). Geht als Header
/// `x-rosenweg-app` mit; der Server nimmt Schreibaktionen in Gruppentresoren erst ab
/// einer Mindestversion an (neunte Prüfung, nur eine Bremse gegen alte Apps).
const appVersion = '0.9.1';

class PasswortApi {
  PasswortApi(this.basis, {required this.token, http.Client? client}) : _http = client ?? http.Client();

  /// z. B. https://passwort.rosenweg4303.ch/api/v1
  final String basis;
  final Future<String?> Function() token;
  final http.Client _http;

  /// Geteiltes Telefon (N6): Sitzung aus dem PIN-Nachweis. Schreibzugriffe mit
  /// dem Anlage-Token nimmt der Server nur damit an (Header `x-pin-sitzung`).
  String? _pinSitzung;
  Future<String?> Function()? _sitzungErneuern;

  /// Sitzung setzen bzw. mit null löschen. [erneuern] holt eine neue, wenn der
  /// Server `pin_sitzung` meldet (abgelaufen); dann wird einmal wiederholt.
  void pinSitzungSetzen(String? sitzung, {Future<String?> Function()? erneuern}) {
    _pinSitzung = sitzung;
    _sitzungErneuern = sitzung == null ? null : erneuern;
  }

  Future<http.Response> _senden(http.Request Function() bauen) async {
    for (var versuch = 0;; versuch++) {
      final req = bauen()..headers['x-rosenweg-app'] = appVersion;
      final sitzung = _pinSitzung;
      if (sitzung != null) req.headers['x-pin-sitzung'] = sitzung;
      late http.Response r;
      try {
        r = await http.Response.fromStream(await _http.send(req));
      } catch (e) {
        throw ServerWeg(e);
      }
      final erneuern = _sitzungErneuern;
      if (r.statusCode == 403 && versuch == 0 && erneuern != null && r.body.contains('"pin_sitzung"')) {
        final neu = await erneuern();
        if (neu != null) {
          _pinSitzung = neu;
          continue;
        }
      }
      return r;
    }
  }

  static Future<Map<String, dynamic>> konfiguration(String basis, {http.Client? client}) async {
    final r = await (client ?? http.Client()).get(Uri.parse('$basis/konfiguration'));
    if (r.statusCode != 200) throw AntwortFehler(r.statusCode, const {});
    return jsonDecode(r.body) as Map<String, dynamic>;
  }

  Future<Map<String, dynamic>> _anfrage(String methode, String pfad, [Map<String, Object?>? body]) async {
    final t = await token();
    if (t == null) throw AnmeldungAbgelaufen();
    final r = await _senden(() {
      final req = http.Request(methode, Uri.parse('$basis$pfad'))..headers['authorization'] = 'Bearer $t';
      if (body != null) {
        req.headers['content-type'] = 'application/json';
        req.body = jsonEncode(body);
      }
      return req;
    });
    if (r.statusCode == 401) throw AnmeldungAbgelaufen();
    final j = r.body.isEmpty ? <String, dynamic>{} : jsonDecode(r.body) as Map<String, dynamic>;
    if (r.statusCode >= 400) throw AntwortFehler(r.statusCode, j);
    return j;
  }

  /// Rohe Bytes hin bzw. zurück (Anhänge); Fehler wie bei [_anfrage].
  Future<Uint8List> _roh(String methode, String pfad, [Uint8List? body]) async {
    final t = await token();
    if (t == null) throw AnmeldungAbgelaufen();
    final r = await _senden(() {
      final req = http.Request(methode, Uri.parse('$basis$pfad'))..headers['authorization'] = 'Bearer $t';
      if (body != null) {
        req.headers['content-type'] = 'application/octet-stream';
        req.bodyBytes = body;
      }
      return req;
    });
    if (r.statusCode == 401) throw AnmeldungAbgelaufen();
    if (r.statusCode >= 400) {
      Map<String, dynamic> j;
      try {
        j = jsonDecode(r.body) as Map<String, dynamic>;
      } catch (_) {
        j = const {};
      }
      throw AntwortFehler(r.statusCode, j);
    }
    return r.bodyBytes;
  }

  Future<Map<String, dynamic>> ich() => _anfrage('GET', '/ich');
  Future<void> kontoEinrichten(Map<String, Object?> daten) => _anfrage('POST', '/konto', daten);
  Future<void> wiederherstellungErsetzen(Map<String, Object?> daten) => _anfrage('PUT', '/konto/wiederherstellung', daten);
  /// Mail bei offenen Bestätigungen an- oder abmelden (Admins, Server ab 0.8.8).
  Future<void> mailHinweisSetzen(bool an) => _anfrage('PUT', '/konto/mail-hinweis', {'an': an});
  Future<Map<String, dynamic>> kontoSchluessel(String id) => _anfrage('GET', '/konten/$id/schluessel');

  Future<List<Map<String, dynamic>>> geraete() async =>
      ((await _anfrage('GET', '/geraete'))['geraete'] as List).cast<Map<String, dynamic>>();
  Future<void> geraetAnmelden(Map<String, Object?> daten) => _anfrage('POST', '/geraete', daten);
  Future<void> geraetGesehen(String id) => _anfrage('POST', '/geraete/$id/gesehen', const {});
  Future<void> geraetEntfernen(String id) => _anfrage('DELETE', '/geraete/$id');

  Future<List<Map<String, dynamic>>> tresore() async =>
      ((await _anfrage('GET', '/tresore'))['tresore'] as List).cast<Map<String, dynamic>>();

  Future<Map<String, dynamic>> eintraege(String tresor, {int seit = 0}) => _anfrage('GET', '/tresore/$tresor/eintraege?seit=$seit');
  Future<Map<String, dynamic>> eintragAnlegen(String tresor, Map<String, Object?> d) => _anfrage('POST', '/tresore/$tresor/eintraege', d);
  Future<Map<String, dynamic>> eintragAendern(String tresor, String id, Map<String, Object?> d) =>
      _anfrage('PUT', '/tresore/$tresor/eintraege/$id', d);
  Future<Map<String, dynamic>> eintragLoeschen(String tresor, String id, int basisVersion) =>
      _anfrage('DELETE', '/tresore/$tresor/eintraege/$id?basisVersion=$basisVersion');
  Future<Map<String, dynamic>> eintragWiederherstellen(String tresor, String id, int basisVersion) =>
      _anfrage('POST', '/tresore/$tresor/eintraege/$id/wiederherstellen', {'basisVersion': basisVersion});
  /// Frühere Fassungen eines Eintrags (die letzten fünf, neueste zuerst).
  Future<Map<String, dynamic>> eintragVerlauf(String tresor, String id) => _anfrage('GET', '/tresore/$tresor/eintraege/$id/verlauf');
  /// Alle früheren Fassungen eines Tresors (Schlüsselwechsel: umschlüsseln statt löschen).
  Future<Map<String, dynamic>> tresorVerlauf(String tresor) => _anfrage('GET', '/tresore/$tresor/verlauf');

  // ───── Anhänge (Etappe 4b) ─────

  /// Köpfe aller Anhänge eines Tresors (oder eines Eintrags) mit Belegung, Quote und Höchstgrösse.
  Future<Map<String, dynamic>> anhaenge(String tresor, {String? eintrag}) =>
      _anfrage('GET', '/tresore/$tresor/anhaenge${eintrag == null ? '' : '?eintrag=$eintrag'}');

  /// Hochladen: Body = Kopflänge (u32 BE) ‖ Kopf ‖ Inhalt.
  Future<Map<String, dynamic>> anhangHochladen(String tresor, String eintrag, String id, int schluesselVersion, Uint8List kopf, Uint8List inhalt) =>
      _anhangSenden('/tresore/$tresor/eintraege/$eintrag/anhaenge/$id?schluesselVersion=$schluesselVersion', kopf, inhalt);

  /// Neu verschlüsselt hochladen: [id] ersetzt [alt] (gleicher Eintrag, gleicher Stand im Papierkorb).
  Future<Map<String, dynamic>> anhangErsetzen(String tresor, String alt, String id, int schluesselVersion, Uint8List kopf, Uint8List inhalt) =>
      _anhangSenden('/tresore/$tresor/anhaenge/$alt/ersetzen/$id?schluesselVersion=$schluesselVersion', kopf, inhalt);

  Future<Map<String, dynamic>> _anhangSenden(String pfad, Uint8List kopf, Uint8List inhalt) async {
    final body = Uint8List(4 + kopf.length + inhalt.length);
    ByteData.sublistView(body).setUint32(0, kopf.length);
    body.setRange(4, 4 + kopf.length, kopf);
    body.setRange(4 + kopf.length, body.length, inhalt);
    final r = await _roh('POST', pfad, body);
    return jsonDecode(utf8.decode(r)) as Map<String, dynamic>;
  }

  Future<Uint8List> anhangHerunterladen(String tresor, String id) => _roh('GET', '/tresore/$tresor/anhaenge/$id');

  /// In den Papierkorb bzw. ([endgueltig]) aus dem Papierkorb endgültig löschen.
  Future<Map<String, dynamic>> anhangLoeschen(String tresor, String id, {bool endgueltig = false}) =>
      _anfrage('DELETE', '/tresore/$tresor/anhaenge/$id${endgueltig ? '?endgueltig=1' : ''}');
  Future<Map<String, dynamic>> anhangWiederherstellen(String tresor, String id) =>
      _anfrage('POST', '/tresore/$tresor/anhaenge/$id/wiederherstellen', const {});

  Future<List<Map<String, dynamic>>> protokoll() async =>
      ((await _anfrage('GET', '/protokoll'))['protokoll'] as List).cast<Map<String, dynamic>>();

  // ───── Etappe 2: Gruppentresore ─────
  Future<void> kontoZuruecksetzen(Map<String, Object?> daten) => _anfrage('POST', '/konto/zuruecksetzen', daten);
  /// Sechste Prüfung: Bindung durch authentik nachlegen (ID-Token mit nonce über Konto und Schlüssel).
  Future<void> kontoBindung(String idToken) => _anfrage('POST', '/konto/bindung', {'idToken': idToken});
  Future<Map<String, dynamic>> ablage() => _anfrage('GET', '/konto/ablage');
  Future<Map<String, dynamic>> ablageSpeichern(int basisVersion, String umschlag) =>
      _anfrage('PUT', '/konto/ablage', {'basisVersion': basisVersion, 'umschlag': umschlag});

  Future<List<Map<String, dynamic>>> kontenSuchen(String suche) async =>
      ((await _anfrage('GET', '/konten?suche=${Uri.encodeQueryComponent(suche)}'))['konten'] as List).cast<Map<String, dynamic>>();

  Future<void> tresorAnlegen(Map<String, Object?> daten) => _anfrage('POST', '/tresore', daten);
  Future<Map<String, dynamic>> mitglieder(String tresor) => _anfrage('GET', '/tresore/$tresor/mitglieder');
  /// [einladung]: {zeit, signatur} – signierte Einladung (achte Prüfung, G1).
  Future<void> mitgliedHinzufuegen(String tresor, String kontoId, String rolle, {Map<String, Object?>? einladung}) =>
      _anfrage('POST', '/tresore/$tresor/mitglieder', {'kontoId': kontoId, 'rolle': rolle, 'einladung': ?einladung});
  Future<void> rolleAendern(String tresor, String kontoId, String rolle) =>
      _anfrage('PUT', '/tresore/$tresor/mitglieder/$kontoId', {'rolle': rolle});
  Future<Map<String, dynamic>> mitgliedEntfernen(String tresor, String kontoId) => _anfrage('DELETE', '/tresore/$tresor/mitglieder/$kontoId');
  Future<void> freischalten(String tresor, int version, List<Map<String, Object?>> zugaenge) =>
      _anfrage('POST', '/tresore/$tresor/freischalten', {'schluesselVersion': version, 'zugaenge': zugaenge});
  Future<Map<String, dynamic>> schluesselwechsel(String tresor, Map<String, Object?> daten) =>
      _anfrage('POST', '/tresore/$tresor/schluesselwechsel', daten);
  Future<void> tresorUmbenennen(String tresor, int version, String name) =>
      _anfrage('PUT', '/tresore/$tresor/name', {'schluesselVersion': version, 'name': name});
  Future<void> adGruppeSetzen(String tresor, String? gruppe) => _anfrage('PUT', '/tresore/$tresor/ad-gruppe', {'adGruppe': gruppe});
  Future<Map<String, dynamic>> tresorProtokoll(String tresor) => _anfrage('GET', '/tresore/$tresor/protokoll');
  Future<List<String>> adGruppen() async => ((await _anfrage('GET', '/ad-gruppen'))['gruppen'] as List).cast<String>();
  // ───── Verwaltete AD-Tresore und Tresor-Dienst ─────
  Future<void> verwaltetAnlegen(String id, String adGruppe) =>
      _anfrage('POST', '/tresore', {'id': id, 'art': 'verwaltet', 'adGruppe': adGruppe});
  Future<Map<String, dynamic>?> dienstStatus() async => (await _anfrage('GET', '/dienst/status'))['dienst'] as Map<String, dynamic>?;
  /// Vom Tresor-Dienst signierte Liste der verankerten Admins (nur Admins); null = keine
  /// (noch nicht veröffentlicht, kein Dienst oder älterer Server).
  Future<Map<String, dynamic>?> dienstAdminListe() async {
    try {
      return await _anfrage('GET', '/dienst/admin-liste');
    } on AntwortFehler catch (e) {
      if (e.status == 404) return null;
      rethrow;
    }
  }
  Future<List<Map<String, dynamic>>> verwaltet() async =>
      ((await _anfrage('GET', '/verwaltet'))['tresore'] as List).cast<Map<String, dynamic>>();
  Future<Map<String, dynamic>> bestaetigungen() => _anfrage('GET', '/bestaetigungen');
  Future<void> bestaetigen(String kontoId, String signatur, String idToken, String zufall) =>
      _anfrage('POST', '/bestaetigungen/$kontoId', {'signatur': signatur, 'idToken': idToken, 'zufall': zufall});

  /// Achte Prüfung (A1): Widerruf bzw. Rücknahme ([zurueck]) nur mit frischer Anmeldung und Signatur.
  Future<void> bestaetigungWiderrufen(String kontoId,
          {required String signatur, required String idToken, required String zufall, required String zeit, bool zurueck = false}) =>
      _anfrage('POST', '/bestaetigungen/$kontoId/${zurueck ? 'widerruf-zuruecknehmen' : 'widerrufen'}',
          {'signatur': signatur, 'idToken': idToken, 'zufall': zufall, 'zeit': zeit});
  Future<List<Map<String, dynamic>>> hinweise() async =>
      ((await _anfrage('GET', '/hinweise'))['hinweise'] as List).cast<Map<String, dynamic>>();
  Future<void> hinweisGesehen(int id) => _anfrage('DELETE', '/hinweise/$id');

  // ───── Entsperren mit dem Rosenweg-Konto, Freigabe neuer Geräte ─────
  Future<Map<String, dynamic>> kontoEntsperren(String geraetId, String idToken, String zufall) =>
      _anfrage('POST', '/geraete/$geraetId/entsperren', {'idToken': idToken, 'zufall': zufall});
  Future<void> freigabeAnfragen(String id, String kommitment, String name) =>
      _anfrage('POST', '/freigaben', {'id': id, 'kommitment': kommitment, 'name': name});
  Future<List<Map<String, dynamic>>> freigaben() async =>
      ((await _anfrage('GET', '/freigaben'))['freigaben'] as List).cast<Map<String, dynamic>>();
  Future<Map<String, dynamic>> freigabe(String id) => _anfrage('GET', '/freigaben/$id');
  Future<void> freigabeZufall(String id, String zufall) => _anfrage('POST', '/freigaben/$id/zufall', {'zufall': zufall});
  Future<void> freigabeSchluessel(String id, String boxPublic) => _anfrage('POST', '/freigaben/$id/schluessel', {'boxPublic': boxPublic});
  Future<void> freigeben(String id, String versiegelt) => _anfrage('POST', '/freigaben/$id/freigeben', {'versiegelt': versiegelt});
  Future<void> freigabeLoeschen(String id) => _anfrage('DELETE', '/freigaben/$id');

  // ───── Geteilte Telefone (Etappe 3e) ─────

  /// Serverhälfte (und Schreib-Sitzung `sitzung`, N6) gegen den PIN-Nachweis.
  /// 403 `pin_falsch` (mit `rest`), 423 `pin_gesperrt`.
  Future<Map<String, dynamic>> pinEntsperren(String geraetId, String nachweis) =>
      _anfrage('POST', '/geraete/$geraetId/pin', {'nachweis': nachweis});

  /// Nach zu vielen falschen PINs: frische authentik-Anmeldung setzt den Zähler zurück.
  Future<void> pinFreigeben(String geraetId, String idToken, String zufall) =>
      _anfrage('POST', '/geraete/$geraetId/pin/freigeben', {'idToken': idToken, 'zufall': zufall});

  // ───── Signale an die Geräte (Etappe 3d) ─────

  /// Karte für den Signal-Strom (60 s, einmal). Wirft [KeineSignale], wenn der
  /// Server sie nicht kennt (älterer Server) oder das Konto fehlt.
  Future<String> signalKarte() async {
    try {
      return (await _anfrage('POST', '/signale/karte', const {}))['karte'] as String;
    } on AntwortFehler catch (e) {
      if (e.status == 404 || e.status == 409) throw KeineSignale();
      rethrow;
    }
  }

  /// Android: FCM-Token und Zustell-Kennung (MQTT-Thema) an den Geräteeintrag
  /// (null löscht). Antwort {fcm, mqtt}: kann der Server darüber senden?
  Future<Map<String, dynamic>> zustellungSetzen(String geraetId, {String? fcmToken, String? thema}) =>
      _anfrage('PUT', '/geraete/$geraetId/zustellung', {'fcmToken': fcmToken, 'thema': thema});
}
