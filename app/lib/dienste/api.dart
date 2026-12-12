// SPDX-License-Identifier: GPL-3.0-or-later
//
// Client der API /api/v1. Transportiert nur Umschläge (Base64) und IDs.
import 'dart:convert';

import 'package:http/http.dart' as http;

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

class PasswortApi {
  PasswortApi(this.basis, {required this.token, http.Client? client}) : _http = client ?? http.Client();

  /// z. B. https://passwort.rosenweg4303.ch/api/v1
  final String basis;
  final Future<String?> Function() token;
  final http.Client _http;

  static Future<Map<String, dynamic>> konfiguration(String basis, {http.Client? client}) async {
    final r = await (client ?? http.Client()).get(Uri.parse('$basis/konfiguration'));
    if (r.statusCode != 200) throw AntwortFehler(r.statusCode, const {});
    return jsonDecode(r.body) as Map<String, dynamic>;
  }

  Future<Map<String, dynamic>> _anfrage(String methode, String pfad, [Map<String, Object?>? body]) async {
    final t = await token();
    if (t == null) throw AnmeldungAbgelaufen();
    final req = http.Request(methode, Uri.parse('$basis$pfad'))..headers['authorization'] = 'Bearer $t';
    if (body != null) {
      req.headers['content-type'] = 'application/json';
      req.body = jsonEncode(body);
    }
    late http.Response r;
    try {
      r = await http.Response.fromStream(await _http.send(req));
    } catch (e) {
      throw ServerWeg(e);
    }
    if (r.statusCode == 401) throw AnmeldungAbgelaufen();
    final j = r.body.isEmpty ? <String, dynamic>{} : jsonDecode(r.body) as Map<String, dynamic>;
    if (r.statusCode >= 400) throw AntwortFehler(r.statusCode, j);
    return j;
  }

  Future<Map<String, dynamic>> ich() => _anfrage('GET', '/ich');
  Future<void> kontoEinrichten(Map<String, Object?> daten) => _anfrage('POST', '/konto', daten);
  Future<void> wiederherstellungErsetzen(Map<String, Object?> daten) => _anfrage('PUT', '/konto/wiederherstellung', daten);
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

  Future<List<Map<String, dynamic>>> protokoll() async =>
      ((await _anfrage('GET', '/protokoll'))['protokoll'] as List).cast<Map<String, dynamic>>();
}
