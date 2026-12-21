// SPDX-License-Identifier: GPL-3.0-or-later
import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart';
import 'package:http/http.dart' as http;
import 'package:web/web.dart' as web;

import 'anmeldung.dart';

Anmeldung erstellen(OidcEinstellungen e, {bool nurGespeichert = false}) => WebAnmeldung(e);

String _b64url(List<int> b) => base64Url.encode(b).replaceAll('=', '');
List<int> _zufall(int n) {
  final r = Random.secure();
  return List<int>.generate(n, (_) => r.nextInt(256));
}

class WebAnmeldung implements Anmeldung {
  WebAnmeldung(this.e, {http.Client? client}) : _http = client ?? http.Client();

  final OidcEinstellungen e;
  final http.Client _http;
  static const _speicher = 'rosenweg-passwort.pkce';

  Map<String, dynamic>? _discovery;
  String? _access;
  String? _refresh;
  DateTime _ablauf = DateTime.fromMillisecondsSinceEpoch(0);

  String get _ruecksprung => '${web.window.location.origin}/';

  Future<Map<String, dynamic>> _entdecken() async {
    if (_discovery != null) return _discovery!;
    final r = await _http.get(Uri.parse('${e.issuer}.well-known/openid-configuration'));
    if (r.statusCode != 200) throw AnmeldeFehler('authentik ist nicht erreichbar (${r.statusCode}).');
    return _discovery = jsonDecode(r.body) as Map<String, dynamic>;
  }

  ({String auftrag, String idToken})? _frisch;

  @override
  bool get bleibtInApp => false;

  @override
  Future<void> anmelden({String? nonce, String? auftrag, int? maxAlter}) =>
      _weiter(nonce: nonce, auftrag: auftrag, maxAlter: maxAlter);

  @override
  Future<void> frischAnmelden({required String nonce, required String auftrag}) =>
      _weiter(nonce: nonce, auftrag: auftrag, frisch: true);

  /// [frisch]: prompt=login und max_age=0 – authentik fragt sicher nochmals
  /// nach dem Passwort bzw. Passkey, auth_time im ID-Token ist jetzt (der
  /// Server prüft das). [maxAlter]: max_age – nur nachfragen, wenn die
  /// Anmeldung bei authentik älter ist.
  Future<void> _weiter({String? nonce, String? auftrag, bool frisch = false, int? maxAlter}) async {
    final d = await _entdecken();
    final verifier = _b64url(_zufall(32));
    final state = _b64url(_zufall(16));
    final challenge = _b64url(sha256.convert(ascii.encode(verifier)).bytes);
    web.window.sessionStorage.setItem(_speicher, jsonEncode({'v': verifier, 's': state, 'n': ?nonce, 'a': ?auftrag}));
    final ziel = Uri.parse(d['authorization_endpoint'] as String).replace(queryParameters: {
      'response_type': 'code',
      'client_id': e.clientId,
      'redirect_uri': _ruecksprung,
      'scope': e.scopes,
      'state': state,
      'code_challenge': challenge,
      'code_challenge_method': 'S256',
      'nonce': ?nonce,
      if (frisch) ...{'prompt': 'login', 'max_age': '0'} else if (maxAlter != null) 'max_age': '$maxAlter',
    });
    web.window.location.assign(ziel.toString());
  }

  @override
  ({String auftrag, String idToken})? frischeAnmeldungAbholen() {
    final f = _frisch;
    _frisch = null;
    return f;
  }

  @override
  Future<bool> beimStart() async {
    final q = Uri.base.queryParameters;
    if (!q.containsKey('code') && !q.containsKey('error')) return false;
    // Adresse sofort säubern, damit der Code nicht in der Chronik bleibt.
    web.window.history.replaceState(null, '', '/');
    final gemerkt = web.window.sessionStorage.getItem(_speicher);
    web.window.sessionStorage.removeItem(_speicher);
    if (q.containsKey('error')) throw AnmeldeFehler('Anmeldung abgebrochen: ${q['error_description'] ?? q['error']}');
    if (gemerkt == null) return false;
    final m = jsonDecode(gemerkt) as Map<String, dynamic>;
    if (m['s'] != q['state']) throw AnmeldeFehler('Anmeldung ungültig (state). Bitte nochmals anmelden.');
    await _token({
      'grant_type': 'authorization_code',
      'code': q['code']!,
      'redirect_uri': _ruecksprung,
      'client_id': e.clientId,
      'code_verifier': m['v'] as String,
    }, frisch: m['a'] as String?);
    return true;
  }

  Future<void> _token(Map<String, String> form, {String? frisch}) async {
    final d = await _entdecken();
    final r = await _http.post(Uri.parse(d['token_endpoint'] as String), body: form);
    if (r.statusCode != 200) {
      _access = _refresh = null;
      throw AnmeldeFehler('authentik hat die Anmeldung nicht bestätigt (${r.statusCode}).');
    }
    final j = jsonDecode(r.body) as Map<String, dynamic>;
    _access = j['access_token'] as String;
    final id = j['id_token'] as String?;
    if (frisch != null && id != null) _frisch = (auftrag: frisch, idToken: id);
    _refresh = (j['refresh_token'] as String?) ?? _refresh;
    final s = (j['expires_in'] as num?)?.toInt() ?? 300;
    _ablauf = DateTime.now().add(Duration(seconds: s));
  }

  @override
  Future<String?> zugangsToken() async {
    if (_access == null) return null;
    if (DateTime.now().isAfter(_ablauf.subtract(const Duration(seconds: 30)))) {
      if (_refresh == null) return null;
      try {
        await _token({'grant_type': 'refresh_token', 'refresh_token': _refresh!, 'client_id': e.clientId});
      } on AnmeldeFehler {
        return null;
      }
    }
    return _access;
  }

  @override
  void abmelden() {
    _access = _refresh = null;
    _frisch = null;
  }
}
