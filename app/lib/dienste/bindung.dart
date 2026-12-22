// SPDX-License-Identifier: GPL-3.0-or-later
//
// Bindung Konto → Person durch authentik (sechste Prüfung 12/2026).
//
// Beim Anlegen oder Zurücksetzen eines Kontos (oder später nachgelegt) holt die App ein
// ID-Token von authentik, dessen nonce genau dieses Konto und diese Schlüssel nennt
// ([bindungNonce]). Der Server speichert es nur. Ein Admin, der den Schlüssel einer Person
// bestätigt, prüft es hier selbst: Signatur gegen die Schlüssel (JWKS), die die App direkt
// bei authentik holt (Aussteller fest eingebaut, nie vom Server), Client, nonce, Ausstellung
// nicht in der Zukunft. Name, Benutzername, E-Mail und sub kommen aus dem Token – nicht vom
// Server. Den Ablauf (exp) prüft die App nicht: das Token bindet, es meldet nicht an.
//
// Gleich im Server/Tresor-Dienst: server/lib/bindung.js.
import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:pointycastle/export.dart';
import 'package:sodium/sodium_sumo.dart';

/// nonce der Bindung: base64url (ohne «=») von BLAKE2b-512 über
/// `'rwpw1|konto-bindung|<kontoId>|' ‖ box (32) ‖ sign (32)`. Wie server/lib/bindung.js.
String bindungNonce(SodiumSumo sodium, String kontoId, Uint8List box, Uint8List sign) {
  if (box.length != 32 || sign.length != 32) throw ArgumentError('Schlüssel');
  final text = Uint8List.fromList([...utf8.encode('rwpw1|konto-bindung|$kontoId|'), ...box, ...sign]);
  final h = sodium.crypto.genericHash(message: text, outLen: 64);
  return base64Url.encode(h).replaceAll('=', '');
}

class BindungFehler implements Exception {
  BindungFehler(this.grund, {this.netz = false});
  final String grund;

  /// authentik (JWKS) nicht erreichbar: nicht prüfbar, nicht falsch.
  final bool netz;

  @override
  String toString() => netz
      ? 'Die Schlüssel von authentik liessen sich nicht laden ($grund). Bitte später nochmals.'
      : 'Die Bindung durch authentik ist ungültig ($grund).';
}

/// Was authentik über die Person sagt (aus dem geprüften Token).
class BindungInfo {
  const BindungInfo({required this.sub, this.name, this.benutzername, this.email, required this.iat});
  final String sub;
  final String? name;
  final String? benutzername;
  final String? email;
  final DateTime iat;
}

/// Nutzlast eines JWT ohne Prüfung (nur für die eigene nonce-Kontrolle vor dem Hochladen).
Map<String, dynamic>? jwtNutzlast(String token) {
  try {
    final teile = token.split('.');
    if (teile.length != 3) return null;
    final j = jsonDecode(utf8.decode(base64Url.decode(base64Url.normalize(teile[1]))));
    return j is Map<String, dynamic> ? j : null;
  } on Object {
    return null;
  }
}

class BindungsPruefer {
  BindungsPruefer({required this.issuer, required this.clientId, required this.sodium, http.Client? client, DateTime Function()? jetzt})
      : _http = client ?? http.Client(),
        _jetzt = jetzt ?? DateTime.now;

  /// Fest in der App (OidcEinstellungen.eingebaut), mit «/» am Ende.
  final String issuer;
  final String clientId;
  final SodiumSumo sodium;
  final http.Client _http;
  final DateTime Function() _jetzt;

  List<Map<String, dynamic>>? _schluessel;
  DateTime? _geholt;

  static const _uhrSpielraum = Duration(minutes: 2);

  Future<List<Map<String, dynamic>>> _jwks({bool neu = false}) async {
    if (!neu && _schluessel != null && _jetzt().difference(_geholt!) < const Duration(hours: 1)) return _schluessel!;
    final http.Response r;
    try {
      r = await _http.get(Uri.parse('${issuer}jwks/')).timeout(const Duration(seconds: 15));
    } catch (e) {
      throw BindungFehler('$e', netz: true);
    }
    if (r.statusCode != 200) throw BindungFehler('HTTP ${r.statusCode}', netz: true);
    final j = jsonDecode(r.body);
    final keys = j is Map ? j['keys'] : null;
    if (keys is! List) throw BindungFehler('JWKS ohne Schlüssel', netz: true);
    _geholt = _jetzt();
    return _schluessel = keys.whereType<Map<String, dynamic>>().toList();
  }

  /// Token prüfen; gebunden an genau dieses Konto ([kontoId], [box], [sign]).
  Future<BindungInfo> pruefen(String? token, {required String kontoId, required Uint8List box, required Uint8List sign}) async {
    if (token == null || token.isEmpty) throw BindungFehler('fehlt');
    final teile = token.split('.');
    if (teile.length != 3) throw BindungFehler('format');
    final Map<String, dynamic> kopf;
    final Map<String, dynamic> p;
    final Uint8List signatur;
    try {
      kopf = jsonDecode(utf8.decode(_b64(teile[0]))) as Map<String, dynamic>;
      p = jsonDecode(utf8.decode(_b64(teile[1]))) as Map<String, dynamic>;
      signatur = _b64(teile[2]);
    } on Object {
      throw BindungFehler('format');
    }
    final alg = kopf['alg'];
    final kid = kopf['kid'];
    if (alg is! String || !_algorithmen.contains(alg)) throw BindungFehler('alg');
    final eingabe = Uint8List.fromList(ascii.encode('${teile[0]}.${teile[1]}'));
    Map<String, dynamic>? jwk = _passend(await _jwks(), kid, alg);
    // Unbekannter Schlüssel: einmal neu holen (authentik hat gewechselt).
    jwk ??= _passend(await _jwks(neu: true), kid, alg);
    if (jwk == null) throw BindungFehler('schluessel_unbekannt');
    if (!_signaturOk(alg, jwk, eingabe, signatur)) throw BindungFehler('signatur');

    if (p['iss'] != issuer) throw BindungFehler('issuer');
    final aud = p['aud'] is List ? (p['aud'] as List) : [p['aud']];
    if (!aud.contains(clientId) || (aud.length > 1 && p['azp'] != clientId)) throw BindungFehler('client');
    if (p['nonce'] != bindungNonce(sodium, kontoId, box, sign)) throw BindungFehler('nonce');
    final sub = p['sub'];
    if (sub is! String || sub.isEmpty || sub.startsWith('dienst:')) throw BindungFehler('sub');
    final iat = p['iat'];
    // Siebte Prüfung: riesiges/negatives iat ist ein BindungFehler, nie ein RangeError (DateTime).
    if (iat is! num || !iat.isFinite || iat < 0) throw BindungFehler('iat');
    final grenze = _jetzt().toUtc().add(_uhrSpielraum).millisecondsSinceEpoch / 1000;
    if (iat > grenze) throw BindungFehler('iat_zukunft');
    final ausgestellt = DateTime.fromMillisecondsSinceEpoch((iat * 1000).round(), isUtc: true);
    String? s(Object? x) => x is String && x.isNotEmpty ? x : null;
    return BindungInfo(sub: sub, name: s(p['name']), benutzername: s(p['preferred_username']), email: s(p['email']), iat: ausgestellt.toLocal());
  }

  static const _algorithmen = {'RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'EdDSA'};

  static Map<String, dynamic>? _passend(List<Map<String, dynamic>> keys, Object? kid, String alg) {
    final kty = alg.startsWith('RS') ? 'RSA' : alg.startsWith('ES') ? 'EC' : 'OKP';
    final l = keys.where((k) => k['kty'] == kty && (k['use'] == null || k['use'] == 'sig') && (k['alg'] == null || k['alg'] == alg));
    if (kid is String) return l.where((k) => k['kid'] == kid).firstOrNull;
    return l.length == 1 ? l.first : null;
  }

  bool _signaturOk(String alg, Map<String, dynamic> jwk, Uint8List eingabe, Uint8List signatur) {
    try {
      switch (alg) {
        case 'RS256' || 'RS384' || 'RS512':
          final (digest, oid) = switch (alg) {
            'RS256' => (SHA256Digest(), '0609608648016503040201'),
            'RS384' => (SHA384Digest(), '0609608648016503040202'),
            _ => (SHA512Digest(), '0609608648016503040203'),
          };
          final key = RSAPublicKey(_zahl(jwk['n'] as String), _zahl(jwk['e'] as String));
          final s = RSASigner(digest, oid)..init(false, PublicKeyParameter<RSAPublicKey>(key));
          return s.verifySignature(eingabe, RSASignature(signatur));
        case 'ES256' || 'ES384':
          final (domain, digest, laenge, crv) = alg == 'ES256'
              ? (ECCurve_secp256r1(), SHA256Digest(), 32, 'P-256')
              : (ECCurve_secp384r1(), SHA384Digest(), 48, 'P-384');
          if (jwk['crv'] != crv || signatur.length != 2 * laenge) return false;
          final q = domain.curve.createPoint(_zahl(jwk['x'] as String), _zahl(jwk['y'] as String));
          final s = ECDSASigner(digest)..init(false, PublicKeyParameter<ECPublicKey>(ECPublicKey(q, domain)));
          return s.verifySignature(eingabe, ECSignature(_bytesZahl(signatur.sublist(0, laenge)), _bytesZahl(signatur.sublist(laenge))));
        case 'EdDSA':
          if (jwk['crv'] != 'Ed25519') return false;
          return sodium.crypto.sign.verifyDetached(message: eingabe, signature: signatur, publicKey: _b64(jwk['x'] as String));
      }
    } on Object {
      return false;
    }
    return false;
  }

  static Uint8List _b64(String s) => Uint8List.fromList(base64Url.decode(base64Url.normalize(s)));
  static BigInt _zahl(String b64url) => _bytesZahl(_b64(b64url));
  static BigInt _bytesZahl(List<int> b) => b.fold(BigInt.zero, (a, x) => (a << 8) | BigInt.from(x));
}
