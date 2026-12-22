// SPDX-License-Identifier: GPL-3.0-or-later
//
// authentik im Speicher (sechste Prüfung): stellt ID-Tokens der Bindung aus (EdDSA mit
// libsodium) und liefert seine JWKS über einen http-MockClient.
import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:rosenweg_passwort/dienste/bindung.dart';
import 'package:sodium/sodium_sumo.dart';

class FakeAuthentik {
  FakeAuthentik(this.sodium) : _paar = sodium.crypto.sign.keyPair();

  static const issuer = 'https://authentik.rosenweg4303.ch/application/o/passwort/';
  final SodiumSumo sodium;
  final KeyPair _paar;
  var jwksAbrufe = 0;

  static String _b64(List<int> b) => base64Url.encode(b).replaceAll('=', '');

  Map<String, Object?> get jwks => {
        'keys': [
          {'kty': 'OKP', 'crv': 'Ed25519', 'x': _b64(_paar.publicKey), 'kid': 'fake', 'alg': 'EdDSA', 'use': 'sig'},
        ],
      };

  /// ID-Token wie von authentik (nonce, Name, Benutzername, E-Mail).
  String idToken(String sub, String nonce, {String aud = 'passwort', String iss = issuer, int? iat}) {
    final kopf = _b64(utf8.encode(jsonEncode({'alg': 'EdDSA', 'kid': 'fake', 'typ': 'JWT'})));
    final jetzt = iat ?? DateTime.now().millisecondsSinceEpoch ~/ 1000;
    final nutz = _b64(utf8.encode(jsonEncode({
      'iss': iss, 'aud': aud, 'sub': sub, 'nonce': nonce, 'iat': jetzt, 'exp': jetzt + 300,
      'name': 'Name $sub', 'preferred_username': sub, 'email': '$sub@rosenweg.test',
    })));
    final sig = sodium.crypto.sign.detached(message: Uint8List.fromList(ascii.encode('$kopf.$nutz')), secretKey: _paar.secretKey);
    return '$kopf.$nutz.${_b64(sig)}';
  }

  /// Bindung für ein Konto (Schlüssel base64 wie im Konto-JSON).
  String bindung(String sub, String kontoId, String boxB64, String signB64) =>
      idToken(sub, bindungNonce(sodium, kontoId, base64.decode(boxB64), base64.decode(signB64)));

  http.Client get client => MockClient((r) async {
        if (r.url.toString() != '${issuer}jwks/') return http.Response('nein', 404);
        jwksAbrufe++;
        return http.Response(jsonEncode(jwks), 200);
      });

  BindungsPruefer pruefer() => BindungsPruefer(issuer: issuer, clientId: 'passwort', sodium: sodium, client: client);
}
