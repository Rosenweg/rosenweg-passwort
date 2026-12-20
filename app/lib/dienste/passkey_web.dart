// SPDX-License-Identifier: GPL-3.0-or-later
import 'dart:convert';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'dart:math';
import 'dart:typed_data';

import 'passkey.dart';

Passkeys erstellen() => _WebPasskeys();

JSObject _obj(Map<String, JSAny?> m) {
  final o = JSObject();
  m.forEach((k, v) => o.setProperty(k.toJS, v));
  return o;
}

Uint8List _zufall(int n) {
  final r = Random.secure();
  return Uint8List.fromList(List<int>.generate(n, (_) => r.nextInt(256)));
}

Uint8List? _bytes(JSAny? x) {
  if (x == null || x.isUndefinedOrNull) return null;
  if (x.isA<JSArrayBuffer>()) return (x as JSArrayBuffer).toDart.asUint8List();
  if (x.isA<JSUint8Array>()) return (x as JSUint8Array).toDart;
  return null;
}

String _b64url(Uint8List b) => base64Url.encode(b).replaceAll('=', '');

class _WebPasskeys implements Passkeys {
  JSObject? get _credentials {
    final nav = globalContext.getProperty<JSObject?>('navigator'.toJS);
    return nav?.getProperty<JSObject?>('credentials'.toJS);
  }

  @override
  bool get verfuegbar => globalContext.has('PublicKeyCredential') && _credentials != null;

  String get _rpId => globalContext.getProperty<JSObject>('location'.toJS).getProperty<JSString>('hostname'.toJS).toDart;

  Uint8List? _prfErgebnis(JSObject cred) {
    final ext = cred.callMethod<JSObject>('getClientExtensionResults'.toJS);
    final prf = ext.getProperty<JSObject?>('prf'.toJS);
    final results = prf?.getProperty<JSObject?>('results'.toJS);
    return _bytes(results?.getProperty<JSAny?>('first'.toJS));
  }

  Future<JSObject?> _rufen(String methode, JSObject optionen) async {
    try {
      final p = _credentials!.callMethod<JSPromise<JSObject?>>(methode.toJS, optionen);
      return await p.toDart;
    } catch (e) {
      final text = e.toString();
      if (text.contains('NotAllowedError')) throw PasskeyFehler('Abgebrochen oder nicht erlaubt.');
      throw PasskeyFehler('Passkey hat nicht geklappt: $text');
    }
  }

  @override
  Future<NeuerPasskey> erstellen({
    required Uint8List benutzerId,
    required String name,
    required String anzeigename,
    required Uint8List prfSalz,
  }) async {
    final opt = _obj({
      'publicKey': _obj({
        'rp': _obj({'name': 'Rosenweg Passwort'.toJS, 'id': _rpId.toJS}),
        'user': _obj({'id': benutzerId.toJS, 'name': name.toJS, 'displayName': anzeigename.toJS}),
        'challenge': _zufall(32).toJS,
        'pubKeyCredParams': [
          _obj({'type': 'public-key'.toJS, 'alg': (-7).toJS}),
          _obj({'type': 'public-key'.toJS, 'alg': (-257).toJS}),
        ].toJS,
        'authenticatorSelection': _obj({'residentKey': 'preferred'.toJS, 'userVerification': 'required'.toJS}),
        'timeout': 120000.toJS,
        'extensions': _obj({'prf': _obj({'eval': _obj({'first': prfSalz.toJS})})}),
      }),
    });
    final cred = await _rufen('create', opt);
    if (cred == null) throw PasskeyFehler('Kein Passkey erstellt.');
    // Kein PRF-Ergebnis beim Erstellen ist kein Fehler: Bitwarden, Chrome und
    // iCloud melden «prf» beim Erstellen oft gar nicht (auch nicht «enabled»),
    // liefern es aber beim Anmelden. Der Aufrufer fragt dann mit prfHolen nach.
    final id = _bytes(cred.getProperty<JSAny?>('rawId'.toJS))!;
    return NeuerPasskey(Uint8List.fromList(id), _prfErgebnis(cred));
  }

  @override
  Future<void> verwerfen(Uint8List credentialId) async {
    // Signal-API (Chrome 132+, Safari 26): der Anbieter darf den unbrauchbaren
    // Passkey löschen. Fehlt sie, bleibt er liegen (der Nutzer löscht ihn selbst).
    try {
      final pkc = globalContext.getProperty<JSObject?>('PublicKeyCredential'.toJS);
      if (pkc == null || !pkc.has('signalUnknownCredential')) return;
      final b64 = _b64url(credentialId);
      await pkc
          .callMethod<JSPromise<JSAny?>>('signalUnknownCredential'.toJS,
              _obj({'rpId': _rpId.toJS, 'credentialId': b64.toJS}))
          .toDart;
    } catch (_) {}
  }

  @override
  Future<(Uint8List, Uint8List)> prfHolen({required List<Uint8List> credentialIds, required Uint8List prfSalz}) async {
    final opt = _obj({
      'publicKey': _obj({
        'challenge': _zufall(32).toJS,
        'rpId': _rpId.toJS,
        'allowCredentials': [for (final c in credentialIds) _obj({'type': 'public-key'.toJS, 'id': c.toJS})].toJS,
        'userVerification': 'required'.toJS,
        'timeout': 120000.toJS,
        'extensions': _obj({'prf': _obj({'eval': _obj({'first': prfSalz.toJS})})}),
      }),
    });
    final cred = await _rufen('get', opt);
    if (cred == null) throw PasskeyFehler('Kein Passkey gewählt.');
    final prf = _prfErgebnis(cred);
    if (prf == null || prf.length != 32) {
      throw PasskeyFehler('Dieser Passkey-Anbieter liefert keinen Schlüssel (WebAuthn-Erweiterung PRF fehlt). '
          'Bitte einen anderen Anbieter wählen, z. B. den des Browsers oder Systems, oder den Wiederherstellungscode verwenden.');
    }
    final id = _bytes(cred.getProperty<JSAny?>('rawId'.toJS))!;
    return (Uint8List.fromList(id), Uint8List.fromList(prf));
  }
}
