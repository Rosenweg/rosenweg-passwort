// SPDX-License-Identifier: GPL-3.0-or-later
import 'dart:async';
import 'dart:js_interop';
import 'dart:js_interop_unsafe';
import 'dart:math';
import 'dart:typed_data';

import 'ablage_stand.dart';
import 'geraeteschluessel.dart';

GeraeteSchluessel erstellen() => _WebGeraeteSchluessel();

/// Lokaler Ablage-Stand (N3) in derselben IndexedDB wie die Konto-Hülle.
AblageStandSpeicher? ablageStandSpeicher() {
  final g = _WebGeraeteSchluessel();
  return g.verfuegbar ? _WebAblageStand(g) : null;
}

class _WebAblageStand implements AblageStandSpeicher {
  _WebAblageStand(this._g);
  final _WebGeraeteSchluessel _g;

  @override
  Future<AblageStand?> lesen(String kontoId) async {
    final r = await _g._mitAblage('readonly', (a) => a.callMethod<JSObject>('get'.toJS, AblageStandSpeicher.schluessel(kontoId).toJS));
    if (r == null || r.isUndefinedOrNull || !r.isA<JSString>()) return null;
    return AblageStand.aus((r as JSString).toDart);
  }

  @override
  Future<void> schreiben(String kontoId, AblageStand stand) async {
    await _g._mitAblage('readwrite', (a) => a.callMethod<JSObject>('put'.toJS, stand.text.toJS, AblageStandSpeicher.schluessel(kontoId).toJS));
  }
}

const _datenbank = 'rosenweg-passwort';
const _ablage = 'geraet';
const _eintrag = 'konto-huelle';

class _WebGeraeteSchluessel implements GeraeteSchluessel {
  JSObject? get _subtle {
    final c = globalContext.getProperty<JSObject?>('crypto'.toJS);
    return c?.getProperty<JSObject?>('subtle'.toJS);
  }

  @override
  bool get verfuegbar =>
      globalContext.has('indexedDB') && _subtle != null && globalContext.getProperty<JSBoolean?>('isSecureContext'.toJS)?.toDart == true;

  @override
  String get geraetName {
    final ua = globalContext.getProperty<JSObject>('navigator'.toJS).getProperty<JSString>('userAgent'.toJS).toDart;
    final browser = ua.contains('Firefox/')
        ? 'Firefox'
        : ua.contains('Edg/')
        ? 'Edge'
        : ua.contains('Chrome/') || ua.contains('Chromium/')
        ? 'Chrome'
        : ua.contains('Safari/')
        ? 'Safari'
        : 'Browser';
    final system = ua.contains('Android')
        ? 'Android'
        : ua.contains('iPhone') || ua.contains('iPad')
        ? 'iOS'
        : ua.contains('Mac OS X')
        ? 'macOS'
        : ua.contains('Windows')
        ? 'Windows'
        : ua.contains('Linux')
        ? 'Linux'
        : '';
    return system.isEmpty ? browser : '$browser auf $system';
  }

  /// Wartet auf ein IDBRequest (onsuccess/onerror).
  Future<JSAny?> _ergebnis(JSObject anfrage) {
    final c = Completer<JSAny?>();
    anfrage['onsuccess'] = ((JSAny _) => c.complete(anfrage['result'])).toJS;
    anfrage['onerror'] = ((JSAny _) => c.completeError(GeraeteSchluesselFehler('Der Gerätespeicher (IndexedDB) meldet einen Fehler.'))).toJS;
    return c.future;
  }

  Future<JSObject> _oeffnen() async {
    final idb = globalContext.getProperty<JSObject?>('indexedDB'.toJS);
    if (idb == null) throw GeraeteSchluesselFehler('Dieser Browser hat keinen Gerätespeicher (IndexedDB).');
    final anfrage = idb.callMethod<JSObject>('open'.toJS, _datenbank.toJS, 1.toJS);
    anfrage['onupgradeneeded'] = ((JSAny _) {
      (anfrage['result'] as JSObject).callMethod<JSAny?>('createObjectStore'.toJS, _ablage.toJS);
    }).toJS;
    return (await _ergebnis(anfrage)) as JSObject;
  }

  /// Eine Anfrage in einer Transaktion; wartet bei Schreibzugriffen auf deren Abschluss.
  Future<JSAny?> _mitAblage(String modus, JSObject Function(JSObject ablage) f) async {
    final db = await _oeffnen();
    try {
      final tx = db.callMethod<JSObject>('transaction'.toJS, _ablage.toJS, modus.toJS);
      final fertig = Completer<void>();
      tx['oncomplete'] = ((JSAny _) => fertig.complete()).toJS;
      tx['onabort'] = ((JSAny _) {
        if (!fertig.isCompleted) fertig.completeError(GeraeteSchluesselFehler('Der Gerätespeicher hat abgebrochen.'));
      }).toJS;
      final r = await _ergebnis(f(tx.callMethod<JSObject>('objectStore'.toJS, _ablage.toJS)));
      await fertig.future;
      return r;
    } finally {
      db.callMethod<JSAny?>('close'.toJS);
    }
  }

  Future<JSObject?> _gespeichert() async {
    final r = await _mitAblage('readonly', (a) => a.callMethod<JSObject>('get'.toJS, _eintrag.toJS));
    if (r == null || r.isUndefinedOrNull) return null;
    return r as JSObject;
  }

  @override
  Future<GespeicherteHuelle?> laden() async {
    if (!verfuegbar) return null;
    try {
      final g = await _gespeichert();
      if (g == null) return null;
      final konto = g.getProperty<JSString?>('kontoId'.toJS)?.toDart;
      final geraet = g.getProperty<JSString?>('geraetId'.toJS)?.toDart;
      if (konto == null || geraet == null || !g.has('schluessel')) return null;
      return GespeicherteHuelle(kontoId: konto, geraetId: geraet);
    } catch (_) {
      return null;
    }
  }

  JSObject _aes(Uint8List iv, Uint8List aad) {
    final p = JSObject();
    p['name'] = 'AES-GCM'.toJS;
    p['iv'] = iv.toJS;
    p['additionalData'] = aad.toJS;
    p['tagLength'] = 128.toJS;
    return p;
  }

  @override
  Future<Uint8List> einpacken({required String kontoId, required String geraetId, required Uint8List innen, required Uint8List aad}) async {
    final subtle = _subtle;
    if (subtle == null) throw GeraeteSchluesselFehler('Dieser Browser kann keine Schlüssel erzeugen (WebCrypto).');
    try {
      final art = JSObject();
      art['name'] = 'AES-GCM'.toJS;
      art['length'] = 256.toJS;
      // extractable = false: der Schlüssel lässt sich nie als Bytes auslesen.
      final schluessel = await subtle
          .callMethod<JSPromise<JSObject>>('generateKey'.toJS, art, false.toJS, ['encrypt'.toJS, 'decrypt'.toJS].toJS)
          .toDart;
      final r = Random.secure();
      final iv = Uint8List.fromList(List<int>.generate(12, (_) => r.nextInt(256)));
      final c = await subtle.callMethod<JSPromise<JSArrayBuffer>>('encrypt'.toJS, _aes(iv, aad), schluessel, innen.toJS).toDart;
      final wert = JSObject();
      wert['kontoId'] = kontoId.toJS;
      wert['geraetId'] = geraetId.toJS;
      wert['schluessel'] = schluessel;
      await _mitAblage('readwrite', (a) => a.callMethod<JSObject>('put'.toJS, wert, _eintrag.toJS));
      return Uint8List.fromList([1, ...iv, ...c.toDart.asUint8List()]);
    } on GeraeteSchluesselFehler {
      rethrow;
    } catch (e) {
      throw GeraeteSchluesselFehler('Der Geräteschlüssel liess sich nicht anlegen: $e');
    }
  }

  @override
  Future<Uint8List> auspacken({required String geraetId, required Uint8List aussen, required Uint8List aad}) async {
    final subtle = _subtle;
    if (subtle == null) throw GeraeteSchluesselFehler('Dieser Browser kann keine Schlüssel benutzen (WebCrypto).');
    if (aussen.length < 1 + 12 + 16 || aussen[0] != 1) throw GeraeteSchluesselFehler('Die Hülle dieses Geräts ist ungültig.');
    final g = await _gespeichert();
    if (g == null || g.getProperty<JSString?>('geraetId'.toJS)?.toDart != geraetId) {
      throw GeraeteSchluesselFehler('Auf diesem Gerät liegt kein passender Schlüssel.');
    }
    try {
      final k = await subtle
          .callMethod<JSPromise<JSArrayBuffer>>('decrypt'.toJS, _aes(aussen.sublist(1, 13), aad), g['schluessel'], aussen.sublist(13).toJS)
          .toDart;
      return k.toDart.asUint8List();
    } catch (_) {
      throw GeraeteSchluesselFehler('Die Hülle dieses Geräts lässt sich nicht öffnen.');
    }
  }

  @override
  Future<void> vergessen() async {
    if (!verfuegbar) return;
    try {
      await _mitAblage('readwrite', (a) => a.callMethod<JSObject>('delete'.toJS, _eintrag.toJS));
    } catch (_) {}
  }

  // Antwort auf «Ist das dein persönliches Gerät?»: im selben Speicher, je Konto.
  static String _persoenlichSchluessel(String kontoId) => 'persoenlich|$kontoId';

  @override
  Future<bool?> persoenlich(String kontoId) async {
    if (!verfuegbar) return null;
    try {
      final r = await _mitAblage('readonly', (a) => a.callMethod<JSObject>('get'.toJS, _persoenlichSchluessel(kontoId).toJS));
      if (r == null || r.isUndefinedOrNull || !r.isA<JSString>()) return null;
      return switch ((r as JSString).toDart) {
        'ja' => true,
        'nein' => false,
        _ => null,
      };
    } catch (_) {
      return null;
    }
  }

  @override
  Future<void> persoenlichSetzen(String kontoId, bool wert) async {
    if (!verfuegbar) return;
    await _mitAblage('readwrite', (a) => a.callMethod<JSObject>('put'.toJS, (wert ? 'ja' : 'nein').toJS, _persoenlichSchluessel(kontoId).toJS));
  }
}
