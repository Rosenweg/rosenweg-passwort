// SPDX-License-Identifier: GPL-3.0-or-later
//
// Kanal zum Android-Teil der App (android/app/src/main/kotlin/…/GeraetKanalHandler.kt):
// Geräteschlüssel im Keystore, Bildschirmschutz (FLAG_SECURE), Zwischenablage,
// kleine Einstellungen, Autofill-Einstellung und die Rückkehr von authentik. Nur auf Android; im
// Browser und in den Tests gibt es ihn nicht ([GeraetKanal.android] = null).
import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import 'geteilt.dart';

class GeraetKanal implements KanalFuerTelefon {
  GeraetKanal._(this._kanal, this.name, this.sdk) {
    _kanal.setMethodCallHandler((c) async {
      if (c.method == 'rueckkehr' && c.arguments is String) _rueckkehr.add(c.arguments as String);
    });
  }

  static const _name = 'ch.rosenweg4303.passwort/geraet';

  /// Der Kanal auf Android (nach [laden]), sonst null.
  static GeraetKanal? android;

  /// Auf Android den Kanal öffnen und die Geräteangaben holen.
  static Future<GeraetKanal?> laden() async {
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.android) return null;
    const k = MethodChannel(_name);
    final g = await k.invokeMapMethod<String, Object?>('geraet') ?? const {};
    return android = GeraetKanal._(k, (g['name'] as String?)?.trim().isNotEmpty == true ? g['name'] as String : 'Android', g['sdk'] as int? ?? 0);
  }

  final MethodChannel _kanal;

  /// Flutter gibt Bytes aus dem Kanal schreibgeschützt weiter. Wer sie nach Gebrauch mit
  /// Nullen überschreibt (Geheimnisse), braucht eine eigene Kopie; sonst bricht das
  /// Entsperren mit «Cannot modify an unmodifiable list» ab.
  static Uint8List _beschreibbar(Uint8List bytes) => Uint8List.fromList(bytes);

  /// z. B. «Google Pixel 8».
  @override
  final String name;

  /// Android-API-Stufe.
  final int sdk;

  final _rueckkehr = StreamController<String>.broadcast();

  /// Rückkehr von authentik (ch.rosenweg4303.passwort.oidc:/anmeldung?code=…), während die App läuft.
  Stream<String> get rueckkehr => _rueckkehr.stream;

  /// Rückkehr, die ankam, bevor Dart lief (App von Android neu gestartet).
  Future<String?> rueckkehrAbholen() => _kanal.invokeMethod<String>('rueckkehrAbholen');

  Future<bool> sperreVorhanden() async => await _kanal.invokeMethod<bool>('verfuegbar') ?? false;

  Future<Map<String, String>?> huelleLaden() async =>
      (await _kanal.invokeMapMethod<String, Object?>('laden'))?.map((k, v) => MapEntry(k, v as String));

  Future<void> einschliessen({required String kontoId, required String geraetId, required Uint8List geheimnis, required String titel, required String text}) =>
      _kanal.invokeMethod<void>('einschliessen', {'kontoId': kontoId, 'geraetId': geraetId, 'geheimnis': geheimnis, 'titel': titel, 'text': text});

  Future<Uint8List> aufschliessen({required String geraetId, required String titel, required String text}) async =>
      _beschreibbar((await _kanal.invokeMethod<Uint8List>('aufschliessen', {'geraetId': geraetId, 'titel': titel, 'text': text}))!);

  Future<void> vergessen() => _kanal.invokeMethod<void>('vergessen');

  Future<String?> wert(String schluessel) => _kanal.invokeMethod<String>('wert', {'schluessel': schluessel});
  Future<void> wertSetzen(String schluessel, String? wert) => _kanal.invokeMethod<void>('wertSetzen', {'schluessel': schluessel, 'wert': wert});

  /// FLAG_SECURE an/aus: keine Bildschirmfotos und keine Vorschau unter «Zuletzt verwendet».
  Future<void> bildschirmSchutz(bool an) => _kanal.invokeMethod<void>('bildschirmSchutz', {'an': an});

  /// Als sensibel markiert kopieren; Android leert die Zwischenablage nach [sekunden].
  Future<void> kopieren(String text, {int sekunden = 30}) => _kanal.invokeMethod<void>('kopieren', {'text': text, 'sekunden': sekunden});
  Future<void> ablageLeeren() => _kanal.invokeMethod<void>('ablageLeeren');

  /// Autofill: kann das Handy Autofill-Dienste, und ist Rosenweg Passwort der gewählte?
  Future<({bool unterstuetzt, bool aktiv})> autofillStatus() async {
    final m = await _kanal.invokeMapMethod<String, Object?>('autofillStatus') ?? const {};
    return (unterstuetzt: m['unterstuetzt'] == true, aktiv: m['aktiv'] == true);
  }

  /// Zur Systemeinstellung «Autofill-Dienst» (Android fragt dort nach). false = gibt es nicht.
  Future<bool> autofillEinrichten() async => await _kanal.invokeMethod<bool>('autofillEinrichten') ?? false;

  /// Passkeys (Etappe 4c): ab Android 14; ist Rosenweg Passwort als Anbieter eingeschaltet?
  Future<({bool unterstuetzt, bool aktiv})> passkeyStatus() async {
    final m = await _kanal.invokeMapMethod<String, Object?>('passkeyStatus') ?? const {};
    return (unterstuetzt: m['unterstuetzt'] == true, aktiv: m['aktiv'] == true);
  }

  /// Zur Systemeinstellung «Passwörter, Passkeys und Konten». false = gibt es nicht.
  Future<bool> passkeyEinrichten() async => await _kanal.invokeMethod<bool>('passkeyEinrichten') ?? false;

  /// Lokales Passkey-Verzeichnis (lib/dienste/passkey_verzeichnis.dart): Android verschlüsselt
  /// es mit einem Keystore-Schlüssel ohne Abfrage; unter Android 14 tut es nichts.
  Future<void> passkeyVerzeichnisSchreiben(String json) => _kanal.invokeMethod<void>('passkeyVerzeichnisSchreiben', {'json': json});
  Future<void> passkeyVerzeichnisLoeschen() => _kanal.invokeMethod<void>('passkeyVerzeichnisLoeschen');

  // ───── Geteiltes Rosenweg-Telefon (Etappe 3e): Keystore-Schlüssel der PIN-Hülle ─────

  /// Geteiltes Telefon: ist eine Bildschirmsperre gesetzt (= PIN der Person in Rosenweg Gerät)?
  @override
  Future<bool> geteiltPin() async => await _kanal.invokeMethod<bool>('geteiltPin') ?? false;

  /// Ist der Anlage-Provider wirklich Rosenweg Gerät (Paket ch.rosenweg4303.telefon und
  /// dieselbe Signatur wie diese App)? Achte Prüfung B-2: sonst kein geteiltes Telefon und
  /// keine Verbindung zum Provider.
  @override
  Future<bool> anlageEcht() async {
    try {
      return await _kanal.invokeMethod<bool>('anlageEcht') ?? false;
    } on PlatformException {
      return false;
    } on MissingPluginException {
      return false;
    }
  }

  @override
  Future<Uint8List> geteiltEinpacken({required String geraetId, required Uint8List innen, required Uint8List aad}) async =>
      (await _kanal.invokeMethod<Uint8List>('geteiltEinpacken', {'geraetId': geraetId, 'innen': innen, 'aad': aad}))!;

  /// null = Keystore-Schlüssel fehlt.
  @override
  Future<Uint8List?> geteiltAuspacken({required String geraetId, required Uint8List aussen, required Uint8List aad}) async {
    final innen = await _kanal.invokeMethod<Uint8List>('geteiltAuspacken', {'geraetId': geraetId, 'aussen': aussen, 'aad': aad});
    return innen == null ? null : _beschreibbar(innen);
  }

  @override
  Future<bool> geteiltVorhanden(String geraetId) async => await _kanal.invokeMethod<bool>('geteiltVorhanden', {'geraetId': geraetId}) ?? false;

  @override
  Future<void> geteiltVergessen(String geraetId) => _kanal.invokeMethod<void>('geteiltVergessen', {'geraetId': geraetId});

  /// Rosenweg Passwort als Autofill-Dienst abwählen.
  Future<void> autofillAusschalten() => _kanal.invokeMethod<void>('autofillAusschalten');
}
