// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lokaler Stand der Ablage (N3, Sicherheitsprüfung 12/2026).
//
// Die Ablage (Liste der bekannten, geprüften Schlüssel) liegt verschlüsselt beim
// Server. Lesen kann er sie nicht, aber er kann sie löschen oder eine ältere
// Fassung zurückgeben – dann wären geprüfte Schlüssel vergessen und ein
// unterschobener Schlüssel wieder «neu». Darum merkt sich jedes Gerät die
// höchste Ablage-Version und den Hash ihres Umschlags in seinem sicheren
// Speicher (Android Keystore über flutter_secure_storage, Schlüsselbund bzw.
// Secret Service am Computer, IndexedDB im Browser). Ist die Ablage beim Server
// danach leer, älter oder bei gleicher Version anders, bleiben die
// Gruppentresore zu (siehe TresorDienst.ablageAlarm).
//
// Restrisiko: Ein Gerät ohne lokalen Stand (erstes Gerät, neu installiert,
// Browserdaten gelöscht) kann ein Zurücksetzen nicht erkennen.
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import 'desktop_schluessel.dart';
import 'geraeteschluessel_stub.dart' if (dart.library.js_interop) 'geraeteschluessel_web.dart' as plattform;

/// Gemerkter Stand: Version und SHA-256 des Umschlags (hex).
class AblageStand {
  const AblageStand(this.version, this.hash);
  final int version;
  final String hash;

  static String hashVon(Uint8List umschlag) => sha256.convert(umschlag).toString();

  String get text => '$version:$hash';
  static AblageStand? aus(String? t) {
    if (t == null) return null;
    final i = t.indexOf(':');
    final v = i < 0 ? null : int.tryParse(t.substring(0, i));
    if (v == null) return null;
    return AblageStand(v, t.substring(i + 1));
  }
}

abstract class AblageStandSpeicher {
  Future<AblageStand?> lesen(String kontoId);
  Future<void> schreiben(String kontoId, AblageStand stand);

  static String schluessel(String kontoId) => 'ablagestand|$kontoId';

  /// Browser: IndexedDB (null ausserhalb des Browsers).
  static AblageStandSpeicher? browser() => plattform.ablageStandSpeicher();
}

/// Nur im Arbeitsspeicher (Tests, geteilte Telefone, Computer ohne
/// Schlüsselbund): schützt nur, solange die App läuft.
class AblageStandImSpeicher implements AblageStandSpeicher {
  final Map<String, AblageStand> werte = {};
  @override
  Future<AblageStand?> lesen(String kontoId) async => werte[kontoId];
  @override
  Future<void> schreiben(String kontoId, AblageStand stand) async => werte[kontoId] = stand;
}

/// Android/iOS: flutter_secure_storage (Keystore bzw. Keychain).
class AblageStandSicher implements AblageStandSpeicher {
  const AblageStandSicher();
  static const _s = FlutterSecureStorage();
  @override
  Future<AblageStand?> lesen(String kontoId) async => AblageStand.aus(await _s.read(key: AblageStandSpeicher.schluessel(kontoId)));
  @override
  Future<void> schreiben(String kontoId, AblageStand stand) =>
      _s.write(key: AblageStandSpeicher.schluessel(kontoId), value: stand.text);
}

/// Computer: Schlüsselbund bzw. Secret Service (GeheimAblage der Desktop-App).
class AblageStandGeheim implements AblageStandSpeicher {
  AblageStandGeheim(this.ablage);
  final GeheimAblage ablage;
  @override
  Future<AblageStand?> lesen(String kontoId) async => AblageStand.aus(await ablage.lesen(AblageStandSpeicher.schluessel(kontoId)));
  @override
  Future<void> schreiben(String kontoId, AblageStand stand) => ablage.setzen({AblageStandSpeicher.schluessel(kontoId): stand.text});
}
