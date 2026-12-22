// SPDX-License-Identifier: GPL-3.0-or-later
//
// Anhänge an Einträgen (Etappe 4b), Ende-zu-Ende verschlüsselt.
//
// Je Anhang ein eigener zufälliger Dateischlüssel F. Zwei Umschläge (Format 1,
// XChaCha20-Poly1305 aus libsodium, docs/krypto.md «Anhänge»):
//
//   kopf   = Umschlag(T, pad(JSON {v, schluessel: F, name, typ, groesse}, 256),
//                     AAD 'anhang|<tresorId>|<eintragId>|<anhangId>|<version>')
//   inhalt = Umschlag(F, pad(Datei, 4096), AAD 'anhang-datei|<tresorId>|<eintragId>|<anhangId>')
//
// Beim Schlüsselwechsel des Tresors wird nur der Kopf neu verschlüsselt; die
// Datei bleibt, wie sie ist. Der Server sieht IDs und die aufgerundete Grösse.
//
// Wie bei den geteilten Telefonen liegt die Schicht in der App, nicht in
// krypto/ (dort ist das Paket auf einen Stand gepinnt); sie benutzt nur dessen
// öffentliche Bausteine. Der Tresor-Dienst hat dasselbe in server/lib/krypto.js,
// beide prüfen denselben Testvektor (app/test/anhaenge_test.dart,
// server/test/anhaenge.test.js).
import 'dart:convert';
import 'dart:typed_data';

import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:sodium/sodium_sumo.dart';

/// Auffüllung des Kopfs und der Datei (sodium_pad).
const anhangKopfBlock = 256;
const anhangBlock = 4096;

/// Ein Anhang, wie ihn der Server liefert (nur Umschläge und IDs).
class AnhangRoh {
  AnhangRoh({
    required this.id,
    required this.eintragId,
    required this.kopf,
    required this.schluesselVersion,
    required this.groesse,
    this.erstellt,
    this.geloescht,
    this.neuVerschluesseln = false,
  });
  final String id;
  final String eintragId;
  final Uint8List kopf;
  final int schluesselVersion;

  /// Grösse des Chiffrats (aufgerundet), so wie sie der Server sieht.
  final int groesse;
  final DateTime? erstellt;

  /// Im Papierkorb seit (null = nicht gelöscht).
  final DateTime? geloescht;

  /// Ein entferntes Mitglied kannte den Dateischlüssel (Schlüsselwechsel nach dem Entfernen).
  final bool neuVerschluesseln;

  static AnhangRoh ausJson(Map<String, dynamic> j) => AnhangRoh(
    id: j['id'] as String,
    eintragId: j['eintragId'] as String,
    kopf: ausB64(j['kopf'] as String),
    schluesselVersion: j['schluesselVersion'] as int,
    groesse: j['groesse'] as int,
    erstellt: j['erstellt'] == null ? null : DateTime.tryParse(j['erstellt'] as String)?.toLocal(),
    geloescht: j['geloescht'] == null ? null : DateTime.tryParse(j['geloescht'] as String)?.toLocal(),
    neuVerschluesseln: j['neuVerschluesseln'] == true,
  );
}

/// Geöffneter Kopf: was die App anzeigt, und der Dateischlüssel.
class AnhangKopf {
  AnhangKopf({
    required this.id,
    required this.eintragId,
    required this.name,
    required this.typ,
    required this.groesse,
    required this.schluessel,
    this.erstellt,
    this.chiffrat = 0,
    this.kaputt = false,
    this.geloescht,
    this.neuVerschluesseln = false,
  });

  /// Kopf liess sich nicht öffnen (falscher Schlüssel, verändert): nur löschen möglich.
  AnhangKopf.kaputt(AnhangRoh a)
    : this(id: a.id, eintragId: a.eintragId, name: '(nicht lesbar)', typ: '', groesse: 0, schluessel: Uint8List(0),
          erstellt: a.erstellt, chiffrat: a.groesse, kaputt: true, geloescht: a.geloescht, neuVerschluesseln: a.neuVerschluesseln);

  final String id;
  final String eintragId;
  final String name;
  final String typ;

  /// Grösse der Datei im Klartext (Byte).
  final int groesse;
  final Uint8List schluessel;
  final DateTime? erstellt;

  /// Grösse beim Server (Chiffrat, zählt für die Quote).
  final int chiffrat;
  final bool kaputt;

  /// Im Papierkorb seit (null = nicht gelöscht); ändert sich mit Löschen und Zurückholen.
  DateTime? geloescht;

  /// Ein entferntes Mitglied kannte den Dateischlüssel: neu verschlüsseln empfohlen.
  final bool neuVerschluesseln;

  bool get bild => typ.startsWith('image/') && typ != 'image/svg+xml';

  void vernichten() => schluessel.fillRange(0, schluessel.length, 0);
}

/// Ein neu verschlüsselter Anhang, bereit zum Hochladen.
class AnhangNeu {
  AnhangNeu(this.id, this.kopf, this.inhalt);
  final String id;
  final Uint8List kopf;
  final Uint8List inhalt;
}

class AnhangKrypto {
  AnhangKrypto(this.k);
  final Krypto k;

  SodiumSumo get _s => k.sodium;

  static Uint8List kopfAad(String tresorId, String eintragId, String anhangId, int version) =>
      Krypto.zusatzdaten('anhang', [tresorId, eintragId, anhangId, version]);
  static Uint8List inhaltAad(String tresorId, String eintragId, String anhangId) =>
      Krypto.zusatzdaten('anhang-datei', [tresorId, eintragId, anhangId]);

  /// Datei verschlüsseln: eigener Dateischlüssel, Kopf mit dem Tresorschlüssel [t].
  AnhangNeu erstellen(Tresorschluessel t, String eintragId, String anhangId, {required String name, required String typ, required Uint8List datei}) {
    final f = k.zufall(32);
    final fKey = SecureKey.fromList(_s, f);
    try {
      final daten = {'v': 1, 'schluessel': base64.encode(f), 'name': name, 'typ': typ, 'groesse': datei.length};
      // Erst den Kopf (Nonce 1), dann den Inhalt (Nonce 2): Reihenfolge wie im Testvektor.
      final kopf = k.verschluesseln(t.schluessel, _s.pad(utf8Bytes(jsonEncode(daten)), anhangKopfBlock), kopfAad(t.tresorId, eintragId, anhangId, t.version));
      final inhalt = k.verschluesseln(fKey, _s.pad(datei, anhangBlock), inhaltAad(t.tresorId, eintragId, anhangId));
      return AnhangNeu(anhangId, kopf, inhalt);
    } finally {
      fKey.dispose();
      f.fillRange(0, f.length, 0);
    }
  }

  /// Kopf öffnen; wirft [KryptoFehler], wenn er nicht hierher gehört oder verändert ist.
  AnhangKopf kopfOeffnen(Tresorschluessel t, AnhangRoh a) {
    if (a.schluesselVersion != t.version) throw KryptoFehler('Anhang mit anderer Schlüsselversion');
    final roh = k.entschluesseln(t.schluessel, a.kopf, kopfAad(t.tresorId, a.eintragId, a.id, t.version));
    final Object? j;
    try {
      j = jsonDecode(utf8.decode(_ungepolstert(roh, anhangKopfBlock)));
    } on FormatException {
      throw KryptoFehler('Anhang: Kopf unlesbar');
    } finally {
      roh.fillRange(0, roh.length, 0);
    }
    if (j is! Map<String, Object?>) throw KryptoFehler('Anhang: Kopf ist kein Objekt');
    final s = j['schluessel'];
    final f = s is String ? base64.decode(s) : Uint8List(0);
    if (f.length != 32) throw KryptoFehler('Anhang: Dateischlüssel ungültig');
    return AnhangKopf(
      id: a.id,
      eintragId: a.eintragId,
      name: j['name'] is String ? j['name'] as String : 'Anhang',
      typ: j['typ'] is String && (j['typ'] as String).isNotEmpty ? j['typ'] as String : 'application/octet-stream',
      groesse: j['groesse'] is int ? j['groesse'] as int : 0,
      schluessel: f,
      erstellt: a.erstellt,
      chiffrat: a.groesse,
      geloescht: a.geloescht,
      neuVerschluesseln: a.neuVerschluesseln,
    );
  }

  /// Datei entschlüsseln.
  Uint8List inhaltOeffnen(String tresorId, AnhangKopf kopf, Uint8List inhalt) {
    final fKey = SecureKey.fromList(_s, kopf.schluessel);
    try {
      return _ungepolstert(k.entschluesseln(fKey, inhalt, inhaltAad(tresorId, kopf.eintragId, kopf.id)), anhangBlock);
    } finally {
      fKey.dispose();
    }
  }

  /// Kopf auf den neuen Tresorschlüssel umschlüsseln (Schlüsselwechsel). Der
  /// aufgefüllte Klartext bleibt Byte für Byte gleich (Felder neuerer Versionen bleiben).
  Uint8List kopfUmschluesseln(Tresorschluessel alt, Tresorschluessel neu, AnhangRoh a) {
    if (alt.tresorId != neu.tresorId || neu.version <= alt.version) throw KryptoFehler('Schlüsselwechsel nur vorwärts');
    if (a.schluesselVersion != alt.version) throw KryptoFehler('Anhang mit fremder Schlüsselversion');
    final roh = k.entschluesseln(alt.schluessel, a.kopf, kopfAad(alt.tresorId, a.eintragId, a.id, alt.version));
    try {
      return k.verschluesseln(neu.schluessel, roh, kopfAad(neu.tresorId, a.eintragId, a.id, neu.version));
    } finally {
      roh.fillRange(0, roh.length, 0);
    }
  }

  Uint8List _ungepolstert(Uint8List b, int block) {
    try {
      return _s.unpad(b, block);
    } on SodiumException {
      throw KryptoFehler('Auffüllung ungültig');
    }
  }
}

/// Fortschritt des Neu-Verschlüsselns nach dem Entfernen eines Mitglieds.
class AnhangUmschluesselung {
  const AnhangUmschluesselung({required this.tresorName, required this.fertig, required this.alle, this.fehler});
  final String tresorName;
  final int fertig;
  final int alle;

  /// Abgebrochen mit diesem Fehler (null = läuft).
  final String? fehler;

  AnhangUmschluesselung mitFehler(String f) => AnhangUmschluesselung(tresorName: tresorName, fertig: fertig, alle: alle, fehler: f);
}

/// Ein Anhang, der neu verschlüsselt werden müsste, dessen Kopf sich aber nicht
/// öffnen lässt (kaputt oder vom Server verändert). Er zählt nicht als offen; die
/// Oberfläche bietet «Löschen» an (nie automatisch).
class AnhangUnlesbar {
  const AnhangUnlesbar({required this.tresorId, required this.tresorName, required this.anhangId, required this.imPapierkorb});
  final String tresorId;
  final String tresorName;
  final String anhangId;
  final bool imPapierkorb;
}
