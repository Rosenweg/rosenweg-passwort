// SPDX-License-Identifier: GPL-3.0-or-later
//
// Einmalcodes nach RFC 6238 (TOTP) aus dem Feld `totp` eines Eintrags.
//
// Das Feld hält entweder eine otpauth://-Adresse, wie sie die QR-Codes der
// Dienste tragen (`otpauth://totp/Bank:anna?secret=…&issuer=Bank&algorithm=SHA1&digits=6&period=30`),
// oder nur das Geheimnis in Base32 (dann SHA-1, 6 Stellen, 30 s). Es liegt
// wie alle Felder nur verschlüsselt beim Server; der Code entsteht im Client.
//
// HMAC aus package:crypto statt libsodium: TOTP verlangt meist HMAC-SHA-1,
// das libsodium nicht hat; mit der Tresor-Verschlüsselung hat das nichts zu tun.
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as c;

enum TotpAlgorithmus {
  sha1('SHA1'),
  sha256('SHA256'),
  sha512('SHA512');

  const TotpAlgorithmus(this.name);
  final String name;

  c.Hash get _hash => switch (this) {
    TotpAlgorithmus.sha1 => c.sha1,
    TotpAlgorithmus.sha256 => c.sha256,
    TotpAlgorithmus.sha512 => c.sha512,
  };
}

class TotpFehler implements Exception {
  TotpFehler(this.meldung);
  final String meldung;
  @override
  String toString() => meldung;
}

/// Gelesene Angaben eines TOTP-Felds.
class Totp {
  Totp({required this.geheimnis, this.algorithmus = TotpAlgorithmus.sha1, this.stellen = 6, this.periode = 30, this.aussteller = '', this.konto = ''}) {
    if (geheimnis.isEmpty) throw TotpFehler('Das Geheimnis ist leer.');
    if (stellen < 6 || stellen > 8) throw TotpFehler('Einmalcodes mit $stellen Stellen gibt es nicht (6 bis 8).');
    if (periode < 1 || periode > 3600) throw TotpFehler('Die Gültigkeit von $periode Sekunden ist ungewöhnlich.');
  }

  final Uint8List geheimnis;
  final TotpAlgorithmus algorithmus;
  final int stellen;

  /// Sekunden, die ein Code gilt.
  final int periode;

  /// Aus der otpauth-Adresse (Anzeige), sonst leer.
  final String aussteller;
  final String konto;

  /// Liest das Feld eines Eintrags: otpauth://totp/…-Adresse oder Base32-Geheimnis.
  /// Wirft [TotpFehler] mit einem Satz für die Person.
  factory Totp.lesen(String feld) {
    final s = feld.trim();
    if (s.isEmpty) throw TotpFehler('Kein Geheimnis angegeben.');
    if (s.toLowerCase().startsWith('otpauth')) return _ausAdresse(s);
    return Totp(geheimnis: base32Lesen(s));
  }

  /// Wie [lesen], aber null statt Fehler.
  static Totp? versuchen(String feld) {
    try {
      return Totp.lesen(feld);
    } on TotpFehler {
      return null;
    }
  }

  /// Satz für das Eingabefeld, null = in Ordnung (leer ist auch in Ordnung).
  static String? pruefen(String feld) {
    if (feld.trim().isEmpty) return null;
    try {
      Totp.lesen(feld);
      return null;
    } on TotpFehler catch (f) {
      return f.meldung;
    }
  }

  static Totp _ausAdresse(String s) {
    final Uri u;
    try {
      u = Uri.parse(s);
    } on FormatException {
      throw TotpFehler('Die otpauth-Adresse lässt sich nicht lesen.');
    }
    if (u.scheme.toLowerCase() != 'otpauth') throw TotpFehler('Die otpauth-Adresse lässt sich nicht lesen.');
    final art = u.host.toLowerCase();
    if (art == 'hotp') throw TotpFehler('Zählerbasierte Codes (HOTP) unterstützt die App nicht, nur zeitbasierte (TOTP).');
    if (art != 'totp') throw TotpFehler('Das ist keine Adresse für zeitbasierte Einmalcodes (otpauth://totp/…).');
    final q = {for (final e in u.queryParameters.entries) e.key.toLowerCase(): e.value};
    final geheimnis = q['secret'];
    if (geheimnis == null || geheimnis.isEmpty) throw TotpFehler('In der otpauth-Adresse fehlt das Geheimnis (secret).');
    final alg = switch ((q['algorithm'] ?? 'SHA1').toUpperCase().replaceAll('-', '')) {
      'SHA1' => TotpAlgorithmus.sha1,
      'SHA256' => TotpAlgorithmus.sha256,
      'SHA512' => TotpAlgorithmus.sha512,
      final a => throw TotpFehler('Das Verfahren «$a» unterstützt die App nicht (SHA1, SHA256, SHA512).'),
    };
    int zahl(String k, int vorgabe) {
      final w = q[k];
      if (w == null || w.isEmpty) return vorgabe;
      return int.tryParse(w) ?? (throw TotpFehler('«$k=$w» in der otpauth-Adresse ist keine Zahl.'));
    }

    // Bezeichnung «Aussteller:Konto» (Pfad, URL-kodiert)
    final bezeichnung = u.pathSegments.isEmpty ? '' : u.pathSegments.join('/');
    var aussteller = q['issuer'] ?? '';
    var konto = bezeichnung;
    final dp = bezeichnung.indexOf(':');
    if (dp >= 0) {
      if (aussteller.isEmpty) aussteller = bezeichnung.substring(0, dp).trim();
      konto = bezeichnung.substring(dp + 1).trim();
    }
    return Totp(
      geheimnis: base32Lesen(geheimnis),
      algorithmus: alg,
      stellen: zahl('digits', 6),
      periode: zahl('period', 30),
      aussteller: aussteller,
      konto: konto,
    );
  }

  /// Zeitschritt zu [zeit] (Unix-Sekunden / Periode).
  int schritt(DateTime zeit) => (zeit.millisecondsSinceEpoch ~/ 1000) ~/ periode;

  /// Code zu [zeit], mit führenden Nullen.
  String code(DateTime zeit) => codeFuerSchritt(schritt(zeit));

  /// RFC 4226 (HOTP) mit dem Zeitschritt als Zähler.
  String codeFuerSchritt(int zaehler) {
    // zwei Hälften statt setUint64 (geht im Browser nicht)
    final nachricht = ByteData(8)
      ..setUint32(0, zaehler ~/ 0x100000000)
      ..setUint32(4, zaehler % 0x100000000);
    final mac = c.Hmac(algorithmus._hash, geheimnis).convert(nachricht.buffer.asUint8List()).bytes;
    final o = mac.last & 0x0f;
    final wert = ((mac[o] & 0x7f) << 24) | (mac[o + 1] << 16) | (mac[o + 2] << 8) | mac[o + 3];
    var mod = 1;
    for (var i = 0; i < stellen; i++) {
      mod *= 10;
    }
    return (wert % mod).toString().padLeft(stellen, '0');
  }

  /// Sekunden, die der Code zu [zeit] noch gilt (1 … [periode]).
  int restSekunden(DateTime zeit) => periode - (zeit.millisecondsSinceEpoch ~/ 1000) % periode;
}

/// Code zum Lesen gruppiert: «123 456», «1234 5678», «123 4567».
String codeGruppiert(String code) {
  if (code.length < 6) return code;
  final h = code.length ~/ 2;
  return '${code.substring(0, h)} ${code.substring(h)}';
}

const _alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/// Base32 nach RFC 4648; Gross/Klein, Leerzeichen, Striche und «=» sind egal.
Uint8List base32Lesen(String s) {
  final rein = s.toUpperCase().replaceAll(RegExp(r'[\s\-=]'), '');
  if (rein.isEmpty) throw TotpFehler('Das Geheimnis ist leer.');
  final aus = BytesBuilder(copy: false);
  var puffer = 0;
  var bits = 0;
  for (final c in rein.codeUnits) {
    final w = _alphabet.indexOf(String.fromCharCode(c));
    if (w < 0) throw TotpFehler('Das Geheimnis enthält «${String.fromCharCode(c)}» – erlaubt sind nur A–Z und 2–7 (Base32).');
    puffer = (puffer << 5) | w;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      aus.addByte((puffer >> bits) & 0xff);
    }
    puffer &= (1 << bits) - 1;
  }
  final b = aus.toBytes();
  if (b.isEmpty) throw TotpFehler('Das Geheimnis ist zu kurz.');
  return b;
}

/// Base32 ohne «=» (für Tests und Anzeige).
String base32Schreiben(List<int> bytes) {
  final sb = StringBuffer();
  var puffer = 0;
  var bits = 0;
  for (final b in bytes) {
    puffer = (puffer << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      sb.write(_alphabet[(puffer >> bits) & 31]);
    }
    puffer &= (1 << bits) - 1;
  }
  if (bits > 0) sb.write(_alphabet[(puffer << (5 - bits)) & 31]);
  return sb.toString();
}
