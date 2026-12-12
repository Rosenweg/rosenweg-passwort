// SPDX-License-Identifier: GPL-3.0-or-later
import 'dart:convert';
import 'dart:typed_data';

/// Fehler beim Lesen von Daten (falsches Format, Tippfehler, falsche Länge).
class FormatFehler implements Exception {
  FormatFehler(this.meldung);
  final String meldung;
  @override
  String toString() => 'FormatFehler: $meldung';
}

/// Standard-Base64 mit Auffüllung – so gehen Bytes über die API.
String b64(Uint8List bytes) => base64.encode(bytes);

Uint8List ausB64(String text) {
  try {
    return base64.decode(text);
  } on FormatException {
    throw FormatFehler('kein gültiges Base64');
  }
}

String hex(Uint8List bytes) => bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

Uint8List ausHex(String text) {
  if (text.length.isOdd) throw FormatFehler('Hex mit ungerader Länge');
  final out = Uint8List(text.length ~/ 2);
  for (var i = 0; i < out.length; i++) {
    final v = int.tryParse(text.substring(2 * i, 2 * i + 2), radix: 16);
    if (v == null) throw FormatFehler('kein gültiges Hex');
    out[i] = v;
  }
  return out;
}

final _uuidMuster = RegExp(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$');

/// UUID (Kleinbuchstaben mit Bindestrichen) → 16 Bytes.
Uint8List uuidBytes(String uuid) {
  if (!_uuidMuster.hasMatch(uuid)) throw FormatFehler('keine UUID: $uuid');
  return ausHex(uuid.replaceAll('-', ''));
}

/// 16 Bytes → UUID-Text.
String uuidText(Uint8List b) {
  if (b.length != 16) throw FormatFehler('UUID braucht 16 Bytes');
  final h = hex(b);
  return '${h.substring(0, 8)}-${h.substring(8, 12)}-${h.substring(12, 16)}-${h.substring(16, 20)}-${h.substring(20)}';
}

/// Zufällige UUID Version 4 aus 16 Zufallsbytes.
String uuidV4(Uint8List zufall16) {
  final b = Uint8List.fromList(zufall16);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  return uuidText(b);
}

/// Crockford-Base32: ohne I, L, O, U – gut abzutippen.
const crockford = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

/// Bits von [daten] als Crockford-Zeichen; die letzten Bits werden mit Nullen
/// auf ein ganzes Zeichen aufgefüllt.
String base32(Uint8List daten) {
  final sb = StringBuffer();
  var puffer = 0, bits = 0;
  for (final b in daten) {
    puffer = (puffer << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      sb.write(crockford[(puffer >> bits) & 31]);
    }
    puffer &= (1 << bits) - 1;
  }
  if (bits > 0) sb.write(crockford[(puffer << (5 - bits)) & 31]);
  return sb.toString();
}

/// Ein Zeichen lesen; verwechselbare Zeichen werden wie bei Crockford gedeutet.
int base32Wert(String zeichen) {
  var z = zeichen.toUpperCase();
  if (z == 'O') z = '0';
  if (z == 'I' || z == 'L') z = '1';
  final i = crockford.indexOf(z);
  if (i < 0) throw FormatFehler('ungültiges Zeichen «$zeichen»');
  return i;
}

/// Liest [anzahlBytes] Bytes aus Crockford-Zeichen; überzählige Füllbits müssen 0 sein.
Uint8List ausBase32(String text, int anzahlBytes) {
  final out = Uint8List(anzahlBytes);
  var puffer = 0, bits = 0, n = 0;
  for (final z in text.split('')) {
    puffer = (puffer << 5) | base32Wert(z);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      if (n >= anzahlBytes) throw FormatFehler('zu lang');
      out[n++] = (puffer >> bits) & 0xff;
    }
    puffer &= (1 << bits) - 1;
  }
  if (n != anzahlBytes) throw FormatFehler('zu kurz');
  if (puffer != 0) throw FormatFehler('Füllbits nicht 0');
  return out;
}

Uint8List utf8Bytes(String s) => Uint8List.fromList(utf8.encode(s));

Uint8List verbinden(List<Uint8List> teile) {
  final b = BytesBuilder(copy: false);
  for (final t in teile) {
    b.add(t);
  }
  return b.toBytes();
}

Uint8List u32(int v) => Uint8List(4)..buffer.asByteData().setUint32(0, v, Endian.big);
