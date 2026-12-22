// SPDX-License-Identifier: GPL-3.0-or-later
//
// Fest eingebauter Schlüssel des Tresor-Dienstes (N2, Sicherheitsprüfung 12/2026).
//
// Es gibt genau einen Tresor-Dienst (CT 153). Verwaltete Tresore öffnet die App
// nur, wenn ihr Zugang von genau diesem Schlüssel kommt – nicht mehr über eine
// Kette «Admin bestätigt Dienst», deren Admin-Schlüssel die App beim ersten Mal
// blind übernehmen musste (TOFU). Ein neuer Dienstschlüssel braucht deshalb
// eine neue App-Version (siehe docs/sicherheit.md, betrieb/AUSROLLEN.md).
//
// Vorgabe ist der Prüfcode des Dienstes (BLAKE2b über box ‖ sign, 30 Ziffern,
// rund 100 Bit). Für Tests und für den vollen Schlüssel lässt er sich beim Bauen
// überschreiben:
//   --dart-define=DIENST_SCHLUESSEL=pruefcode:12345 …   (Prüfcode)
//   --dart-define=DIENST_SCHLUESSEL=<128 hex: box ‖ sign> (voller Schlüssel)
import 'package:passwort_krypto/passwort_krypto.dart';

class DienstPin {
  const DienstPin(this.wert);

  /// Prüfcode des Tresor-Dienstes auf CT 153 (bestätigt 12/2026).
  static const vorgabeWert = 'pruefcode:39069 24985 76392 83530 74797 40560';

  static const vorgabe = DienstPin(String.fromEnvironment('DIENST_SCHLUESSEL', defaultValue: vorgabeWert));

  /// Pin auf genau diese Schlüssel (Tests).
  factory DienstPin.schluessel(OeffentlicheSchluessel o) => DienstPin(hex(o.box) + hex(o.sign));

  final String wert;

  /// Passt der Schlüssel [o] zum eingebauten Dienstschlüssel?
  bool passt(Krypto k, OeffentlicheSchluessel o) {
    final w = wert.trim().toLowerCase();
    if (w.startsWith('pruefcode:')) {
      final soll = w.substring(10).replaceAll(RegExp(r'[^0-9]'), '');
      if (soll.length != 30) return false;
      return k.pruefcodeVon(o).replaceAll(' ', '') == soll;
    }
    if (!RegExp(r'^[0-9a-f]{128}$').hasMatch(w)) return false;
    return hex(o.box) + hex(o.sign) == w;
  }

  /// Zum Anzeigen (Einstellungen/Prüfung): der Prüfcode, den die App erwartet.
  String get anzeige {
    final w = wert.trim().toLowerCase();
    if (w.startsWith('pruefcode:')) return w.substring(10).trim();
    return w;
  }
}
