// SPDX-License-Identifier: GPL-3.0-or-later
//
// Fenster der App auf dem Computer (window_manager, gesetzt in main über
// lib/desktop/einbau_io.dart). Im Browser, auf Android und in Tests null.
class Fenster {
  Fenster._();

  /// Fenster zeigen und nach vorne holen (Schnellsuche, Rückkehr von authentik).
  static void Function()? nachVorne;

  /// Fenster minimieren, damit die vorherige App wieder vorne ist (nach dem
  /// Kopieren aus der Schnellsuche).
  static void Function()? minimieren;

  /// Schutz vor Bildschirmfotos und Bildschirmfreigabe an/aus (Windows, macOS),
  /// solange der Tresor offen ist – wie FLAG_SECURE auf Android.
  static void Function(bool an)? schutz;
}
