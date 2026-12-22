// SPDX-License-Identifier: GPL-3.0-or-later
//
// Passwort-Generator: Zufallspasswort (Länge, Zeichenarten) oder Passphrase
// aus der deutschen Wortliste. Zufall aus libsodium (randombytes_uniform,
// gleichverteilt); in Tests eine eigene Quelle.
import 'dart:math' as math;

import 'wortliste_daten.dart';

/// Gleichverteilte Zahl in [0, n).
typedef Zufall = int Function(int n);

enum GeneratorArt { passwort, passphrase }

/// Einstellungen des Generators (bleiben, solange die App läuft).
class GeneratorWahl {
  GeneratorWahl({
    this.art = GeneratorArt.passwort,
    this.laenge = 20,
    this.klein = true,
    this.gross = true,
    this.ziffern = true,
    this.sonderzeichen = true,
    this.woerter = 5,
    this.trenner = '-',
    this.grossAnfang = true,
    this.mitZahl = true,
  });

  GeneratorArt art;
  int laenge;
  bool klein;
  bool gross;
  bool ziffern;
  bool sonderzeichen;

  int woerter;
  String trenner;

  /// Passphrase: jedes Wort mit grossem Anfangsbuchstaben.
  bool grossAnfang;

  /// Passphrase: eine Ziffer an ein zufälliges Wort hängen.
  bool mitZahl;

  static const laengeMin = 8;
  static const laengeMax = 64;
  static const woerterMin = 3;
  static const woerterMax = 10;

  /// Was zuletzt gewählt war (nur im Speicher).
  static GeneratorWahl zuletzt = GeneratorWahl();
}

// Ohne leicht verwechselbare Zeichen (l, I, O, 0, 1).
const _klein = 'abcdefghijkmnopqrstuvwxyz';
const _gross = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const _ziffern = '23456789';
const _sonder = '-_.!?+*#%@=';

List<String>? _liste;
List<String> get wortliste => _liste ??= wortlisteText.split('\n').where((w) => w.isNotEmpty).toList(growable: false);

/// Erzeugt nach [w]. Mindestens eine Zeichenart muss gewählt sein (sonst Kleinbuchstaben).
String erzeugen(GeneratorWahl w, Zufall zufall) =>
    w.art == GeneratorArt.passwort ? _passwort(w, zufall) : _passphrase(w, zufall);

String _passwort(GeneratorWahl w, Zufall zufall) {
  final arten = [if (w.klein) _klein, if (w.gross) _gross, if (w.ziffern) _ziffern, if (w.sonderzeichen) _sonder];
  if (arten.isEmpty) arten.add(_klein);
  final laenge = w.laenge.clamp(math.max(GeneratorWahl.laengeMin, arten.length), GeneratorWahl.laengeMax);
  final alle = arten.join();
  while (true) {
    final p = String.fromCharCodes([for (var i = 0; i < laenge; i++) alle.codeUnitAt(zufall(alle.length))]);
    // jede gewählte Zeichenart mindestens einmal (sonst neu – bleibt gleichverteilt unter den gültigen)
    if (arten.every((a) => p.split('').any(a.contains))) return p;
  }
}

String _passphrase(GeneratorWahl w, Zufall zufall) {
  final liste = wortliste;
  final n = w.woerter.clamp(GeneratorWahl.woerterMin, GeneratorWahl.woerterMax);
  final teile = [
    for (var i = 0; i < n; i++)
      () {
        final wort = liste[zufall(liste.length)];
        return w.grossAnfang ? wort[0].toUpperCase() + wort.substring(1) : wort;
      }(),
  ];
  if (w.mitZahl) {
    final i = zufall(n);
    teile[i] = '${teile[i]}${zufall(10)}';
  }
  return teile.join(w.trenner);
}

/// Bit Zufall in dem, was [w] erzeugt (für die Anzeige).
double zufallsBits(GeneratorWahl w) {
  double log2(num x) => math.log(x) / math.ln2;
  if (w.art == GeneratorArt.passphrase) {
    final n = w.woerter.clamp(GeneratorWahl.woerterMin, GeneratorWahl.woerterMax);
    return n * log2(wortliste.length) + (w.mitZahl ? log2(10 * n) : 0);
  }
  final alle = [if (w.klein) _klein, if (w.gross) _gross, if (w.ziffern) _ziffern, if (w.sonderzeichen) _sonder].join();
  return w.laenge * log2(alle.isEmpty ? _klein.length : alle.length);
}
