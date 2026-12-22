// SPDX-License-Identifier: GPL-3.0-or-later
//
// Stärke eines Passworts schätzen – nur im Client, ohne Netz (keine Abfrage
// bei HIBP o. ä.). Vorbild ist zxcvbn: Das Passwort wird in Stücke zerlegt,
// die ein Angreifer billig rät (bekannte Passwörter, Wörter, Jahreszahlen,
// Folgen wie «1234» oder «abcd», Wiederholungen, Tastaturreihen), der Rest
// zählt als Zufall. Die günstigste Zerlegung ergibt die Schätzung in Bit
// (log2 der Zahl der Versuche). Das ist eine Schätzung, kein Beweis: Ein
// Passwort, das gut aussieht, kann trotzdem bekannt sein.
import 'dart:math' as math;

import 'wortliste_daten.dart';

/// Ergebnis: [bits] ≈ log2(Versuche), [punkte] 0 (sehr schwach) bis 4 (sehr stark).
class Staerke {
  const Staerke(this.bits, {this.hinweis});
  final double bits;

  /// Woran es vor allem liegt (z. B. «bekanntes Passwort»), null = nichts Besonderes.
  final String? hinweis;

  /// Grenzen in Bit: unter 20 sehr schwach, unter 36 schwach, unter 50 mittel, unter 70 stark.
  static const grenzen = [20.0, 36.0, 50.0, 70.0];

  int get punkte => grenzen.where((g) => bits >= g).length;

  /// Für die Gesundheit: «schwach» heisst unter 36 Bit (Punkte 0 und 1).
  bool get schwach => punkte <= 1;

  String get text => const ['sehr schwach', 'schwach', 'mittel', 'stark', 'sehr stark'][punkte];
}

// Häufige Passwörter und Bausteine (Auszug aus öffentlichen Listen, dazu deutsche
// Klassiker). Reihenfolge ≈ Häufigkeit: der Rang bestimmt die Kosten.
const _haeufig = [
  '123456', 'passwort', 'password', '12345678', 'qwertz', 'qwerty', '123456789', '12345', 'hallo', 'hallo123',
  '1234', '111111', '1234567', 'dragon', '123123', 'baseball', 'abc123', 'football', 'monkey', 'letmein',
  'shadow', 'master', '666666', 'qwertyuiop', '123321', 'mustang', '1234567890', 'michael', '654321', 'superman',
  '1qaz2wsx', '7777777', '121212', '000000', 'qazwsx', '123qwe', 'killer', 'trustno1', 'jordan', 'jennifer',
  'zxcvbnm', 'asdfgh', 'hunter', 'buster', 'soccer', 'harley', 'batman', 'andrew', 'tigger', 'sunshine',
  'iloveyou', '2000', 'charlie', 'robert', 'thomas', 'hockey', 'ranger', 'daniel', 'starwars',
  '112233', 'george', 'computer', 'michelle', 'jessica', 'pepper', '1111', 'zxcvbn', '555555',
  '11111111', '131313', 'freedom', '777777', 'pass', 'maggie', '159753', 'aaaaaa', 'ginger', 'princess',
  'joshua', 'cheese', 'amanda', 'summer', 'love', 'ashley', 'nicole', 'chelsea', 'biteme', 'matthew',
  'access', 'yankees', '987654321', 'dallas', 'austin', 'thunder', 'taylor', 'matrix', 'admin', 'welcome',
  'login', 'passw0rd', 'secret', 'geheim', 'schatz', 'schatzi', 'liebe', 'sommer', 'winter', 'fruehling',
  'herbst', 'sonne', 'blume', 'hase', 'mausi', 'baby', 'fussball', 'schalke04',
  'bayern', 'borussia', 'werder', 'hamburg', 'berlin', 'muenchen', 'zuerich', 'bern', 'basel', 'schweiz',
  'deutschland', 'oesterreich', 'test', 'test123', 'test1234', 'start', 'start123', 'willkommen', 'internet',
  'qwertz123', 'asdfghjkl', 'yxcvbnm', 'passwort1', 'passwort123', 'password1', 'password123', 'abcdef',
  'abcd1234', 'aa123456', 'qwer1234', 'q1w2e3r4', '1q2w3e4r', '1q2w3e4r5t', 'zaq12wsx', 'root', 'toor',
  'administrator', 'user', 'benutzer', 'gast', 'guest', 'changeme', 'default', 'rosenweg', 'familie',
  'mama', 'papa', 'oma', 'opa', 'katze', 'hund', 'pferd', 'engel', 'teufel', 'drache', 'tiger', 'loewe',
];

// Englische Wörter, die in Passwörtern oft vorkommen (die deutschen deckt die Wortliste).
const _englisch = [
  'love', 'baby', 'angel', 'star', 'sun', 'moon', 'happy', 'lucky', 'money', 'magic', 'power', 'super', 'cool',
  'hello', 'world', 'house', 'home', 'family', 'friend', 'forever', 'heart', 'girl', 'boy', 'king', 'queen',
  'black', 'white', 'blue', 'red', 'green', 'pink', 'purple', 'orange', 'yellow', 'silver', 'gold', 'diamond',
  'apple', 'cookie', 'chocolate', 'coffee', 'pizza', 'music', 'rock', 'metal', 'game', 'player', 'gamer',
  'secret', 'private', 'office', 'work', 'school', 'summer', 'winter', 'spring', 'autumn', 'monday', 'friday',
  'january', 'february', 'march', 'april', 'may', 'june', 'july', 'august', 'september', 'october', 'november',
  'december', 'januar', 'februar', 'maerz', 'juni', 'juli', 'oktober', 'dezember', 'montag', 'freitag',
];

const _tastatur = ['qwertzuiopü', 'qwertyuiop', 'asdfghjklöä', 'asdfghjkl', 'yxcvbnm', 'zxcvbnm', '1234567890', '1qaz2wsx3edc', '1q2w3e4r5t6z', '1q2w3e4r5t6y'];

const _leet = {'4': 'a', '@': 'a', '3': 'e', '1': 'i', '!': 'i', '0': 'o', r'$': 's', '5': 's', '7': 't', '+': 't', '8': 'b', '9': 'g'};

final Map<String, int> _rang = () {
  final m = <String, int>{};
  for (var i = 0; i < _haeufig.length; i++) {
    m.putIfAbsent(_haeufig[i], () => i + 1);
  }
  return m;
}();

Set<String>? _woerterCache;
Set<String> get _woerter => _woerterCache ??= {
  ...wortlisteText.split('\n').where((w) => w.length >= 3),
  ..._englisch,
};

double _log2(num x) => math.log(x) / math.ln2;

/// Schätzt die Stärke von [passwort]. [eigene]: Wörter aus dem Eintrag (Titel,
/// Benutzername, Adresse), die ein Angreifer kennen könnte.
Staerke staerkeSchaetzen(String passwort, {Iterable<String> eigene = const []}) {
  if (passwort.isEmpty) return const Staerke(0, hinweis: 'leer');
  // Sehr lange Passwörter: der Anfang reicht für die Schätzung (Rechenzeit).
  final p = passwort.length > 128 ? passwort.substring(0, 128) : passwort;
  final n = p.length;
  final klein = p.toLowerCase();
  final eigen = {
    for (final w in eigene)
      for (final t in w.toLowerCase().split(RegExp(r'[^a-z0-9äöüß]+')))
        if (t.length >= 3) t,
  };

  // Ganzes Passwort bekannt?
  final ganz = _rang[klein] ?? _rang[_entleet(klein)];
  if (ganz != null) return Staerke(_log2(ganz + 1) + (p == klein ? 0 : 1), hinweis: 'bekanntes Passwort');

  final pool = _pool(p);
  final zufallBit = _log2(pool);

  // günstigste Zerlegung: kosten[j] = min(kosten[i] + teil(i, j))
  final kosten = List<double>.filled(n + 1, double.infinity);
  final grund = List<String?>.filled(n + 1, null);
  final stuecke = List<int>.filled(n + 1, 0);
  kosten[0] = 0;
  for (var i = 0; i < n; i++) {
    if (kosten[i] == double.infinity) continue;
    void nimm(int j, double k, String? g) {
      // jedes weitere erkannte Stück kostet etwas (Reihenfolge der Muster raten)
      final total = kosten[i] + k + (g != null && stuecke[i] > 0 ? 1 : 0);
      if (total < kosten[j]) {
        kosten[j] = total;
        grund[j] = g ?? grund[i];
        stuecke[j] = stuecke[i] + (g != null ? 1 : 0);
      }
    }

    // ein Zeichen Zufall
    nimm(i + 1, zufallBit, null);
    final maxL = math.min(n - i, 24);
    for (var l = 3; l <= maxL; l++) {
      final j = i + l;
      final roh = p.substring(i, j);
      final s = klein.substring(i, j);
      final gross = _grossKosten(roh);
      final rang = _rang[s] ?? _rang[_entleet(s)];
      if (rang != null) nimm(j, _log2(rang + 1) + gross + (_rang[s] == null ? 1 : 0), 'bekanntes Passwort darin');
      if (eigen.contains(s)) nimm(j, 2 + gross, 'Teile aus Titel oder Benutzername');
      if (_woerter.contains(s)) {
        nimm(j, 12.9 + gross, 'Wort aus dem Wörterbuch');
      } else if (_woerter.contains(_entleet(s))) {
        nimm(j, 12.9 + gross + 1, 'Wort aus dem Wörterbuch');
      }
      final w = _wiederholung(s);
      if (w != null) nimm(j, w, 'Wiederholung');
      final f = _folge(s);
      if (f != null) nimm(j, f, 'Folge wie «1234» oder «abcd»');
      if (l >= 4 && _tastatur.any((r) => r.contains(s) || _umgekehrt(r).contains(s))) nimm(j, _log2(_tastatur.length * 2 * 12) + _log2(l), 'Tastaturreihe');
      if (l == 4 && RegExp(r'^(19|20)\d\d$').hasMatch(s)) nimm(j, _log2(140), 'Jahreszahl');
      if ((l == 6 || l == 8) && RegExp(r'^\d+$').hasMatch(s) && _datum(s)) nimm(j, _log2(365 * 100), 'Datum');
    }
  }
  final bits = math.min(kosten[n], n * zufallBit);
  return Staerke(bits, hinweis: grund[n] ?? (n < 10 ? 'zu kurz' : null));
}

String _entleet(String s) {
  final sb = StringBuffer();
  for (final c in s.split('')) {
    sb.write(_leet[c] ?? c);
  }
  return sb.toString();
}

String _umgekehrt(String s) => s.split('').reversed.join();

/// Zeichenvorrat aus den vorkommenden Zeichenarten.
int _pool(String p) {
  var pool = 0;
  if (RegExp('[a-z]').hasMatch(p)) pool += 26;
  if (RegExp('[A-Z]').hasMatch(p)) pool += 26;
  if (RegExp('[0-9]').hasMatch(p)) pool += 10;
  if (RegExp(r'[ -/:-@\[-`{-~]').hasMatch(p)) pool += 33;
  if (RegExp(r'[^\x00-\x7f]').hasMatch(p)) pool += 100;
  return math.max(pool, 10);
}

/// Gross/Klein: alles klein 0, erster gross oder alles gross 1 Bit, sonst je nach Zahl.
double _grossKosten(String roh) {
  final grosse = roh.split('').where((c) => c != c.toLowerCase()).length;
  if (grosse == 0) return 0;
  if (grosse == roh.length) return 1;
  if (grosse == 1 && roh[0] != roh[0].toLowerCase()) return 1;
  return math.min(roh.length.toDouble(), _log2(_binom(roh.length, grosse)) + 1);
}

double _binom(int n, int k) {
  var r = 1.0;
  for (var i = 1; i <= k; i++) {
    r = r * (n - k + i) / i;
  }
  return r;
}

/// «aaaa», «abab», «123123»: Kosten des Bausteins plus Zahl der Wiederholungen.
double? _wiederholung(String s) {
  for (var b = 1; b <= s.length ~/ 2; b++) {
    if (s.length % b != 0) continue;
    final baustein = s.substring(0, b);
    if (baustein * (s.length ~/ b) == s) {
      return b * _log2(_pool(baustein)) + _log2(s.length ~/ b);
    }
  }
  return null;
}

/// «abcd», «4321», «acegi»: gleichmässige Schritte (±1, ±2) über Buchstaben oder Ziffern.
double? _folge(String s) {
  final c = s.codeUnits;
  final d = c[1] - c[0];
  if (d == 0 || d.abs() > 2) return null;
  for (var i = 2; i < c.length; i++) {
    if (c[i] - c[i - 1] != d) return null;
  }
  final ziffern = RegExp(r'^\d+$').hasMatch(s);
  if (!ziffern && !RegExp(r'^[a-z]+$').hasMatch(s)) return null;
  return _log2(ziffern ? 10 : 26) + _log2(s.length) + (d < 0 ? 1 : 0) + (d.abs() == 2 ? 1 : 0);
}

/// TTMMJJ, TTMMJJJJ, JJJJMMTT.
bool _datum(String s) {
  bool ok(int t, int m) => t >= 1 && t <= 31 && m >= 1 && m <= 12;
  if (s.length == 6) return ok(int.parse(s.substring(0, 2)), int.parse(s.substring(2, 4)));
  final a = ok(int.parse(s.substring(0, 2)), int.parse(s.substring(2, 4))) && RegExp(r'^(19|20)').hasMatch(s.substring(4));
  final b = RegExp(r'^(19|20)').hasMatch(s) && ok(int.parse(s.substring(6, 8)), int.parse(s.substring(4, 6)));
  return a || b;
}
