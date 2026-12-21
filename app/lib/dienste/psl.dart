// Öffentliche Endungen nach der Public Suffix List (https://publicsuffix.org/).
//
// Die Liste ist fest eingebaut (psl_daten.dart, erzeugt von tool/psl_aktualisieren.py);
// zur Laufzeit gibt es keine Netzabfrage. Rechnernamen kommen klein und als ASCII
// (Punycode) an, so wie Android die Domain einer Webseite liefert.

import 'psl_daten.dart';

class _Regeln {
  final normal = <String>{};
  /// Platzhalter-Regeln `*.x` – gespeichert ist `x`.
  final platzhalter = <String>{};
  /// Ausnahmen `!x.y` – gespeichert ist `x.y`.
  final ausnahmen = <String>{};
}

final _Regeln _regeln = () {
  final r = _Regeln();
  for (final zeile in pslRegeln.split('\n')) {
    final z = zeile.trim();
    if (z.isEmpty) continue;
    if (z.startsWith('!')) {
      r.ausnahmen.add(z.substring(1));
    } else if (z.startsWith('*.')) {
      r.platzhalter.add(z.substring(2));
    } else {
      r.normal.add(z);
    }
  }
  return r;
}();

String _normal(String host) {
  var h = host.trim().toLowerCase();
  while (h.endsWith('.')) {
    h = h.substring(0, h.length - 1);
  }
  return h;
}

/// Öffentliche Endung von [host] (z. B. `co.uk` für `bank.co.uk`, `github.io` für
/// `ich.github.io`), nach dem Algorithmus der Public Suffix List: die längste passende
/// Regel gilt, Ausnahmen gehen vor, ohne passende Regel zählt das letzte Glied.
/// Leere Eingabe ergibt «».
String oeffentlicheEndung(String host) {
  final h = _normal(host);
  if (h.isEmpty) return '';
  final labels = h.split('.');
  final r = _regeln;
  for (var i = 0; i < labels.length; i++) {
    final kandidat = labels.sublist(i).join('.');
    // Ausnahme: die Regel ohne ihr erstes Glied ist die Endung.
    if (r.ausnahmen.contains(kandidat)) return labels.sublist(i + 1).join('.');
    // Platzhalter `*.kandidat` deckt ein Glied mehr ab als eine normale Regel hier.
    if (i > 0 && r.platzhalter.contains(kandidat)) return labels.sublist(i - 1).join('.');
    if (r.normal.contains(kandidat)) return kandidat;
  }
  return labels.last;
}

/// Ist [host] selbst eine öffentliche Endung (`ch`, `co.uk`, `github.io`, `x.ck`)?
/// Unter solchen Namen haben fremde Leute eigene Seiten.
bool istOeffentlicheEndung(String host) {
  final h = _normal(host);
  return h.isEmpty || oeffentlicheEndung(h) == h;
}

/// Registrierbare Domain von [host]: öffentliche Endung plus ein Glied
/// (`login.bank.co.uk` → `bank.co.uk`); null, wenn [host] selbst eine Endung ist.
String? registrierbareDomain(String host) {
  final h = _normal(host);
  if (h.isEmpty) return null;
  final endung = oeffentlicheEndung(h);
  if (endung == h) return null;
  final vorne = h.substring(0, h.length - endung.length - 1).split('.');
  return '${vorne.last}.$endung';
}
