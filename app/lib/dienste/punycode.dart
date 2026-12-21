// Punycode (RFC 3492) und Rechnernamen nach ASCII (IDNA), damit Adressen mit
// Umlauten in Einträgen (`zürich.ch`) zur Domain passen, die Android liefert
// (`xn--zrich-kva.ch`).
//
// Bewusst klein gehalten: Kleinschreibung (Unicode), die Punkt-Varianten aus
// UTS #46 und die häufigsten zerlegten Umlaute/Akzente werden zusammengesetzt.
// Die vollständige Abbildungstabelle von UTS #46 fehlt; ein exotischer Name passt
// dann nicht – es gibt einen Vorschlag zu wenig, nie einen falschen.

const _base = 36, _tMin = 1, _tMax = 26, _skew = 38, _damp = 700, _initialBias = 72, _initialN = 128;

int _adapt(int delta, int anzahl, bool erstes) {
  delta = erstes ? delta ~/ _damp : delta ~/ 2;
  delta += delta ~/ anzahl;
  var k = 0;
  while (delta > ((_base - _tMin) * _tMax) ~/ 2) {
    delta ~/= _base - _tMin;
    k += _base;
  }
  return k + ((_base - _tMin + 1) * delta) ~/ (delta + _skew);
}

int _ziffer(int d) => d < 26 ? 0x61 + d : 0x30 + d - 26;

/// Punycode-Kodierung nach RFC 3492 (ohne «xn--»). Grundzeichen (ASCII) bleiben,
/// wie sie sind; die Ziffern sind klein.
String punycodeKodieren(String eingabe) {
  final cps = eingabe.runes.toList();
  final aus = <int>[for (final c in cps) if (c < 0x80) c];
  final b = aus.length;
  var h = b;
  if (b > 0) aus.add(0x2d);
  var n = _initialN, delta = 0, bias = _initialBias;
  while (h < cps.length) {
    var m = 0x10FFFF + 1;
    for (final c in cps) {
      if (c >= n && c < m) m = c;
    }
    delta += (m - n) * (h + 1);
    n = m;
    for (final c in cps) {
      if (c < n) delta++;
      if (c == n) {
        var q = delta;
        for (var k = _base;; k += _base) {
          final t = k <= bias ? _tMin : (k >= bias + _tMax ? _tMax : k - bias);
          if (q < t) break;
          aus.add(_ziffer(t + (q - t) % (_base - t)));
          q = (q - t) ~/ (_base - t);
        }
        aus.add(_ziffer(q));
        bias = _adapt(delta, h + 1, h == b);
        delta = 0;
        h++;
      }
    }
    delta++;
    n++;
  }
  return String.fromCharCodes(aus);
}

// Zerlegte Zeichen (Buchstabe + Kombinationszeichen) → zusammengesetzt (NFC) für
// die häufigsten Fälle: ¨ ´ ` ^ ~ ˚ ¸.
const _kombi = {
  0x0308: {'a': 'ä', 'o': 'ö', 'u': 'ü', 'e': 'ë', 'i': 'ï', 'y': 'ÿ'},
  0x0301: {'a': 'á', 'e': 'é', 'i': 'í', 'o': 'ó', 'u': 'ú', 'y': 'ý', 'c': 'ć', 'n': 'ń', 's': 'ś', 'z': 'ź'},
  0x0300: {'a': 'à', 'e': 'è', 'i': 'ì', 'o': 'ò', 'u': 'ù'},
  0x0302: {'a': 'â', 'e': 'ê', 'i': 'î', 'o': 'ô', 'u': 'û'},
  0x0303: {'a': 'ã', 'o': 'õ', 'n': 'ñ'},
  0x030A: {'a': 'å', 'u': 'ů'},
  0x0327: {'c': 'ç'},
};

String _zusammensetzen(String s) {
  final aus = StringBuffer();
  final cps = s.runes.toList();
  for (var i = 0; i < cps.length; i++) {
    final c = String.fromCharCode(cps[i]);
    final naechstes = i + 1 < cps.length ? _kombi[cps[i + 1]] : null;
    final ersatz = naechstes?[c];
    if (ersatz != null) {
      aus.write(ersatz);
      i++;
    } else {
      aus.write(c);
    }
  }
  return aus.toString();
}

/// Rechnername als ASCII: klein, Punkt-Varianten (`。．｡`) als Punkt, jedes Glied
/// mit Nicht-ASCII-Zeichen als `xn--…`. Reine ASCII-Namen bleiben (klein) gleich.
String hostNachAscii(String host) {
  final h = _zusammensetzen(host.trim().toLowerCase()).replaceAll(RegExp('[。．｡]'), '.');
  return h
      .split('.')
      .map((g) => g.runes.every((c) => c < 0x80) ? g : 'xn--${punycodeKodieren(g)}')
      .join('.');
}
