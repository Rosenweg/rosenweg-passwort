// SPDX-License-Identifier: GPL-3.0-or-later
//
// Gruppentresore: Modelle und reine Logik (ohne Netz), damit sie sich ohne
// Server testen lassen. Freischalten, Schlüsselwechsel und bekannte Schlüssel.
import 'dart:typed_data';

import 'package:passwort_krypto/passwort_krypto.dart';

enum Rolle {
  lesen('Lesen'),
  bearbeiten('Bearbeiten'),
  verwalten('Verwalten');

  const Rolle(this.text);
  final String text;

  static Rolle aus(String? s) => Rolle.values.firstWhere((r) => r.name == s, orElse: () => Rolle.lesen);

  bool get darfSchreiben => index >= Rolle.bearbeiten.index;
  bool get darfFreischalten => index >= Rolle.bearbeiten.index;
  bool get darfVerwalten => this == Rolle.verwalten;
}

/// Ein Tresor aus Sicht des eigenen Kontos (aus GET /tresore).
class TresorInfo {
  TresorInfo({
    required this.id,
    required this.art,
    required this.rolle,
    required this.aktiv,
    required this.schluesselVersion,
    this.adGruppe,
    this.nameUmschlag,
    this.zugang,
    this.wartend = 0,
    this.verwalter = 0,
    this.mitglieder = 0,
    this.wechselNoetig = false,
  });

  factory TresorInfo.ausJson(Map<String, dynamic> j) => TresorInfo(
    id: j['id'] as String,
    art: j['art'] as String,
    rolle: Rolle.aus(j['rolle'] as String?),
    aktiv: j['status'] == 'aktiv',
    schluesselVersion: j['schluesselVersion'] as int,
    adGruppe: j['adGruppe'] as String?,
    nameUmschlag: j['name'] == null ? null : ausB64(j['name'] as String),
    zugang: j['zugang'] as Map<String, dynamic>?,
    wartend: j['wartend'] as int? ?? 0,
    verwalter: j['verwalter'] as int? ?? 0,
    mitglieder: j['mitglieder'] as int? ?? 0,
    wechselNoetig: j['wechselNoetig'] as bool? ?? false,
  );

  final String id;

  /// persoenlich, ad, eigen
  final String art;
  final Rolle rolle;

  /// false = «wartet auf Freischaltung»
  final bool aktiv;
  final int schluesselVersion;
  final String? adGruppe;
  final Uint8List? nameUmschlag;
  final Map<String, dynamic>? zugang;
  final int wartend;
  final int verwalter;
  final int mitglieder;
  final bool wechselNoetig;

  /// Entschlüsselter Name (nach dem Öffnen gesetzt).
  String? name;

  /// Warum sich der Tresor nicht öffnen liess (Zugang ungültig, Schlüssel geändert).
  String? problem;

  bool get persoenlich => art == 'persoenlich';
  bool get gruppe => !persoenlich;

  String get anzeigeName {
    if (name != null) return name!;
    if (persoenlich) return 'Persönlich';
    return adGruppe != null ? 'Gruppentresor «$adGruppe»' : 'Gruppentresor';
  }

  String get artText => switch (art) {
    'persoenlich' => 'Persönlicher Tresor',
    'ad' => 'AD-Gruppe ${adGruppe ?? ''}'.trim(),
    _ => 'Eigene Gruppe',
  };

  /// Weniger als zwei aktive Verwalter: der Tresor könnte verloren gehen.
  bool get zuWenigVerwalter => gruppe && aktiv && verwalter < 2;
}

/// Ein Mitglied eines Tresors (aus GET /tresore/:t/mitglieder).
class Mitglied {
  Mitglied({
    required this.kontoId,
    required this.name,
    required this.rolle,
    required this.aktiv,
    required this.quelle,
    required this.schluessel,
    this.ersetzt,
    this.zugangVon,
  });

  factory Mitglied.ausJson(Map<String, dynamic> j) {
    final s = j['schluessel'] as Map<String, dynamic>;
    final id = j['kontoId'] as String;
    return Mitglied(
      kontoId: id,
      name: j['name'] as String? ?? '',
      rolle: Rolle.aus(j['rolle'] as String?),
      aktiv: j['status'] == 'aktiv',
      quelle: j['quelle'] as String? ?? 'manuell',
      ersetzt: j['ersetzt'] as String?,
      zugangVon: j['zugangVon'] as String?,
      schluessel: OeffentlicheSchluessel(
        kontoId: id,
        box: ausB64(s['boxPublic'] as String),
        sign: ausB64(s['signPublic'] as String),
        signatur: ausB64(s['signatur'] as String),
      ),
    );
  }

  final String kontoId;
  final String name;
  final Rolle rolle;
  final bool aktiv;

  /// besitzer, ad, manuell
  final String quelle;
  final OeffentlicheSchluessel schluessel;

  /// Früheres Konto dieser Person (Konto zurückgesetzt).
  final String? ersetzt;
  final String? zugangVon;

  bool get ausAd => quelle == 'ad';
}

/// Was die App über einen öffentlichen Schlüssel weiss.
enum SchluesselStand {
  /// noch nie gesehen → Prüfcode vergleichen
  unbekannt,

  /// schon gesehen (z. B. als Aussteller eines Zugangs), Prüfcode nicht verglichen
  gesehen,

  /// Prüfcode verglichen
  geprueft,

  /// gleiche Konto-ID, anderer Schlüssel: das darf nie vorkommen (Server?)
  geaendert,
}

/// Liste der bekannten öffentlichen Schlüssel anderer Personen. Liegt
/// verschlüsselt beim Server (Ablage, nur mit dem Kontogeheimnis lesbar).
class BekannteSchluessel {
  BekannteSchluessel() : _e = {};
  BekannteSchluessel._(this._e);

  factory BekannteSchluessel.ausJson(Map<String, Object?> j) {
    final s = (j['schluessel'] as Map?)?.cast<String, Object?>() ?? const {};
    return BekannteSchluessel._({
      for (final MapEntry(:key, :value) in s.entries)
        if (value is Map)
          key: _Bekannt(
            box: ausHex(value['box'] as String),
            sign: ausHex(value['sign'] as String),
            geprueft: value['geprueft'] == true,
            name: value['name'] as String? ?? '',
          ),
    });
  }

  final Map<String, _Bekannt> _e;

  Map<String, Object?> toJson() => {
    'v': 1,
    'schluessel': {
      for (final MapEntry(:key, :value) in _e.entries)
        key: {'box': hex(value.box), 'sign': hex(value.sign), 'geprueft': value.geprueft, 'name': value.name},
    },
  };

  int get anzahl => _e.length;
  bool kennt(String kontoId) => _e.containsKey(kontoId);

  SchluesselStand stand(Krypto k, OeffentlicheSchluessel o) {
    final b = _e[o.kontoId];
    if (b == null) return SchluesselStand.unbekannt;
    if (!k.gleicheSchluessel(o, b.box, b.sign)) return SchluesselStand.geaendert;
    return b.geprueft ? SchluesselStand.geprueft : SchluesselStand.gesehen;
  }

  /// Merken; liefert true, wenn sich etwas geändert hat. Ein anderer
  /// Schlüssel für eine bekannte Konto-ID wird nie überschrieben.
  bool merken(Krypto k, OeffentlicheSchluessel o, {required bool geprueft, String name = ''}) {
    final b = _e[o.kontoId];
    if (b != null) {
      if (!k.gleicheSchluessel(o, b.box, b.sign)) return false;
      if (b.geprueft || !geprueft) return false;
    }
    _e[o.kontoId] = _Bekannt(box: o.box, sign: o.sign, geprueft: geprueft || (b?.geprueft ?? false), name: name);
    return true;
  }

  /// Zwei Stände zusammenführen (zwei Geräte haben gleichzeitig gespeichert).
  /// Bei Widerspruch gewinnt der bisherige Schlüssel.
  void zusammenfuehren(Krypto k, BekannteSchluessel andere) {
    for (final MapEntry(:key, :value) in andere._e.entries) {
      final b = _e[key];
      if (b == null) {
        _e[key] = value;
      } else if (value.geprueft && !b.geprueft) {
        final o = OeffentlicheSchluessel(kontoId: key, box: value.box, sign: value.sign, signatur: Uint8List(0));
        if (k.gleicheSchluessel(o, b.box, b.sign)) _e[key] = value;
      }
    }
  }
}

class _Bekannt {
  _Bekannt({required this.box, required this.sign, required this.geprueft, required this.name});
  final Uint8List box;
  final Uint8List sign;
  final bool geprueft;
  final String name;
}

/// Wie mit einer wartenden Person umgehen?
enum Freischaltung {
  /// Schlüssel bekannt und geprüft → ohne Rückfrage freischalten
  automatisch,

  /// Prüfcode zeigen und bestätigen lassen
  bestaetigen,

  /// Prüfcode zeigen mit Warnung: die Person hatte vorher einen anderen Schlüssel
  /// (Konto zurückgesetzt) – nur nach Rücksprache freischalten
  warnungNeuerSchluessel,

  /// gleiche Konto-ID, anderer Schlüssel oder Selbstsignatur falsch → nie
  sperren,
}

/// Eine Person, die auf Freischaltung wartet, mit Entscheid.
class Wartend {
  Wartend({required this.tresor, required this.mitglied, required this.entscheid, required this.pruefcode});
  final TresorInfo tresor;
  final Mitglied mitglied;
  final Freischaltung entscheid;
  final String pruefcode;
}

/// Entscheid für eine wartende Person.
Freischaltung freischaltungFuer(Krypto k, BekannteSchluessel bekannt, Mitglied m) {
  try {
    k.oeffentlichePruefen(m.schluessel);
  } on KryptoFehler {
    return Freischaltung.sperren;
  }
  return switch (bekannt.stand(k, m.schluessel)) {
    SchluesselStand.geprueft => Freischaltung.automatisch,
    SchluesselStand.geaendert => Freischaltung.sperren,
    SchluesselStand.gesehen => Freischaltung.bestaetigen,
    SchluesselStand.unbekannt =>
      m.ersetzt != null && bekannt.kennt(m.ersetzt!) ? Freischaltung.warnungNeuerSchluessel : Freischaltung.bestaetigen,
  };
}

/// Ein Eintrag, wie ihn der Schlüsselwechsel braucht.
class EintragRoh {
  EintragRoh({required this.id, required this.version, required this.umschlag, required this.schluesselVersion});
  final String id;
  final int version;
  final Uint8List umschlag;
  final int schluesselVersion;
}

/// Alles, was beim Schlüsselwechsel zum Server geht.
class Schluesselwechsel {
  Schluesselwechsel(this.neu, this.body);
  final Tresorschluessel neu;
  final Map<String, Object?> body;
}

/// Neuen Tresorschlüssel erzeugen, alle Einträge umschlüsseln und für jedes
/// aktive Mitglied einen Zugang ausstellen. Wirft KryptoFehler, wenn ein
/// Eintrag oder ein Mitgliedsschlüssel nicht stimmt – dann geht nichts zum Server.
Schluesselwechsel schluesselwechselVorbereiten({
  required Krypto k,
  required Tresorschluessel alt,
  required String name,
  required List<EintragRoh> eintraege,
  required List<OeffentlicheSchluessel> aktive,
  required Kontoschluessel ich,
  required String meinKonto,
}) {
  final neu = k.neuerTresorschluessel(alt.tresorId, alt.version + 1);
  try {
    final umgeschluesselt = [
      for (final e in eintraege)
        {
          'id': e.id,
          'basisVersion': e.version,
          'umschlag': b64(e.schluesselVersion == alt.version
              ? k.eintragUmschluesseln(alt, neu, e.id, e.umschlag)
              : throw KryptoFehler('Eintrag mit fremder Schlüsselversion')),
        },
    ];
    final zugaenge = [
      for (final o in aktive)
        () {
          final z = k.zugangErstellen(tresor: neu, fuer: o, von: ich, vonKonto: meinKonto);
          return {'kontoId': o.kontoId, 'versiegelt': b64(z.versiegelt), 'signatur': b64(z.signatur)};
        }(),
    ];
    return Schluesselwechsel(neu, {
      'basisVersion': alt.version,
      'name': b64(k.tresornameVerschluesseln(neu, name)),
      'zugaenge': zugaenge,
      'eintraege': umgeschluesselt,
    });
  } catch (_) {
    neu.vernichten();
    rethrow;
  }
}

/// Ergebnis eines Schlüsselwechsels für die Anzeige «diese Passwörter ändern».
class WechselErgebnis {
  WechselErgebnis({required this.tresorId, required this.tresorName, required this.entfernte, required this.zuAendern});
  final String tresorId;
  final String tresorName;

  /// Namen der entfernten Personen
  final List<String> entfernte;

  /// (Eintrags-ID, Titel) der Passwörter, die die Person gesehen haben könnte
  final List<(String, String)> zuAendern;
}

/// Hinweistext bei zu wenigen Verwaltern (null = alles gut).
String? verwalterWarnung(TresorInfo t) {
  if (!t.zuWenigVerwalter) return null;
  if (t.verwalter == 0) return 'Dieser Tresor hat keinen aktiven Verwalter mehr.';
  return 'Dieser Tresor hat nur einen aktiven Verwalter. Damit er nicht verloren geht, '
      'sollten mindestens zwei Personen die Rolle «Verwalten» haben.';
}
