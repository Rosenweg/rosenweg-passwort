// SPDX-License-Identifier: GPL-3.0-or-later
//
// Gruppentresore: Modelle und reine Logik (ohne Netz), damit sie sich ohne
// Server testen lassen. Freischalten, Schlüsselwechsel und bekannte Schlüssel.
import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';

import 'package:passwort_krypto/passwort_krypto.dart';

import 'anhaenge.dart';
import 'dienst_pin.dart';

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
    this.wartetAuf,
    this.anhaengeNeuVerschluesseln = 0,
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
    wartetAuf: j['wartetAuf'] as String?,
    anhaengeNeuVerschluesseln: j['anhaengeNeuVerschluesseln'] as int? ?? 0,
  );

  final String id;

  /// persoenlich, eigen, verwaltet (AD-Gruppe, Tresor-Dienst), ad (alt, Etappe 2)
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

  /// Anhänge, die nach dem Entfernen eines Mitglieds noch neu zu verschlüsseln sind (Etappe 4b).
  final int anhaengeNeuVerschluesseln;

  /// Verwaltete Tresore, noch nicht aktiv: 'dienst' (Dienst gibt gleich Zugang)
  /// oder 'admin' (eigener Schlüssel geändert, ein Admin muss bestätigen).
  final String? wartetAuf;

  /// Entschlüsselter Name (nach dem Öffnen gesetzt).
  String? name;

  /// Warum sich der Tresor nicht öffnen liess (Zugang ungültig, Schlüssel geändert).
  String? problem;

  /// Zugang von jemandem, dessen Schlüssel die App noch nicht kennt: Der Tresor
  /// bleibt zu, bis die Person den Prüfcode dieses Ausstellers verglichen hat
  /// ([problem] sagt das). null = kein solcher Fall.
  Aussteller? aussteller;

  /// Der Name liess sich nicht entschlüsseln (z. B. vom Server überschrieben); der
  /// Tresor ist trotzdem offen.
  bool nameUnbekannt = false;

  bool get persoenlich => art == 'persoenlich';
  bool get gruppe => !persoenlich;

  /// Verwalteter AD-Tresor: Mitglieder und Schlüssel pflegt der Tresor-Dienst.
  bool get verwaltet => art == 'verwaltet';

  String get anzeigeName {
    if (name != null) return name!;
    if (persoenlich) return nameUnbekannt ? 'Persönlich (unbekannter Name)' : 'Persönlich';
    if (nameUnbekannt) return 'Unbekannter Name';
    return adGruppe != null ? 'Gruppentresor «$adGruppe»' : 'Gruppentresor';
  }

  String get artText => switch (art) {
    'persoenlich' => 'Persönlicher Tresor',
    'ad' => 'AD-Gruppe ${adGruppe ?? ''}'.trim(),
    'verwaltet' => 'Verwaltet durch Rosenweg (AD-Gruppe ${adGruppe ?? ''})',
    _ => 'Eigene Gruppe',
  };

  /// Weniger als zwei aktive Verwalter: der Tresor könnte verloren gehen.
  /// Verwaltete Tresore haben keine Verwalter (der Dienst hält den Schlüssel).
  bool get zuWenigVerwalter => gruppe && !verwaltet && aktiv && verwalter < 2;

  /// Text für einen wartenden Tresor.
  String get wartetText => switch (wartetAuf) {
    'admin' => 'Ein Admin muss deinen Schlüssel bestätigen (neues Mitglied oder Konto zurückgesetzt), bevor du '
        'Zugang bekommst. Zeig ihm dazu deinen eigenen Prüfcode (Einstellungen → «Mein Prüfcode»).',
    'dienst' => 'Wartet auf den Tresor-Dienst (meist innert einer Minute).',
    _ => 'Wartet auf Freischaltung durch ein Mitglied.',
  };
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
    this.zugangVersiegelt,
    this.zugangSignatur,
    this.zugangBindung,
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
      zugangVersiegelt: (j['zugang'] as Map?)?['versiegelt'] == null ? null : ausB64((j['zugang'] as Map)['versiegelt'] as String),
      zugangSignatur: (j['zugang'] as Map?)?['signatur'] == null ? null : ausB64((j['zugang'] as Map)['signatur'] as String),
      zugangBindung: (j['zugang'] as Map?)?['bindung'] == null ? null : ausB64((j['zugang'] as Map)['bindung'] as String),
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

  /// besitzer, ad, manuell, dienst (der Tresor-Dienst selbst)
  final String quelle;
  final OeffentlicheSchluessel schluessel;

  /// Früheres Konto dieser Person (Konto zurückgesetzt).
  final String? ersetzt;
  final String? zugangVon;

  /// Bisheriger Zugang (nur aktive Mitglieder): versiegelter Tresorschlüssel und
  /// Signatur des Ausstellers [zugangVon]. Damit prüft die App beim
  /// Schlüsselwechsel, ob ein ihr vertrauter Schlüssel diesem Mitglied Zugang gab.
  final Uint8List? zugangVersiegelt;
  final Uint8List? zugangSignatur;

  /// Empfängerbindung (Format 2, N1): Signatur des Ausstellers auch über die
  /// öffentlichen Schlüssel des Empfängers. Fehlt bei alten Zugängen.
  final Uint8List? zugangBindung;

  bool get ausAd => quelle == 'ad';
  bool get istDienst => quelle == 'dienst';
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
  BekannteSchluessel() : _e = {}, _t = {};
  BekannteSchluessel._(this._e, this._t);

  factory BekannteSchluessel.ausJson(Map<String, Object?> j) {
    final s = (j['schluessel'] as Map?)?.cast<String, Object?>() ?? const {};
    final t = (j['tresore'] as Map?)?.cast<String, Object?>() ?? const {};
    return BekannteSchluessel._({
      for (final MapEntry(:key, :value) in s.entries)
        if (value is Map)
          key: _Bekannt(
            box: ausHex(value['box'] as String),
            sign: ausHex(value['sign'] as String),
            geprueft: value['geprueft'] == true,
            name: value['name'] as String? ?? '',
          ),
    }, {
      for (final MapEntry(:key, :value) in t.entries)
        if (value is Map && value['von'] is String && value['sign'] is String && value['v'] is int)
          key: TresorMarke(von: value['von'] as String, sign: value['sign'] as String, version: value['v'] as int),
    });
  }

  final Map<String, _Bekannt> _e;
  final Map<String, TresorMarke> _t;

  Map<String, Object?> toJson() => {
    'v': 1,
    'schluessel': {
      for (final MapEntry(:key, :value) in _e.entries)
        key: {'box': hex(value.box), 'sign': hex(value.sign), 'geprueft': value.geprueft, 'name': value.name},
    },
    'tresore': {
      for (final MapEntry(:key, :value) in _t.entries) key: {'von': value.von, 'sign': value.sign, 'v': value.version},
    },
  };

  /// Gemerkter Aussteller und höchste gesehene Schlüsselversion eines Tresors.
  TresorMarke? marke(String tresorId) => _t[tresorId];

  /// Aussteller und Version eines geöffneten Zugangs merken. true = geändert.
  bool markeSetzen(String tresorId, TresorMarke m) {
    final alt = _t[tresorId];
    if (alt != null && alt.version == m.version && alt.von == m.von && alt.sign == m.sign) return false;
    if (alt != null && alt.version > m.version) return false;
    _t[tresorId] = m;
    return true;
  }

  /// Öffentliche Schlüssel einer bekannten Konto-ID (für Prüfungen ohne Server).
  OeffentlicheSchluessel? schluesselVon(String kontoId) {
    final b = _e[kontoId];
    return b == null ? null : OeffentlicheSchluessel(kontoId: kontoId, box: b.box, sign: b.sign, signatur: Uint8List(0));
  }

  /// Name, unter dem ein Schlüssel gemerkt ist.
  String? nameVon(String kontoId) => _e[kontoId]?.name;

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
    // Tresor-Marken: die höhere Version gewinnt (bei gleicher die eigene).
    for (final MapEntry(:key, :value) in andere._t.entries) {
      final b = _t[key];
      if (b == null || value.version > b.version) _t[key] = value;
    }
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

/// Was die App über den Zugang zu einem Tresor weiss: wer ihn zuletzt
/// ausgestellt hat (Konto-ID und Signaturschlüssel, hex) und die höchste
/// Schlüsselversion, die sie gesehen hat. Ein Zugang mit kleinerer Version
/// (Rollback) oder mit anderem Aussteller bei gleicher Version (untergeschoben)
/// wird abgelehnt.
class TresorMarke {
  const TresorMarke({required this.von, required this.sign, required this.version});
  final String von;
  final String sign;
  final int version;
}

/// Aussteller eines Zugangs, dessen Schlüssel die App noch nicht kennt.
class Aussteller {
  Aussteller({required this.schluessel, required this.name});
  final OeffentlicheSchluessel schluessel;
  final String name;
}

/// Zugang für den Server: v1-Signatur (alte Apps) plus Empfängerbindung (Format 2).
Map<String, String> zugangJson(TresorZugang z) => {
      'versiegelt': b64(z.versiegelt),
      'signatur': b64(z.signatur),
      if (z.bindung != null) 'bindung': b64(z.bindung!),
    };

/// Format 2 (N1): Hat [signierer] den Zugang [versiegelt] genau für die
/// Schlüssel [empfaenger] (box ‖ sign) ausgestellt? Ohne Bindung → false.
bool zugangGebundenVon(Krypto k,
    {required String tresorId,
    required int version,
    required OeffentlicheSchluessel empfaenger,
    required Uint8List versiegelt,
    required Uint8List? bindung,
    required OeffentlicheSchluessel signierer}) {
  if (bindung == null || bindung.length != 64 || signierer.sign.length != 32) return false;
  try {
    return k.zugangBindungPruefen(
        tresorId: tresorId, version: version, empfaenger: empfaenger, versiegelt: versiegelt, bindung: bindung, signierer: signierer);
  } on Exception {
    return false;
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
  Schluesselwechsel(this.neu, this.body, {this.verworfen = const []});
  final Tresorschluessel neu;
  final Map<String, Object?> body;

  /// Beschreibung jedes verworfenen (unlesbaren) Stücks, z. B. «Fassung 3 von Eintrag …».
  final List<String> verworfen;
}

/// Platzhalter für einen unlesbaren Eintrag, der beim Schlüsselwechsel verworfen wird.
const unlesbarVerworfenTitel = '(unlesbar, beim Schlüsselwechsel verworfen)';

/// Zu viel Unlesbares beim Schlüsselwechsel (fünfte Prüfung, D): Der Wechsel bricht ab,
/// nichts wird verworfen, nichts geht zum Server. So viel Unlesbares deutet auf einen
/// untergeschobenen Tresorschlüssel hin (ein Mitglied stellt mit dem Server einen eigenen
/// Schlüssel aus) – dann wäre «verwerfen» das Löschen aller echten Daten.
class ZuVielUnlesbar extends KryptoFehler {
  ZuVielUnlesbar(this.unlesbar, this.gesamt)
      : super('$unlesbar von $gesamt Stücken sind mit dem bisherigen Schlüssel nicht lesbar – Wechsel abgebrochen, '
            'nichts verworfen. Das deutet auf einen untergeschobenen Schlüssel hin; bitte Admin informieren.');
  final int unlesbar;
  final int gesamt;
}

/// Plausibilitätsgrenze für «verwerfen» (gleiche Regel wie der Tresor-Dienst,
/// server/lib/tresordienst.js zuVielUnlesbar): zu viel ist es, wenn insgesamt mehr als
/// max(3, 10 % aller Stücke) unlesbar sind oder eine Sorte mit mindestens zwei Stücken
/// ganz unlesbar ist. [jeSorte]: Sorte → (unlesbar, gesamt). Ein einzelnes unlesbares
/// Stück (P4-4: von einem Insider angelegt) bleibt erlaubt.
bool zuVielUnlesbar({required int unlesbar, required int gesamt, required Map<String, (int, int)> jeSorte}) {
  if (unlesbar == 0) return false;
  if (unlesbar > 3 && unlesbar * 10 > gesamt) return true;
  for (final (u, n) in jeSorte.values) {
    if (n >= 2 && u == n) return true;
  }
  return false;
}

/// Neuen Tresorschlüssel erzeugen, alle Einträge umschlüsseln und für jedes
/// aktive Mitglied einen Zugang ausstellen. Wirft KryptoFehler, wenn ein
/// Mitgliedsschlüssel nicht stimmt – dann geht nichts zum Server.
///
/// Was sich mit dem alten Schlüssel nicht öffnen lässt (vierte Prüfung, P4-4: z. B.
/// eine Fassung, die ein Insider mit Müll angelegt hat), blockiert den Wechsel nicht
/// mehr: Fassungen und Anhang-Köpfe gehen als «verwerfen» mit (der Server löscht sie),
/// ein unlesbarer aktueller Eintrag bekommt einen Platzhalter mit dem neuen Schlüssel
/// und landet im Papierkorb (seine lesbaren Fassungen bleiben). [Schluesselwechsel.verworfen]
/// nennt alles, was verworfen wurde.
Schluesselwechsel schluesselwechselVorbereiten({
  required Krypto k,
  required Tresorschluessel alt,
  required String name,
  required List<EintragRoh> eintraege,
  required List<OeffentlicheSchluessel> aktive,
  required Kontoschluessel ich,
  required String meinKonto,
  List<String> ausgelassen = const [],
  List<AnhangRoh>? anhaenge,
  List<FassungRoh> verlauf = const [],
  bool mitEntfernten = false,
}) {
  final neu = k.neuerTresorschluessel(alt.tresorId, alt.version + 1);
  try {
    final verworfen = <String>[];
    final verwerfenEintraege = <String>[];
    final verwerfenVerlauf = <Map<String, Object?>>[];
    final verwerfenAnhaenge = <String>[];
    // Nur ob es sich mit dem alten Schlüssel öffnen lässt zählt, nicht die Version, die der Server nennt.
    Uint8List? lesbar(Uint8List Function() f, String was) {
      try {
        return f();
      } on KryptoFehler {
        verworfen.add(was);
        return null;
      } on FormatException {
        verworfen.add(was);
        return null;
      }
    }

    final umgeschluesselt = [
      for (final e in eintraege)
        {
          'id': e.id,
          'basisVersion': e.version,
          'umschlag': b64(lesbar(() => k.eintragUmschluesseln(alt, neu, e.id, e.umschlag), 'Eintrag ${e.id}') ??
              () {
                // Platzhalter mit dem neuen Schlüssel; der Server legt den Eintrag in den Papierkorb.
                verwerfenEintraege.add(e.id);
                return k.eintragVerschluesseln(neu, e.id, Eintrag(titel: unlesbarVerworfenTitel).toJson());
              }()),
        },
    ];
    final zugaenge = [
      for (final o in aktive)
        () {
          final z = k.zugangErstellen(tresor: neu, fuer: o, von: ich, vonKonto: meinKonto);
          return {'kontoId': o.kontoId, ...zugangJson(z)};
        }(),
    ];
    // Anhänge (Etappe 4b): nur der Kopf mit dem Dateischlüssel, die Dateien bleiben.
    final ak = AnhangKrypto(k);
    // Mit Entfernten trägt der Kopf danach «ersetzen» (A1): neu verschlüsseln, egal was der Server meldet.
    List<Map<String, Object?>>? koepfe;
    if (anhaenge != null) {
      koepfe = [];
      for (final a in anhaenge) {
        final kopf = lesbar(() => ak.kopfUmschluesseln(alt, neu, a, ersetzen: mitEntfernten), 'Anhang ${a.id} (Eintrag ${a.eintragId})');
        if (kopf == null) {
          verwerfenAnhaenge.add(a.id);
        } else {
          koepfe.add({'id': a.id, 'kopf': b64(kopf)});
        }
      }
    }
    // Frühere Fassungen (dritte Prüfung, V2): gehören zum Tresor, werden umgeschlüsselt statt gelöscht.
    final fassungen = <Map<String, Object?>>[];
    for (final f in verlauf) {
      final u = lesbar(() => k.eintragUmschluesseln(alt, neu, f.eintragId, f.umschlag), 'Fassung ${f.version} von Eintrag ${f.eintragId}');
      if (u == null) {
        verwerfenVerlauf.add({'eintragId': f.eintragId, 'version': f.version});
      } else {
        fassungen.add({'eintragId': f.eintragId, 'version': f.version, 'umschlag': b64(u)});
      }
    }
    final jeSorte = {
      'eintraege': (verwerfenEintraege.length, eintraege.length),
      'verlauf': (verwerfenVerlauf.length, verlauf.length),
      'anhaenge': (verwerfenAnhaenge.length, anhaenge?.length ?? 0),
    };
    final gesamt = eintraege.length + verlauf.length + (anhaenge?.length ?? 0);
    if (zuVielUnlesbar(unlesbar: verworfen.length, gesamt: gesamt, jeSorte: jeSorte)) {
      throw ZuVielUnlesbar(verworfen.length, gesamt);
    }
    return Schluesselwechsel(
      neu,
      {
        'basisVersion': alt.version,
        'name': b64(k.tresornameVerschluesseln(neu, name)),
        'zugaenge': zugaenge,
        if (ausgelassen.isNotEmpty) 'ausgelassen': ausgelassen,
        'eintraege': umgeschluesselt,
        'verlauf': fassungen,
        'anhaenge': ?koepfe,
        if (verworfen.isNotEmpty) 'verwerfen': {'eintraege': verwerfenEintraege, 'verlauf': verwerfenVerlauf, 'anhaenge': verwerfenAnhaenge},
        if (mitEntfernten) 'neuVerschluesseln': true,
      },
      verworfen: verworfen,
    );
  } catch (_) {
    neu.vernichten();
    rethrow;
  }
}

/// Eine frühere Fassung, wie sie der Server für den Schlüsselwechsel liefert.
class FassungRoh {
  FassungRoh({required this.eintragId, required this.version, required this.umschlag, required this.schluesselVersion});
  final String eintragId;
  final int version;
  final Uint8List umschlag;
  final int schluesselVersion;

  static FassungRoh ausJson(Map<String, dynamic> j) => FassungRoh(
    eintragId: j['eintragId'] as String,
    version: j['version'] as int,
    umschlag: ausB64(j['umschlag'] as String),
    schluesselVersion: j['schluesselVersion'] as int,
  );
}

/// Ergebnis eines Schlüsselwechsels für die Anzeige «diese Passwörter ändern».
class WechselErgebnis {
  WechselErgebnis({
    required this.tresorId,
    required this.tresorName,
    required this.entfernte,
    required this.zuAendern,
    this.hinweisId,
    this.ausgelassen = const [],
    this.verworfen = const [],
    this.serverWiderspruch,
  });
  final String tresorId;
  final String tresorName;

  /// Namen der entfernten Personen
  final List<String> entfernte;

  /// (Eintrags-ID, Titel) der Passwörter, die die Person gesehen haben könnte
  final List<(String, String)> zuAendern;

  /// Kam als Hinweis vom Server (Schlüsselwechsel durch den Tresor-Dienst).
  final int? hinweisId;

  /// Namen der Mitglieder, die keinen neuen Zugang bekamen (Schlüssel nicht
  /// geprüft): Sie warten wieder auf Freischaltung mit Prüfcode.
  final List<String> ausgelassen;

  /// Unlesbare Stücke (Einträge, Fassungen, Anhänge), die beim Wechsel verworfen
  /// wurden (vierte Prüfung, P4-4).
  final List<String> verworfen;

  /// Der Server meinte, ein Wechsel sei nicht nötig – die App hat trotzdem
  /// gewechselt (vierte Prüfung, E1-Rest). Sichtbar melden.
  final String? serverWiderspruch;
}

// ───────────────────────── Tresor-Dienst ─────────────────────────

/// Fingerabdruck öffentlicher Schlüssel zum Vergleichen (wie der Prüfcode).
String fingerabdruck(Krypto k, OeffentlicheSchluessel o) => k.pruefcodeVon(o);

/// Darf die App Zugänge von diesem Dienstschlüssel annehmen? (N2) Nur, wenn
/// er genau der in die App eingebaute Schlüssel des Tresor-Dienstes ist
/// ([DienstPin]). Die Bestätigung durch einen Admin bleibt ein Betriebsschritt
/// (der Dienst arbeitet erst danach), ist aber kein Vertrauensanker mehr: Die
/// App kennt den Admin-Schlüssel nicht sicher. Widerruf und Ersatz meldet der
/// Server; ein böser Server kann sie verschweigen, aber keinen anderen
/// Schlüssel unterschieben.
///
/// [schluessel] ist die Antwort von GET /konten/:id/schluessel des Dienstes.
/// Liefert null, wenn alles stimmt, sonst den Grund.
String? dienstKetteFehler(Krypto k, OeffentlicheSchluessel dienst, Map<String, dynamic> schluessel, DienstPin pin) {
  if (schluessel['art'] != 'dienst') return 'Das ist nicht der Tresor-Dienst.';
  try {
    k.oeffentlichePruefen(dienst);
  } on KryptoFehler {
    return 'Der Schlüssel des Tresor-Dienstes ist ungültig.';
  }
  if (!pin.passt(k, dienst)) {
    return 'Dieser Schlüssel ist nicht der in die App eingebaute Schlüssel des Tresor-Dienstes. '
        'Ein neuer Tresor-Dienst braucht eine neue App-Version.';
  }
  if (schluessel['ersetzt'] == true) return 'Dieser Schlüssel des Tresor-Dienstes wurde ersetzt.';
  final b = schluessel['bestaetigung'] as Map<String, dynamic>?;
  if (b != null && b['widerrufen'] != null) return 'Ein Admin hat den Tresor-Dienst widerrufen.';
  if (b == null || b['zweck'] != 'dienst' || b['bestaetigt'] == null) {
    return 'Der Tresor-Dienst ist noch von keinem Admin bestätigt.';
  }
  return null;
}

/// Hinweistext bei zu wenigen Verwaltern (null = alles gut).
String? verwalterWarnung(TresorInfo t) {
  if (!t.zuWenigVerwalter) return null;
  if (t.verwalter == 0) return 'Dieser Tresor hat keinen aktiven Verwalter mehr.';
  return 'Dieser Tresor hat nur einen aktiven Verwalter. Damit er nicht verloren geht, '
      'sollten mindestens zwei Personen die Rolle «Verwalten» haben.';
}

/// Eine Bestätigung, um die der Tresor-Dienst die Admins bittet (GET /bestaetigungen):
/// den Schlüssel des Dienstes selbst oder den geänderten Schlüssel einer Person.
class Bestaetigung {
  Bestaetigung({
    required this.kontoId,
    required this.name,
    required this.zweck,
    required this.schluessel,
    this.grund,
    this.angefragt,
    this.bestaetigt,
    this.vonName,
    this.widerrufen,
    this.selbst = false,
    this.ersetzt,
    this.gruppen = const [],
    this.sub,
    this.bindung,
  });

  factory Bestaetigung.ausJson(Map<String, dynamic> j) {
    final s = j['schluessel'] as Map<String, dynamic>;
    final id = j['kontoId'] as String;
    DateTime? zeit(Object? v) => v == null ? null : DateTime.parse(v as String).toLocal();
    return Bestaetigung(
      kontoId: id,
      name: j['name'] as String? ?? '',
      zweck: j['zweck'] as String,
      grund: j['grund'] as String?,
      angefragt: zeit(j['angefragt']),
      bestaetigt: zeit(j['bestaetigt']),
      vonName: j['vonName'] as String?,
      widerrufen: zeit(j['widerrufen']),
      selbst: j['selbst'] == true,
      ersetzt: j['ersetzt'] as String?,
      gruppen: (j['gruppen'] as List? ?? const []).cast<String>(),
      sub: j['sub'] as String?,
      bindung: j['bindung'] as String?,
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

  /// 'dienst' (Schlüssel des Tresor-Dienstes) oder 'konto' (geänderter Schlüssel einer Person)
  final String zweck;
  final String? grund;
  final DateTime? angefragt;
  final DateTime? bestaetigt;
  final String? vonName;
  final DateTime? widerrufen;

  /// Betrifft die angemeldete Person selbst: darf sie nicht bestätigen.
  final bool selbst;
  final String? ersetzt;
  final List<String> gruppen;
  final OeffentlicheSchluessel schluessel;

  /// authentik-sub des Kontos, wie der Server ihn meldet (fünfte Prüfung): Die App
  /// signiert ihn bei Personen mit (Zweck kontoschluessel-bestaetigt2), damit der
  /// Tresor-Dienst das Konto genau dieser Person zuordnet. Ältere Server liefern ihn nicht.
  final String? sub;

  /// Sechste Prüfung: ID-Token von authentik, das Konto und Schlüssel an die Person bindet
  /// (vom Server nur gespeichert). Die App prüft es selbst (bindung.dart) und zeigt und
  /// signiert den sub daraus. null = keine Bindung (alte App) – nicht bestätigbar.
  final String? bindung;

  bool get dienst => zweck == 'dienst';
  bool get offen => bestaetigt == null && widerrufen == null;
  String get kryptoZweck => dienst ? Krypto.zweckDienst : Krypto.zweckKontoSub;
}

/// nonce der frischen Anmeldung (wie server/lib/dienst.js bestaetigungNonce).
String bestaetigungNonce(String kontoId, Uint8List box, Uint8List sign) =>
    base64Url.encode(sha256.convert(utf8.encode('rwpw1|bestaetigen|$kontoId|${hex(box)}|${hex(sign)}')).bytes).replaceAll('=', '');
