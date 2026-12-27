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

  /// Persönlich ist nur der Tresor, dessen ID die App in der eigenen (verschlüsselten)
  /// Ablage gemerkt hat (neunte Prüfung, T1) – nicht, was der Server als `art` meldet.
  /// [TresorDienst.tresoreLaden] setzt [persoenlichLokal] für jeden Tresor; null nur bei
  /// Modellen ausserhalb des Dienstes (dann zählt die Art vom Server).
  bool get persoenlich => persoenlichLokal ?? art == 'persoenlich';
  bool get gruppe => !persoenlich;

  /// Lokal entschieden: genau der gemerkte persönliche Tresor (siehe [persoenlich]).
  bool? persoenlichLokal;

  /// Der Server meldet diesen Tresor als persönlich, die App kennt aber einen anderen
  /// (oder keinen) als ihren persönlichen: Sie behandelt ihn wie einen Gruppentresor.
  bool get persoenlichWiderspruch => art == 'persoenlich' && persoenlichLokal == false;

  /// Verwalteter AD-Tresor: Mitglieder und Schlüssel pflegt der Tresor-Dienst.
  bool get verwaltet => art == 'verwaltet';

  String get anzeigeName {
    if (name != null) return name!;
    if (persoenlich) return nameUnbekannt ? 'Persönlich (unbekannter Name)' : 'Persönlich';
    if (nameUnbekannt) return 'Unbekannter Name';
    return adGruppe != null ? 'Gruppentresor «$adGruppe»' : 'Gruppentresor';
  }

  String get artText => persoenlich
      ? 'Persönlicher Tresor'
      : switch (art) {
    'persoenlich' => 'Vom Server als persönlich gemeldet – nicht Ihr persönlicher Tresor',
    'ad' => 'AD-Gruppe ${adGruppe ?? ''}'.trim(),
    'verwaltet' => 'Verwaltet durch Rosenweg (AD-Gruppe ${adGruppe ?? ''})',
    _ => 'Eigene Gruppe',
  };

  /// Weniger als zwei aktive Verwalter: der Tresor könnte verloren gehen.
  /// Verwaltete Tresore haben keine Verwalter (der Dienst hält den Schlüssel).
  bool get zuWenigVerwalter => gruppe && !verwaltet && aktiv && verwalter < 2;

  /// Text für einen wartenden Tresor.
  String get wartetText => switch (wartetAuf) {
    'admin' => 'Ein Admin muss Ihren Schlüssel bestätigen (neues Mitglied oder Konto zurückgesetzt), bevor Sie '
        'Zugang bekommen. Zeigen Sie ihm dazu Ihren eigenen Prüfcode (Einstellungen → «Mein Prüfcode»).',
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
    this.einladung,
    this.zugangVorher,
  });

  factory Mitglied.ausJson(Map<String, dynamic> j) {
    final s = j['schluessel'] as Map<String, dynamic>;
    final id = j['kontoId'] as String;
    return Mitglied(
      einladung: Einladung.ausJson(j['einladung']),
      zugangVorher: ZugangVorher.ausJson(j['zugangVorher']),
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

  /// Signierte Einladung (achte Prüfung, G1); null = keine (alte App, AD-Abgleich, Server).
  final Einladung? einladung;

  /// Zugang zur Vorversion (vor dem letzten Schlüsselwechsel, G2); null = keiner bekannt.
  final ZugangVorher? zugangVorher;

  bool get ausAd => quelle == 'ad';
  bool get istDienst => quelle == 'dienst';
}

/// Einladung in einen Gruppentresor (achte Prüfung, G1): Wer das Mitglied hinzufügte
/// ([von]), signierte `einladung|<tresor>|<konto>|<rolle>|<zeit>` ‖ box ‖ sign mit seinem
/// Kontoschlüssel. Der Server speichert sie nur; die App prüft sie selbst.
class Einladung {
  Einladung({required this.von, required this.rolle, required this.zeit, required this.signatur});
  final String von;
  final String rolle;

  /// Unix-Sekunden (Uhr des Ausstellers).
  final int zeit;
  final Uint8List signatur;

  static Einladung? ausJson(Object? j) {
    if (j is! Map) return null;
    final von = j['von'], rolle = j['rolle'], zeit = j['zeit'], sig = j['signatur'];
    if (von is! String || rolle is! String || zeit is! int || sig is! String) return null;
    try {
      return Einladung(von: von, rolle: rolle, zeit: zeit, signatur: ausB64(sig));
    } on FormatException {
      return null;
    }
  }
}

/// Zugang eines Mitglieds zur Vorversion (G2), wie ihn der Server beim
/// Schlüsselwechsel behält. Nur mit Empfängerbindung brauchbar.
class ZugangVorher {
  ZugangVorher({required this.version, required this.von, required this.versiegelt, required this.bindung});
  final int version;
  final String von;
  final Uint8List versiegelt;
  final Uint8List bindung;

  static ZugangVorher? ausJson(Object? j) {
    if (j is! Map) return null;
    final v = j['version'], von = j['von'], vs = j['versiegelt'], b = j['bindung'];
    if (v is! int || von is! String || vs is! String || b is! String) return null;
    try {
      return ZugangVorher(version: v, von: von, versiegelt: ausB64(vs), bindung: ausB64(b));
    } on FormatException {
      return null;
    }
  }
}

/// Fingerabdruck öffentlicher Schlüssel für die Liste der Entfernten (hex, SHA-256 über box ‖ sign).
String schluesselFingerabdruck(OeffentlicheSchluessel o) => sha256.convert([...o.box, ...o.sign]).toString();

/// Ein Konto, das diese Person selbst aus einem Tresor entfernt hat (G1).
class Entfernt {
  const Entfernt({required this.konto, required this.fp, required this.zeit});
  final String konto;
  final String fp;

  /// Unix-Sekunden (eigene Uhr).
  final int zeit;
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
  BekannteSchluessel() : _e = {}, _t = {}, _entf = {};
  BekannteSchluessel._(this._e, this._t, this._entf, [this._persoenlich]);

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
    }, {
      for (final MapEntry(:key, :value) in ((j['entfernt'] as Map?)?.cast<String, Object?>() ?? const <String, Object?>{}).entries)
        if (value is List)
          key: [
            for (final x in value)
              if (x is Map && x['k'] is String && x['fp'] is String && x['z'] is int)
                Entfernt(konto: x['k'] as String, fp: x['fp'] as String, zeit: x['z'] as int),
          ],
    }, j['persoenlich'] is String ? j['persoenlich'] as String : null);
  }

  final Map<String, _Bekannt> _e;
  final Map<String, TresorMarke> _t;

  /// Je Tresor die Konten, die diese Person selbst entfernt hat (achte Prüfung, G1).
  final Map<String, List<Entfernt>> _entf;

  /// ID des eigenen persönlichen Tresors (neunte Prüfung, T1). Nur dieser gilt als
  /// persönlich, egal was der Server als Art meldet. Gemerkt bei der Einrichtung oder –
  /// für Konten von vor 0.9.1 – beim ersten Öffnen danach (Trust on first use).
  String? _persoenlich;
  String? get persoenlich => _persoenlich;

  /// Einmal gesetzt, bleibt die ID (true = geändert).
  bool persoenlichSetzen(String id) {
    if (_persoenlich != null) return false;
    _persoenlich = id;
    return true;
  }

  Map<String, Object?> toJson() => {
    'v': 1,
    'persoenlich': ?_persoenlich,
    'schluessel': {
      for (final MapEntry(:key, :value) in _e.entries)
        key: {'box': hex(value.box), 'sign': hex(value.sign), 'geprueft': value.geprueft, 'name': value.name},
    },
    'tresore': {
      for (final MapEntry(:key, :value) in _t.entries) key: {'von': value.von, 'sign': value.sign, 'v': value.version},
    },
    if (_entf.isNotEmpty)
      'entfernt': {
        for (final MapEntry(:key, :value) in _entf.entries)
          if (value.isNotEmpty) key: [for (final x in value) {'k': x.konto, 'fp': x.fp, 'z': x.zeit}],
      },
  };

  /// Konto [o] wurde von dieser Person aus Tresor [tresorId] entfernt (Zeit in Unix-Sekunden).
  void entferntMerken(String tresorId, OeffentlicheSchluessel o, int zeit) {
    final l = _entf.putIfAbsent(tresorId, () => []);
    final fp = schluesselFingerabdruck(o);
    l.removeWhere((x) => x.konto == o.kontoId && x.fp == fp && x.zeit <= zeit);
    l.add(Entfernt(konto: o.kontoId, fp: fp, zeit: zeit));
  }

  /// Wann diese Person Konto-ID oder Schlüssel [o] zuletzt aus Tresor [tresorId]
  /// entfernt hat (Unix-Sekunden); null = nie.
  int? entferntSeit(String tresorId, OeffentlicheSchluessel o) {
    final fp = schluesselFingerabdruck(o);
    int? z;
    for (final x in _entf[tresorId] ?? const <Entfernt>[]) {
      if ((x.konto == o.kontoId || x.fp == fp) && (z == null || x.zeit > z)) z = x.zeit;
    }
    return z;
  }

  /// Nach dem Freischalten mit neuerer Einladung: Konto [o] ist wieder rechtmässig drin.
  bool entferntVergessen(String tresorId, OeffentlicheSchluessel o, {required int vor}) {
    final l = _entf[tresorId];
    if (l == null) return false;
    final fp = schluesselFingerabdruck(o);
    final n = l.length;
    l.removeWhere((x) => (x.konto == o.kontoId || x.fp == fp) && x.zeit < vor);
    return l.length != n;
  }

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
    // Persönlicher Tresor: der schon gemerkte gewinnt.
    _persoenlich ??= andere._persoenlich;
    // Entfernte: Vereinigung (nie etwas vergessen, was ein anderes Gerät gemerkt hat).
    for (final MapEntry(:key, :value) in andere._entf.entries) {
      final l = _entf.putIfAbsent(key, () => []);
      for (final x in value) {
        if (!l.any((y) => y.konto == x.konto && y.fp == x.fp && y.zeit == x.zeit)) l.add(x);
      }
    }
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

/// Aussteller, denen die App in Tresor [tresorId] für Schlüsselversion [version]
/// vertraut (achte Prüfung, G1/G2): das eigene Konto ([ich]/[meine]), der gemerkte
/// Aussteller ([marke], mit genau dem gemerkten Signaturschlüssel) und – schrittweise –
/// jedes Mitglied, dessen Zugang zu genau dieser Version eine Empfängerbindung über
/// seine Schlüssel trägt, ausgestellt von einem schon vertrauten. Mit [vorher] zählen
/// die Zugänge zur Vorversion ([Mitglied.zugangVorher]) statt der aktuellen. Konten
/// oder Schlüssel, die diese Person selbst aus dem Tresor entfernt hat, nie.
///
/// Rückwärts: Wer den gebundenen Zugang eines schon vertrauten Mitglieds zu dieser
/// Version ausgestellt hat und dessen Schlüssel geprüft ist, gilt ebenfalls (dann wieder
/// vorwärts, bis nichts mehr dazukommt).
///
/// «Geprüft» allein reicht hier nicht: Ein geprüfter Schlüssel sagt, wem er gehört,
/// nicht, dass diese Person in diesem Tresor ist.
Map<String, OeffentlicheSchluessel> tresorVertraute(Krypto k,
    {required String tresorId,
    required int version,
    required String ich,
    required OeffentlicheSchluessel meine,
    required TresorMarke? marke,
    required List<Mitglied> mitglieder,
    required BekannteSchluessel bekannt,
    bool vorher = false}) {
  final v = <String, OeffentlicheSchluessel>{ich: meine};
  bool entfernt(OeffentlicheSchluessel o) => bekannt.entferntSeit(tresorId, o) != null;
  if (marke != null && marke.von != ich) {
    OeffentlicheSchluessel? o;
    for (final m in mitglieder) {
      if (m.kontoId == marke.von && hex(m.schluessel.sign) == marke.sign) o = m.schluessel;
    }
    o ??= bekannt.schluesselVon(marke.von);
    if (o != null && hex(o.sign) == marke.sign && !entfernt(o)) v[marke.von] = o;
  }
  for (var weiter = true; weiter;) {
    weiter = false;
    for (final m in mitglieder) {
      if (v.containsKey(m.kontoId) || entfernt(m.schluessel)) continue;
      if (bekannt.stand(k, m.schluessel) == SchluesselStand.geaendert) continue;
      String? von;
      Uint8List? versiegelt;
      Uint8List? bindung;
      if (vorher) {
        final z = m.zugangVorher;
        if (z == null || z.version != version) continue;
        von = z.von;
        versiegelt = z.versiegelt;
        bindung = z.bindung;
      } else {
        if (!m.aktiv) continue;
        von = m.zugangVon;
        versiegelt = m.zugangVersiegelt;
        bindung = m.zugangBindung;
      }
      final signierer = von == null || von == m.kontoId ? null : v[von];
      if (signierer == null || versiegelt == null) continue;
      if (zugangGebundenVon(k,
          tresorId: tresorId, version: version, empfaenger: m.schluessel, versiegelt: versiegelt, bindung: bindung, signierer: signierer)) {
        v[m.kontoId] = m.schluessel;
        weiter = true;
      }
    }
    // Rückwärts (Nachprüfung der neunten Prüfung): Wer den gebundenen Zugang eines schon
    // vertrauten Mitglieds zu genau dieser Version ausgestellt hat, hatte diese Version –
    // aber nur, wenn sein Schlüssel **geprüft** ist. Eine Signatur beweist nicht, dass der
    // versiegelte Inhalt echt ist; ein vom Server erzeugtes Konto könnte sonst eine
    // Bindung über den Zugang der Marke ausstellen (deren eigenen Zugang meldet nur der
    // Server) und wäre danach vertraut. Ein geprüfter Schlüssel gehört einer echten
    // Person, und deren App signiert eine Bindung nur mit dem Tresorschlüssel in der Hand.
    for (final m in mitglieder) {
      final mv = v[m.kontoId];
      if (mv == null || !k.gleicheSchluessel(m.schluessel, mv.box, mv.sign)) continue;
      String? von;
      Uint8List? versiegelt;
      Uint8List? bindung;
      if (vorher) {
        final z = m.zugangVorher;
        if (z == null || z.version != version) continue;
        (von, versiegelt, bindung) = (z.von, z.versiegelt, z.bindung);
      } else {
        if (!m.aktiv) continue;
        (von, versiegelt, bindung) = (m.zugangVon, m.zugangVersiegelt, m.zugangBindung);
      }
      if (von == null || von == m.kontoId || v.containsKey(von) || versiegelt == null) continue;
      final x = mitglieder.where((x) => x.kontoId == von).firstOrNull;
      if (x == null || (!vorher && !x.aktiv) || entfernt(x.schluessel)) continue;
      if (bekannt.stand(k, x.schluessel) != SchluesselStand.geprueft) continue;
      if (zugangGebundenVon(k,
          tresorId: tresorId, version: version, empfaenger: m.schluessel, versiegelt: versiegelt, bindung: bindung, signierer: x.schluessel)) {
        v[x.kontoId] = x.schluessel;
        weiter = true;
      }
    }
  }
  return v;
}

/// Gültige Einladung für Mitglied [m] in Tresor [tresorId] von einem Aussteller aus
/// [vertraute] (G1)? Der Aussteller muss das eigene Konto sein oder laut Server die
/// Rolle Verwalten haben (nur Verwalter dürfen hinzufügen). null = keine gültige.
Einladung? einladungGueltig(Krypto k,
    {required String tresorId, required Mitglied m, required Map<String, OeffentlicheSchluessel> vertraute, required String ich, required List<Mitglied> mitglieder}) {
  final e = m.einladung;
  if (e == null || e.von == m.kontoId) return null;
  final aussteller = vertraute[e.von];
  if (aussteller == null) return null;
  if (e.von != ich && !mitglieder.any((x) => x.kontoId == e.von && x.aktiv && x.rolle == Rolle.verwalten)) return null;
  return k.einladungPruefen(aussteller, tresorId, m.schluessel, e.rolle, e.zeit, e.signatur) ? e : null;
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

  /// Diese Person (Konto oder Schlüssel) hat das eigene Konto aus diesem Tresor
  /// entfernt, und es gibt keine spätere Einladung (achte Prüfung, G1) → nie
  entfernt,
}

/// Eine Person, die auf Freischaltung wartet, mit Entscheid.
class Wartend {
  Wartend({required this.tresor, required this.mitglied, required this.entscheid, required this.pruefcode, this.eingeladen});
  final TresorInfo tresor;
  final Mitglied mitglied;
  final Freischaltung entscheid;
  final String pruefcode;

  /// Gültige Einladung eines für diesen Tresor vertrauten Ausstellers (Name), null = keine.
  final String? eingeladen;
}

/// Entscheid für eine wartende Person. Automatisch nur, wenn der Schlüssel geprüft
/// ist **und** eine gültige Einladung eines für diesen Tresor vertrauten Ausstellers
/// vorliegt ([eingeladen], achte Prüfung G1) – sonst entscheidet der Server, wer
/// wartet. [entferntSeit]/[einladungZeit]: selbst entfernt und keine spätere Einladung → nie.
Freischaltung freischaltungFuer(Krypto k, BekannteSchluessel bekannt, Mitglied m,
    {bool eingeladen = false, int? entferntSeit, int? einladungZeit}) {
  try {
    k.oeffentlichePruefen(m.schluessel);
  } on KryptoFehler {
    return Freischaltung.sperren;
  }
  if (entferntSeit != null && (!eingeladen || einladungZeit == null || einladungZeit <= entferntSeit)) return Freischaltung.entfernt;
  return switch (bekannt.stand(k, m.schluessel)) {
    SchluesselStand.geprueft => eingeladen ? Freischaltung.automatisch : Freischaltung.bestaetigen,
    SchluesselStand.geaendert => Freischaltung.sperren,
    SchluesselStand.gesehen => Freischaltung.bestaetigen,
    SchluesselStand.unbekannt =>
      m.ersetzt != null && bekannt.kennt(m.ersetzt!) ? Freischaltung.warnungNeuerSchluessel : Freischaltung.bestaetigen,
  };
}

/// Schlüsselwechsel nicht möglich: Wer nicht verwaltet, müsste Verwalter oder Mitglieder
/// mit Empfängerbindung auslassen (das lehnt der Server ab). Ein Verwalter muss wechseln.
class WechselWartetAufVerwalter implements Exception {
  WechselWartetAufVerwalter(this.tresorName);
  final String tresorName;
  @override
  String toString() => 'Der Schlüsselwechsel von «$tresorName» wartet auf einen Verwalter.';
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

  /// Namen der Mitglieder, die keinen neuen Zugang bekamen (nicht nachweislich in
  /// diesem Tresor, neunte Prüfung W1): Sie warten wieder auf Freischaltung mit Prüfcode.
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

/// nonce der frischen Anmeldung (wie server/lib/dienst.js bestaetigungNonce). Seit der achten
/// Prüfung (A4) mit [zufall] (24 Byte, base64url), den die App mitschickt; jede nonce gilt beim
/// Server nur einmal.
String bestaetigungNonce(String kontoId, Uint8List box, Uint8List sign, String zufall) =>
    base64Url.encode(sha256.convert(utf8.encode('rwpw1|bestaetigen|$kontoId|${hex(box)}|${hex(sign)}|$zufall')).bytes).replaceAll('=', '');

/// nonce der frischen Anmeldung vor einem Widerruf ([zurueck] = false, Zweck «widerrufen») bzw.
/// dessen Rücknahme («widerruf-zuruecknehmen»), achte Prüfung (A1); wie server/lib/dienst.js widerrufNonce.
String widerrufNonce(String kontoId, Uint8List box, Uint8List sign, String zufall, {bool zurueck = false}) => base64Url
    .encode(sha256
        .convert(utf8.encode('rwpw1|${zurueck ? 'widerruf-zuruecknehmen' : 'widerrufen'}|$kontoId|${hex(box)}|${hex(sign)}|$zufall'))
        .bytes)
    .replaceAll('=', '');
