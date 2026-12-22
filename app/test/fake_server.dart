// SPDX-License-Identifier: GPL-3.0-or-later
//
// Kleiner Server im Speicher für die Tests der Dienst-Logik. Verhält sich bei
// den benutzten Endpunkten wie server/lib (Rollen, Versionen, Zugänge), prüft
// aber keine Signaturen – das machen die Server-Tests.
import 'dart:convert';
import 'dart:typed_data';

import 'package:passwort_krypto/passwort_krypto.dart' show ausB64;
import 'package:rosenweg_passwort/dienste/api.dart';
import 'package:rosenweg_passwort/dienste/geteilt.dart';
import 'package:rosenweg_passwort/dienste/gruppen.dart' show bestaetigungNonce, widerrufNonce;
import 'package:rosenweg_passwort/dienste/konto.dart';
import 'package:rosenweg_passwort/dienste/signale.dart';

class FakeServer {
  /// Zählt die ersetzten (neu verschlüsselten) Anhänge.
  var ersetzt = 0;

  /// Ersetzen scheitert ab dem so vielten Aufruf (null = nie; Test für Unterbrechungen).
  int? ersetzenFehler;
  final konten = <String, Map<String, dynamic>>{}; // kontoId → Konto-JSON
  final kontoVonSub = <String, String>{};
  final tresore = <String, Map<String, dynamic>>{}; // id → {art, name, version, adGruppe}
  final mitglieder = <String, Map<String, Map<String, dynamic>>>{}; // tresor → konto → Mitglied
  /// Test-Haken: bei jedem Abruf der Einträge eines Tresors.
  void Function(String tresor)? beiEintraegen;
  final entfernt = <String, List<String>>{}; // tresor → Konto-IDs
  final eintraege = <String, Map<String, Map<String, dynamic>>>{}; // tresor → id → Eintrag
  final verlauf = <String, List<Map<String, dynamic>>>{}; // Eintrag-ID → frühere Fassungen (neueste zuerst)
  final anhaenge = <String, Map<String, Map<String, dynamic>>>{}; // tresor → id → Anhang (mit Inhalt)
  final verworfen = <Map<String, Object?>>[]; // «verwerfen» der Schlüsselwechsel (P4-4)
  var anhangQuote = 100 * 1024 * 1024;
  var anhangMax = 10 * 1024 * 1024;

  /// Kennt der Server Anhänge? (Ältere Server: 404.)
  var anhaengeAn = true;
  final ablage = <String, (int, String?)>{};
  var _aenderung = 0;
  final admins = <String>{};

  /// Mail bei offenen Bestätigungen: Konten, die sich abgemeldet haben; null = Server vor 0.8.8.
  Set<String>? mailHinweisAus = <String>{};
  var mailHinweisEingerichtet = true;

  /// Vom Tresor-Dienst signierte Admin-Liste ({dienstKonto, version, zeit, admins, signatur}); null = keine.
  Map<String, dynamic>? adminListe;

  /// Bestätigungen durch Admins: kontoId → {zweck, vonKonto, signatur, bestaetigt, widerrufen, angefragt}
  final bestaetigungen = <String, Map<String, dynamic>>{};

  /// Sechste Prüfung: Bindungen (ID-Token von authentik) je Konto, wie konto.bindung_token.
  final bindungen = <String, String>{};

  /// Server ab 0.8.5: meldet im Konto, ob eine Bindung vorliegt.
  var bindungAn = false;

  /// Hinweise: kontoId → Liste {id, tresorId, art, details}
  final hinweise = <String, List<Map<String, dynamic>>>{};
  var _hinweisId = 0;

  /// Letzte Bestätigung (Admin-Konto, Ziel, ID-Token).
  final bestaetigt = <(String, String, String)>[];

  /// Achte Prüfung (A1): Widerrufe und Rücknahmen (Admin-Konto, Ziel, Zeit, Signatur, Rücknahme?).
  final widerrufe = <({String admin, String konto, String zeit, String signatur, bool zurueck})>[];

  /// Achte Prüfung (A4): verbrauchte nonces der frischen Anmeldung (wie konto_nonce).
  final verbrauchteNoncen = <String>{};

  /// Geräte je Konto (mit Serverhälfte bei Art «konto»).
  final geraete = <String, List<Map<String, dynamic>>>{};

  /// Ist die authentik-Anmeldung frisch genug? (Sonst 403 frische_anmeldung.)
  var anmeldungFrisch = true;

  /// Entsperren mit dem Konto: (Gerät, ID-Token, Zufall).
  final entsperrt = <(String, String, String)>[];

  /// Freigaben: id → {konto, name, kommitment, zufall, boxPublic, versiegelt, erstellt, ablauf}
  final freigaben = <String, Map<String, dynamic>>{};

  /// Signale (Etappe 3d): kennt der Server sie? Gemeldete Zustellungen je Gerät.
  var signaleAn = true;
  var karten = 0;
  final zustellung = <String, Map<String, Object?>>{};

  void hinweisFuer(String kontoId, String tresorId, Map<String, Object?> details) =>
      (hinweise[kontoId] ??= []).add({'id': ++_hinweisId, 'tresorId': tresorId, 'art': 'passwoerter_aendern', 'details': details});

  /// Geteilte Telefone: PIN-Versuche bis zur Sperre (wie PIN_VERSUCHE).
  var pinVersuche = 5;
  var sitzungen = 0;

  /// [telefon]: angemeldet über Rosenweg Gerät am geteilten Telefon (Token der Anlage).
  FakeApi als(String sub, {String? telefon}) => FakeApi(this, sub, telefon: telefon);
}

AntwortFehler _fehler(int status, String fehler, [Map<String, dynamic> mehr = const {}]) =>
    AntwortFehler(status, {'fehler': fehler, ...mehr});

class FakeApi implements PasswortApi {
  FakeApi(this.s, this.sub, {this.telefon});
  final FakeServer s;
  final String sub;
  final String? telefon;

  String get _ich => s.kontoVonSub[sub] ?? (throw _fehler(409, 'kein_konto'));

  /// Geteiltes Telefon (N6): zuletzt gesetzte PIN-Sitzung.
  String? pinSitzung;
  Future<String?> Function()? sitzungErneuern;
  @override
  void pinSitzungSetzen(String? sitzung, {Future<String?> Function()? erneuern}) {
    pinSitzung = sitzung;
    sitzungErneuern = erneuern;
  }

  Map<String, dynamic> _mitglied(String t, {String min = 'lesen'}) {
    final m = s.mitglieder[t]?[_ich];
    if (m == null || m['status'] != 'aktiv') throw _fehler(404, 'unbekannt');
    const rang = {'lesen': 1, 'bearbeiten': 2, 'verwalten': 3};
    if (rang[m['rolle']]! < rang[min]!) throw _fehler(403, 'keine_berechtigung');
    return m;
  }

  @override
  Future<Map<String, dynamic>> ich() async {
    final id = s.kontoVonSub[sub];
    return {
      'nutzer': {
        'name': 'Person $sub', 'email': '$sub@test', 'admin': s.admins.contains(sub),
        if (s.admins.contains(sub) && id != null && s.mailHinweisAus != null)
          'mailHinweis': {'an': !s.mailHinweisAus!.contains(id), 'eingerichtet': s.mailHinweisEingerichtet},
      },
      'konto': id == null ? null : s.konten[id],
      'geraete': id == null ? <Object>[] : await geraete(),
    };
  }

  @override
  Future<void> mailHinweisSetzen(bool an) async {
    final aus = s.mailHinweisAus;
    if (aus == null) throw _fehler(404, 'unbekannt');
    if (an) {
      aus.remove(_ich);
    } else {
      aus.add(_ich);
    }
  }

  // ───── Geräte, Entsperren mit dem Konto, Freigaben ─────

  @override
  Future<List<Map<String, dynamic>>> geraete() async => [
    for (final g in s.geraete[_ich] ?? const <Map<String, dynamic>>[])
      {
        ...g,
        if (g['art'] == 'geteilt') ...{
          'diesesTelefon': telefon != null && g['telefon'] == telefon,
          'pin': {...g['pin'] as Map<String, dynamic>}..remove('nachweis'),
        },
      }..remove('serverHaelfte'),
  ];

  Map<String, dynamic> _amTelefon(String id) {
    if (telefon == null) throw _fehler(403, 'nur_am_geteilten_telefon');
    return (s.geraete[_ich] ?? const []).where((g) => g['id'] == id && g['art'] == 'geteilt' && g['telefon'] == telefon).firstOrNull ??
        (throw _fehler(404, 'unbekannt'));
  }

  @override
  Future<Map<String, dynamic>> pinEntsperren(String geraetId, String nachweis) async {
    final p = _amTelefon(geraetId)['pin'] as Map<String, dynamic>;
    if (p['gesperrt'] == true) throw _fehler(423, 'pin_gesperrt');
    if (p['nachweis'] != nachweis) {
      p['fehler'] = (p['fehler'] as int) + 1;
      if (p['fehler'] as int >= s.pinVersuche) {
        p['gesperrt'] = true;
        throw _fehler(423, 'pin_gesperrt');
      }
      throw _fehler(403, 'pin_falsch', {'rest': s.pinVersuche - (p['fehler'] as int)});
    }
    p['fehler'] = 0;
    final sitzung = 'sitzung-${++s.sitzungen}';
    return {'serverHaelfte': _amTelefon(geraetId)['serverHaelfte'], 'sitzung': sitzung};
  }

  @override
  Future<void> pinFreigeben(String geraetId, String idToken, String zufall) async {
    final g = _amTelefon(geraetId);
    if (idToken != 'id-token-${geteiltNonce('freigeben', geraetId, zufall)}') throw _fehler(403, 'frische_anmeldung', {'grund': 'nonce'});
    (g['pin'] as Map<String, dynamic>)
      ..['fehler'] = 0
      ..['gesperrt'] = false;
  }

  @override
  Future<void> geraetAnmelden(Map<String, Object?> d) async {
    if (d['art'] == 'konto' && (d['serverHaelfte'] as String?)?.isNotEmpty != true) throw _fehler(400, 'eingabe');
    if (d['art'] == 'geteilt') {
      // wie server/lib/geteilt.js: nur am geteilten Telefon, eine PIN je Person und Telefon
      if (telefon == null) throw _fehler(403, 'nur_am_geteilten_telefon');
      final l = s.geraete[_ich] ??= [];
      final alt = l.where((g) => g['art'] == 'geteilt' && g['telefon'] == telefon).toList();
      if (alt.isNotEmpty) {
        if (d['idToken'] == null) throw _fehler(409, 'schon_eingerichtet');
        if (d['idToken'] != 'id-token-${geteiltNonce('ersetzen', d['id'] as String, d['zufall'] as String)}') {
          throw _fehler(403, 'frische_anmeldung', {'grund': 'nonce'});
        }
        l.removeWhere(alt.contains);
      }
      final p = d['pin'] as Map<String, Object?>;
      l.add({
        'id': d['id'], 'art': 'geteilt', 'name': d['name'], 'umschlag': d['umschlag'], 'serverHaelfte': d['serverHaelfte'],
        'telefon': telefon, 'zuletztGesehen': DateTime.now().toUtc().toIso8601String(),
        'pin': {'salz': p['salz'], 'ops': p['ops'], 'mem': p['mem'], 'nachweis': p['nachweis'], 'fehler': 0, 'gesperrt': false},
      });
      return;
    }
    (s.geraete[_ich] ??= []).add({
      'id': d['id'], 'art': d['art'], 'name': d['name'], 'umschlag': d['umschlag'], 'credentialId': d['credentialId'],
      'serverHaelfte': d['serverHaelfte'], 'zuletztGesehen': DateTime.now().toUtc().toIso8601String(),
    });
  }

  @override
  Future<void> geraetEntfernen(String id) async {
    final l = s.geraete[_ich] ?? [];
    if (!l.any((g) => g['id'] == id)) throw _fehler(404, 'unbekannt');
    l.removeWhere((g) => g['id'] == id);
  }

  @override
  Future<void> geraetGesehen(String id) async {}

  /// Wie der Server: ID-Token `id-token-NONCE`, NONCE = entsperrenNonce(Gerät, Zufall).
  @override
  Future<Map<String, dynamic>> kontoEntsperren(String geraetId, String idToken, String zufall) async {
    final g = (s.geraete[_ich] ?? const []).where((g) => g['id'] == geraetId && g['art'] == 'konto').firstOrNull;
    if (g == null) throw _fehler(404, 'unbekannt');
    if (idToken != 'id-token-${entsperrenNonce(geraetId, zufall)}') throw _fehler(403, 'frische_anmeldung', {'grund': 'nonce'});
    if (!s.anmeldungFrisch) throw _fehler(403, 'frische_anmeldung', {'grund': 'nicht_frisch'});
    s.entsperrt.add((geraetId, idToken, zufall));
    return {'serverHaelfte': g['serverHaelfte']};
  }

  Map<String, dynamic> _freigabe(String id) {
    final f = s.freigaben[id];
    if (f == null || f['konto'] != _ich) throw _fehler(404, 'unbekannt');
    return f;
  }

  Map<String, dynamic> _freigabeJson(String id, Map<String, dynamic> f) => {
    'id': id, 'name': f['name'], 'kommitment': f['kommitment'], 'zufall': f['zufall'], 'boxPublic': f['boxPublic'],
    'versiegelt': f['versiegelt'], 'erstellt': f['erstellt'], 'ablauf': f['ablauf'],
  };

  @override
  Future<void> freigabeAnfragen(String id, String kommitment, String name) async {
    s.freigaben[id] = {
      'konto': _ich, 'name': name, 'kommitment': kommitment, 'erstellt': DateTime.now().toUtc().toIso8601String(),
      'ablauf': DateTime.now().toUtc().add(const Duration(minutes: 10)).toIso8601String(),
    };
  }

  @override
  Future<List<Map<String, dynamic>>> freigaben() async => [
    for (final MapEntry(:key, :value) in s.freigaben.entries)
      if (value['konto'] == _ich && value['versiegelt'] == null) _freigabeJson(key, value),
  ];

  @override
  Future<Map<String, dynamic>> freigabe(String id) async => _freigabeJson(id, _freigabe(id));

  @override
  Future<void> freigabeZufall(String id, String zufall) async {
    final f = _freigabe(id);
    if (f['zufall'] != null) throw _fehler(409, 'schon_beantwortet');
    f['zufall'] = zufall;
  }

  @override
  Future<void> freigabeSchluessel(String id, String boxPublic) async {
    final f = _freigabe(id);
    if (f['zufall'] == null) throw _fehler(409, 'noch_kein_zufall');
    if (f['boxPublic'] != null) throw _fehler(409, 'schon_gesetzt');
    f['boxPublic'] = boxPublic;
  }

  @override
  Future<void> freigeben(String id, String versiegelt) async {
    final f = _freigabe(id);
    if (f['boxPublic'] == null) throw _fehler(409, 'noch_kein_schluessel');
    if (f['versiegelt'] != null) throw _fehler(409, 'schon_freigegeben');
    f['versiegelt'] = versiegelt;
  }

  @override
  Future<void> freigabeLoeschen(String id) async {
    _freigabe(id);
    s.freigaben.remove(id);
  }

  @override
  Future<void> kontoEinrichten(Map<String, Object?> d) async {
    final id = d['id'] as String;
    s.konten[id] = {
      'id': id, 'name': 'Person $sub', 'boxPublic': d['boxPublic'], 'signPublic': d['signPublic'], 'signatur': d['signatur'],
      'wiederherstellung': d['wiederherstellung'],
      // Sechste Prüfung: Liegt eine Bindung vor? (Ohne [bindungAn] wie ein älterer Server: nichts.)
      if (s.bindungAn || d['bindung'] != null) 'bindung': d['bindung'] != null,
    };
    if (d['bindung'] case final String b) s.bindungen[id] = b;
    s.kontoVonSub[sub] = id;
    final t = d['tresor'] as Map<String, Object?>;
    final z = t['zugang'] as Map<String, Object?>;
    s.tresore[t['id'] as String] = {'art': 'persoenlich', 'name': t['name'], 'version': 1};
    s.mitglieder[t['id'] as String] = {
      id: {'rolle': 'verwalten', 'status': 'aktiv', 'quelle': 'besitzer', 'versiegelt': z['versiegelt'], 'signatur': z['signatur'], 'bindung': z['bindung'], 'von': id, 'version': 1},
    };
  }

  @override
  Future<void> kontoBindung(String idToken) async {
    s.bindungen[_ich] = idToken;
    s.konten[_ich]!['bindung'] = true;
  }

  @override
  Future<Map<String, dynamic>> kontoSchluessel(String id) async {
    final k = s.konten[id] ?? (throw _fehler(404, 'unbekannt'));
    final b = s.bestaetigungen[id];
    return {
      'id': id, 'name': k['name'], 'art': k['art'] ?? 'person', 'boxPublic': k['boxPublic'], 'signPublic': k['signPublic'],
      'signatur': k['signatur'], 'ersetzt': k['ersetzt'] == true,
      'bestaetigung': b == null ? null : {
        'zweck': b['zweck'], 'vonKonto': b['vonKonto'], 'signatur': b['signatur'], 'bestaetigt': b['bestaetigt'], 'widerrufen': b['widerrufen'],
      },
    };
  }

  @override
  Future<Map<String, dynamic>> ablage() async {
    final (v, u) = s.ablage[_ich] ?? (0, null);
    return {'version': v, 'umschlag': u};
  }

  @override
  Future<Map<String, dynamic>> ablageSpeichern(int basisVersion, String umschlag) async {
    final (v, u) = s.ablage[_ich] ?? (0, null);
    if (v != basisVersion) throw _fehler(409, 'konflikt', {'version': v, 'umschlag': u});
    s.ablage[_ich] = (v + 1, umschlag);
    return {'version': v + 1};
  }

  @override
  Future<List<Map<String, dynamic>>> tresore() async => [
    for (final MapEntry(key: id, value: ms) in s.mitglieder.entries)
      if (ms[_ich] case final m?)
        () {
          final t = s.tresore[id]!;
          final aktiv = m['status'] == 'aktiv';
          return <String, dynamic>{
            'id': id, 'art': t['art'], 'name': aktiv ? t['name'] : null, 'schluesselVersion': t['version'], 'adGruppe': t['adGruppe'],
            'rolle': m['rolle'], 'status': m['status'],
            if (t['art'] == 'verwaltet' && !aktiv)
              'wartetAuf': s.bestaetigungen[_ich]?['zweck'] == 'konto' && s.bestaetigungen[_ich]?['bestaetigt'] == null ? 'admin' : 'dienst',
            if (aktiv) ...{
              'wartend': ms.values.where((x) => x['status'] == 'ausstehend').length,
              'verwalter': ms.values.where((x) => x['status'] == 'aktiv' && x['rolle'] == 'verwalten').length,
              'mitglieder': ms.length,
              'wechselNoetig': (s.entfernt[id] ?? const []).isNotEmpty,
              'anhaengeNeuVerschluesseln': (s.anhaenge[id] ?? {}).values.where((a) => a['neuVerschluesseln'] == true).length,
            },
            'zugang': aktiv ? {'versiegelt': m['versiegelt'], 'signatur': m['signatur'], 'bindung': ?m['bindung'], 'vonKonto': m['von'], 'version': m['version']} : null,
          };
        }(),
  ];

  @override
  Future<void> tresorAnlegen(Map<String, Object?> d) async {
    if (!s.admins.contains(sub)) throw _fehler(403, 'nur_admin');
    final id = d['id'] as String;
    final z = d['zugang'] as Map<String, Object?>;
    s.tresore[id] = {'art': d['art'], 'name': d['name'], 'version': 1, 'adGruppe': d['adGruppe']};
    s.mitglieder[id] = {
      _ich: {'rolle': 'verwalten', 'status': 'aktiv', 'quelle': 'manuell', 'versiegelt': z['versiegelt'], 'signatur': z['signatur'], 'bindung': z['bindung'], 'von': _ich, 'version': 1},
    };
  }

  @override
  Future<Map<String, dynamic>> mitglieder(String t) async {
    _mitglied(t);
    return {
      'tresor': {
        'id': t, 'art': s.tresore[t]!['art'], 'schluesselVersion': s.tresore[t]!['version'],
        'entfernt': [for (final k in s.entfernt[t] ?? const <String>[]) {'kontoId': k, 'name': s.konten[k]!['name'], 'grund': 'entfernt'}],
      },
      'mitglieder': [
        for (final MapEntry(key: k, value: m) in s.mitglieder[t]!.entries)
          {
            'kontoId': k, 'name': s.konten[k]!['name'], 'rolle': m['rolle'], 'status': m['status'], 'quelle': m['quelle'],
            'ersetzt': m['ersetzt'], 'zugangVon': m['von'],
            if (m['status'] == 'aktiv' && m['versiegelt'] != null) 'zugang': {'versiegelt': m['versiegelt'], 'signatur': m['signatur'], 'bindung': ?m['bindung']},
            'einladung': m['einladung'],
            if (m['vorher'] != null) 'zugangVorher': m['vorher'],
            'schluessel': {'boxPublic': s.konten[k]!['boxPublic'], 'signPublic': s.konten[k]!['signPublic'], 'signatur': s.konten[k]!['signatur']},
          },
      ],
    };
  }

  @override
  Future<void> mitgliedHinzufuegen(String t, String kontoId, String rolle, {Map<String, Object?>? einladung}) async {
    _mitglied(t, min: 'verwalten');
    s.mitglieder[t]![kontoId] = {
      'rolle': rolle, 'status': 'ausstehend', 'quelle': 'manuell',
      if (einladung != null) 'einladung': {'von': _ich, 'rolle': rolle, ...einladung},
    };
  }

  @override
  Future<Map<String, dynamic>> mitgliedEntfernen(String t, String kontoId) async {
    _mitglied(t, min: kontoId == _ich ? 'lesen' : 'verwalten');
    final m = s.mitglieder[t]!.remove(kontoId)!;
    final aktiv = m['status'] == 'aktiv';
    if (aktiv) (s.entfernt[t] ??= []).add(kontoId);
    return {'ok': true, 'wechselNoetig': aktiv};
  }

  @override
  Future<void> freischalten(String t, int version, List<Map<String, Object?>> zugaenge) async {
    _mitglied(t, min: 'bearbeiten');
    if (version != s.tresore[t]!['version']) throw _fehler(409, 'schluessel_veraltet');
    for (final z in zugaenge) {
      final m = s.mitglieder[t]![z['kontoId']];
      if (m == null || m['status'] != 'ausstehend') throw _fehler(409, 'nicht_ausstehend');
      m.addAll({'status': 'aktiv', 'versiegelt': z['versiegelt'], 'signatur': z['signatur'], 'bindung': z['bindung'], 'von': _ich, 'version': version});
    }
  }

  @override
  Future<Map<String, dynamic>> eintraege(String t, {int seit = 0}) async {
    _mitglied(t);
    s.beiEintraegen?.call(t);
    final l = (s.eintraege[t] ?? {}).values.where((e) => (e['aenderung'] as int) > seit).toList()
      ..sort((a, b) => (a['aenderung'] as int).compareTo(b['aenderung'] as int));
    return {'eintraege': l, 'stand': s._aenderung};
  }

  @override
  Future<Map<String, dynamic>> eintragAnlegen(String t, Map<String, Object?> d) async {
    _mitglied(t, min: 'bearbeiten');
    if (d['schluesselVersion'] != s.tresore[t]!['version']) throw _fehler(409, 'schluessel_veraltet');
    final e = {
      'id': d['id'], 'umschlag': d['umschlag'], 'schluesselVersion': d['schluesselVersion'], 'version': 1,
      'aenderung': ++s._aenderung, 'geaendert': DateTime.now().toUtc().toIso8601String(), 'geloescht': null,
    };
    (s.eintraege[t] ??= {})[d['id'] as String] = e;
    return e;
  }

  @override
  Future<Map<String, dynamic>> eintragAendern(String t, String id, Map<String, Object?> d) async {
    _mitglied(t, min: 'bearbeiten');
    if (d['schluesselVersion'] != s.tresore[t]!['version']) throw _fehler(409, 'schluessel_veraltet');
    final e = (s.eintraege[t] ?? {})[id];
    if (e == null) throw _fehler(404, 'nicht_gefunden');
    if (e['version'] != d['basisVersion']) throw _fehler(409, 'konflikt', {'aktuell': e});
    final v = s.verlauf[id] ??= [];
    v.insert(0, {
      'version': e['version'], 'umschlag': e['umschlag'], 'schluesselVersion': e['schluesselVersion'], 'geaendert': e['geaendert'],
      'geaendertVon': null, 'ersetzt': DateTime.now().toUtc().toIso8601String(), 'ersetztVon': _ich,
    });
    if (v.length > 5) v.removeRange(5, v.length);
    e.addAll({
      'umschlag': d['umschlag'], 'schluesselVersion': d['schluesselVersion'], 'version': (e['version'] as int) + 1,
      'aenderung': ++s._aenderung, 'geaendert': DateTime.now().toUtc().toIso8601String(),
    });
    return e;
  }

  // ───── Anhänge (Etappe 4b) ─────

  int _belegt(String t) => (s.anhaenge[t] ?? {}).values.fold(0, (n, a) => n + (a['groesse'] as int));

  Map<String, dynamic> _anhangJson(Map<String, dynamic> a) => {...a}..remove('inhalt');

  @override
  Future<Map<String, dynamic>> anhaenge(String t, {String? eintrag}) async {
    if (!s.anhaengeAn) throw _fehler(404, 'unbekannt');
    _mitglied(t);
    return {
      'anhaenge': [for (final a in (s.anhaenge[t] ?? {}).values) if (eintrag == null || a['eintragId'] == eintrag) _anhangJson(a)],
      'belegt': _belegt(t), 'quote': s.anhangQuote, 'max': s.anhangMax, 'papierkorbTage': 30,
    };
  }

  @override
  Future<Map<String, dynamic>> anhangHochladen(String t, String eintrag, String id, int sv, Uint8List kopf, Uint8List inhalt) async {
    _mitglied(t, min: 'bearbeiten');
    if (sv != s.tresore[t]!['version']) throw _fehler(409, 'schluessel_veraltet');
    final e = (s.eintraege[t] ?? {})[eintrag];
    if (e == null) throw _fehler(404, 'unbekannt');
    if (e['geloescht'] != null) throw _fehler(409, 'geloescht');
    if (inhalt.length > s.anhangMax + 4096 + 41) throw _fehler(400, 'eingabe');
    if (_belegt(t) + inhalt.length > s.anhangQuote) throw _fehler(413, 'quote');
    final am = (s.anhaenge[t] ?? {}).values.where((x) => x['eintragId'] == eintrag && x['geloescht'] == null).length;
    if (am >= 20) throw _fehler(409, 'zu_viele');
    final a = <String, dynamic>{
      'id': id, 'eintragId': eintrag, 'kopf': base64.encode(kopf), 'schluesselVersion': sv, 'groesse': inhalt.length,
      'erstellt': DateTime.now().toUtc().toIso8601String(), 'erstelltVon': _ich, 'inhalt': Uint8List.fromList(inhalt),
      'geloescht': null, 'neuVerschluesseln': false,
    };
    (s.anhaenge[t] ??= {})[id] = a;
    e['aenderung'] = ++s._aenderung;
    return {..._anhangJson(a), 'belegt': _belegt(t), 'quote': s.anhangQuote, 'max': s.anhangMax};
  }

  @override
  Future<Uint8List> anhangHerunterladen(String t, String id) async {
    _mitglied(t);
    return (s.anhaenge[t] ?? {})[id]?['inhalt'] as Uint8List? ?? (throw _fehler(404, 'unbekannt'));
  }

  @override
  Future<Map<String, dynamic>> anhangLoeschen(String t, String id, {bool endgueltig = false}) async {
    _mitglied(t, min: 'bearbeiten');
    final a = (s.anhaenge[t] ?? {})[id] ?? (throw _fehler(404, 'unbekannt'));
    if (endgueltig) {
      if (a['geloescht'] == null) throw _fehler(409, 'nicht_im_papierkorb');
      s.anhaenge[t]!.remove(id);
    } else {
      a['geloescht'] ??= DateTime.now().toUtc().toIso8601String();
    }
    s.eintraege[t]?[a['eintragId']]?['aenderung'] = ++s._aenderung;
    return {'ok': true, if (!endgueltig) 'geloescht': a['geloescht']};
  }

  @override
  Future<Map<String, dynamic>> anhangWiederherstellen(String t, String id) async {
    _mitglied(t, min: 'bearbeiten');
    final a = (s.anhaenge[t] ?? {})[id] ?? (throw _fehler(404, 'unbekannt'));
    if (a['geloescht'] == null) return {'ok': true};
    if (s.eintraege[t]?[a['eintragId']]?['geloescht'] != null) throw _fehler(409, 'geloescht');
    final am = s.anhaenge[t]!.values.where((x) => x['eintragId'] == a['eintragId'] && x['geloescht'] == null).length;
    if (am >= 20) throw _fehler(409, 'zu_viele');
    a['geloescht'] = null;
    s.eintraege[t]?[a['eintragId']]?['aenderung'] = ++s._aenderung;
    return {'ok': true};
  }




  @override
  Future<Map<String, dynamic>> anhangErsetzen(String t, String alt, String id, int sv, Uint8List kopf, Uint8List inhalt) async {
    _mitglied(t, min: 'bearbeiten');
    if (s.ersetzenFehler != null && s.ersetzt >= s.ersetzenFehler!) throw _fehler(503, 'nicht_erreichbar');
    if (sv != s.tresore[t]!['version']) throw _fehler(409, 'schluessel_veraltet');
    final x = (s.anhaenge[t] ?? {})[alt] ?? (throw _fehler(404, 'unbekannt'));
    if (x['neuVerschluesseln'] != true) throw _fehler(409, 'nicht_markiert');
    if (_belegt(t) - (x['groesse'] as int) + inhalt.length > s.anhangQuote) throw _fehler(413, 'quote');
    final a = <String, dynamic>{
      'id': id, 'eintragId': x['eintragId'], 'kopf': base64.encode(kopf), 'schluesselVersion': sv, 'groesse': inhalt.length,
      'erstellt': DateTime.now().toUtc().toIso8601String(), 'erstelltVon': _ich, 'inhalt': Uint8List.fromList(inhalt),
      'geloescht': x['geloescht'], 'neuVerschluesseln': false,
    };
    s.anhaenge[t]!
      ..remove(alt)
      ..[id] = a;
    s.eintraege[t]?[a['eintragId']]?['aenderung'] = ++s._aenderung;
    s.ersetzt++;
    return {..._anhangJson(a), 'belegt': _belegt(t), 'quote': s.anhangQuote, 'max': s.anhangMax};
  }

  @override
  Future<Map<String, dynamic>> tresorVerlauf(String t) async {
    _mitglied(t);
    return {
      'fassungen': [
        for (final e in (s.eintraege[t] ?? {}).keys)
          for (final f in s.verlauf[e] ?? const <Map<String, dynamic>>[]) {'eintragId': e, ...f},
      ],
    };
  }

  @override
  Future<Map<String, dynamic>> eintragVerlauf(String t, String id) async {
    _mitglied(t);
    if ((s.eintraege[t] ?? {})[id] == null) throw _fehler(404, 'nicht_gefunden');
    return {'fassungen': [...?s.verlauf[id]]};
  }

  @override
  Future<Map<String, dynamic>> schluesselwechsel(String t, Map<String, Object?> d) async {
    final ich = _mitglied(t, min: 'bearbeiten');
    final tr = s.tresore[t]!;
    // V2 (dritte Prüfung): freiwillig nur Verwalter; sonst nur nach dem Entfernen, und dann
    // keine Verwalter und keine Mitglieder mit Empfängerbindung auslassen.
    final verwalter = ich['rolle'] == 'verwalten';
    if (!verwalter && (s.entfernt[t] ?? const []).isEmpty) throw _fehler(403, 'keine_berechtigung');
    if (!verwalter &&
        (d['ausgelassen'] as List? ?? const []).any((k) => s.mitglieder[t]![k]?['rolle'] == 'verwalten' || s.mitglieder[t]![k]?['bindung'] != null)) {
      throw _fehler(403, 'auslassen_verboten');
    }
    if (d['basisVersion'] != tr['version']) throw _fehler(409, 'schluessel_veraltet');
    final aktive = {for (final MapEntry(:key, :value) in s.mitglieder[t]!.entries) if (value['status'] == 'aktiv') key};
    final zugaenge = (d['zugaenge'] as List).cast<Map<String, Object?>>();
    final ausgelassen = (d['ausgelassen'] as List? ?? const []).cast<String>();
    if (zugaenge.length + ausgelassen.length != aktive.length ||
        !zugaenge.every((z) => aktive.contains(z['kontoId'])) ||
        !ausgelassen.every((k) => aktive.contains(k) && k != _ich)) {
      throw _fehler(409, 'mitglieder_geaendert');
    }
    // Achte Prüfung (G2): bisherigen Zugang als Vorversion behalten (wie Migration 014).
    void vorherMerken(Map<String, dynamic> m) {
      if (m['versiegelt'] == null || m['bindung'] == null) return;
      m['vorher'] = {'version': m['version'], 'von': m['von'], 'versiegelt': m['versiegelt'], 'signatur': m['signatur'], 'bindung': m['bindung']};
    }
    for (final k in ausgelassen) {
      vorherMerken(s.mitglieder[t]![k]!);
      s.mitglieder[t]![k]!
        ..['status'] = 'ausstehend'
        ..remove('versiegelt')
        ..remove('signatur')
        ..remove('bindung')
        ..remove('von');
    }
    final alle = s.eintraege[t] ?? {};
    final fassungen = (d['verlauf'] as List? ?? const []).cast<Map<String, Object?>>();
    // Vierte Prüfung (P4-4): unlesbare Fassungen/Anhänge löschen, unlesbare Einträge in den Papierkorb.
    final verwerfen = (d['verwerfen'] as Map?)?.cast<String, Object?>() ?? const {};
    final wegFassungen = (verwerfen['verlauf'] as List? ?? const []).cast<Map<String, Object?>>();
    final wegAnhaenge = (verwerfen['anhaenge'] as List? ?? const []).cast<String>();
    final wegEintraege = (verwerfen['eintraege'] as List? ?? const []).cast<String>();
    final soll = {for (final e in alle.keys) for (final f in s.verlauf[e] ?? const <Map<String, dynamic>>[]) '$e|${f['version']}'};
    final istListe = [for (final f in [...fassungen, ...wegFassungen]) '${f['eintragId']}|${f['version']}'];
    final ist = istListe.toSet();
    if (soll.length != ist.length || ist.length != istListe.length || !soll.containsAll(ist)) throw _fehler(409, 'verlauf_geaendert');
    if (!wegEintraege.every(alle.containsKey)) throw _fehler(409, 'eintraege_geaendert');
    final neu = (d['eintraege'] as List).cast<Map<String, Object?>>();
    if (neu.length != alle.length || !neu.every((e) => alle[e['id']]?['version'] == e['basisVersion'])) {
      throw _fehler(409, 'eintraege_geaendert');
    }
    final anh = s.anhaenge[t] ?? {};
    final koepfe = (d['anhaenge'] as List?)?.cast<Map<String, Object?>>() ?? const [];
    final kopfIds = [...koepfe.map((a) => a['id']), ...wegAnhaenge];
    if (kopfIds.length != anh.length || kopfIds.toSet().length != kopfIds.length || !kopfIds.every(anh.containsKey)) {
      throw _fehler(409, 'anhaenge_geaendert');
    }
    final v = (tr['version'] as int) + 1;
    for (final f in wegFassungen) {
      s.verlauf[f['eintragId']]!.removeWhere((x) => x['version'] == f['version']);
    }
    wegAnhaenge.forEach(anh.remove);
    if (verwerfen.isNotEmpty) s.verworfen.add(verwerfen);
    for (final f in fassungen) {
      s.verlauf[f['eintragId']]!.firstWhere((x) => x['version'] == f['version']).addAll({'umschlag': f['umschlag'], 'schluesselVersion': v});
    }
    final warEntfernt = (s.entfernt.remove(t) ?? const []).isNotEmpty;
    if (warEntfernt || d['neuVerschluesseln'] == true) {
      for (final a in anh.values) {
        a['neuVerschluesseln'] = true;
      }
    }
    for (final a in koepfe) {
      anh[a['id']]!.addAll({'kopf': a['kopf'], 'schluesselVersion': v});
    }
    for (final e in neu) {
      alle[e['id']]!.addAll({'umschlag': e['umschlag'], 'schluesselVersion': v, 'version': (alle[e['id']]!['version'] as int) + 1, 'aenderung': ++s._aenderung});
      if (wegEintraege.contains(e['id'])) alle[e['id']]!['geloescht'] ??= DateTime.now().toUtc().toIso8601String();
    }
    for (final z in zugaenge) {
      vorherMerken(s.mitglieder[t]![z['kontoId']]!);
      s.mitglieder[t]![z['kontoId']]!.addAll({'versiegelt': z['versiegelt'], 'signatur': z['signatur'], 'bindung': z['bindung'], 'von': _ich, 'version': v});
    }
    tr['version'] = v;
    tr['name'] = d['name'];
    if (warEntfernt) {
      for (final k in aktive.where((k) => k != _ich)) {
        s.hinweisFuer(k, t, {'version': v, 'eintraege': alle.keys.toList(), 'entfernt': <String>[]});
      }
    }
    return {
      'schluesselVersion': v, 'zuAendern': warEntfernt ? alle.keys.toList() : <String>[], 'ausgelassen': ausgelassen,
      'anhaengeNeuVerschluesseln': warEntfernt ? anh.length : 0,
    };
  }

  // ───── Verwaltete AD-Tresore, Bestätigungen, Hinweise ─────

  @override
  Future<void> verwaltetAnlegen(String id, String adGruppe) async {
    if (!s.admins.contains(sub)) throw _fehler(403, 'nur_admin');
    if (s.tresore.values.any((t) => t['art'] == 'verwaltet' && t['adGruppe'] == adGruppe)) throw _fehler(409, 'gruppe_vergeben');
    s.tresore[id] = {'art': 'verwaltet', 'name': null, 'version': 1, 'adGruppe': adGruppe};
    s.mitglieder[id] = {
      for (final MapEntry(:key, :value) in s.konten.entries)
        if (value['art'] == 'dienst' && value['ersetzt'] != true) key: {'rolle': 'verwalten', 'status': 'ausstehend', 'quelle': 'dienst'},
    };
  }

  @override
  Future<Map<String, dynamic>?> dienstStatus() async {
    final e = s.konten.entries.where((e) => e.value['art'] == 'dienst' && e.value['ersetzt'] != true).firstOrNull;
    if (e == null) return null;
    final b = s.bestaetigungen[e.key] ?? const {};
    return {...e.value, 'kontoId': e.key, 'bestaetigt': b['bestaetigt'], 'widerrufen': b['widerrufen'], 'vonKonto': b['vonKonto']};
  }

  @override
  Future<Map<String, dynamic>?> dienstAdminListe() async {
    if (!s.admins.contains(sub)) throw _fehler(403, 'nur_admin');
    final l = s.adminListe;
    if (l == null) return null;
    final admins = (l['admins'] as List).cast<Map<String, dynamic>>();
    return {
      'liste': l,
      'angaben': [
        for (final a in admins) {'kontoId': a['kontoId'], 'name': s.konten[a['kontoId']]?['name'], 'ich': a['sub'] == sub},
      ],
    };
  }

  @override
  Future<List<Map<String, dynamic>>> verwaltet() async => [
    for (final MapEntry(:key, :value) in s.tresore.entries)
      if (value['art'] == 'verwaltet')
        {'id': key, 'adGruppe': value['adGruppe'], 'eingerichtet': value['name'] != null, 'schluesselVersion': value['version'], 'aktiv': 0, 'wartend': 0},
  ];

  @override
  Future<Map<String, dynamic>> bestaetigungen() async {
    if (!s.admins.contains(sub)) throw _fehler(403, 'nur_admin');
    return {
      'ich': _ich,
      'bestaetigungen': [
        for (final MapEntry(key: id, value: b) in s.bestaetigungen.entries)
          {
            'kontoId': id, 'name': s.konten[id]!['name'], 'zweck': b['zweck'], 'grund': b['grund'], 'angefragt': b['angefragt'],
            // Seit der fünften Prüfung: authentik-sub des Kontos (die App signiert ihn mit, Zweck konto).
            'sub': s.kontoVonSub.entries.where((e) => e.value == id).firstOrNull?.key,
            'bestaetigt': b['bestaetigt'], 'vonKonto': b['vonKonto'], 'widerrufen': b['widerrufen'],
            'selbst': id == s.kontoVonSub[sub], 'gruppen': <String>[],
            'bindung': b['zweck'] == 'konto' ? s.bindungen[id] : null,
            'schluessel': {'boxPublic': s.konten[id]!['boxPublic'], 'signPublic': s.konten[id]!['signPublic'], 'signatur': s.konten[id]!['signatur']},
          },
      ],
    };
  }

  @override
  Future<void> bestaetigen(String kontoId, String signatur, String idToken, String zufall) async {
    if (!s.admins.contains(sub)) throw _fehler(403, 'nur_admin');
    final b = s.bestaetigungen[kontoId] ?? (throw _fehler(404, 'unbekannt'));
    if (kontoId == _ich) throw _fehler(403, 'selbst');
    if (b['bestaetigt'] != null) throw _fehler(409, 'schon_bestaetigt');
    // Wie der Server seit der achten Prüfung (A4): nonce mit Zufall, jede nur einmal.
    final kt = s.konten[kontoId]!;
    final nonce = bestaetigungNonce(kontoId, ausB64(kt['boxPublic'] as String), ausB64(kt['signPublic'] as String), zufall);
    if (idToken != 'id-token-$nonce') throw _fehler(403, 'frische_anmeldung', {'grund': 'nonce'});
    if (!s.verbrauchteNoncen.add(nonce)) throw _fehler(403, 'frische_anmeldung', {'grund': 'schon_verwendet'});
    b.addAll({'vonKonto': _ich, 'signatur': signatur, 'bestaetigt': DateTime.now().toUtc().toIso8601String()});
    s.bestaetigt.add((_ich, kontoId, idToken));
  }

  @override
  Future<void> bestaetigungWiderrufen(String kontoId,
      {required String signatur, required String idToken, required String zufall, required String zeit, bool zurueck = false}) async {
    if (!s.admins.contains(sub)) throw _fehler(403, 'nur_admin');
    final b = s.bestaetigungen[kontoId] ?? (throw _fehler(404, 'unbekannt'));
    if (zurueck && b['widerrufen'] == null) throw _fehler(409, 'nicht_widerrufen');
    if (!zurueck && b['widerrufen'] != null) throw _fehler(409, 'schon_widerrufen');
    // Wie der Server (A1): frische Anmeldung mit eigener nonce; die Signatur prüft der Dienst (Test).
    final kt = s.konten[kontoId]!;
    final nonce = widerrufNonce(kontoId, ausB64(kt['boxPublic'] as String), ausB64(kt['signPublic'] as String), zufall, zurueck: zurueck);
    if (idToken != 'id-token-$nonce') throw _fehler(403, 'frische_anmeldung', {'grund': 'nonce'});
    if (!s.verbrauchteNoncen.add(nonce)) throw _fehler(403, 'frische_anmeldung', {'grund': 'schon_verwendet'});
    s.widerrufe.add((admin: _ich, konto: kontoId, zeit: zeit, signatur: signatur, zurueck: zurueck));
    b['widerrufen'] = zurueck ? null : DateTime.now().toUtc().toIso8601String();
  }

  @override
  Future<List<Map<String, dynamic>>> hinweise() async => [...?s.hinweise[_ich]];

  @override
  Future<void> hinweisGesehen(int id) async => s.hinweise[_ich]?.removeWhere((h) => h['id'] == id);

  @override
  String get basis => 'https://passwort.test/api/v1';

  @override
  Future<String> signalKarte() async {
    _ich;
    if (!s.signaleAn) throw KeineSignale();
    return 'karte-${++s.karten}';
  }

  @override
  Future<Map<String, dynamic>> zustellungSetzen(String geraetId, {String? fcmToken, String? thema}) async {
    final g = (s.geraete[_ich] ?? const <Map<String, dynamic>>[]).where((g) => g['id'] == geraetId && g['art'] == 'app').firstOrNull;
    if (g == null) throw _fehler(404, 'unbekannt');
    s.zustellung[geraetId] = {'fcmToken': fcmToken, 'thema': thema};
    return {'ok': true, 'fcm': false, 'mqtt': true};
  }

  @override
  dynamic noSuchMethod(Invocation i) => throw UnimplementedError('FakeApi: ${i.memberName}');
}
