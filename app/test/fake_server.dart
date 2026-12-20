// SPDX-License-Identifier: GPL-3.0-or-later
//
// Kleiner Server im Speicher für die Tests der Dienst-Logik. Verhält sich bei
// den benutzten Endpunkten wie server/lib (Rollen, Versionen, Zugänge), prüft
// aber keine Signaturen – das machen die Server-Tests.
import 'package:rosenweg_passwort/dienste/api.dart';

class FakeServer {
  final konten = <String, Map<String, dynamic>>{}; // kontoId → Konto-JSON
  final kontoVonSub = <String, String>{};
  final tresore = <String, Map<String, dynamic>>{}; // id → {art, name, version, adGruppe}
  final mitglieder = <String, Map<String, Map<String, dynamic>>>{}; // tresor → konto → Mitglied
  final entfernt = <String, List<String>>{}; // tresor → Konto-IDs
  final eintraege = <String, Map<String, Map<String, dynamic>>>{}; // tresor → id → Eintrag
  final ablage = <String, (int, String?)>{};
  var _aenderung = 0;
  final admins = <String>{};

  FakeApi als(String sub) => FakeApi(this, sub);
}

AntwortFehler _fehler(int status, String fehler, [Map<String, dynamic> mehr = const {}]) =>
    AntwortFehler(status, {'fehler': fehler, ...mehr});

class FakeApi implements PasswortApi {
  FakeApi(this.s, this.sub);
  final FakeServer s;
  final String sub;

  String get _ich => s.kontoVonSub[sub] ?? (throw _fehler(409, 'kein_konto'));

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
      'nutzer': {'name': 'Person $sub', 'email': '$sub@test', 'admin': s.admins.contains(sub)},
      'konto': id == null ? null : s.konten[id],
      'geraete': <Object>[],
    };
  }

  @override
  Future<void> kontoEinrichten(Map<String, Object?> d) async {
    final id = d['id'] as String;
    s.konten[id] = {
      'id': id, 'name': 'Person $sub', 'boxPublic': d['boxPublic'], 'signPublic': d['signPublic'], 'signatur': d['signatur'],
      'wiederherstellung': d['wiederherstellung'],
    };
    s.kontoVonSub[sub] = id;
    final t = d['tresor'] as Map<String, Object?>;
    final z = t['zugang'] as Map<String, Object?>;
    s.tresore[t['id'] as String] = {'art': 'persoenlich', 'name': t['name'], 'version': 1};
    s.mitglieder[t['id'] as String] = {
      id: {'rolle': 'verwalten', 'status': 'aktiv', 'quelle': 'besitzer', 'versiegelt': z['versiegelt'], 'signatur': z['signatur'], 'von': id, 'version': 1},
    };
  }

  @override
  Future<Map<String, dynamic>> kontoSchluessel(String id) async {
    final k = s.konten[id] ?? (throw _fehler(404, 'unbekannt'));
    return {'id': id, 'name': k['name'], 'boxPublic': k['boxPublic'], 'signPublic': k['signPublic'], 'signatur': k['signatur']};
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
            if (aktiv) ...{
              'wartend': ms.values.where((x) => x['status'] == 'ausstehend').length,
              'verwalter': ms.values.where((x) => x['status'] == 'aktiv' && x['rolle'] == 'verwalten').length,
              'mitglieder': ms.length,
              'wechselNoetig': (s.entfernt[id] ?? const []).isNotEmpty,
            },
            'zugang': aktiv ? {'versiegelt': m['versiegelt'], 'signatur': m['signatur'], 'vonKonto': m['von'], 'version': m['version']} : null,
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
      _ich: {'rolle': 'verwalten', 'status': 'aktiv', 'quelle': 'manuell', 'versiegelt': z['versiegelt'], 'signatur': z['signatur'], 'von': _ich, 'version': 1},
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
            'schluessel': {'boxPublic': s.konten[k]!['boxPublic'], 'signPublic': s.konten[k]!['signPublic'], 'signatur': s.konten[k]!['signatur']},
          },
      ],
    };
  }

  @override
  Future<void> mitgliedHinzufuegen(String t, String kontoId, String rolle) async {
    _mitglied(t, min: 'verwalten');
    s.mitglieder[t]![kontoId] = {'rolle': rolle, 'status': 'ausstehend', 'quelle': 'manuell'};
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
      m.addAll({'status': 'aktiv', 'versiegelt': z['versiegelt'], 'signatur': z['signatur'], 'von': _ich, 'version': version});
    }
  }

  @override
  Future<Map<String, dynamic>> eintraege(String t, {int seit = 0}) async {
    _mitglied(t);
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
  Future<Map<String, dynamic>> schluesselwechsel(String t, Map<String, Object?> d) async {
    _mitglied(t, min: 'bearbeiten');
    final tr = s.tresore[t]!;
    if (d['basisVersion'] != tr['version']) throw _fehler(409, 'schluessel_veraltet');
    final aktive = {for (final MapEntry(:key, :value) in s.mitglieder[t]!.entries) if (value['status'] == 'aktiv') key};
    final zugaenge = (d['zugaenge'] as List).cast<Map<String, Object?>>();
    if (zugaenge.length != aktive.length || !zugaenge.every((z) => aktive.contains(z['kontoId']))) {
      throw _fehler(409, 'mitglieder_geaendert');
    }
    final alle = s.eintraege[t] ?? {};
    final neu = (d['eintraege'] as List).cast<Map<String, Object?>>();
    if (neu.length != alle.length || !neu.every((e) => alle[e['id']]?['version'] == e['basisVersion'])) {
      throw _fehler(409, 'eintraege_geaendert');
    }
    final v = (tr['version'] as int) + 1;
    for (final e in neu) {
      alle[e['id']]!.addAll({'umschlag': e['umschlag'], 'schluesselVersion': v, 'version': (alle[e['id']]!['version'] as int) + 1, 'aenderung': ++s._aenderung});
    }
    for (final z in zugaenge) {
      s.mitglieder[t]![z['kontoId']]!.addAll({'versiegelt': z['versiegelt'], 'signatur': z['signatur'], 'von': _ich, 'version': v});
    }
    tr['version'] = v;
    tr['name'] = d['name'];
    final warEntfernt = (s.entfernt.remove(t) ?? const []).isNotEmpty;
    return {'schluesselVersion': v, 'zuAendern': warEntfernt ? alle.keys.toList() : <String>[]};
  }

  @override
  dynamic noSuchMethod(Invocation i) => throw UnimplementedError('FakeApi: ${i.memberName}');
}
