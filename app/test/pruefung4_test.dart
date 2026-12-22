// SPDX-License-Identifier: GPL-3.0-or-later
//
// Regressionstests der vierten Prüfung (12/2026), App-Teil. E1-Rest: Ob nach dem
// Entfernen gewechselt wird, hing noch an der Mitgliederliste des Servers («war
// aktiv») – log er dort und bei «wechselNoetig», blieb der alte Schlüssel still in
// Gebrauch. P4-4: eine unlesbare Fassung oder ein unlesbarer Eintrag blockierte jeden
// Wechsel. Niedrig: Ob Anhänge noch zu ersetzen sind, hing an einer Liste im
// Speicher des wechselnden Geräts und an der Markierung des Servers.
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_passwort/dienste/anmeldung.dart';
import 'package:rosenweg_passwort/dienste/gruppen.dart';
import 'package:rosenweg_passwort/dienste/passkey.dart';
import 'package:rosenweg_passwort/dienste/tresor_dienst.dart';
import 'package:sodium/sodium_sumo.dart';

import 'fake_server.dart';

const schnell = Argon2Parameter(ops: 1, mem: 8 * 1024 * 1024);

/// Bösartiger Server: führt das Mitglied vor dem Entfernen als «ausstehend» und meldet
/// danach «kein Wechsel nötig» – obwohl es den Schlüssel hatte.
class LuegtApi extends FakeApi {
  LuegtApi(super.s, super.sub);
  @override
  Future<Map<String, dynamic>> mitglieder(String t) async {
    final j = await super.mitglieder(t);
    for (final m in (j['mitglieder'] as List).cast<Map<String, dynamic>>()) {
      if (m['name'] == 'bert') m['status'] = 'ausstehend';
    }
    return j;
  }

  @override
  Future<Map<String, dynamic>> mitgliedEntfernen(String t, String kontoId) async {
    await super.mitgliedEntfernen(t, kontoId);
    s.entfernt.remove(t);
    return {'ok': true, 'wechselNoetig': false};
  }
}

/// Bösartiger Server: verschweigt in den Listen, dass Anhänge neu zu verschlüsseln sind
/// (in der Datenbank bleiben sie markiert, Ersetzen geht).
class MarkierungWegApi extends FakeApi {
  MarkierungWegApi(super.s, super.sub);
  @override
  Future<List<Map<String, dynamic>>> tresore() async => [
    for (final t in await super.tresore()) {...t, if (t.containsKey('anhaengeNeuVerschluesseln')) 'anhaengeNeuVerschluesseln': 0},
  ];

  @override
  Future<Map<String, dynamic>> anhaenge(String t, {String? eintrag}) async {
    final j = await super.anhaenge(t, eintrag: eintrag);
    return {
      ...j,
      'anhaenge': [
        for (final a in (j['anhaenge'] as List).cast<Map<String, dynamic>>()) {...a, 'neuVerschluesseln': false},
      ],
    };
  }
}

void main() {
  late SodiumSumo sodium;
  late Krypto k;
  late FakeServer server;

  setUpAll(() async {
    sodium = await SodiumSumoInit.init();
    k = Krypto(sodium);
  });
  setUp(() => server = FakeServer());

  Future<TresorDienst> person(String sub, {bool admin = false, FakeApi Function(FakeServer, String)? api}) async {
    if (admin) server.admins.add(sub);
    final d = TresorDienst(
      krypto: k,
      api: api != null ? api(server, sub) : server.als(sub),
      anmeldung: Anmeldung(const OidcEinstellungen(issuer: 'https://x.test/', clientId: 'passwort', scopes: 'openid')),
      passkeys: Passkeys(),
    );
    await d.kontoLaden();
    final code = d.einrichtungVorbereiten(parameter: schnell);
    final g = code.split('-');
    expect(d.bestaetigungPasst(g[1], g[5]), isTrue);
    await d.einrichtungAbschliessen();
    return d;
  }

  Future<(TresorDienst, String)> mitglied(TresorDienst anna, String tId, String sub, Rolle rolle, {FakeApi Function(FakeServer, String)? api}) async {
    final x = await person(sub, api: api);
    await anna.mitgliedHinzufuegen(tId, x.kontoId!, rolle);
    await anna.freischalten(anna.wartende.single);
    await x.tresoreLaden();
    await x.ausstellerBestaetigen(x.tresore.firstWhere((t) => t.id == tId));
    return (x, x.kontoId!);
  }

  Uint8List muell() => Uint8List.fromList([1, ...List.filled(24 + 16 + 64, 7)]);

  test('E1-Rest: Server führt das Mitglied als wartend und meldet «kein Wechsel nötig» – die App wechselt trotzdem, sichtbar', () async {
    final anna = await person('anna', admin: true, api: LuegtApi.new);
    await anna.tresorAnlegen('Vorstand');
    final tId = anna.tresorId!;
    final (_, bert) = await mitglied(anna, tId, 'bert', Rolle.bearbeiten);
    expect(server.mitglieder[tId]![bert]!['status'], 'aktiv', reason: 'bert kennt den Schlüssel');
    final v1 = server.tresore[tId]!['version'] as int;
    final w = await anna.mitgliedEntfernen(tId, bert);
    expect(server.tresore[tId]!['version'], v1 + 1, reason: 'gewechselt, obwohl der Server es verschwieg');
    expect(w!.serverWiderspruch, contains('nicht nötig'));
    expect(anna.wechsel, contains(w), reason: 'Meldung wird angezeigt');
  });

  test('E1-Rest: auch wenn nur noch die entfernende Person übrig bleibt', () async {
    final anna = await person('anna', admin: true);
    await anna.tresorAnlegen('Vorstand');
    final tId = anna.tresorId!;
    final (_, bert) = await mitglied(anna, tId, 'bert', Rolle.bearbeiten);
    await anna.mitgliedEntfernen(tId, bert);
    expect(server.tresore[tId]!['version'], 2);
  });

  test('P4-4: unlesbare Fassung und unlesbarer Eintrag – der Wechsel verwirft sie, nennt sie und gelingt', () async {
    final anna = await person('anna', admin: true);
    await anna.tresorAnlegen('Vorstand');
    final tId = anna.tresorId!;
    final (_, bert) = await mitglied(anna, tId, 'bert', Rolle.bearbeiten);
    await anna.tresorWaehlen(tId);
    await anna.speichern(null, Eintrag(titel: 'Bank', passwort: 'ORIGINAL'));
    final z = anna.eintraege().single;
    await anna.speichern(z, Eintrag(titel: 'Bank', passwort: 'neu'));
    final gutId = anna.eintraege().single.id;
    // Insider (mit dem Server) legt eine unlesbare Fassung und einen unlesbaren Eintrag ab.
    server.verlauf[gutId]!.insert(0, {...server.verlauf[gutId]!.first, 'version': 99, 'umschlag': base64.encode(muell())});
    await anna.speichern(null, Eintrag(titel: 'Wird kaputt'));
    final kaputt = anna.eintraege().firstWhere((e) => e.eintrag?.titel == 'Wird kaputt').id;
    server.eintraege[tId]![kaputt]!['umschlag'] = base64.encode(muell());

    final w = await anna.mitgliedEntfernen(tId, bert);
    expect(server.tresore[tId]!['version'], 2, reason: 'Wechsel gelingt');
    expect(w!.verworfen, hasLength(2));
    expect(w.verworfen.join(' '), allOf(contains('Fassung 99 von Eintrag $gutId'), contains('Eintrag $kaputt')));
    expect(server.verlauf[gutId]!.map((f) => f['version']), isNot(contains(99)));
    expect(server.eintraege[tId]![kaputt]!['geloescht'], isNotNull, reason: 'unlesbarer Eintrag im Papierkorb');
    final f = await anna.fassungen(anna.eintraege().firstWhere((e) => e.id == gutId));
    expect(f.map((x) => x.eintrag.passwort), contains('ORIGINAL'), reason: 'lesbare Fassung bleibt');
  });

  test('Niedrig: Kopf mit «ersetzen» wird auch ohne Markierung des Servers und auf einem anderen Gerät ersetzt', () async {
    final anna = await person('anna', admin: true);
    await anna.tresorAnlegen('Vorstand');
    final tId = anna.tresorId!;
    final (bert, _) = await mitglied(anna, tId, 'bert', Rolle.bearbeiten, api: MarkierungWegApi.new);
    final (_, carl) = await mitglied(anna, tId, 'carl', Rolle.lesen);
    await anna.tresorWaehlen(tId);
    await anna.speichern(null, Eintrag(titel: 'Team'));
    await anna.anhangHochladen(anna.eintraege().single, name: 'a.txt', typ: 'text/plain', datei: utf8.encode('a'));
    server.ersetzenFehler = 0; // annas Gerät schafft das Ersetzen nicht (Netz weg)
    await anna.mitgliedEntfernen(tId, carl);
    await anna.anhaengeUmschluesselnFertig;
    expect(server.ersetzt, 0);
    // Server verschweigt bert die Markierung; bert hat nie gewechselt (nichts im Speicher).
    server.ersetzenFehler = null;
    await bert.tresoreLaden();
    await bert.gruppenPflegen();
    await bert.anhaengeUmschluesselnFertig;
    expect(server.ersetzt, 1, reason: 'bert prüft die Köpfe selbst und ersetzt');
  });
}
