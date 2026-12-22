// SPDX-License-Identifier: GPL-3.0-or-later
//
// Regressionstests der dritten Prüfung (12/2026), App-Teil. E1: Entfernen hing an
// der Mitgliederliste des Servers – meldete er das Mitglied nach dem Entfernen
// weiter als aktiv, stellte die App ihm den NEUEN Schlüssel aus. Jetzt bricht der
// Wechsel ab. Dazu A1 (Inhalt eines Anhangs an den Kopf gebunden) und V2
// (frühere Fassungen werden beim Wechsel umgeschlüsselt, nicht gelöscht).
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_passwort/dienste/anhaenge.dart';
import 'package:rosenweg_passwort/dienste/anmeldung.dart';
import 'package:rosenweg_passwort/dienste/gruppen.dart';
import 'package:rosenweg_passwort/dienste/passkey.dart';
import 'package:rosenweg_passwort/dienste/tresor_dienst.dart';
import 'package:sodium/sodium_sumo.dart';

import 'fake_server.dart';

const schnell = Argon2Parameter(ops: 1, mem: 8 * 1024 * 1024);

/// Bösartiger Server: bestätigt das Entfernen, behält das Mitglied aber aktiv.
class BoeseApi extends FakeApi {
  BoeseApi(super.s, super.sub);
  @override
  Future<Map<String, dynamic>> mitgliedEntfernen(String t, String kontoId) async {
    (s.entfernt[t] ??= []).add(kontoId);
    return {'ok': true, 'wechselNoetig': true};
  }
}

/// Bösartiger Server: entfernt, meldet aber «kein Wechsel nötig».
class VerschweigtApi extends FakeApi {
  VerschweigtApi(super.s, super.sub);
  @override
  Future<Map<String, dynamic>> mitgliedEntfernen(String t, String kontoId) async {
    await super.mitgliedEntfernen(t, kontoId);
    return {'ok': true, 'wechselNoetig': false};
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

  Future<(TresorDienst, TresorDienst, String)> gruppe(FakeApi Function(FakeServer, String)? api) async {
    final anna = await person('anna', admin: true, api: api);
    final bert = await person('bert');
    await anna.tresorAnlegen('Vorstand');
    final tId = anna.tresorId!;
    await anna.mitgliedHinzufuegen(tId, bert.kontoId!, Rolle.bearbeiten);
    await anna.freischalten(anna.wartende.single);
    await bert.tresoreLaden();
    await bert.ausstellerBestaetigen(bert.tresore.firstWhere((t) => t.id == tId));
    return (anna, bert, tId);
  }

  test('E1: Server meldet das entfernte Mitglied weiter als aktiv – kein neuer Schlüssel, Abbruch mit Meldung', () async {
    final (anna, bert, tId) = await gruppe(BoeseApi.new);
    final v1 = server.tresore[tId]!['version'] as int;
    await expectLater(anna.mitgliedEntfernen(tId, bert.kontoId!),
        throwsA(predicate((e) => e.toString().contains('weiter als Mitglied'))));
    expect(server.tresore[tId]!['version'], v1, reason: 'kein Wechsel, also kein neuer Schlüssel für bert');
    expect(server.mitglieder[tId]![bert.kontoId!]!['version'], v1);
  });

  test('E1: Server verschweigt, dass ein Wechsel nötig ist – die App wechselt trotzdem', () async {
    final (anna, bert, tId) = await gruppe(VerschweigtApi.new);
    final v1 = server.tresore[tId]!['version'] as int;
    final w = await anna.mitgliedEntfernen(tId, bert.kontoId!);
    expect(w, isNotNull);
    expect(server.tresore[tId]!['version'], v1 + 1);
    expect(server.mitglieder[tId]!.containsKey(bert.kontoId), isFalse);
  });

  test('A1: Kopf v2 bindet den Inhalt; nach einem Wechsel mit Entfernten trägt der Kopf «ersetzen»', () {
    final ak = AnhangKrypto(k);
    final t1 = k.neuerTresorschluessel(k.neueId(), 1);
    final t2 = k.neuerTresorschluessel(t1.tresorId, 2);
    final eId = k.neueId();
    final aId = k.neueId();
    final a = ak.erstellen(t1, eId, aId, name: 'Vertrag.pdf', typ: 'application/pdf', datei: utf8.encode('echter Vertrag'));
    final k1 = ak.kopfOeffnen(t1, AnhangRoh(id: aId, eintragId: eId, kopf: a.kopf, schluesselVersion: 1, groesse: 0));
    expect(k1.inhaltHash, hasLength(32));
    // Ex-Mitglied kennt F und schreibt einen eigenen Inhalt
    final fKey = SecureKey.fromList(sodium, k1.schluessel);
    final gefaelscht = k.verschluesseln(fKey, sodium.pad(utf8.encode('GEFAELSCHT'), anhangBlock), AnhangKrypto.inhaltAad(t1.tresorId, eId, aId));
    fKey.dispose();
    final kopf2 = ak.kopfUmschluesseln(t1, t2, AnhangRoh(id: aId, eintragId: eId, kopf: a.kopf, schluesselVersion: 1, groesse: 0), ersetzen: true);
    final k2 = ak.kopfOeffnen(t2, AnhangRoh(id: aId, eintragId: eId, kopf: kopf2, schluesselVersion: 2, groesse: 0));
    expect([k2.ersetzen, k2.neuVerschluesseln, k2.name], [true, true, 'Vertrag.pdf']);
    expect(() => ak.inhaltOeffnen(t2.tresorId, k2, gefaelscht), throwsA(isA<KryptoFehler>()));
    expect(utf8.decode(ak.inhaltOeffnen(t2.tresorId, k2, a.inhalt)), 'echter Vertrag');
    // Alter Kopf (v1, ohne Hash) öffnet weiter
    final v1 = k.verschluesseln(t1.schluessel,
        sodium.pad(utf8Bytes(jsonEncode({'v': 1, 'schluessel': base64.encode(k1.schluessel), 'name': 'alt', 'typ': 'text/plain', 'groesse': 3})), anhangKopfBlock),
        AnhangKrypto.kopfAad(t1.tresorId, eId, aId, 1));
    final alt = ak.kopfOeffnen(t1, AnhangRoh(id: aId, eintragId: eId, kopf: Uint8List.fromList(v1), schluesselVersion: 1, groesse: 0));
    expect([alt.name, alt.inhaltHash], ['alt', null]);
  });

  test('V2: Schlüsselwechsel schlüsselt die früheren Fassungen um, statt sie zu löschen', () async {
    final (anna, bert, tId) = await gruppe(null);
    await anna.tresorWaehlen(tId);
    await anna.speichern(null, Eintrag(titel: 'Bank', passwort: 'ORIGINAL'));
    final z = anna.eintraege().single;
    await anna.speichern(z, Eintrag(titel: 'Bank', passwort: 'neu'));
    expect((await anna.fassungen(anna.eintraege().single)).map((f) => f.eintrag.passwort), contains('ORIGINAL'));
    await anna.mitgliedEntfernen(tId, bert.kontoId!);
    expect(server.tresore[tId]!['version'], 2);
    final f = await anna.fassungen(anna.eintraege().single);
    expect(f.map((x) => x.eintrag.passwort), contains('ORIGINAL'), reason: 'Fassung mit dem neuen Schlüssel lesbar');
  });
}
