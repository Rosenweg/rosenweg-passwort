// SPDX-License-Identifier: GPL-3.0-or-later
//
// Regressionstests zur Sicherheitsprüfung 12/2026 (docs/sicherheit.md): Ein
// bösartiger Server darf weder still Schlüssel unterschieben (K1, H1) noch mit
// alten Ständen (Rollback) oder kaputten Namen die App stören (M1). Die PoC A
// und B sind die Angriffe der Prüfung; vor dem Fix gingen sie durch.
import 'package:flutter_test/flutter_test.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_passwort/dienste/anmeldung.dart';
import 'package:rosenweg_passwort/dienste/gruppen.dart';
import 'package:rosenweg_passwort/dienste/passkey.dart';
import 'package:rosenweg_passwort/dienste/tresor_dienst.dart';
import 'package:sodium/sodium_sumo.dart';

import 'fake_server.dart';

const schnell = Argon2Parameter(ops: 1, mem: 8 * 1024 * 1024);

void main() {
  late SodiumSumo sodium;
  late Krypto k;
  late FakeServer server;

  setUpAll(() async {
    sodium = await SodiumSumoInit.init();
    k = Krypto(sodium);
  });
  setUp(() => server = FakeServer());

  Future<(TresorDienst, String)> person(String sub, {bool admin = false}) async {
    if (admin) server.admins.add(sub);
    final d = TresorDienst(
      krypto: k,
      api: server.als(sub),
      anmeldung: Anmeldung(const OidcEinstellungen(issuer: 'https://x.test/', clientId: 'passwort', scopes: 'openid')),
      passkeys: Passkeys(),
    );
    await d.kontoLaden();
    final code = d.einrichtungVorbereiten(parameter: schnell);
    final g = code.split('-');
    expect(d.bestaetigungPasst(g[1], g[5]), isTrue);
    await d.einrichtungAbschliessen();
    return (d, code);
  }

  /// anna legt «Vorstand» an, schaltet bert frei; bert prüft annas Prüfcode und öffnet.
  Future<(TresorDienst, TresorDienst, String, String)> vorstand() async {
    final (anna, _) = await person('anna', admin: true);
    final (bert, bertCode) = await person('bert');
    await anna.tresorAnlegen('Vorstand');
    final tId = anna.tresorId!;
    await anna.mitgliedHinzufuegen(tId, bert.kontoId!, Rolle.bearbeiten);
    await anna.freischalten(anna.wartende.single);
    await anna.speichern(null, Eintrag(titel: 'Bank', passwort: 'geheim-123'));
    await bert.tresoreLaden();
    final t = bert.tresore.firstWhere((t) => t.id == tId);
    expect(t.aussteller?.name, 'Person anna', reason: 'unbekannter Aussteller: erst Prüfcode vergleichen');
    expect(t.problem, isNotNull);
    expect(bert.pruefcodeVonSchluessel(t.aussteller!.schluessel), anna.meinPruefcode);
    await bert.ausstellerBestaetigen(t);
    expect(bert.tresore.firstWhere((t) => t.id == tId).name, 'Vorstand');
    return (anna, bert, tId, bertCode);
  }

  test('PoC A (K1): Server trägt eigenes Konto als aktiv ein und verlangt einen Wechsel – die App versiegelt nicht daran', () async {
    final (anna, _) = await person('anna', admin: true);
    final (bert, _) = await person('bert');
    final (mallory, _) = await person('mallory'); // Schlüssel, den der bösartige Server kontrolliert
    await anna.tresorAnlegen('Vorstand');
    final tId = anna.tresorId!;
    await anna.mitgliedHinzufuegen(tId, bert.kontoId!, Rolle.bearbeiten);
    await anna.freischalten(anna.wartende.single);
    await anna.speichern(null, Eintrag(titel: 'Bank', passwort: 'geheim-123'));

    // Bösartiger Server: mallory «aktiv» (nie freigeschaltet), dazu «Wechsel nötig».
    server.mitglieder[tId]![mallory.kontoId!] = {'rolle': 'lesen', 'status': 'aktiv', 'quelle': 'manuell', 'version': 0};
    // bert ist wirklich entfernt (dritte Prüfung, E1: sonst bricht der Wechsel ab)
    server.mitglieder[tId]!.remove(bert.kontoId!);
    server.entfernt[tId] = [bert.kontoId!];

    await anna.tresoreLaden();
    await anna.gruppenPflegen();
    expect(server.tresore[tId]!['version'], 2, reason: 'gewechselt');
    expect(server.mitglieder[tId]![mallory.kontoId!]!['status'], 'ausstehend', reason: 'ausgelassen');
    expect(anna.wechsel.single.ausgelassen, ['Person mallory']);
    expect(anna.wartende.map((w) => w.mitglied.kontoId), [mallory.kontoId], reason: 'jetzt nur mit Prüfcode');

    await mallory.tresoreLaden();
    final tm = mallory.tresore.firstWhere((t) => t.id == tId);
    expect(tm.aktiv, isFalse, reason: 'der Server bekommt keinen Zugang');
  });

  test('K1: geprüftes Mitglied und von einem vertrauten Mitglied freigeschaltetes kommen mit, ein untergeschobener Schlüssel nicht', () async {
    final (anna, bert, tId, _) = await vorstand();
    final (clara, _) = await person('clara');
    await anna.mitgliedHinzufuegen(tId, clara.kontoId!, Rolle.lesen);
    await anna.freischalten(anna.wartende.single);
    // Freiwilliger Wechsel nur mit «verwalten» (dritte Prüfung, V2)
    server.mitglieder[tId]![bert.kontoId!]!['rolle'] = 'verwalten';
    // bert wechselt: anna (geprüft) und clara (Zugang von anna signiert) bekommen den neuen Schlüssel
    final w = await bert.schluesselWechseln(tId);
    expect(w.ausgelassen, isEmpty);
    expect(server.mitglieder[tId]![clara.kontoId!]!['status'], 'aktiv');

    // Server tauscht claras Schlüssel (gleiche Konto-ID) → ihr bisheriger Zugang passt nicht zur neuen Signatur
    final fremd = k.oeffentlich(k.neueKontoschluessel(), clara.kontoId!);
    server.konten[clara.kontoId!]!.addAll({'boxPublic': b64(fremd.box), 'signPublic': b64(fremd.sign), 'signatur': b64(fremd.signatur)});
    final w2 = await bert.schluesselWechseln(tId);
    expect(w2.ausgelassen, ['Person clara']);
    expect(server.mitglieder[tId]![clara.kontoId!]!['status'], 'ausstehend');
  });

  test('PoC B (H1): Server tauscht den Zugang gegen einen eigenen (frische Konto-ID) – der Tresor bleibt zu', () async {
    final (_, bert, tId, bertCode) = await vorstand();

    final fakeId = k.neueId();
    final fake = k.kontoschluesselAus(k.zufall(32));
    final fo = k.oeffentlich(fake, fakeId);
    server.konten[fakeId] = {'id': fakeId, 'name': 'Person anna', 'boxPublic': b64(fo.box), 'signPublic': b64(fo.sign), 'signatur': b64(fo.signatur)};
    final bk = server.konten[bert.kontoId!]!;
    final bertO = OeffentlicheSchluessel(
        kontoId: bert.kontoId!, box: ausB64(bk['boxPublic'] as String), sign: ausB64(bk['signPublic'] as String), signatur: ausB64(bk['signatur'] as String));
    final v = server.tresore[tId]!['version'] as int;
    final falsch = Tresorschluessel(tId, v, k.neuerSchluessel());
    final z = k.zugangErstellen(tresor: falsch, fuer: bertO, von: fake, vonKonto: fakeId);
    server.mitglieder[tId]![bert.kontoId!]!.addAll({'versiegelt': b64(z.versiegelt), 'signatur': b64(z.signatur), 'von': fakeId});
    server.tresore[tId]!['name'] = b64(k.tresornameVerschluesseln(falsch, 'Vorstand'));
    server.eintraege[tId] = {};

    bert.sperren();
    await bert.mitCodeEntsperren(bertCode);
    final tb = bert.tresore.firstWhere((t) => t.id == tId);
    expect(tb.problem, isNotNull, reason: 'anderer Aussteller bei gleicher Version');
    try {
      await bert.tresorWaehlen(tId);
    } on Object {
      // bleibt zu
    }
    expect(bert.tresorId, isNot(tId), reason: 'der Tresor öffnet nicht');
    await expectLater(bert.speichern(null, Eintrag(titel: 'Neu', passwort: 'neu-456')), completes);
    expect(server.eintraege[tId], isEmpty, reason: 'nichts unter dem fremden Schlüssel gespeichert');

    // Auch eine höhere Version vom unbekannten Aussteller öffnet nicht ohne Prüfcode
    final hoeher = Tresorschluessel(tId, v + 1, k.neuerSchluessel());
    final z2 = k.zugangErstellen(tresor: hoeher, fuer: bertO, von: fake, vonKonto: fakeId);
    server.mitglieder[tId]![bert.kontoId!]!.addAll({'versiegelt': b64(z2.versiegelt), 'signatur': b64(z2.signatur), 'von': fakeId, 'version': v + 1});
    server.tresore[tId]!['version'] = v + 1;
    server.tresore[tId]!['name'] = b64(k.tresornameVerschluesseln(hoeher, 'Vorstand'));
    await bert.tresoreLaden();
    final t2 = bert.tresore.firstWhere((t) => t.id == tId);
    expect(t2.aussteller?.schluessel.kontoId, fakeId, reason: 'wartet auf Prüfung');
  });

  test('H1: Rollback auf einen älteren Tresorschlüssel hält den Tresor zu', () async {
    final (anna, bert, tId, _) = await vorstand();
    final alt = Map<String, dynamic>.of(server.mitglieder[tId]![bert.kontoId!]!);
    final altName = server.tresore[tId]!['name'];
    await anna.schluesselWechseln(tId);
    await bert.tresoreLaden();
    expect(bert.tresore.firstWhere((t) => t.id == tId).problem, isNull);
    expect(server.tresore[tId]!['version'], 2);
    // Server spielt den alten Stand zurück (Version 1)
    server.mitglieder[tId]![bert.kontoId!]!.addAll(alt);
    server.tresore[tId]!.addAll({'version': 1, 'name': altName});
    await bert.tresoreLaden();
    expect(bert.tresore.firstWhere((t) => t.id == tId).problem, contains('lter'));
  });

  test('M1: unlesbarer Name → «Unbekannter Name» statt Absturz', () async {
    final (anna, _, tId, _) = await vorstand();
    server.tresore[tId]!['name'] = b64(k.zufall(80));
    await anna.tresoreLaden();
    final t = anna.tresore.firstWhere((t) => t.id == tId);
    expect(t.nameUnbekannt, isTrue);
    expect(t.anzeigeName, 'Unbekannter Name');
    expect(t.problem, isNull, reason: 'Einträge bleiben lesbar');
    await anna.tresorWaehlen(tId);
    expect(anna.eintraege().single.eintrag!.passwort, 'geheim-123');
  });

  test('M1: frühere Fassung wiederherstellen, auch wenn der Eintrag kaputt ist', () async {
    final (anna, code) = await person('anna');
    await anna.speichern(null, Eintrag(titel: 'Bank', passwort: 'eins'));
    var z = anna.eintraege().single;
    await anna.speichern(z, z.eintrag!.kopie()..passwort = 'zwei');
    z = anna.eintraege().single;
    final f = await anna.fassungen(z);
    expect(f.map((x) => x.eintrag.passwort), ['eins']);

    // Server (oder Fehler) macht den aktuellen Umschlag kaputt
    final e = server.eintraege[anna.tresorId!]![z.id]!;
    e['umschlag'] = b64(k.zufall(300));
    anna.sperren();
    await anna.mitCodeEntsperren(code);
    final kaputt = anna.eintraege().single;
    expect(kaputt.kaputt, isTrue);
    final f2 = await anna.fassungen(kaputt);
    expect(f2.map((x) => x.eintrag.passwort), ['eins']);
    expect(await anna.fassungWiederherstellen(kaputt, f2.single), Gespeichert.ok);
    expect(anna.eintraege().single.eintrag!.passwort, 'eins');
  });

  test('M1: Konto zurücksetzen nur mit frischer Anmeldung', () async {
    final (anna, _) = await person('anna');
    anna.zuruecksetzen = true;
    anna.einrichtungVorbereiten(parameter: schnell);
    await expectLater(anna.einrichtungAbschliessen(), throwsA(isA<StateError>()));
  });
}
