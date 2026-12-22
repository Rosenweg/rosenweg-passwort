// SPDX-License-Identifier: GPL-3.0-or-later
//
// Anhänge (Etappe 4b): Testvektor (gleich wie server/test/anhaenge.test.js),
// Krypto-Rundlauf, Bindung an Eintrag/Anhang/Version, Schlüsselwechsel nur der
// Köpfe, Ablauf im TresorDienst gegen den Server im Speicher (Papierkorb, neu
// verschlüsseln nach dem Entfernen) und die Liste in der Eintragsseite.
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_passwort/dienste/anhaenge.dart';
import 'package:rosenweg_passwort/dienste/gruppen.dart';
import 'package:rosenweg_passwort/dienste/passkey.dart';
import 'package:rosenweg_passwort/dienste/tresor_dienst.dart';
import 'package:rosenweg_passwort/seiten/eintrag_seite.dart';
import 'package:rosenweg_passwort/seiten/tresor_seite.dart';
import 'package:sodium/sodium_sumo.dart';

import 'app_helfer.dart';
import 'fake_server.dart';

const schnell = Argon2Parameter(ops: 1, mem: 8 * 1024 * 1024);

Uint8List gleich(int byte, int n) => Uint8List(n)..fillRange(0, n, byte);

void main() {
  late SodiumSumo sodium;
  late Krypto k;

  setUpAll(() async {
    sodium = await SodiumSumoInit.init();
    k = Krypto(sodium);
  });

  String fp(Uint8List b) => hex(sodium.crypto.genericHash(message: b, outLen: 32));

  group('Krypto', () {
    test('Testvektor wie libsodium.js im Server (Dateischlüssel, Nonce Kopf, Nonce Inhalt)', () {
      // Seit Kopf v2 zuerst der Inhalt (sein Hash steht im Kopf): Nonce Inhalt vor Nonce Kopf.
      final folge = [gleich(0x55, 32), gleich(0x77, 24), gleich(0x66, 24)];
      final kv = Krypto(sodium, zufall: (n) {
        final z = folge.removeAt(0);
        expect(z.length, n);
        return z;
      });
      const tId = '11111111-1111-4111-8111-111111111111';
      const eId = '22222222-2222-4222-8222-222222222222';
      const aId = '33333333-3333-4333-8333-333333333333';
      final t = Tresorschluessel(tId, 3, SecureKey.fromList(sodium, gleich(0x44, 32)));
      final a = AnhangKrypto(kv).erstellen(t, eId, aId, name: 'notiz.txt', typ: 'text/plain', datei: utf8.encode('Hallo Anhang'));
      expect(a.kopf.length, 1 + 24 + 256 + 16);
      expect(a.inhalt.length, 1 + 24 + 4096 + 16);
      expect(fp(a.kopf), 'dfdf3eaccbfefb298c5a332a349ac4a291754a41bc677f0fc6520f3f5f2ada25');
      expect(fp(a.inhalt), '7f09d2cce020928d40fe2e618c8b0b39fd4d5f21f7df7a55a4963f71824dbc5e');
      t.vernichten();
    });

    test('Rundlauf; verschoben, andere Version oder verändert lässt sich nicht öffnen', () {
      final ak = AnhangKrypto(k);
      final t = k.neuerTresorschluessel(k.neueId(), 1);
      final eId = k.neueId();
      final aId = k.neueId();
      final datei = Uint8List.fromList(List.generate(10000, (i) => i % 251));
      final neu = ak.erstellen(t, eId, aId, name: 'Ausweis.pdf', typ: 'application/pdf', datei: datei);
      AnhangRoh roh({String? e, String? a, int v = 1, Uint8List? kopf}) =>
          AnhangRoh(id: a ?? aId, eintragId: e ?? eId, kopf: kopf ?? neu.kopf, schluesselVersion: v, groesse: neu.inhalt.length);

      final kopf = ak.kopfOeffnen(t, roh());
      expect([kopf.name, kopf.typ, kopf.groesse, kopf.bild], ['Ausweis.pdf', 'application/pdf', 10000, false]);
      expect(ak.inhaltOeffnen(t.tresorId, kopf, neu.inhalt), datei);
      // Der Server sieht den Namen nicht
      expect(utf8.decode(neu.kopf, allowMalformed: true).contains('Ausweis'), isFalse);

      expect(() => ak.kopfOeffnen(t, roh(e: k.neueId())), throwsA(isA<KryptoFehler>()), reason: 'anderer Eintrag');
      expect(() => ak.kopfOeffnen(t, roh(a: k.neueId())), throwsA(isA<KryptoFehler>()), reason: 'anderer Anhang');
      expect(() => ak.kopfOeffnen(t, roh(v: 2)), throwsA(isA<KryptoFehler>()), reason: 'andere Version');
      final kaputt = Uint8List.fromList(neu.kopf)..[40] ^= 1;
      expect(() => ak.kopfOeffnen(t, roh(kopf: kaputt)), throwsA(isA<KryptoFehler>()));
      final anderer = AnhangKopf(id: k.neueId(), eintragId: eId, name: '', typ: '', groesse: 0, schluessel: kopf.schluessel);
      expect(() => ak.inhaltOeffnen(t.tresorId, anderer, neu.inhalt), throwsA(isA<KryptoFehler>()), reason: 'Inhalt an anderen Anhang');
      t.vernichten();
    });

    test('Schlüsselwechsel: nur der Kopf neu, Dateischlüssel und Inhalt bleiben', () {
      final ich = k.neueKontoschluessel();
      final kontoId = k.neueId();
      final alt = k.neuerTresorschluessel(k.neueId(), 1);
      final eId = k.neueId();
      final aId = k.neueId();
      final neu = AnhangKrypto(k).erstellen(alt, eId, aId, name: 'a.txt', typ: 'text/plain', datei: utf8.encode('eins'));
      final roh = AnhangRoh(id: aId, eintragId: eId, kopf: neu.kopf, schluesselVersion: 1, groesse: neu.inhalt.length);
      final w = schluesselwechselVorbereiten(
          k: k, alt: alt, name: 'Persönlich', eintraege: const [], aktive: [k.oeffentlich(ich, kontoId)], ich: ich, meinKonto: kontoId, anhaenge: [roh]);
      final koepfe = (w.body['anhaenge'] as List).cast<Map<String, Object?>>();
      expect(koepfe.single['id'], aId);
      final k2 = AnhangKrypto(k).kopfOeffnen(w.neu, AnhangRoh(id: aId, eintragId: eId, kopf: ausB64(koepfe.single['kopf'] as String), schluesselVersion: 2, groesse: 0));
      expect(utf8.decode(AnhangKrypto(k).inhaltOeffnen(alt.tresorId, k2, neu.inhalt)), 'eins');
      // Ältere Server (ohne Anhänge): Feld fehlt ganz
      final ohne = schluesselwechselVorbereiten(
          k: k, alt: alt, name: 'P', eintraege: const [], aktive: [k.oeffentlich(ich, kontoId)], ich: ich, meinKonto: kontoId);
      expect(ohne.body.containsKey('anhaenge'), isFalse);
      w.neu.vernichten();
      ohne.neu.vernichten();
    });
  });

  group('mit Server', () {
    late FakeServer server;
    setUp(() => server = FakeServer());

    Future<TresorDienst> offen(String sub) async {
      final d = TresorDienst(krypto: k, api: server.als(sub), anmeldung: AppTestAnmeldung(), passkeys: Passkeys(), appSchluessel: TestAppSchluessel());
      await d.starten();
      d.einrichtungVorbereiten(parameter: schnell);
      await d.einrichtungAbschliessen();
      expect(d.phase, AppPhase.offen);
      return d;
    }

    test('anhängen, öffnen, löschen; der Server sieht nur Chiffrat; Sperren vergisst alles', () async {
      final d = await offen('anna');
      await d.speichern(null, Eintrag(titel: 'Pass'));
      final z = d.eintraege().single;
      final datei = Uint8List.fromList(utf8.encode('Passnummer X1234567'));
      final a = await d.anhangHochladen(z, name: 'pass.jpg', typ: 'image/jpeg', datei: datei);
      expect(d.anhaengeVon(z.id).map((x) => x.name), ['pass.jpg']);
      expect(a.bild, isTrue);
      expect(d.anhangBelegt, greaterThan(datei.length));

      final beimServer = server.anhaenge[d.tresorId]!.values.single;
      expect(utf8.decode(beimServer['inhalt'] as Uint8List, allowMalformed: true).contains('Passnummer'), isFalse);
      expect(await d.anhangLaden(a), datei);

      // Ein zweites Gerät sieht ihn nach dem Sync (Eintrag wurde beim Server angestossen)
      final stand = server.eintraege[d.tresorId]![z.id]!['aenderung'] as int;
      expect(stand, greaterThan(z.version), reason: 'Änderungszähler hochgezählt');

      d.sperren();
      expect(d.anhaengeVon(z.id), isEmpty);
      await d.mitAppEntsperren();
      expect(d.anhaengeVon(z.id).single.name, 'pass.jpg', reason: 'nach dem Entsperren wieder geladen');

      await d.anhangLoeschen(d.anhaengeVon(z.id).single);
      expect(d.anhaengeVon(z.id), isEmpty);
      expect(d.anhaengeImPapierkorb(z.id).single.name, 'pass.jpg');
      d.sperren();
      await d.mitAppEntsperren();
      final p = d.anhaengeImPapierkorb(z.id).single;
      expect(p.geloescht, isNotNull, reason: 'Papierkorb kommt vom Server');
      await d.anhangEndgueltigLoeschen(p);
      expect(d.anhaengeImPapierkorb(z.id), isEmpty);
      expect(server.anhaenge[d.tresorId], isEmpty);
    });

    test('Papierkorb: zählt für die Quote, zurückholen, endgültig gibt Platz frei', () async {
      final d = await offen('pia');
      await d.speichern(null, Eintrag(titel: 'Vertrag'));
      final z = d.eintraege().single;
      final a = await d.anhangHochladen(z, name: 'v.pdf', typ: 'application/pdf', datei: Uint8List(100));
      final belegt = d.anhangBelegt;
      await d.anhangLoeschen(a);
      expect(d.anhaengeVon(z.id), isEmpty);
      expect(d.anhaengeImPapierkorb(z.id), [a]);
      expect(d.anhangBelegt, belegt, reason: 'Papierkorb zählt mit');
      expect(server.anhaenge[d.tresorId]![a.id]!['geloescht'], isNotNull);
      await d.anhangWiederherstellen(a);
      expect(d.anhaengeVon(z.id).single.name, 'v.pdf');
      expect(server.anhaenge[d.tresorId]![a.id]!['geloescht'], isNull);
      await d.anhangLoeschen(a);
      await d.anhangEndgueltigLoeschen(a);
      expect(d.anhangBelegt, 0);
      expect(server.anhaenge[d.tresorId], isEmpty);
      // Eintrag im Papierkorb: Anhang nicht zurückholen
      final b = await d.anhangHochladen(z, name: 'w.pdf', typ: 'application/pdf', datei: Uint8List(10));
      await d.anhangLoeschen(b);
      server.eintraege[d.tresorId]![z.id]!['geloescht'] = DateTime.now().toUtc().toIso8601String();
      await expectLater(d.anhangWiederherstellen(b),
          throwsA(isA<StateError>().having((e) => e.message, 'Meldung', contains('Eintrag liegt im Papierkorb'))));
    });

    test('nach dem Entfernen: automatisch neu verschlüsselt (auch Papierkorb), neue Dateischlüssel', () async {
      final d = await offen('rita');
      await d.speichern(null, Eintrag(titel: 'Team'));
      final z = d.eintraege().single;
      final a1 = await d.anhangHochladen(z, name: 'eins.txt', typ: 'text/plain', datei: utf8.encode('eins'));
      final a2 = await d.anhangHochladen(z, name: 'zwei.txt', typ: 'text/plain', datei: utf8.encode('zwei'));
      await d.anhangLoeschen(a2);
      final alterSchluessel = Uint8List.fromList(a1.schluessel);
      final alteIds = {a1.id, a2.id};

      // Ein Mitglied wurde entfernt, dann der Schlüssel gewechselt: gleich danach im Hintergrund neu verschlüsselt.
      server.entfernt[d.tresorId!] = [d.kontoId!]; // nur der Name zählt hier
      final stand = <String>[];
      void merken() {
        final u = d.umschluesselung;
        if (u != null) stand.add('${u.fertig}/${u.alle}');
      }

      d.addListener(merken);
      await d.schluesselWechseln(d.tresorId!);
      await d.anhaengeUmschluesselnFertig;
      d.removeListener(merken);
      expect(server.ersetzt, 2);
      expect(stand, containsAllInOrder(['0/2', '1/2', '2/2']), reason: 'Fortschritt');
      expect(d.umschluesselung, isNull, reason: 'fertig: keine Anzeige mehr');
      expect(server.anhaenge[d.tresorId]!.keys.toSet().intersection(alteIds), isEmpty, reason: 'alte Chiffrate gelöscht');
      expect(d.tresore.firstWhere((t) => t.id == d.tresorId).anhaengeNeuVerschluesseln, 0);
      final neu1 = d.anhaengeVon(z.id).single;
      expect(neu1.name, 'eins.txt');
      expect(neu1.schluessel, isNot(alterSchluessel), reason: 'neuer Dateischlüssel');
      expect(utf8.decode(await d.anhangLaden(neu1)), 'eins');
      final neu2 = d.anhaengeImPapierkorb(z.id).single;
      expect(neu2.name, 'zwei.txt', reason: 'bleibt im Papierkorb');
      expect(utf8.decode(await d.anhangLaden(neu2)), 'zwei');
    });

    test('unterbrochen: Fehler mit «erneut versuchen», beim nächsten Entsperren fortgesetzt', () async {
      final d = await offen('udo');
      await d.speichern(null, Eintrag(titel: 'Team'));
      final z = d.eintraege().single;
      await d.anhangHochladen(z, name: 'a.txt', typ: 'text/plain', datei: utf8.encode('a'));
      await d.anhangHochladen(z, name: 'b.txt', typ: 'text/plain', datei: utf8.encode('b'));
      server.entfernt[d.tresorId!] = [d.kontoId!]; // nur der Name zählt hier
      server.ersetzenFehler = 1; // der zweite Anhang scheitert (Netz weg)
      await d.schluesselWechseln(d.tresorId!);
      await d.anhaengeUmschluesselnFertig;
      expect(server.ersetzt, 1);
      expect(d.umschluesselung?.fehler, isNotNull);
      expect(d.umschluesselung?.fertig, 1);
      expect(d.tresore.firstWhere((t) => t.id == d.tresorId).anhaengeNeuVerschluesseln, 1, reason: 'Server merkt sich, was offen ist');

      // Gerät gesperrt, später wieder entsperrt: setzt von selbst fort.
      server.ersetzenFehler = null;
      d.sperren();
      await d.mitAppEntsperren();
      await d.gruppenPflegen();
      await d.anhaengeUmschluesselnFertig;
      expect(server.ersetzt, 2);
      expect(d.umschluesselung, isNull);
      expect(server.anhaenge[d.tresorId]!.values.where((a) => a['neuVerschluesseln'] == true), isEmpty);
    });

    testWidgets('Tresorseite: Fortschritt beim Neu-Verschlüsseln, bei Fehler «Erneut versuchen»', (tester) async {
      late TresorDienst d;
      await tester.runAsync(() async {
        d = await offen('sina');
        await d.speichern(null, Eintrag(titel: 'Team'));
        await d.anhangHochladen(d.eintraege().single, name: 'a.txt', typ: 'text/plain', datei: utf8.encode('a'));
        server.entfernt[d.tresorId!] = [d.kontoId!]; // nur der Name zählt hier
        server.ersetzenFehler = 0;
        await d.schluesselWechseln(d.tresorId!);
        await d.anhaengeUmschluesselnFertig;
      });
      // Wie in der App (app.dart hört auf den Dienst und baut neu).
      await tester.pumpWidget(MaterialApp(home: ListenableBuilder(listenable: d, builder: (_, _) => TresorSeite(dienst: d))));
      await tester.pump();
      expect(find.textContaining('noch nicht neu verschlüsselt'), findsOneWidget);
      server.ersetzenFehler = null;
      await tester.runAsync(() async {
        await tester.tap(find.byKey(const Key('anhaenge-erneut')));
        await d.anhaengeUmschluesselnFertig;
      });
      await tester.pump();
      expect(server.ersetzt, 1);
      expect(find.textContaining('neu verschlüsselt'), findsNothing);
      await tester.pumpWidget(const SizedBox());
      await tester.pump(const Duration(seconds: 5));
    });

    test('Grenzen: zu gross und Quote mit verständlicher Meldung', () async {
      server.anhangMax = 1000;
      server.anhangQuote = 6000;
      final d = await offen('bea');
      await d.speichern(null, Eintrag(titel: 'Vertrag'));
      final z = d.eintraege().single;
      expect(d.anhangMax, 1000, reason: 'Grenze vom Server');
      await expectLater(d.anhangHochladen(z, name: 'gross.pdf', typ: 'application/pdf', datei: Uint8List(1001)),
          throwsA(isA<StateError>().having((e) => e.message, 'Meldung', contains('zu gross'))));
      await d.anhangHochladen(z, name: 'a.pdf', typ: 'application/pdf', datei: Uint8List(900));
      // je 4 KiB + Umschlag: der zweite passt nicht mehr in 6000 Byte
      await expectLater(d.anhangHochladen(z, name: 'b.pdf', typ: 'application/pdf', datei: Uint8List(900)),
          throwsA(isA<StateError>().having((e) => TresorDienst.fehlerText(e), 'Meldung', contains('kein Platz'))));
    });

    test('Schlüsselwechsel nimmt die Anhänge mit', () async {
      final d = await offen('cleo');
      await d.speichern(null, Eintrag(titel: 'Mit Datei'));
      final z = d.eintraege().single;
      await d.anhangHochladen(z, name: 'x.txt', typ: 'text/plain', datei: utf8.encode('geheim'));
      await d.schluesselWechseln(d.tresorId!);
      expect(server.tresore[d.tresorId]!['version'], 2);
      expect(server.anhaenge[d.tresorId]!.values.single['schluesselVersion'], 2);
      final a = d.anhaengeVon(z.id).single;
      expect(a.kaputt, isFalse);
      expect(utf8.decode(await d.anhangLaden(a)), 'geheim');
    });

    test('älterer Server ohne Anhänge: App blendet sie aus, Einträge gehen weiter', () async {
      server.anhaengeAn = false;
      final d = await offen('dora');
      await d.speichern(null, Eintrag(titel: 'Alt'));
      expect(d.anhaengeMoeglich, isFalse);
      expect(d.eintraege().single.eintrag!.titel, 'Alt');
    });

    testWidgets('Eintragsseite zeigt die Anhänge; mit «Lesen» ohne Löschen', (tester) async {
      late TresorDienst d;
      late String aId;
      await tester.runAsync(() async {
        d = await offen('emil');
        await d.speichern(null, Eintrag(titel: 'Bank'));
        aId = (await d.anhangHochladen(d.eintraege().single, name: 'vertrag.pdf', typ: 'application/pdf', datei: Uint8List(2048))).id;
      });
      await tester.pumpWidget(MaterialApp(home: EintragSeite(dienst: d, zustand: d.eintraege().single)));
      await tester.pump();
      await tester.scrollUntilVisible(find.byKey(Key('anhang-$aId')), 200, scrollable: find.byType(Scrollable).first);
      expect(find.text('vertrag.pdf'), findsOneWidget);
      expect(find.textContaining('2 KB'), findsOneWidget);
      expect(find.byKey(const Key('anhang-hinzufuegen')), findsOneWidget);
      expect(find.byKey(Key('anhang-loeschen-$aId')), findsOneWidget);

      // Löschen: in den Papierkorb, dort zurückholen
      await tester.ensureVisible(find.byKey(Key('anhang-loeschen-$aId')));
      await tester.pump();
      await tester.tap(find.byKey(Key('anhang-loeschen-$aId')));
      await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 50)));
      await tester.pump();
      expect(find.byKey(Key('anhang-$aId')), findsNothing);
      await tester.scrollUntilVisible(find.byKey(const Key('anhang-papierkorb')), 200, scrollable: find.byType(Scrollable).first);
      await tester.tap(find.byKey(const Key('anhang-papierkorb')));
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.byKey(Key('anhang-zurueck-$aId')));
      await tester.pump();
      expect(find.byKey(Key('anhang-geloescht-$aId')), findsOneWidget);
      expect(find.byKey(Key('anhang-endgueltig-$aId')), findsOneWidget);
      await tester.tap(find.byKey(Key('anhang-zurueck-$aId')));
      await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 50)));
      await tester.pump();
      expect(find.byKey(const Key('anhang-papierkorb')), findsNothing);

      await tester.pumpWidget(MaterialApp(home: EintragSeite(key: UniqueKey(), dienst: d, zustand: d.eintraege().single, nurLesen: true)));
      await tester.pump();
      await tester.scrollUntilVisible(find.byKey(Key('anhang-$aId')), 200, scrollable: find.byType(Scrollable).first);
      expect(find.byKey(const Key('anhang-hinzufuegen')), findsNothing);
      expect(find.byKey(Key('anhang-loeschen-$aId')), findsNothing);

      // Neuer Eintrag: erst speichern
      await tester.pumpWidget(MaterialApp(home: EintragSeite(key: UniqueKey(), dienst: d)));
      await tester.pump();
      expect(find.textContaining('nach dem ersten Speichern'), findsOneWidget);
    });
  });
}
