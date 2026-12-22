// SPDX-License-Identifier: GPL-3.0-or-later
//
// Admin-Liste des Tresor-Dienstes (App 0.7.2): Die App prüft selbst, ob der eigene
// Admin-Schlüssel beim Dienst verankert ist. Gemeinsamer Testvektor mit dem Server
// (server/test/admin-liste-vektor.json, server/test/admin-liste.test.js).
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_passwort/dienste/admin_liste.dart';
import 'package:rosenweg_passwort/dienste/anmeldung.dart';
import 'package:rosenweg_passwort/dienste/dienst_pin.dart';
import 'package:rosenweg_passwort/dienste/passkey.dart';
import 'package:rosenweg_passwort/dienste/tresor_dienst.dart';
import 'package:rosenweg_passwort/seiten/dienst_seite.dart';
import 'package:sodium/sodium_sumo.dart';

import 'fake_server.dart';

const schnell = Argon2Parameter(ops: 1, mem: 8 * 1024 * 1024);

class _Anmeldung implements Anmeldung {
  @override
  bool get bleibtInApp => false;
  @override
  Future<bool> beimStart() async => true;
  @override
  Future<void> anmelden({String? nonce, String? auftrag, int? maxAlter}) async {}
  @override
  Future<String?> zugangsToken() async => 't';
  @override
  void abmelden() {}
  @override
  Future<void> frischAnmelden({required String nonce, required String auftrag}) async {}
  @override
  ({String auftrag, String idToken})? frischeAnmeldungAbholen() => null;
}

void main() {
  late SodiumSumo sodium;
  late Krypto k;
  final v = jsonDecode(File('../server/test/admin-liste-vektor.json').readAsStringSync()) as Map<String, dynamic>;
  final vd = v['dienst'] as Map<String, dynamic>;
  final vListe = v['liste'] as Map<String, dynamic>;
  final vAdmins = (v['admins'] as List).cast<Map<String, dynamic>>();

  setUpAll(() async {
    sodium = await SodiumSumoInit.init();
    k = Krypto(sodium);
  });

  Map<String, dynamic> dienstJson() =>
      {'kontoId': vd['kontoId'], 'boxPublic': vd['box'], 'signPublic': vd['sign'], 'signatur': vd['signatur']};
  final pin = DienstPin('pruefcode:${vd['pruefcode']}');
  Map<String, dynamic> kopie(Map<String, dynamic> m) => jsonDecode(jsonEncode(m)) as Map<String, dynamic>;
  OeffentlicheSchluessel adminSchluessel(int i) =>
      k.oeffentlich(k.kontoschluesselAus(ausHex(vAdmins[i]['geheimnis'] as String)), vAdmins[i]['kontoId'] as String);
  AdminPruefung pruefen({
    Map<String, dynamic>? liste,
    bool ohneListe = false,
    List<Map<String, dynamic>> angaben = const [],
    Map<String, dynamic>? dienst,
    String? meinKonto,
    OeffentlicheSchluessel? meine,
    bool gesperrt = false,
  }) {
    final m = gesperrt ? null : meine ?? adminSchluessel(0);
    return adminListePruefen(k,
        dienst: dienst ?? dienstJson(),
        antwort: ohneListe ? null : {'liste': liste ?? kopie(vListe), 'angaben': angaben},
        pin: pin,
        meinKonto: gesperrt ? null : meinKonto ?? m!.kontoId,
        meine: m);
  }

  group('Testvektor (gleich wie der Server)', () {
    test('Schlüssel, Prüfcode, Text und Signatur', () {
      final dk = k.kontoschluesselAus(ausHex(vd['geheimnis'] as String));
      final d = k.oeffentlich(dk, vd['kontoId'] as String);
      expect(b64(d.box), vd['box']);
      expect(b64(d.sign), vd['sign']);
      expect(k.pruefcodeVon(d), vd['pruefcode']);
      for (var i = 0; i < vAdmins.length; i++) {
        final o = adminSchluessel(i);
        expect(b64(o.box), (vListe['admins'] as List)[i]['box']);
        expect(b64(o.sign), (vListe['admins'] as List)[i]['sign']);
      }
      final admins = [
        for (final a in (vListe['admins'] as List).cast<Map<String, dynamic>>())
          VerankerterAdmin(sub: a['sub'] as String, kontoId: a['kontoId'] as String, box: ausB64(a['box'] as String), sign: ausB64(a['sign'] as String)),
      ];
      final text = adminListeText(dienstKonto: vListe['dienstKonto'] as String, version: vListe['version'] as int, zeit: vListe['zeit'] as String, admins: admins);
      expect(hex(text), v['text']);
      final sig = sodium.crypto.sign.detached(message: text, secretKey: dk.sign.secretKey);
      expect(b64(sig), vListe['signatur'], reason: 'Ed25519 ist deterministisch: gleiche Signatur wie libsodium.js');
      expect(adminListeSignaturOk(k, d.sign, vListe, ausB64(vListe['signatur'] as String)), isTrue);
    });
  });

  group('adminListePruefen', () {
    test('eigener Schlüssel verankert → grün, mit Liste', () {
      final p = pruefen(angaben: [{'kontoId': vAdmins[0]['kontoId'], 'name': 'Anna', 'ich': true}, {'kontoId': vAdmins[1]['kontoId'], 'name': 'Bert'}]);
      expect(p.stand, AdminPruefStand.gut);
      expect(p.text, contains('richtig hinterlegt'));
      expect(p.admins.map((a) => a.name), ['Anna', 'Bert']);
      expect(p.admins[1].sub, 'präsident|ü');
      expect(p.version, 3);
      expect(pruefen(meine: adminSchluessel(1)).stand, AdminPruefStand.gut);
    });

    test('anderer Schlüssel für mein Konto → rot «anderer Schlüssel»', () {
      final fremd = k.oeffentlich(k.neueKontoschluessel(), vAdmins[0]['kontoId'] as String);
      final p = pruefen(meine: fremd);
      expect(p.stand, AdminPruefStand.anderer);
      expect(p.text, contains('anderer Schlüssel'));
      expect(p.gut, isFalse);
    });

    test('nicht verankert; gleiche Person mit anderem Konto → anderer Schlüssel', () {
      final ich = k.oeffentlich(k.neueKontoschluessel(), k.neueId());
      expect(pruefen(meine: ich).stand, AdminPruefStand.nichtVerankert);
      expect(pruefen(meine: ich, angaben: [{'ich': true}, {}]).stand, AdminPruefStand.anderer);
    });

    test('Fälschungen → rot «nicht signiert»', () {
      AdminPruefStand mit(void Function(Map<String, dynamic> l) f) {
        final l = kopie(vListe);
        f(l);
        return pruefen(liste: l).stand;
      }

      // Server tauscht meinen Schlüssel in der Liste gegen meinen (falschen) aus: bleibt rot,
      // auch wenn er genau meine Schlüssel einsetzt (Signatur passt nicht mehr).
      final ich = k.oeffentlich(k.neueKontoschluessel(), k.neueId());
      final l = kopie(vListe);
      (l['admins'] as List)[0]
        ..['kontoId'] = ich.kontoId
        ..['box'] = b64(ich.box)
        ..['sign'] = b64(ich.sign);
      expect(pruefen(liste: l, meine: ich).stand, AdminPruefStand.signatur);

      expect(mit((l) => (l['admins'] as List)[0]['sign'] = (l['admins'] as List)[1]['sign']), AdminPruefStand.signatur);
      expect(mit((l) => (l['admins'] as List)[0]['sub'] = 'jemand'), AdminPruefStand.signatur);
      expect(mit((l) => (l['admins'] as List).removeAt(1)), AdminPruefStand.signatur);
      expect(mit((l) => l['version'] = 4), AdminPruefStand.signatur);
      expect(mit((l) => l['zeit'] = '2026-12-22T10:15:31.123Z'), AdminPruefStand.signatur);
      expect(mit((l) => l['dienstKonto'] = k.neueId()), AdminPruefStand.signatur);
      // fehlende, leere oder kaputte Signatur
      expect(mit((l) => l.remove('signatur')), AdminPruefStand.signatur);
      expect(mit((l) => l['signatur'] = ''), AdminPruefStand.signatur);
      expect(mit((l) => l['signatur'] = b64(Uint8List(64))), AdminPruefStand.signatur);
      expect(mit((l) => l['admins'] = 'kaputt'), AdminPruefStand.signatur);
    });

    test('mit einem fremden Schlüssel signiert → rot', () {
      final fremd = k.neueKontoschluessel();
      final l = kopie(vListe);
      final admins = [
        for (final a in (l['admins'] as List).cast<Map<String, dynamic>>())
          VerankerterAdmin(sub: a['sub'] as String, kontoId: a['kontoId'] as String, box: ausB64(a['box'] as String), sign: ausB64(a['sign'] as String)),
      ];
      final text = adminListeText(dienstKonto: l['dienstKonto'] as String, version: l['version'] as int, zeit: l['zeit'] as String, admins: admins);
      l['signatur'] = b64(sodium.crypto.sign.detached(message: text, secretKey: fremd.sign.secretKey));
      expect(pruefen(liste: l).stand, AdminPruefStand.signatur);
      // … auch wenn der Server den fremden Schlüssel als Dienst ausgibt: der eingebaute Pin passt nicht
      final fo = k.oeffentlich(fremd, vd['kontoId'] as String);
      final fremderDienst = {'kontoId': fo.kontoId, 'boxPublic': b64(fo.box), 'signPublic': b64(fo.sign), 'signatur': b64(fo.signatur)};
      expect(pruefen(liste: l, dienst: fremderDienst).stand, AdminPruefStand.dienst);
    });

    test('keine Liste, kein Dienst, gesperrt', () {
      expect(pruefen(ohneListe: true).stand, AdminPruefStand.keineListe);
      expect(pruefen(ohneListe: true).gut, isFalse);
      expect(adminListePruefen(k, dienst: null, antwort: null, pin: pin, meinKonto: 'x', meine: null).stand, AdminPruefStand.dienst);
      final p = pruefen(gesperrt: true);
      expect(p.stand, AdminPruefStand.gesperrt);
      expect(p.admins, hasLength(2), reason: 'Liste zeigt sie trotzdem');
    });
  });

  group('TresorDienst und Seite Tresor-Dienst', () {
    late FakeServer server;
    late Kontoschluessel dienstK;
    late OeffentlicheSchluessel dienstO;

    setUp(() {
      server = FakeServer();
      dienstK = k.neueKontoschluessel();
      dienstO = k.oeffentlich(dienstK, k.neueId());
      server.konten[dienstO.kontoId] = {
        'id': dienstO.kontoId, 'name': 'Rosenweg Tresor-Dienst', 'art': 'dienst',
        'boxPublic': b64(dienstO.box), 'signPublic': b64(dienstO.sign), 'signatur': b64(dienstO.signatur),
      };
      server.bestaetigungen[dienstO.kontoId] = {'zweck': 'dienst', 'angefragt': '2026-12-20T09:00:00Z', 'bestaetigt': '2026-12-21T09:00:00Z'};
    });

    Future<TresorDienst> admin(String sub) async {
      server.admins.add(sub);
      final d = TresorDienst(krypto: k, api: server.als(sub), anmeldung: _Anmeldung(), passkeys: Passkeys(), dienstPin: DienstPin.schluessel(dienstO));
      await d.kontoLaden();
      d.einrichtungVorbereiten(parameter: schnell);
      await d.einrichtungAbschliessen();
      return d;
    }

    OeffentlicheSchluessel schluessel(TresorDienst d) {
      final j = server.konten[d.kontoId]!;
      return OeffentlicheSchluessel(kontoId: d.kontoId!, box: ausB64(j['boxPublic'] as String), sign: ausB64(j['signPublic'] as String),
          signatur: ausB64(j['signatur'] as String));
    }

    /// Wie der Tresor-Dienst: Liste signieren und beim Server ablegen.
    void veroeffentlichen(List<(String, OeffentlicheSchluessel)> admins, {Kontoschluessel? mit, int version = 1}) {
      final l = <String, dynamic>{
        'dienstKonto': dienstO.kontoId, 'version': version, 'zeit': '2026-12-22T10:00:00.000Z',
        'admins': [for (final (sub, o) in admins) {'sub': sub, 'kontoId': o.kontoId, 'box': b64(o.box), 'sign': b64(o.sign)}],
      };
      final text = adminListeText(dienstKonto: dienstO.kontoId, version: version, zeit: l['zeit'] as String, admins: [
        for (final (sub, o) in admins) VerankerterAdmin(sub: sub, kontoId: o.kontoId, box: o.box, sign: o.sign),
      ]);
      l['signatur'] = b64(sodium.crypto.sign.detached(message: text, secretKey: (mit ?? dienstK).sign.secretKey));
      server.adminListe = l;
    }

    test('grün mit eigenem Schlüssel, rot bei fehlender Liste oder anderem Schlüssel', () async {
      final anna = await admin('anna');
      final bert = await admin('bert');
      final status = await server.als('anna').dienstStatus();
      expect(anna.dienstPasst(status!), isTrue);

      expect((await anna.adminPruefungLaden(status)).stand, AdminPruefStand.keineListe);
      veroeffentlichen([('anna', schluessel(anna))]);
      expect((await anna.adminPruefungLaden(status)).stand, AdminPruefStand.gut);
      expect((await bert.adminPruefungLaden(status)).stand, AdminPruefStand.nichtVerankert);
      // Für bert ist ein anderer Schlüssel verankert (z. B. vom Server untergeschoben, bevor N4 behoben war)
      final falsch = k.oeffentlich(k.neueKontoschluessel(), bert.kontoId!);
      veroeffentlichen([('anna', schluessel(anna)), ('bert', falsch)], version: 2);
      expect((await bert.adminPruefungLaden(status)).stand, AdminPruefStand.anderer);
      // Liste mit einem fremden Schlüssel signiert
      veroeffentlichen([('anna', schluessel(anna))], mit: k.neueKontoschluessel(), version: 3);
      expect((await anna.adminPruefungLaden(status)).stand, AdminPruefStand.signatur);
      // Gesperrt: kein eigener Schlüssel zur Hand
      veroeffentlichen([('anna', schluessel(anna))]);
      anna.sperren();
      expect((await anna.adminPruefungLaden(status)).stand, AdminPruefStand.gesperrt);
    });

    test('Dritte Prüfung: ältere (gültig signierte) Liste als «veraltete Liste» rot', () async {
      final anna = await admin('anna');
      final status = await server.als('anna').dienstStatus();
      veroeffentlichen([('anna', schluessel(anna))], version: 3);
      expect((await anna.adminPruefungLaden(status!)).stand, AdminPruefStand.gut);
      // Server spielt Version 2 ein (z. B. vor dem Entzug eines Admins)
      final falsch = k.oeffentlich(k.neueKontoschluessel(), k.neueId());
      veroeffentlichen([('anna', schluessel(anna)), ('mallory', falsch)], version: 2);
      final p = await anna.adminPruefungLaden(status);
      expect(p.stand, AdminPruefStand.veraltet);
      expect(p.text, contains('Veraltete Liste'));
      expect(p.text, contains('Version 3'));
      // Gleiche Version, anderer Inhalt: ebenfalls verdächtig
      veroeffentlichen([('anna', schluessel(anna)), ('mallory', falsch)], version: 3);
      expect((await anna.adminPruefungLaden(status)).stand, AdminPruefStand.veraltet);
      // Neuere Liste: wieder gut
      veroeffentlichen([('anna', schluessel(anna))], version: 4);
      expect((await anna.adminPruefungLaden(status)).stand, AdminPruefStand.gut);
    });

    testWidgets('Seite zeigt das grüne Häkchen, die Admins mit Namen und den Dienst-Code klar beschriftet', (tester) async {
      late TresorDienst anna;
      await tester.runAsync(() async {
        anna = await admin('anna');
        veroeffentlichen([('anna', schluessel(anna))]);
      });
      await tester.pumpWidget(MaterialApp(home: DienstSeite(dienst: anna)));
      await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 200)));
      await tester.pump();
      expect(find.byKey(const Key('admin-pruefung-gut')), findsOneWidget);
      expect(find.text('Dein Admin-Schlüssel ist beim Tresor-Dienst richtig hinterlegt.'), findsOneWidget);
      expect(find.text('Person anna (du)'), findsOneWidget);
      expect(find.byKey(const Key('dienst-pin-gut')), findsOneWidget);
      expect(find.textContaining('Code des Tresor-Dienstes – nur beim Einrichten'), findsOneWidget);

      // Fremd signiert → rot
      await tester.runAsync(() async => veroeffentlichen([('anna', schluessel(anna))], mit: k.neueKontoschluessel()));
      await tester.tap(find.byIcon(Icons.sync));
      await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 200)));
      await tester.pump();
      expect(find.byKey(const Key('admin-pruefung-signatur')), findsOneWidget);
      await tester.pumpWidget(const SizedBox());
    });
  });
}
