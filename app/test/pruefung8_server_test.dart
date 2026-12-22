// SPDX-License-Identifier: GPL-3.0-or-later
//
// Achte Prüfung 12/2026, Teile der App (Regressionstests, gegen den FakeServer, der wie der
// Server seit dieser Prüfung prüft):
// A1: Widerrufen (und Zurücknehmen) nur nach frischer Anmeldung und mit Signatur des Admins über
//     Konto, Admin, Zeit und Schlüssel – vorher genügte ein Aufruf mit dem Zugangstoken.
// A4: Die nonce der frischen Anmeldung beim Bestätigen enthält Zufall (je Anlauf anders) und gilt
//     beim Server nur einmal – vorher war sie fest (Konto und Schlüssel).
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_passwort/dienste/anmeldung.dart';
import 'package:rosenweg_passwort/dienste/api.dart';
import 'package:rosenweg_passwort/dienste/dienst_pin.dart';
import 'package:rosenweg_passwort/dienste/gruppen.dart';
import 'package:rosenweg_passwort/dienste/passkey.dart';
import 'package:rosenweg_passwort/dienste/tresor_dienst.dart';
import 'package:sodium/sodium_sumo.dart';

import 'fake_server.dart';

const schnell = Argon2Parameter(ops: 1, mem: 8 * 1024 * 1024);

/// Wie die App auf dem Computer: die frische Anmeldung kehrt gleich zurück (ID-Token `id-token-NONCE`).
class SofortAnmeldung implements Anmeldung {
  final nonces = <String>[];
  final auftraege = <String>[];
  ({String auftrag, String idToken})? _frisch;

  @override
  bool get bleibtInApp => true;
  @override
  Future<bool> beimStart() async => true;
  @override
  Future<void> anmelden({String? nonce, String? auftrag, int? maxAlter}) async {}
  @override
  Future<String?> zugangsToken() async => 't';
  @override
  void abmelden() {}
  @override
  Future<void> frischAnmelden({required String nonce, required String auftrag}) async {
    nonces.add(nonce);
    auftraege.add(auftrag);
    _frisch = (auftrag: auftrag, idToken: 'id-token-$nonce');
  }

  @override
  ({String auftrag, String idToken})? frischeAnmeldungAbholen() {
    final f = _frisch;
    _frisch = null;
    return f;
  }

  @override
  dynamic noSuchMethod(Invocation i) => super.noSuchMethod(i);
}

void main() {
  late Krypto k;
  late FakeServer server;
  late (Kontoschluessel, OeffentlicheSchluessel) dienst;

  setUpAll(() async => k = Krypto(await SodiumSumoInit.init()));

  setUp(() {
    server = FakeServer();
    final ks = k.neueKontoschluessel();
    final o = k.oeffentlich(ks, k.neueId());
    dienst = (ks, o);
    server.konten[o.kontoId] = {
      'id': o.kontoId, 'name': 'Rosenweg Tresor-Dienst', 'art': 'dienst',
      'boxPublic': b64(o.box), 'signPublic': b64(o.sign), 'signatur': b64(o.signatur),
    };
    server.bestaetigungen[o.kontoId] = {'zweck': 'dienst', 'angefragt': '2026-12-20T09:00:00Z'};
  });

  Future<(TresorDienst, SofortAnmeldung)> admin(String sub, {DienstPin? pin}) async {
    server.admins.add(sub);
    final a = SofortAnmeldung();
    final d = TresorDienst(krypto: k, api: server.als(sub), anmeldung: a, passkeys: Passkeys(), dienstPin: pin ?? DienstPin.schluessel(dienst.$2));
    await d.kontoLaden();
    d.einrichtungVorbereiten(parameter: schnell);
    await d.einrichtungAbschliessen();
    return (d, a);
  }

  OeffentlicheSchluessel oeffentlich(TresorDienst p) {
    final j = server.konten[p.kontoId]!;
    return OeffentlicheSchluessel(
        kontoId: p.kontoId!, box: ausB64(j['boxPublic'] as String), sign: ausB64(j['signPublic'] as String), signatur: ausB64(j['signatur'] as String));
  }

  String zufallAus(String auftrag) => (jsonDecode(auftrag) as Map<String, dynamic>)['zufall'] as String;

  test('A4: nonce beim Bestätigen mit Zufall, je Anlauf anders; ein wiederholtes ID-Token gilt nicht', () async {
    final (anna, a) = await admin('anna');
    final offen = (await anna.bestaetigungenLaden()).single;
    await anna.bestaetigenStarten(offen);
    expect(anna.dienstMeldung, contains('bestätigt'));
    final o = dienst.$2;
    final z = zufallAus(a.auftraege.single);
    expect(a.nonces.single, bestaetigungNonce(o.kontoId, o.box, o.sign, z));
    expect(z.length, greaterThanOrEqualTo(22));
    // Derselbe Admin nochmals (Bestätigung zurückgesetzt): andere nonce.
    server.bestaetigungen[o.kontoId] = {'zweck': 'dienst', 'angefragt': '2026-12-21T09:00:00Z'};
    await anna.bestaetigenStarten((await anna.bestaetigungenLaden()).single);
    expect(a.nonces, hasLength(2));
    expect(a.nonces[1], isNot(a.nonces[0]), reason: 'nicht mehr nur Konto und Schlüssel');
    // Der Server nimmt dasselbe ID-Token mit demselben Zufall nicht zweimal.
    server.bestaetigungen[o.kontoId] = {'zweck': 'dienst', 'angefragt': '2026-12-22T09:00:00Z'};
    await expectLater(
      server.als('anna').bestaetigen(o.kontoId, b64(Uint8List(64)), 'id-token-${a.nonces[1]}', zufallAus(a.auftraege[1])),
      throwsA(isA<AntwortFehler>().having((e) => e.body['grund'], 'grund', 'schon_verwendet')),
    );
  });

  test('A1: Widerrufen nur nach frischer Anmeldung, mit Signatur über Zeit und Schlüssel', () async {
    final (anna, a) = await admin('anna');
    await anna.bestaetigenStarten((await anna.bestaetigungenLaden()).single);
    final o = dienst.$2;
    final b = (await anna.bestaetigungenLaden()).single;
    await anna.widerrufenStarten(b);
    expect(a.nonces.last, widerrufNonce(o.kontoId, o.box, o.sign, zufallAus(a.auftraege.last)));
    expect(anna.dienstMeldung, contains('widerrufen'));
    final w = server.widerrufe.single;
    expect([w.admin, w.konto, w.zurueck], [anna.kontoId, o.kontoId, false]);
    expect(k.widerrufPruefen(oeffentlich(anna), o, w.zeit, ausB64(w.signatur)), isTrue);
    expect(k.widerrufPruefen(oeffentlich(anna), o, w.zeit, ausB64(w.signatur), zurueck: true), isFalse);
    expect(DateTime.parse(w.zeit).isUtc, isTrue);
    expect(server.bestaetigungen[o.kontoId]!['widerrufen'], isNotNull);

    // Rücknahme: eigener Zweck, eigene nonce, ebenfalls signiert.
    await anna.widerrufenStarten((await anna.bestaetigungenLaden()).single, zurueck: true);
    expect(a.nonces.last, widerrufNonce(o.kontoId, o.box, o.sign, zufallAus(a.auftraege.last), zurueck: true));
    final z = server.widerrufe.last;
    expect(z.zurueck, isTrue);
    expect(k.widerrufPruefen(oeffentlich(anna), o, z.zeit, ausB64(z.signatur), zurueck: true), isTrue);
    expect(server.bestaetigungen[o.kontoId]!['widerrufen'], isNull);
    expect(anna.dienstMeldung, contains('zurückgenommen'));
  });

  test('A1: Zurücknehmen nur für den eingebauten Tresor-Dienst', () async {
    final (anna, a) = await admin('anna', pin: DienstPin.schluessel(k.oeffentlich(k.neueKontoschluessel(), k.neueId())));
    server.bestaetigungen[dienst.$2.kontoId]!['widerrufen'] = '2026-12-22T09:00:00Z';
    final b = (await anna.bestaetigungenLaden()).single;
    await expectLater(anna.widerrufenStarten(b, zurueck: true), throwsA(isA<KryptoFehler>()));
    expect(a.nonces, isEmpty, reason: 'gar nicht erst anmelden');
    expect(server.widerrufe, isEmpty);
  });
}
