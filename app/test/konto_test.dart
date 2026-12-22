// SPDX-License-Identifier: GPL-3.0-or-later
//
// Entsperren mit dem Rosenweg-Konto aus Sicht der App: Konto-Hülle nach dem
// Entsperren anlegen, nach frischer Anmeldung entsperren, nicht frisch genug,
// Gerät entfernt, Freigabe eines neuen Geräts (auch mit einem Server, der
// Schlüssel tauscht) und eine offene Bestätigung, die die Anmeldung überlebt.
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_passwort/dienste/anmeldung.dart';
import 'package:rosenweg_passwort/dienste/dienst_pin.dart';
import 'package:rosenweg_passwort/dienste/geraeteschluessel.dart';
import 'package:rosenweg_passwort/dienste/gruppen.dart';
import 'package:rosenweg_passwort/dienste/konto.dart';
import 'package:rosenweg_passwort/dienste/passkey.dart';
import 'package:rosenweg_passwort/dienste/tresor_dienst.dart';
import 'package:sodium/sodium_sumo.dart';

import 'fake_server.dart';

const schnell = Argon2Parameter(ops: 1, mem: 8 * 1024 * 1024);

/// Anmeldung ohne Browser: merkt sich, wie zu authentik gegangen wurde, und
/// liefert nach einem «Seitenwechsel» (starten) Auftrag und ID-Token.
class TestAnmeldung implements Anmeldung {
  @override
  bool get bleibtInApp => false;
  String? art; // 'anmelden' oder 'frisch'
  String? nonce;
  String? auftrag;
  int? maxAlter;
  bool zurueck = false;

  @override
  Future<bool> beimStart() async => true;
  @override
  Future<void> anmelden({String? nonce, String? auftrag, int? maxAlter}) async {
    art = 'anmelden';
    this.nonce = nonce;
    this.auftrag = auftrag;
    this.maxAlter = maxAlter;
  }

  @override
  Future<void> frischAnmelden({required String nonce, required String auftrag}) async {
    art = 'frisch';
    this.nonce = nonce;
    this.auftrag = auftrag;
    maxAlter = null;
  }

  @override
  Future<String?> zugangsToken() async => 't';
  @override
  void abmelden() {}
  @override
  ({String auftrag, String idToken})? frischeAnmeldungAbholen() {
    if (!zurueck || auftrag == null) return null;
    zurueck = false;
    return (auftrag: auftrag!, idToken: 'id-token-$nonce');
  }
}

/// Geräteschlüssel im Speicher statt WebCrypto/IndexedDB (gleiche Rolle:
/// der Schlüssel verlässt dieses Objekt nie).
class TestGeraeteSchluessel implements GeraeteSchluessel {
  TestGeraeteSchluessel(this.k, {this.vorgabe});
  final Krypto k;
  SecureKey? _schluessel;
  GespeicherteHuelle? _huelle;

  /// Antwort auf «persönliches Gerät?» für Konten ohne eigene Antwort (null = fragen).
  final bool? vorgabe;
  final Map<String, bool> antworten = {};

  @override
  Future<bool?> persoenlich(String kontoId) async => antworten[kontoId] ?? vorgabe;
  @override
  Future<void> persoenlichSetzen(String kontoId, bool wert) async => antworten[kontoId] = wert;

  @override
  bool get verfuegbar => true;
  @override
  String get geraetName => 'Testbrowser';
  @override
  Future<GespeicherteHuelle?> laden() async => _huelle;
  @override
  Future<Uint8List> einpacken({required String kontoId, required String geraetId, required Uint8List innen, required Uint8List aad}) async {
    _schluessel = k.neuerSchluessel();
    _huelle = GespeicherteHuelle(kontoId: kontoId, geraetId: geraetId);
    return k.verschluesseln(_schluessel!, innen, aad);
  }

  @override
  Future<Uint8List> auspacken({required String geraetId, required Uint8List aussen, required Uint8List aad}) async {
    if (_schluessel == null || _huelle?.geraetId != geraetId) throw GeraeteSchluesselFehler('Kein passender Schlüssel.');
    try {
      return k.entschluesseln(_schluessel!, aussen, aad);
    } on KryptoFehler {
      throw GeraeteSchluesselFehler('Die Hülle dieses Geräts lässt sich nicht öffnen.');
    }
  }

  @override
  Future<void> vergessen() async {
    _schluessel = null;
    _huelle = null;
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

  /// Ein Browser einer Person (eigener Geräteschlüssel, eigene Anmeldung).
  /// [persoenlich]: schon beantwortet, ob es ein persönliches Gerät ist (null = die App fragt).
  ({TresorDienst d, TestAnmeldung a, TestGeraeteSchluessel g}) browser(String sub, {bool? persoenlich = true, TestGeraeteSchluessel? g, DienstPin pin = DienstPin.vorgabe}) {
    final a = TestAnmeldung();
    g ??= TestGeraeteSchluessel(k, vorgabe: persoenlich);
    final d = TresorDienst(krypto: k, api: server.als(sub), anmeldung: a, passkeys: Passkeys(), geraeteSchluessel: g, dienstPin: pin);
    return (d: d, a: a, g: g);
  }

  Future<String> einrichten(TresorDienst d) async {
    await d.kontoLaden();
    final code = d.einrichtungVorbereiten(parameter: schnell);
    await d.einrichtungAbschliessen();
    return code;
  }

  test('nonce wie beim Server', () {
    // Wert aus server/lib/konto.js entsperrenNonce
    expect(entsperrenNonce('0c7f9b1e-2d3a-4b5c-8d6e-7f8091a2b3c4', 'abcdefghijklmnopqrstuvwxyz012345'),
        'WN_2wHGDsG-pMUiPRJmOpGWaufVzP_rO4smNbJ_NHYM');
  });

  test('Auftrag übersteht die Anmeldung, Bestätigungen sind kein Konto-Auftrag', () {
    final a = KontoAuftrag(geraetId: 'g', zufall: 'z', bestaetigung: (auftrag: '{"konto":"x"}', idToken: 'i'));
    final b = KontoAuftrag.aus(a.toJson())!;
    expect([b.geraetId, b.zufall, b.bestaetigung?.auftrag, b.bestaetigung?.idToken], ['g', 'z', '{"konto":"x"}', 'i']);
    expect(KontoAuftrag.aus('{"konto":"x","zweck":"dienst"}'), isNull);
    expect(KontoAuftrag.aus('kein json'), isNull);
  });

  test('Hülle nach dem Entsperren, danach mit frischer Anmeldung entsperren', () async {
    final b = browser('stefan');
    final code = await einrichten(b.d);
    expect(b.d.phase, AppPhase.offen);
    // persönliches Gerät: nach der Einrichtung gleich angelegt, ohne Frage
    final gId = b.d.diesesGeraet;
    expect(gId, isNotNull);
    expect(b.d.geraetFrage, isFalse);
    final g = server.geraete[b.d.kontoId]!.single;
    expect(g['art'], 'konto');
    expect(g['name'], 'Testbrowser');
    expect((await server.als('stefan').ich())['geraete'].single.containsKey('serverHaelfte'), isFalse);

    // Server allein (äussere Hülle + Serverhälfte) kann nicht öffnen
    final s = SecureKey.fromList(sodium, ausB64(g['serverHaelfte'] as String));
    expect(() => k.vonKontoHuelle(ausB64(g['umschlag'] as String), s, b.d.kontoId!, gId!), throwsA(isA<KryptoFehler>()));
    // Gerät allein (ohne Serverhälfte) auch nicht
    final innen = await b.g.auspacken(geraetId: gId!, aussen: ausB64(g['umschlag'] as String), aad: Krypto.kontoHuelleGeraetAad(b.d.kontoId!, gId));
    expect(() => k.vonKontoHuelle(innen, k.neuerSchluessel(), b.d.kontoId!, gId), throwsA(isA<KryptoFehler>()));

    // Automatisch gesperrt → «Mit Rosenweg-Konto entsperren» = frische Anmeldung (prompt=login)
    b.d.sperren();
    expect(b.d.kontoEntsperrenMoeglich, isTrue);
    await b.d.mitKontoEntsperren();
    expect(b.a.art, 'frisch');
    final auftrag = KontoAuftrag.aus(b.a.auftrag!)!;
    expect(auftrag.geraetId, gId);
    expect(b.a.nonce, entsperrenNonce(gId, auftrag.zufall));
    b.a.zurueck = true;
    await b.d.starten();
    expect(b.d.phase, AppPhase.offen);
    expect(server.entsperrt.single.$1, gId);
    expect(server.geraete[b.d.kontoId]!, hasLength(1), reason: 'keine zweite Hülle');

    // Neu öffnen (Seite neu geladen): Anmelden mit nonce und max_age → entsperrt direkt
    final b2 = (d: TresorDienst(krypto: k, api: server.als('stefan'), anmeldung: b.a, passkeys: Passkeys(), geraeteSchluessel: b.g), a: b.a);
    await b2.d.anmelden();
    expect(b2.a.art, 'anmelden');
    expect(b2.a.maxAlter, 540);
    b2.a.zurueck = true;
    await b2.d.starten();
    expect(b2.d.phase, AppPhase.offen);
    expect(server.entsperrt, hasLength(2));

    // Code geht weiterhin
    b2.d.sperren();
    await b2.d.mitCodeEntsperren(code);
    expect(b2.d.phase, AppPhase.offen);
  });

  test('nicht frisch genug: gesperrt mit Hinweis, danach nochmals', () async {
    final b = browser('anna');
    await einrichten(b.d);
    b.d.sperren();
    await b.d.mitKontoEntsperren();
    server.anmeldungFrisch = false;
    b.a.zurueck = true;
    await b.d.starten();
    expect(b.d.phase, AppPhase.gesperrt);
    expect(b.d.kontoMeldung, contains('nicht frisch genug'));
    expect(b.d.kontoEntsperrenMoeglich, isTrue, reason: 'Hülle bleibt');

    server.anmeldungFrisch = true;
    await b.d.mitKontoEntsperren();
    b.a.zurueck = true;
    await b.d.starten();
    expect(b.d.phase, AppPhase.offen);
    expect(b.d.kontoMeldung, isNull);
  });

  test('Gerät anderswo entfernt: Hülle weg, nach dem Code eine neue', () async {
    final b = browser('bert');
    final code = await einrichten(b.d);
    final alt = b.d.diesesGeraet!;
    b.d.sperren();
    await b.d.mitKontoEntsperren();
    await server.als('bert').geraetEntfernen(alt); // z. B. in den Einstellungen eines anderen Geräts
    b.a.zurueck = true;
    await b.d.starten();
    expect(b.d.phase, AppPhase.gesperrt);
    expect(b.d.kontoMeldung, contains('nicht mehr eingerichtet'));
    expect(await b.g.laden(), isNull, reason: 'Geräteschlüssel gelöscht');
    expect(b.d.kontoEntsperrenMoeglich, isFalse);

    await b.d.mitCodeEntsperren(code);
    expect(b.d.diesesGeraet, isNot(alt));
    expect(b.d.diesesGeraet, isNotNull);
  });

  test('erstes Entsperren fragt «persönliches Gerät?»: Nein = keine Hülle und nicht nochmals fragen', () async {
    final b = browser('cleo', persoenlich: null);
    final code = await einrichten(b.d);
    expect(b.d.phase, AppPhase.offen);
    expect(b.d.geraetFrage, isTrue);
    expect(b.d.persoenlichesGeraet, isNull);
    expect(b.d.diesesGeraet, isNull, reason: 'erst nach der Antwort');
    expect(server.geraete[b.d.kontoId] ?? const [], isEmpty);

    await b.d.persoenlichSetzen(false);
    expect(b.d.geraetFrage, isFalse);
    expect(b.g.antworten[b.d.kontoId], isFalse);
    expect(server.geraete[b.d.kontoId] ?? const [], isEmpty);
    expect(await b.g.laden(), isNull);

    // nächstes Entsperren: keine Frage, keine Hülle
    b.d.sperren();
    await b.d.mitCodeEntsperren(code);
    expect(b.d.geraetFrage, isFalse);
    expect(b.d.diesesGeraet, isNull);
    expect(b.d.kontoEntsperrenMoeglich, isFalse);

    // in den Einstellungen umschalten: jetzt persönlich → Hülle
    await b.d.persoenlichSetzen(true);
    expect(b.d.diesesGeraet, isNotNull);
    expect(server.geraete[b.d.kontoId], hasLength(1));
  });

  test('nicht beantwortet: beim nächsten Entsperren wieder fragen', () async {
    final b = browser('olga', persoenlich: null);
    final code = await einrichten(b.d);
    expect(b.d.geraetFrage, isTrue);
    b.d.sperren();
    expect(b.d.geraetFrage, isFalse);
    await b.d.mitCodeEntsperren(code);
    expect(b.d.geraetFrage, isTrue);
    await b.d.persoenlichSetzen(true);
    expect(b.d.geraetFrage, isFalse);
    expect(b.d.kontoEntsperrenMoeglich, isTrue);
  });

  test('Ausschalten in den Einstellungen und Entfernen des eigenen Geräts löschen Serverhälfte und Geräteschlüssel', () async {
    final b = browser('hans');
    final code = await einrichten(b.d);
    expect(server.geraete[b.d.kontoId], hasLength(1));
    await b.d.persoenlichSetzen(false);
    expect(server.geraete[b.d.kontoId], isEmpty);
    expect(await b.g.laden(), isNull);
    expect(b.d.diesesGeraet, isNull);

    // wieder an, dann in der Geräteliste entfernen: gilt danach als nicht persönlich
    await b.d.persoenlichSetzen(true);
    final g = b.d.diesesGeraet!;
    await b.d.geraetEntfernen(g);
    expect(server.geraete[b.d.kontoId], isEmpty);
    expect(await b.g.laden(), isNull);
    expect(b.d.persoenlichesGeraet, isFalse);
    b.d.sperren();
    await b.d.mitCodeEntsperren(code);
    expect(b.d.diesesGeraet, isNull, reason: 'nicht gleich wieder angelegt');
    expect(b.d.geraetFrage, isFalse);
  });

  test('die Antwort gilt je Person: im selben Browser fragt die App eine andere Person neu', () async {
    final g = TestGeraeteSchluessel(k);
    final anna = browser('paula', g: g);
    await einrichten(anna.d);
    await anna.d.persoenlichSetzen(false);
    final bert = browser('quirin', g: g);
    await einrichten(bert.d);
    expect(bert.d.geraetFrage, isTrue);
    expect(g.antworten[anna.d.kontoId], isFalse);
    expect(g.antworten.containsKey(bert.d.kontoId), isFalse);
  });

  test('ohne WebCrypto keine Hülle (Stub), alles andere wie bisher', () async {
    final d = TresorDienst(krypto: k, api: server.als('dora'), anmeldung: TestAnmeldung(), passkeys: Passkeys());
    await einrichten(d);
    expect(d.phase, AppPhase.offen);
    expect(server.geraete[d.kontoId] ?? const [], isEmpty);
    expect(d.kontoEntsperrenMoeglich, isFalse);
  });

  group('Freigabe eines neuen Geräts', () {
    test('Prüfcode auf beiden Geräten gleich, danach eigene Hülle', () async {
      final offen = browser('emil');
      await einrichten(offen.d);
      final neu = browser('emil');
      await neu.d.kontoLaden();
      expect(neu.d.phase, AppPhase.gesperrt);
      expect(neu.d.kontoEntsperrenMoeglich, isFalse);

      await neu.d.freigabeStarten();
      final fId = neu.d.neueFreigabe!.id;
      expect(await neu.d.freigabePruefen(), isFalse);
      expect(neu.d.neueFreigabe!.code, isNull, reason: 'noch keine Antwort');

      await offen.d.freigabenLaden();
      expect(offen.d.freigabeAnfragen.single.name, 'Testbrowser');
      await offen.d.freigabeBeantworten(fId);
      expect(await offen.d.freigabeCode(fId), isNull, reason: 'Schlüssel noch nicht gezeigt');

      expect(await neu.d.freigabePruefen(), isFalse);
      final codeNeu = neu.d.neueFreigabe!.code;
      expect(codeNeu, matches(RegExp(r'^\d{3} \d{3}$')));
      final codeOffen = await offen.d.freigabeCode(fId);
      expect(codeOffen, codeNeu);

      await offen.d.freigeben(fId);
      expect(offen.d.freigabeAnfragen, isEmpty);
      expect(await neu.d.freigabePruefen(), isFalse, reason: 'F1: erst Prüfcode vergleichen');
      expect(neu.d.freigabeVergleich, offen.d.meinPruefcode);
      expect(neu.d.phase, AppPhase.gesperrt);
      await neu.d.freigabeKontoBestaetigen();
      expect(neu.d.phase, AppPhase.offen);
      expect(neu.d.neueFreigabe, isNull);
      expect(server.freigaben, isEmpty, reason: 'abgeholt und gelöscht');
      // das neue Gerät hat jetzt eine eigene Hülle
      expect(neu.d.diesesGeraet, isNotNull);
      expect(neu.d.diesesGeraet, isNot(offen.d.diesesGeraet));
      expect(server.geraete[neu.d.kontoId], hasLength(2));
    });

    test('F1 (achte Prüfung): vor dem Prüfcode-Vergleich schreibt das neue Gerät nichts; «stimmt nicht» verwirft', () async {
      final offen = browser('fabienne');
      await einrichten(offen.d);
      final neu = browser('fabienne');
      await neu.d.kontoLaden();
      await neu.d.freigabeStarten();
      final fId = neu.d.neueFreigabe!.id;
      await offen.d.freigabenLaden();
      await offen.d.freigabeBeantworten(fId);
      await neu.d.freigabePruefen();
      await offen.d.freigabeCode(fId);
      await offen.d.freigeben(fId);
      final geraeteVorher = server.geraete[neu.d.kontoId]!.length;
      expect(await neu.d.freigabePruefen(), isFalse);
      expect(neu.d.freigabeVergleich, offen.d.meinPruefcode, reason: 'beide Geräte zeigen denselben Konto-Prüfcode');
      expect(neu.d.phase, AppPhase.gesperrt);
      expect(neu.d.diesesGeraet, isNull, reason: 'noch kein Geräteschlüssel');
      expect(server.geraete[neu.d.kontoId], hasLength(geraeteVorher));
      neu.d.freigabeKontoVerwerfen();
      expect(neu.d.freigabeVergleich, isNull);
      expect(neu.d.phase, AppPhase.gesperrt);
      expect(neu.d.freigabeMeldung, contains('nicht überein'));
      expect(server.geraete[neu.d.kontoId], hasLength(geraeteVorher));
    });

    test('Server tauscht den Schlüssel des neuen Geräts: Kommitment passt nicht → abgelehnt', () async {
      final offen = browser('fritz');
      await einrichten(offen.d);
      final neu = browser('fritz');
      await neu.d.kontoLaden();
      await neu.d.freigabeStarten();
      final fId = neu.d.neueFreigabe!.id;
      await offen.d.freigabenLaden();
      await offen.d.freigabeBeantworten(fId);
      await neu.d.freigabePruefen();
      // der Server ersetzt den Schlüssel durch einen eigenen
      server.freigaben[fId]!['boxPublic'] = b64(k.freigabePaar().publicKey);
      await expectLater(offen.d.freigabeCode(fId), throwsA(isA<KryptoFehler>()));
      expect(server.freigaben.containsKey(fId), isFalse, reason: 'abgelehnt');
      expect(await neu.d.freigabePruefen(), isFalse);
      expect(neu.d.freigabeMeldung, contains('abgelehnt'));
    });

    test('Server legt von Anfang an einen eigenen Schlüssel vor: die Codes unterscheiden sich', () async {
      final offen = browser('gina');
      await einrichten(offen.d);
      final neu = browser('gina');
      await neu.d.kontoLaden();
      await neu.d.freigabeStarten();
      final fId = neu.d.neueFreigabe!.id;
      // Angreifer: eigenes Paar, eigenes Kommitment (muss es festlegen, bevor er den Zufall kennt)
      final boese = k.freigabePaar();
      final echt = Map<String, dynamic>.of(server.freigaben[fId]!);
      server.freigaben[fId]!['kommitment'] = b64(k.freigabeKommitment(fId, boese.publicKey));
      await offen.d.freigabenLaden();
      await offen.d.freigabeBeantworten(fId);
      final zufall = server.freigaben[fId]!['zufall'] as String;
      // dem neuen Gerät spielt er einen anderen Zufall zu, dem offenen seinen Schlüssel
      server.freigaben[fId]!['kommitment'] = echt['kommitment'];
      server.freigaben[fId]!['zufall'] = b64(k.zufall(32));
      await neu.d.freigabePruefen();
      server.freigaben[fId]!['boxPublic'] = b64(boese.publicKey);
      server.freigaben[fId]!['zufall'] = zufall;
      final codeOffen = await offen.d.freigabeCode(fId);
      expect(codeOffen, isNot(neu.d.neueFreigabe!.code), reason: 'die Person sieht verschiedene Codes und lehnt ab');
    });

    test('Ablehnen und Abbrechen', () async {
      final offen = browser('hans');
      await einrichten(offen.d);
      final neu = browser('hans');
      await neu.d.kontoLaden();
      await neu.d.freigabeStarten();
      await offen.d.freigabenLaden();
      await offen.d.freigabeAblehnen(neu.d.neueFreigabe!.id);
      expect(await neu.d.freigabePruefen(), isFalse);
      expect(neu.d.neueFreigabe, isNull);
      expect(neu.d.freigabeMeldung, contains('abgelehnt oder ist abgelaufen'));

      await neu.d.freigabeStarten();
      await neu.d.freigabeAbbrechen();
      expect(server.freigaben, isEmpty);
      await offen.d.freigabenLaden();
      expect(offen.d.freigabeAnfragen, isEmpty);
    });

    test('schon von einem anderen Gerät beantwortet', () async {
      final a = browser('ida');
      final code = await einrichten(a.d);
      final b = browser('ida');
      await b.d.kontoLaden();
      await b.d.mitCodeEntsperren(code);
      final neu = browser('ida');
      await neu.d.kontoLaden();
      await neu.d.freigabeStarten();
      final fId = neu.d.neueFreigabe!.id;
      await a.d.freigabeBeantworten(fId);
      await expectLater(b.d.freigabeBeantworten(fId),
          throwsA(isA<StateError>().having((e) => e.message, 'message', contains('anderes Gerät'))));
      await b.d.freigabenLaden();
      expect(b.d.freigabeAnfragen.single.beantwortet, isTrue, reason: 'kein Hinweis mehr auf dem zweiten Gerät');
    });
  });

  test('offene Bestätigung (Tresor-Dienst) überlebt das Entsperren mit dem Konto', () async {
    server.admins.add('admin');
    // Dienst mit offener Bestätigung (sein Schlüssel ist in der App eingebaut)
    final ks = k.neueKontoschluessel();
    final o = k.oeffentlich(ks, k.neueId());
    final b = browser('admin', pin: DienstPin.schluessel(o));
    await einrichten(b.d);
    server.konten[o.kontoId] = {
      'id': o.kontoId, 'name': 'Rosenweg Tresor-Dienst', 'art': 'dienst',
      'boxPublic': b64(o.box), 'signPublic': b64(o.sign), 'signatur': b64(o.signatur),
    };
    server.bestaetigungen[o.kontoId] = {'zweck': 'dienst', 'angefragt': '2026-12-20T09:00:00Z'};
    final offen = (await b.d.bestaetigungenLaden()).single;
    await b.d.bestaetigenStarten(offen);
    final zufall = (jsonDecode(b.a.auftrag!) as Map<String, dynamic>)['zufall'] as String;
    expect(b.a.nonce, bestaetigungNonce(o.kontoId, o.box, o.sign, zufall));
    b.d.sperren();
    b.a.zurueck = true;
    await b.d.starten();
    expect(b.d.phase, AppPhase.gesperrt);
    expect(b.d.bestaetigungWartet, isTrue);

    // Mit dem Konto entsperren: die Anmeldung ist eben frisch → max_age statt prompt=login, Bestätigung kommt mit
    await b.d.mitKontoEntsperren();
    expect(b.a.art, 'anmelden');
    expect(KontoAuftrag.aus(b.a.auftrag!)!.bestaetigung, isNotNull);
    b.a.zurueck = true;
    await b.d.starten();
    expect(b.d.phase, AppPhase.offen);
    expect(server.bestaetigt.single.$2, o.kontoId);
    expect(server.bestaetigt.single.$3, 'id-token-${bestaetigungNonce(o.kontoId, o.box, o.sign, zufall)}');
    expect(b.d.dienstMeldung, contains('bestätigt'));
  });
}
