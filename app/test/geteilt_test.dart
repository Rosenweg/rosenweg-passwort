// SPDX-License-Identifier: GPL-3.0-or-later
//
// Geteilte Rosenweg-Telefone (Etappe 3e) aus Sicht der App: Testvektor der
// PIN-Hülle (gleich wie server/test/geteilt.test.js und docs/krypto.md), Token
// über Rosenweg Gerät, PIN einrichten, entsperren, Fehlversuche und Sperre,
// Freigabe mit dem Rosenweg-Konto, neue PIN, Personenwechsel, fehlender
// Keystore-Schlüssel.
import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_passwort/dienste/anmeldung.dart';
import 'package:rosenweg_passwort/dienste/geteilt.dart';
import 'package:rosenweg_passwort/dienste/passkey.dart';
import 'package:rosenweg_passwort/dienste/tresor_dienst.dart';
import 'package:sodium/sodium_sumo.dart';

import 'fake_server.dart';

const schnell = Argon2Parameter(ops: 1, mem: 8 * 1024 * 1024);

String hex(List<int> b) => b.map((x) => x.toRadixString(16).padLeft(2, '0')).join();

/// Telefon im Speicher: Token von «Rosenweg Gerät», «Keystore» mit libsodium.
class TestTelefon implements GeteiltesTelefon {
  TestTelefon(this.k);
  final Krypto k;
  String? person = 'stefan';
  int sitzung = 1;
  bool pin = true;
  final schluessel = <String, SecureKey>{};
  final wechsel = StreamController<void>.broadcast();

  @override
  String get name => 'Geteiltes Telefon (Test)';

  @override
  Future<AnlageToken?> token() async =>
      person == null ? null : AnlageToken(token: 'anlage-$person', bis: DateTime.now().add(const Duration(minutes: 5)), sitzung: '$sitzung');

  @override
  Future<bool> pinVorhanden() async => pin;

  @override
  Future<Uint8List> einpacken({required String geraetId, required Uint8List innen, required Uint8List aad}) async {
    final s = schluessel[geraetId] = k.neuerSchluessel();
    return Uint8List.fromList([1, ...k.verschluesseln(s, innen, aad)]);
  }

  @override
  Future<Uint8List> auspacken({required String geraetId, required Uint8List aussen, required Uint8List aad}) async {
    final s = schluessel[geraetId] ?? (throw GeraeteSchluesselFehlt());
    expect(aussen.first, 1);
    return k.entschluesseln(s, Uint8List.sublistView(aussen, 1), aad);
  }

  @override
  Future<bool> vorhanden(String geraetId) async => schluessel.containsKey(geraetId);

  @override
  Future<void> vergessen(String geraetId) async => schluessel.remove(geraetId);

  @override
  Stream<void> get personWechsel => wechsel.stream;

  void anmelden(String? wer) {
    person = wer;
    sitzung++;
  }
}

/// Die frische authentik-Anmeldung (Custom Tab) im Test: gibt `id-token-NONCE` zurück.
class TestFrisch implements Anmeldung {
  String? nonce;
  String? auftrag;
  var abgemeldet = 0;

  @override
  bool get bleibtInApp => true;
  @override
  Future<bool> beimStart() async => false;
  @override
  Future<void> anmelden({String? nonce, String? auftrag, int? maxAlter}) async => fail('kein normaler Login am geteilten Telefon');
  @override
  Future<void> frischAnmelden({required String nonce, required String auftrag}) async {
    this.nonce = nonce;
    this.auftrag = auftrag;
  }

  @override
  ({String auftrag, String idToken})? frischeAnmeldungAbholen() {
    final n = nonce;
    if (n == null) return null;
    nonce = null;
    return (auftrag: auftrag!, idToken: 'id-token-$n');
  }

  @override
  Future<String?> zugangsToken() async => null;
  @override
  void abmelden() => abgemeldet++;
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

  test('Testvektor der PIN-Hülle (wie Server und docs/krypto.md)', () {
    final kf = Krypto(sodium, zufall: (n) => Uint8List.fromList(List.filled(n, 0x55)));
    final gk = GeteiltKrypto(kf);
    const konto = '11111111-1111-4111-8111-111111111111';
    const geraet = '22222222-2222-4222-8222-222222222222';
    final salz = Uint8List.fromList(List.generate(16, (i) => i + 1));
    final ps = gk.pinSchluessel('4711', salz, const Argon2Parameter(ops: 2, mem: 8 * 1024 * 1024));
    expect(hex(ps.nachweis), 'c8731e77342a754254cf6b2165a67e504183d6af7c1debd80b039cb8bb7d556c');
    final s = SecureKey.fromList(sodium, Uint8List.fromList(List.filled(32, 0x33)));
    final schl = gk.innenSchluessel(s, ps.teil, konto, geraet);
    expect(hex(schl.extractBytes()), 'deda9953d2e4e48d8da8df6521ee198b45fb74fb9a1287fc7d5e709e0a89220b');
    final kontoK = kf.kontoschluesselAus(Uint8List.fromList(List.filled(32, 0x44)));
    final innen = gk.innen(kontoK, schl, konto, geraet);
    expect(hex(innen),
        '01555555555555555555555555555555555555555555555555ce549a3b5d48c769a469d32a98918b9f17f6caa93d69899a76d02274564dceb64717deee3dbbb12f9bea1d5aea819e7e');
    expect(hex(gk.oeffnen(innen, schl, konto, geraet).geheimnis.extractBytes()), '44' * 32);
    // falsche PIN → anderer Schlüssel → Hülle geht nicht auf
    final falsch = gk.pinSchluessel('4712', salz, const Argon2Parameter(ops: 2, mem: 8 * 1024 * 1024));
    expect(() => gk.oeffnen(innen, gk.innenSchluessel(s, falsch.teil, konto, geraet), konto, geraet), throwsA(isA<KryptoFehler>()));
    expect(GeteiltKrypto.pinGueltig('4711'), isTrue);
    expect(GeteiltKrypto.pinGueltig('471'), isFalse);
    expect(GeteiltKrypto.pinGueltig('47a1'), isFalse);
  });

  test('nonce wie beim Server', () {
    // Wert aus server/lib/geteilt.js geteiltNonce
    expect(geteiltNonce('freigeben', '22222222-2222-4222-8222-222222222222', 'abc'), 'WBUmd7uruzs8q45AoDw8NFN3N1Ofo4QOPURX_xBEe98');
    expect(geteiltNonce('freigeben', 'g', 'z'), isNot(geteiltNonce('ersetzen', 'g', 'z')));
  });

  group('Anmeldung über Rosenweg Gerät', () {
    test('Token, Personenwechsel, niemand angemeldet', () async {
      final t = TestTelefon(k);
      final f = TestFrisch();
      final a = GeteiltAnmeldung(t, frisch: f);
      expect(await a.beimStart(), isTrue);
      expect(await a.zugangsToken(), 'anlage-stefan');
      var gewechselt = 0;
      a.personGewechselt.listen((_) => gewechselt++);
      t.anmelden('anna');
      // Token läuft noch: gleiche Person, bis es erneuert wird
      final b = GeteiltAnmeldung(t, frisch: f, jetzt: () => DateTime.now().add(const Duration(minutes: 10)));
      expect(await b.beimStart(), isTrue);
      t.anmelden('bert');
      expect(await b.zugangsToken(), isNull, reason: 'andere Sitzung: kein Token der neuen Person unter der alten');
      t.anmelden(null);
      await expectLater(a.anmelden(), throwsA(isA<AnmeldeFehler>()));
      expect(gewechselt, 0, reason: 'beimStart (in anmelden) setzt neu');
      a.abmelden();
      expect(f.abgemeldet, 1);
    });

    test('Wechsel der Sitzung meldet sich', () async {
      final t = TestTelefon(k);
      final a = GeteiltAnmeldung(t, frisch: TestFrisch(), jetzt: () => DateTime.now().add(const Duration(minutes: 10)));
      await a.beimStart();
      final w = a.personGewechselt.first;
      t.anmelden('anna');
      expect(await a.zugangsToken(), isNull);
      await w;
    });
  });

  group('Tresor am geteilten Telefon', () {
    ({TresorDienst d, TestTelefon t, TestFrisch f}) telefon({TestTelefon? t, String sub = 'stefan', String nr = '201'}) {
      t ??= TestTelefon(k);
      final f = TestFrisch();
      final d = TresorDienst(
        krypto: k,
        api: server.als(sub, telefon: nr),
        anmeldung: GeteiltAnmeldung(t, frisch: f),
        passkeys: Passkeys(),
        geteilt: t,
      );
      return (d: d, t: t, f: f);
    }

    /// Konto auf einem eigenen Gerät einrichten; gibt den Code zurück.
    Future<String> kontoAnderswo(String sub) async {
      final d = TresorDienst(krypto: k, api: server.als(sub), anmeldung: TestFrisch(), passkeys: Passkeys());
      await d.kontoLaden();
      final code = d.einrichtungVorbereiten(parameter: schnell);
      await d.einrichtungAbschliessen();
      return code;
    }

    test('erst Code, dann PIN; Fehlversuche, Sperre, Freigabe', () async {
      final code = await kontoAnderswo('stefan');
      final p = telefon();
      await p.d.starten();
      expect(p.d.phase, AppPhase.gesperrt);
      expect(p.d.geteiltesTelefon, isTrue);
      expect(p.d.pinEntsperrenMoeglich, isFalse);
      expect(p.d.kontoEntsperrenMoeglich, isFalse);
      expect(p.d.geraetEinrichtbar, isFalse, reason: 'keine Frage «persönlich?»');

      await p.d.mitCodeEntsperren(code);
      expect(p.d.phase, AppPhase.offen);
      expect(p.d.pinFrage, isTrue);
      expect(p.d.pinHinweis, isFalse);
      expect(p.d.geraetFrage, isFalse);

      await p.d.pinEinrichten('4711');
      expect(p.d.pinFrage, isFalse);
      final g = server.geraete[p.d.kontoId]!.single;
      expect(g['art'], 'geteilt');
      expect(g['telefon'], '201');
      expect(g['name'], 'Geteiltes Telefon (Test)');
      expect(p.d.diesesGeraet, g['id']);
      expect(p.t.schluessel.keys, [g['id']]);

      // gesperrt: mit PIN entsperren
      p.d.sperren();
      expect(p.d.pinEntsperrenMoeglich, isTrue);
      await p.d.mitPinEntsperren('4711');
      expect(p.d.phase, AppPhase.offen);
      expect(p.d.pinFrage, isFalse, reason: 'schon eingerichtet');

      // falsche PINs: noch 4, 3, … dann gesperrt
      p.d.sperren();
      for (var rest = 4; rest >= 1; rest--) {
        await expectLater(p.d.mitPinEntsperren('0000'), throwsA(isA<PinFalsch>().having((e) => e.rest, 'rest', rest)));
      }
      await expectLater(p.d.mitPinEntsperren('0000'), throwsA(isA<PinGesperrt>()));
      expect(p.d.pinGesperrt, isTrue);
      await expectLater(p.d.mitPinEntsperren('4711'), throwsA(isA<PinGesperrt>()), reason: 'auch die richtige PIN');
      expect(TresorDienst.fehlerText(PinFalsch(1)), contains('Noch ein Versuch'));

      // Freigabe mit frischer authentik-Anmeldung
      await p.d.pinFreigeben();
      expect(p.f.abgemeldet, 1, reason: 'authentik-Tokens gleich vergessen');
      expect(p.d.pinGesperrt, isFalse);
      await p.d.mitPinEntsperren('4711');
      expect(p.d.phase, AppPhase.offen);
    });

    test('N6: PIN-Sitzung zum Schreiben – nach dem Einrichten, beim Entsperren, erneuert, beim Sperren weg', () async {
      final code = await kontoAnderswo('stefan');
      final p = telefon();
      final api = p.d.api as FakeApi;
      await p.d.starten();
      await p.d.mitCodeEntsperren(code);
      expect(api.pinSitzung, isNull, reason: 'mit dem Code allein keine Schreib-Sitzung');
      await p.d.pinEinrichten('4711');
      expect(api.pinSitzung, startsWith('sitzung-'), reason: 'gleich nach dem Einrichten');
      p.d.sperren();
      expect(api.pinSitzung, isNull);
      await p.d.mitPinEntsperren('4711');
      final erste = api.pinSitzung;
      expect(erste, isNotNull);
      // Abgelaufen: die App holt mit dem gemerkten Nachweis eine neue (ohne PIN-Eingabe)
      final neu = await api.sitzungErneuern!();
      expect(neu, isNot(erste));
      expect((server.geraete[p.d.kontoId]!.single['pin'] as Map)['fehler'], 0);
      p.d.sperren();
      expect(api.pinSitzung, isNull);
      expect(api.sitzungErneuern, isNull);
    });

    test('Person ohne PIN in Rosenweg Gerät: nur Code, Hinweis', () async {
      final code = await kontoAnderswo('anna');
      final t = TestTelefon(k)
        ..person = 'anna'
        ..pin = false;
      final p = telefon(t: t, sub: 'anna');
      await p.d.starten();
      await p.d.mitCodeEntsperren(code);
      expect(p.d.pinFrage, isFalse);
      expect(p.d.pinHinweis, isTrue);
      p.d.pinSpaeter();
      expect(p.d.pinHinweis, isFalse);
      expect(server.geraete[p.d.kontoId] ?? const [], isEmpty);
    });

    test('neue PIN braucht eine frische Anmeldung; anderes Telefon hat eigene PIN', () async {
      final code = await kontoAnderswo('stefan');
      final p = telefon();
      await p.d.starten();
      await p.d.mitCodeEntsperren(code);
      await p.d.pinEinrichten('4711');
      final alt = p.d.diesesGeraet!;

      await p.d.pinEinrichten('9876');
      expect(p.f.nonce, isNull, reason: 'abgeholt');
      final neu = p.d.diesesGeraet!;
      expect(neu, isNot(alt));
      expect(server.geraete[p.d.kontoId]!.map((g) => g['id']), [neu]);
      expect(p.t.schluessel.keys, [neu], reason: 'alter Keystore-Schlüssel weg');
      p.d.sperren();
      await expectLater(p.d.mitPinEntsperren('4711'), throwsA(isA<PinFalsch>()));
      await p.d.mitPinEntsperren('9876');
      expect(p.d.phase, AppPhase.offen);

      // anderes Telefon: dort gilt die PIN nicht, eigene Einrichtung
      final q = telefon(nr: '202');
      await q.d.starten();
      expect(q.d.pinEntsperrenMoeglich, isFalse);
      await q.d.mitCodeEntsperren(code);
      await q.d.pinEinrichten('9876');
      expect(server.geraete[q.d.kontoId], hasLength(2));
    });

    test('Keystore-Schlüssel fehlt: Gerät weg, Hinweis', () async {
      final code = await kontoAnderswo('stefan');
      final p = telefon();
      await p.d.starten();
      await p.d.mitCodeEntsperren(code);
      await p.d.pinEinrichten('4711');
      p.d.sperren();
      p.t.schluessel.clear(); // z. B. App-Daten gelöscht
      await p.d.mitPinEntsperren('4711');
      expect(p.d.phase, AppPhase.gesperrt);
      expect(p.d.kontoMeldung, contains('fehlt der Schlüssel'));
      await pumpEventQueue();
      expect(server.geraete[p.d.kontoId] ?? const [], isEmpty);
    });

    test('Personenwechsel sperrt sofort und lädt neu', () async {
      final code = await kontoAnderswo('stefan');
      final p = telefon();
      await p.d.starten();
      await p.d.mitCodeEntsperren(code);
      expect(p.d.phase, AppPhase.offen);
      p.t.anmelden(null); // in Rosenweg Gerät abgemeldet
      await p.d.personGewechselt();
      expect(p.d.phase, AppPhase.abgemeldet);
      expect(p.d.kontoId, isNull);
      expect(p.d.nutzerName, isEmpty);
    });
  });
}
