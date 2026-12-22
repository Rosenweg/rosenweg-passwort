// SPDX-License-Identifier: GPL-3.0-or-later
//
// Sechste Prüfung 12/2026, App-Seite: Bindung Konto → Person durch authentik.
//   S1 – Der Server nennt beim Bestätigen einen falschen sub. Jetzt prüft die App die Bindung
//        (ID-Token von authentik, nonce über Konto und Schlüssel) selbst, zeigt die Person
//        daraus und signiert den sub daraus.
//   Die App holt die Bindung nach dem Einrichten (App) bzw. nach dem Entsperren (Browser).
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_passwort/dienste/anmeldung.dart';
import 'package:rosenweg_passwort/dienste/bindung.dart';
import 'package:rosenweg_passwort/dienste/dienst_pin.dart';
import 'package:rosenweg_passwort/dienste/gruppen.dart' show bestaetigungNonce;
import 'package:rosenweg_passwort/dienste/passkey.dart';
import 'package:rosenweg_passwort/dienste/tresor_dienst.dart';
import 'package:sodium/sodium_sumo.dart';

import 'fake_authentik.dart';
import 'fake_server.dart';

const schnell = Argon2Parameter(ops: 1, mem: 8 * 1024 * 1024);

/// Anmeldung im Speicher; stellt bei einer Anmeldung mit nonce ein ID-Token von [authentik] aus.
/// [bleibt] false: wie im Browser (Rückkehr erst nach [zurueck] und starten).
class BindungsAnmeldung implements Anmeldung {
  BindungsAnmeldung(this.sub, this.authentik, {this.bleibt = true});
  final String sub;
  final FakeAuthentik authentik;
  final bool bleibt;
  String? nonce;
  String? letzterAuftrag;
  ({String auftrag, String idToken})? _frisch;
  bool zurueck = false;

  @override
  bool get bleibtInApp => bleibt;
  @override
  Future<bool> beimStart() async => true;
  @override
  Future<void> anmelden({String? nonce, String? auftrag, int? maxAlter}) async {
    this.nonce = nonce;
    if (nonce != null && auftrag != null) _frisch = (auftrag: auftrag, idToken: authentik.idToken(sub, nonce));
  }

  @override
  Future<void> frischAnmelden({required String nonce, required String auftrag}) async {
    this.nonce = nonce;
    letzterAuftrag = auftrag;
    _frisch = (auftrag: auftrag, idToken: 'id-token-$nonce');
  }

  @override
  ({String auftrag, String idToken})? frischeAnmeldungAbholen() {
    if (!bleibt && !zurueck) return null;
    zurueck = false;
    final f = _frisch;
    _frisch = null;
    return f;
  }

  @override
  Future<String?> zugangsToken() async => 't';
  @override
  void abmelden() {}
}

void main() {
  late SodiumSumo sodium;
  late Krypto k;

  setUpAll(() async {
    sodium = await SodiumSumoInit.init();
    k = Krypto(sodium);
  });

  group('Prüfer (gleich wie server/lib/bindung.js)', () {
    late Map<String, dynamic> v;
    setUpAll(() => v = jsonDecode(File('test/bindung_vektor.json').readAsStringSync()) as Map<String, dynamic>);

    BindungsPruefer pruefer() => BindungsPruefer(
          issuer: v['issuer'] as String,
          clientId: 'passwort',
          sodium: sodium,
          // Einen Monat nach der Ausstellung: exp ist längst vorbei – die Bindung gilt trotzdem.
          jetzt: () => DateTime.fromMillisecondsSinceEpoch(((v['iat'] as int) + 30 * 86400) * 1000),
          client: MockClient((r) async => http.Response(jsonEncode({'keys': v['keys']}), 200)),
        );
    Uint8List b(String x) => base64.decode(v[x] as String);

    test('nonce wie im Server', () {
      expect(bindungNonce(sodium, v['kontoId'] as String, b('box'), b('sign')), v['nonce']);
    });

    test('RS256 und ES256 (aus jose), abgelaufen: gültig, Angaben aus dem Token', () async {
      for (final alg in ['RS256', 'ES256']) {
        final i = await pruefer().pruefen((v['tokens'] as Map)[alg] as String, kontoId: v['kontoId'] as String, box: b('box'), sign: b('sign'));
        expect([i.sub, i.name, i.benutzername, i.email], ['sub-anna', 'Anna Muster', 'anna', 'anna@example.ch'], reason: alg);
      }
    });

    test('abgelehnt: anderer Client, Aussteller, nonce, Zukunft, kaputte Signatur, anderes Konto', () async {
      final t = v['tokens'] as Map;
      for (final (name, grund) in [
        ('andererClient', 'client'),
        ('andererIssuer', 'issuer'),
        ('andereNonce', 'nonce'),
        ('zukunft', 'iat_zukunft'),
        ('kaputt', 'signatur'),
      ]) {
        await expectLater(pruefer().pruefen(t[name] as String, kontoId: v['kontoId'] as String, box: b('box'), sign: b('sign')),
            throwsA(isA<BindungFehler>().having((f) => f.grund, 'grund', grund)), reason: name);
      }
      await expectLater(pruefer().pruefen(t['RS256'] as String, kontoId: k.neueId(), box: b('box'), sign: b('sign')),
          throwsA(isA<BindungFehler>().having((f) => f.grund, 'grund', 'nonce')));
      await expectLater(pruefer().pruefen(null, kontoId: v['kontoId'] as String, box: b('box'), sign: b('sign')),
          throwsA(isA<BindungFehler>().having((f) => f.grund, 'grund', 'fehlt')));
    });

    test('Siebte Prüfung: riesiges oder negatives iat ist ein BindungFehler, kein RangeError', () async {
      final a = FakeAuthentik(sodium);
      final kontoId = k.neueId();
      final box = Uint8List.fromList(List.filled(32, 1));
      final sign = Uint8List.fromList(List.filled(32, 2));
      final nonce = bindungNonce(sodium, kontoId, box, sign);
      for (final (iat, grund) in [(-5, 'iat'), (9000000000000, 'iat_zukunft'), (1 << 62, 'iat_zukunft')]) {
        await expectLater(a.pruefer().pruefen(a.idToken('s', nonce, iat: iat), kontoId: kontoId, box: box, sign: sign),
            throwsA(isA<BindungFehler>().having((f) => f.grund, 'grund', grund)), reason: '$iat');
      }
    });

    test('JWKS nicht erreichbar: «netz», nicht «ungültig»', () async {
      final p = BindungsPruefer(issuer: v['issuer'] as String, clientId: 'passwort', sodium: sodium,
          client: MockClient((r) async => http.Response('weg', 503)));
      await expectLater(p.pruefen((v['tokens'] as Map)['RS256'] as String, kontoId: v['kontoId'] as String, box: b('box'), sign: b('sign')),
          throwsA(isA<BindungFehler>().having((f) => f.netz, 'netz', isTrue)));
    });
  });

  group('TresorDienst', () {
    late FakeServer server;
    late FakeAuthentik authentik;
    late (Kontoschluessel, OeffentlicheSchluessel) echt;

    Future<(TresorDienst, String, BindungsAnmeldung)> person(String sub,
        {bool admin = false, bool bleibt = true, bool binden = true, BindungsAnmeldung? anmeldung}) async {
      if (admin) server.admins.add(sub);
      final a = anmeldung ?? BindungsAnmeldung(sub, authentik, bleibt: bleibt);
      final d = TresorDienst(krypto: k, api: server.als(sub), anmeldung: a, passkeys: Passkeys(),
          dienstPin: DienstPin.schluessel(echt.$2), bindungsPruefer: authentik.pruefer());
      await d.kontoLaden();
      final code = d.einrichtungVorbereiten(parameter: schnell);
      if (!binden) server.bindungAn = false;
      await d.einrichtungAbschliessen();
      server.bindungAn = true;
      return (d, code, a);
    }

    OeffentlicheSchluessel oeffentlich(String kontoId) {
      final j = server.konten[kontoId]!;
      return OeffentlicheSchluessel(kontoId: kontoId, box: base64.decode(j['boxPublic'] as String), sign: base64.decode(j['signPublic'] as String),
          signatur: base64.decode(j['signatur'] as String));
    }

    setUp(() {
      server = FakeServer()..bindungAn = true;
      authentik = FakeAuthentik(sodium);
      final ks = k.neueKontoschluessel();
      echt = (ks, k.oeffentlich(ks, k.neueId()));
    });

    test('App: nach dem Einrichten holt sie die Bindung (nonce = eigene Schlüssel) und lädt sie hoch', () async {
      final (bob, _, a) = await person('bob');
      final o = oeffentlich(bob.kontoId!);
      expect(a.nonce, bindungNonce(sodium, bob.kontoId!, o.box, o.sign));
      expect(server.bindungen[bob.kontoId], isNotNull);
      expect(bob.bindungFehlt, isFalse);
      final i = await authentik.pruefer().pruefen(server.bindungen[bob.kontoId], kontoId: bob.kontoId!, box: o.box, sign: o.sign);
      expect(i.sub, 'bob');
    });

    test('Browser: Bindung kommt nach dem Neuladen und Entsperren', () async {
      final (bob, code, a) = await person('bob', bleibt: false);
      expect(server.bindungen[bob.kontoId], isNull, reason: 'im Browser nicht gleich nach dem Einrichten');
      expect(bob.bindungFehlt, isTrue);
      expect(await bob.bindungHolen(), isFalse, reason: 'verlässt die Seite');
      bob.sperren();
      a.zurueck = true;
      await bob.starten();
      expect(server.bindungen[bob.kontoId], isNull, reason: 'erst nach dem Entsperren (eigene Schlüssel prüfen)');
      await bob.mitCodeEntsperren(code);
      expect(server.bindungen[bob.kontoId], isNotNull);
      expect(bob.bindungFehlt, isFalse);
    });

    test('Siebte Prüfung: Bindung einer anderen Person als der angemeldeten lädt die App nicht hoch', () async {
      final (dora, _, _) = await person('dora', anmeldung: _AndererZugang('dora', authentik, 'eve'));
      expect(server.bindungen[dora.kontoId], isNull);
      expect(dora.bindungFehlt, isTrue);
      expect(dora.bindungMeldung, contains('andere Person'));
      // Gleiche Person: hochgeladen.
      final (fritz, _, _) = await person('fritz', anmeldung: _AndererZugang('fritz', authentik, 'fritz'));
      expect(server.bindungen[fritz.kontoId], isNotNull);
    });

    test('Bindung für andere Schlüssel (nonce passt nicht) lädt die App nicht hoch', () async {
      final (carl, _, _) = await person('carl', anmeldung: _FalscheAnmeldung('carl', authentik));
      expect(server.bindungen[carl.kontoId], isNull);
      expect(carl.bindungFehlt, isTrue);
      expect(carl.bindungMeldung, contains('gehört nicht zu diesem Konto'));
    });

    test('S1: Server nennt einen falschen sub – die App zeigt und signiert den sub aus der Bindung', () async {
      final (anna, _, _) = await person('anna', admin: true);
      final (mallory, _, _) = await person('mallory');
      final mId = mallory.kontoId!;
      server.bestaetigungen[mId] = {'zweck': 'konto', 'grund': 'neues_mitglied', 'angefragt': '2026-12-22T09:00:00Z'};
      // Der Server ordnet Mallorys Konto Victor zu.
      server.kontoVonSub.remove('mallory');
      server.kontoVonSub['victor'] = mId;
      final offen = (await anna.bestaetigungenLaden()).firstWhere((b) => b.kontoId == mId);
      expect(offen.sub, 'victor', reason: 'das sagt der Server');
      final i = await anna.bindungPruefen(offen);
      expect([i.sub, i.name, i.benutzername], ['mallory', 'Name mallory', 'mallory'], reason: 'das sagt authentik');
      await anna.bestaetigenStarten(offen);
      expect(anna.dienstMeldung, contains('bestätigt'));
      final sig = base64.decode(server.bestaetigungen[mId]!['signatur'] as String);
      final ao = oeffentlich(anna.kontoId!);
      expect(k.kontoBestaetigungPruefen(ao, oeffentlich(mId), 'mallory', sig), isTrue);
      expect(k.kontoBestaetigungPruefen(ao, oeffentlich(mId), 'victor', sig), isFalse);
    });

    test('Ohne Bindung (alte App) bzw. mit der Bindung eines anderen Kontos: nicht bestätigbar', () async {
      final (anna, _, _) = await person('anna', admin: true);
      final (alt, _, _) = await person('alt', binden: false);
      final (bob, _, _) = await person('bob');
      server.bestaetigungen[alt.kontoId!] = {'zweck': 'konto', 'grund': 'neues_mitglied', 'angefragt': '2026-12-22T09:00:00Z'};
      var offen = (await anna.bestaetigungenLaden()).firstWhere((b) => b.kontoId == alt.kontoId);
      expect(offen.bindung, isNull);
      await expectLater(anna.bestaetigenStarten(offen),
          throwsA(isA<StateError>().having((e) => e.message, 'message', contains('App aktualisieren'))));
      // Der Server hängt Bobs (echte) Bindung an das alte Konto: nonce passt nicht.
      server.bindungen[alt.kontoId!] = server.bindungen[bob.kontoId!]!;
      offen = (await anna.bestaetigungenLaden()).firstWhere((b) => b.kontoId == alt.kontoId);
      await expectLater(anna.bestaetigenStarten(offen), throwsA(isA<BindungFehler>().having((f) => f.grund, 'grund', 'nonce')));
      expect(server.bestaetigungen[alt.kontoId]!['signatur'], isNull);
    });

    // ───── 0.8.6: Bindung für bestehende Konten nachfordern ─────

    /// Konto wie von vor 0.8.5 (ohne Bindung), danach ein Server ab 0.8.5; entsperrt.
    Future<(TresorDienst, String, BindungsAnmeldung)> altesKonto(String sub, {bool admin = false}) async {
      final (d, code, a) = await person(sub, binden: false, admin: admin);
      expect(server.bindungen[d.kontoId], isNull);
      server.konten[d.kontoId]!['bindung'] = false; // Server ab 0.8.5
      d.sperren();
      await d.starten();
      a.nonce = null;
      await d.mitCodeEntsperren(code);
      return (d, code, a);
    }

    test('0.8.6: altes Konto, entsperrt ohne authentik-Anmeldung – nichts still, Hinweis in der Liste, ein Tipp verbindet', () async {
      final (alt, _, a) = await altesKonto('alt');
      await pumpEventQueue();
      expect(alt.bindungFehlt, isTrue);
      expect(a.nonce, isNull, reason: 'keine Anmeldung von sich aus (es gab keine authentik-Anmeldung)');
      expect(alt.bindungHinweis, isTrue);
      expect(await alt.bindungHolen(), isTrue);
      expect(server.bindungen[alt.kontoId], isNotNull);
      expect(alt.bindungHinweis, isFalse);
    });

    test('0.8.6: altes Konto – nach einer ohnehin erfolgten authentik-Anmeldung holt die App die Bindung still', () async {
      final (anna, _, _) = await altesKonto('anna', admin: true);
      final (bob, _, _) = await person('bob');
      expect(anna.bindungHinweis, isTrue);
      server.bestaetigungen[bob.kontoId!] = {'zweck': 'konto', 'grund': 'neues_mitglied', 'angefragt': '2026-12-22T09:00:00Z'};
      final offen = (await anna.bestaetigungenLaden()).firstWhere((b) => b.kontoId == bob.kontoId);
      // Bestätigen braucht ohnehin eine frische authentik-Anmeldung; danach gleich die Bindung.
      await anna.bestaetigenStarten(offen);
      expect(server.bestaetigungen[bob.kontoId]!['signatur'], isNotNull);
      final o = oeffentlich(anna.kontoId!);
      final i = await authentik.pruefer().pruefen(server.bindungen[anna.kontoId], kontoId: anna.kontoId!, box: o.box, sign: o.sign);
      expect(i.sub, 'anna');
      expect(anna.bindungHinweis, isFalse);
    });

    test('0.8.6: Browser – keine stille Bindung nach einer Anmeldung (verliesse die Seite), nur der Hinweis', () async {
      final (anna, _, a) = await person('anna', admin: true, bleibt: false, binden: false);
      final (bob, _, _) = await person('bob');
      a.nonce = null;
      server.bestaetigungen[bob.kontoId!] = {'zweck': 'konto', 'grund': 'neues_mitglied', 'angefragt': '2026-12-22T09:00:00Z'};
      // Server ab 0.8.5: Konto neu laden.
      server.konten[anna.kontoId]!['bindung'] = false;
      anna.sperren();
      await anna.starten();
      expect(anna.bindungFehlt, isTrue);
      final offen = (await anna.bestaetigungenLaden()).firstWhere((b) => b.kontoId == bob.kontoId);
      await anna.bestaetigenStarten(offen);
      final ob = oeffentlich(bob.kontoId!);
      final zufall = (jsonDecode(a.letzterAuftrag!) as Map<String, dynamic>)['zufall'] as String;
      expect(a.nonce, bestaetigungNonce(bob.kontoId!, ob.box, ob.sign, zufall), reason: 'nur die Bestätigung, keine Bindung');
      expect(server.bindungen[anna.kontoId], isNull);
    });
  });
}

/// Anmeldung, die ein Token für andere Schlüssel liefert.
/// Siebte Prüfung: Die App ist als [zugangSub] angemeldet, bei authentik meldet sich [sub] an.
class _AndererZugang extends BindungsAnmeldung {
  _AndererZugang(super.sub, super.authentik, this.zugangSub);
  final String zugangSub;
  @override
  Future<String?> zugangsToken() async =>
      'e30.${base64Url.encode(utf8.encode(jsonEncode({'sub': zugangSub}))).replaceAll('=', '')}.x';
}

class _FalscheAnmeldung extends BindungsAnmeldung {
  _FalscheAnmeldung(super.sub, super.authentik);
  @override
  Future<void> anmelden({String? nonce, String? auftrag, int? maxAlter}) => super.anmelden(nonce: nonce == null ? null : 'falsch', auftrag: auftrag);
}
