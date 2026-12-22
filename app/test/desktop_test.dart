// SPDX-License-Identifier: GPL-3.0-or-later
//
// Die App auf dem Computer (Etappe 3c): Geräteschlüssel im Schlüsselbund
// hinter einer Schnittstelle (macOS/Windows Art `app`, Linux Konto-Hülle,
// Station ohne Ablage), Wahl des Wegs je System, Anmeldung mit Rücksprung auf
// 127.0.0.1 (RFC 8252) und die Schnellsuche (Treffer, Zwischenablage mit
// Frist, Tastenkürzel).
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_passwort/dienste/anmeldung.dart';
import 'package:rosenweg_passwort/dienste/anmeldung_app.dart';
import 'package:rosenweg_passwort/dienste/app_schluessel.dart';
import 'package:rosenweg_passwort/dienste/desktop_schluessel.dart';
import 'package:rosenweg_passwort/dienste/desktop_umgebung.dart';
import 'package:rosenweg_passwort/dienste/geraet_worte.dart';
import 'package:rosenweg_passwort/dienste/geraeteschluessel.dart';
import 'package:rosenweg_passwort/dienste/loopback.dart';
import 'package:rosenweg_passwort/dienste/passkey.dart';
import 'package:rosenweg_passwort/dienste/schnellsuche.dart';
import 'package:rosenweg_passwort/dienste/tresor_dienst.dart';
import 'package:sodium/sodium_sumo.dart';

import 'app_helfer.dart';
import 'fake_server.dart';

const schnell = Argon2Parameter(ops: 1, mem: 8 * 1024 * 1024);

/// Touch ID / Windows Hello im Speicher.
class TestAbfrage implements SystemAbfrage {
  TestAbfrage({this.da = true});
  bool da;
  bool abbrechen = false;
  final gruende = <String>[];
  @override
  Future<bool> verfuegbar() async => da;
  @override
  Future<void> bestaetigen(String grund) async {
    gruende.add(grund);
    if (!da) throw GeraeteSchluesselFehler('keine Abfrage');
    if (abbrechen) {
      abbrechen = false;
      throw AppSchluesselAbgebrochen();
    }
  }
}

/// Anmeldung an der Station: still (Kerberos) oder gar nicht.
class StillTestAnmeldung extends AppTestAnmeldung implements StillFaehig {
  bool geht = true;
  bool? nurStillBeimAnmelden;
  @override
  bool get stillMoeglich => true;
  @override
  bool nurStill = false;
  @override
  Future<bool> beimStart() async => false;
  @override
  Future<void> anmelden({String? nonce, String? auftrag, int? maxAlter}) async {
    nurStillBeimAnmelden = nurStill;
    if (!geht) throw AnmeldeFehler('Still nicht möglich.');
    art = 'anmelden';
    this.nonce = nonce;
    this.auftrag = auftrag;
    if (nonce != null && auftrag != null) frischSetzen(auftrag, 'id-token-$nonce');
  }
}

class TestZwischenablage implements Zwischenablage {
  String inhalt = '';
  @override
  Future<String?> lesen() async => inhalt;
  @override
  Future<void> schreiben(String text) async => inhalt = text;
}

class TestKuerzel implements KuerzelSystem {
  bool belegt = false;
  bool fremd = false;
  void Function()? ausloesen;
  @override
  Future<void> belegen(void Function() ausgeloest) async {
    if (fremd) throw StateError('schon belegt');
    belegt = true;
    ausloesen = ausgeloest;
  }

  @override
  Future<void> freigeben() async => belegt = false;
}

TresorEintrag te(String titel, {String benutzer = '', List<String> urls = const [], String notiz = '', bool geloescht = false, String tresor = 'Privat'}) =>
    TresorEintrag(
      tresorId: tresor,
      tresorName: tresor,
      schreibbar: true,
      zustand: EintragZustand(
        id: '$tresor/$titel',
        eintrag: Eintrag(titel: titel, benutzer: benutzer, passwort: 'pw-$titel', urls: [...urls], notiz: notiz),
        version: 1,
        geaendert: DateTime(2026),
        geloescht: geloescht ? DateTime(2026) : null,
      ),
    );

void main() {
  late SodiumSumo sodium;
  late Krypto k;
  late FakeServer server;

  setUpAll(() async {
    sodium = await SodiumSumoInit.init();
    k = Krypto(sodium);
  });

  setUp(() => server = FakeServer());

  group('Geräteschlüssel im Schlüsselbund (macOS/Windows)', () {
    DesktopSchluessel bauen(GeheimAblage a, TestAbfrage f) =>
        DesktopSchluessel(ablage: a, abfrage: f, geraetName: 'App auf mac (Mac)', worte: GeraetWorte.mac);

    test('einschliessen und aufschliessen nur nach der Systemabfrage', () async {
      final a = SpeicherAblage(dauerhaft: true);
      final f = TestAbfrage();
      final s = bauen(a, f);
      expect(await s.verfuegbar(), isTrue);
      expect(await s.laden(), isNull);
      final d = Uint8List.fromList(List.generate(32, (i) => i));
      await s.einschliessen(kontoId: 'k1', geraetId: 'g1', geheimnis: d);
      expect(f.gruende, hasLength(1));
      expect((await s.laden())!.geraetId, 'g1');
      expect(a.werte.keys, [DesktopSchluessel.eintrag], reason: 'ein Eintrag im Schlüsselbund');

      expect(await s.aufschliessen(geraetId: 'g1'), d);
      expect(f.gruende, hasLength(2));

      // abgebrochen: nichts herausgegeben
      f.abbrechen = true;
      await expectLater(s.aufschliessen(geraetId: 'g1'), throwsA(isA<AppSchluesselAbgebrochen>()));
      // abgebrochen beim Einrichten: nichts abgelegt
      final s2 = bauen(SpeicherAblage(dauerhaft: true), f..abbrechen = true);
      await expectLater(s2.einschliessen(kontoId: 'k1', geraetId: 'g2', geheimnis: d), throwsA(isA<AppSchluesselAbgebrochen>()));
      expect(await s2.laden(), isNull);
    });

    test('fremdes Gerät oder fehlender Eintrag: ungültig, ohne zu fragen', () async {
      final a = SpeicherAblage(dauerhaft: true);
      final f = TestAbfrage();
      final s = bauen(a, f);
      await expectLater(s.aufschliessen(geraetId: 'g1'), throwsA(isA<GeraeteSchluesselFehler>().having((e) => e.ungueltig, 'ungueltig', isTrue)));
      await s.einschliessen(kontoId: 'k1', geraetId: 'g1', geheimnis: Uint8List(32));
      f.gruende.clear();
      await expectLater(s.aufschliessen(geraetId: 'g9'), throwsA(isA<GeraeteSchluesselFehler>().having((e) => e.ungueltig, 'ungueltig', isTrue)));
      expect(f.gruende, isEmpty);
      await s.vergessen();
      expect(await s.laden(), isNull);
      await expectLater(s.einschliessen(kontoId: 'k1', geraetId: 'g1', geheimnis: Uint8List(16)), throwsA(isA<GeraeteSchluesselFehler>()));
    });

    test('nicht verfügbar ohne Abfrage oder ohne dauerhafte Ablage; «persönlich» gemerkt', () async {
      expect(await bauen(SpeicherAblage(dauerhaft: true), TestAbfrage(da: false)).verfuegbar(), isFalse);
      expect(await bauen(SpeicherAblage(), TestAbfrage()).verfuegbar(), isFalse);
      final s = bauen(SpeicherAblage(dauerhaft: true), TestAbfrage());
      expect(await s.persoenlich('k1'), isNull);
      await s.persoenlichSetzen('k1', false);
      expect(await s.persoenlich('k1'), isFalse);
      expect(await s.persoenlich('k2'), isNull);
    });

    test('mit dem TresorDienst: Art app, danach mit der Systemabfrage entsperren', () async {
      final a = SpeicherAblage(dauerhaft: true);
      final f = TestAbfrage();
      final s = bauen(a, f);
      final d = TresorDienst(krypto: k, api: server.als('stefan'), anmeldung: AppTestAnmeldung(), passkeys: Passkeys(), appSchluessel: s);
      await d.starten();
      d.einrichtungVorbereiten(parameter: schnell);
      await d.einrichtungAbschliessen();
      expect(d.geraetFrage, isTrue, reason: 'Schlüsselbund kennt die Antwort noch nicht');
      await d.persoenlichSetzen(true);
      final g = server.geraete[d.kontoId]!.single;
      expect(g['art'], 'app');
      expect(g['name'], 'App auf mac (Mac)');
      expect(d.worte, GeraetWorte.mac);
      d.sperren();
      await d.mitAppEntsperren();
      expect(d.phase, AppPhase.offen);
    });
  });

  group('Konto-Hülle im Secret Service (Linux)', () {
    test('einpacken/auspacken mit Format 1, falsches Gerät ungültig', () async {
      final a = SpeicherAblage(dauerhaft: true);
      final h = SchluesselbundHuelle(krypto: k, ablage: a, geraetName: 'App auf pc (Linux)');
      final innen = Uint8List.fromList(utf8.encode('innere Schicht'));
      final aad = Krypto.kontoHuelleGeraetAad('k1', 'g1');
      final aussen = await h.einpacken(kontoId: 'k1', geraetId: 'g1', innen: innen, aad: aad);
      expect(aussen.first, 1, reason: 'Format 1 (XChaCha20-Poly1305)');
      expect((await h.laden())!.kontoId, 'k1');
      expect(await h.auspacken(geraetId: 'g1', aussen: aussen, aad: aad), innen);
      // anderes AAD: passt nicht
      await expectLater(h.auspacken(geraetId: 'g1', aussen: aussen, aad: Krypto.kontoHuelleGeraetAad('k1', 'g2')),
          throwsA(isA<GeraeteSchluesselFehler>()));
      await expectLater(h.auspacken(geraetId: 'g2', aussen: aussen, aad: aad), throwsA(isA<GeraeteSchluesselFehler>().having((e) => e.ungueltig, 'u', isTrue)));
      await h.vergessen();
      expect(await h.laden(), isNull);
    });

    test('ohne Secret Service: nicht verfügbar, legt nichts an', () async {
      final h = SchluesselbundHuelle(krypto: k, ablage: SpeicherAblage(), geraetName: 'x');
      expect(h.verfuegbar, isFalse);
      await expectLater(h.einpacken(kontoId: 'k', geraetId: 'g', innen: Uint8List(4), aad: Uint8List(1)), throwsA(isA<GeraeteSchluesselFehler>()));
    });

    test('mit dem TresorDienst: Art konto, nach der Rückkehr in die App gleich entsperrt', () async {
      final a = SpeicherAblage(dauerhaft: true);
      final anm = AppTestAnmeldung();
      final h = SchluesselbundHuelle(krypto: k, ablage: a, geraetName: 'App auf pc (Linux)');
      final d = TresorDienst(
          krypto: k, api: server.als('anna'), anmeldung: anm, passkeys: Passkeys(), geraeteSchluessel: h, worte: GeraetWorte.computerKonto);
      await d.starten();
      final code = d.einrichtungVorbereiten(parameter: schnell);
      await d.einrichtungAbschliessen();
      await d.persoenlichSetzen(true);
      final g = server.geraete[d.kontoId]!.single;
      expect(g['art'], 'konto');
      expect(g['serverHaelfte'], isNotNull);
      expect(d.worte, GeraetWorte.computerKonto);
      expect(a.werte.containsKey(SchluesselbundHuelle.eintrag), isTrue);

      d.sperren();
      expect(d.kontoEntsperrenMoeglich, isTrue);
      await d.mitKontoEntsperren();
      expect(anm.art, 'frisch');
      expect(d.phase, AppPhase.offen, reason: 'auf dem Computer kehrt die Anmeldung in die App zurück');
      expect(server.entsperrt, hasLength(1));

      d.sperren();
      await d.mitCodeEntsperren(code);
      expect(d.phase, AppPhase.offen);
    });

    test('Station: Hülle im mitreisenden Schlüsselbund, an einer anderen Station still entsperrt', () async {
      // Der Schlüsselbund der Person reist mit (Home auf dem Fileserver): dieselbe Ablage an zwei Stationen.
      final bund = SpeicherAblage(dauerhaft: true);
      SchluesselbundHuelle huelle() => SchluesselbundHuelle(krypto: k, ablage: bund, geraetName: 'Rosenweg-Stationen', persoenlichVorgabe: true);
      final a1 = StillTestAnmeldung();
      final d1 = TresorDienst(krypto: k, api: server.als('rolf'), anmeldung: a1, passkeys: Passkeys(), geraeteSchluessel: huelle(), worte: GeraetWorte.station);
      await d1.starten();
      expect(a1.art, 'anmelden', reason: 'beim Start still angemeldet');
      d1.einrichtungVorbereiten(parameter: schnell);
      await d1.einrichtungAbschliessen();
      expect(d1.geraetFrage, isFalse, reason: 'an der Station ohne Frage');
      final g = server.geraete[d1.kontoId]!.single;
      expect(g['art'], 'konto');
      expect(g['name'], 'Rosenweg-Stationen');

      // Andere Station, neuer Start: Kerberos meldet still an (nonce + max_age), entsperrt direkt.
      final a2 = StillTestAnmeldung();
      final d2 = TresorDienst(krypto: k, api: server.als('rolf'), anmeldung: a2, passkeys: Passkeys(), geraeteSchluessel: huelle(), worte: GeraetWorte.station);
      await d2.starten();
      expect(a2.nonce, isNotNull);
      expect(a2.nurStillBeimAnmelden, isTrue, reason: 'beim Start kein Browser');
      expect(d2.phase, AppPhase.offen);
      expect(server.geraete[d2.kontoId], hasLength(1), reason: 'keine zweite Hülle');

      // Ohne Kerberos-Ticket: bleibt beim Knopf, ohne Fehlermeldung
      final a3 = StillTestAnmeldung()..geht = false;
      final d3 = TresorDienst(krypto: k, api: server.als('rolf'), anmeldung: a3, passkeys: Passkeys(), geraeteSchluessel: huelle(), worte: GeraetWorte.station);
      await d3.starten();
      expect(d3.phase, AppPhase.abgemeldet);
      expect(d3.fehler, isNull);
      expect(a3.nurStill, isFalse);
    });

    test('Station ohne Schlüsselbund: kein Gerät angelegt, Code geht', () async {
      final d = TresorDienst(
          krypto: k,
          api: server.als('rolf'),
          anmeldung: AppTestAnmeldung(),
          passkeys: Passkeys(),
          geraeteSchluessel: const KeineHuelle('Station'),
          worte: GeraetWorte.computerKonto,
          geraetHinweis: 'Station');
      await d.starten();
      final code = d.einrichtungVorbereiten(parameter: schnell);
      await d.einrichtungAbschliessen();
      expect(d.geraetFrage, isFalse);
      expect(d.diesesGeraet, isNull);
      expect(server.geraete[d.kontoId] ?? const [], isEmpty);
      expect(d.kontoEntsperrenMoeglich, isFalse);
      d.sperren();
      await d.mitCodeEntsperren(code);
      expect(d.phase, AppPhase.offen);
    });
  });

  group('Weg je System', () {
    DesktopUmgebung u(DesktopSystem s, {bool station = false, GeheimAblage? ablage, SystemAbfrage? abfrage}) =>
        DesktopUmgebung(system: s, station: station, ablage: ablage ?? SpeicherAblage(dauerhaft: true), abfrage: abfrage, geraetName: 'Test');

    test('Station: Konto-Hülle im Schlüsselbund der Person, ohne Frage; ohne Schlüsselbund nichts', () async {
      final s = await DesktopUmgebung(system: DesktopSystem.linux, station: true, ablage: SpeicherAblage(dauerhaft: true), tokenAblage: SpeicherAblage())
          .geraetWaehlen(k);
      expect(s.app, isNull);
      expect(s.huelle, isA<SchluesselbundHuelle>());
      expect(s.huelle.geraetName, DesktopUmgebung.stationName);
      expect(await s.huelle.persoenlich('k'), isTrue);
      expect(s.worte, GeraetWorte.station);
      expect(s.hinweis, isNull);
      for (final x in [u(DesktopSystem.linux, station: true, ablage: SpeicherAblage()), u(DesktopSystem.linux, ablage: SpeicherAblage())]) {
        final g = await x.geraetWaehlen(k);
        expect(g.app, isNull);
        expect(g.huelle, isA<KeineHuelle>());
        expect(g.hinweis, isNotNull);
      }
      expect((await u(DesktopSystem.linux, station: true, ablage: SpeicherAblage()).geraetWaehlen(k)).hinweis, contains('Station'));
    });

    test('macOS/Windows mit Abfrage: Art app; ohne Abfrage Konto-Hülle', () async {
      final mac = await u(DesktopSystem.macos, abfrage: TestAbfrage()).geraetWaehlen(k);
      expect(mac.app, isA<DesktopSchluessel>());
      expect(mac.worte, GeraetWorte.mac);
      final win = await u(DesktopSystem.windows, abfrage: TestAbfrage()).geraetWaehlen(k);
      expect(win.worte, GeraetWorte.windows);
      final ohne = await u(DesktopSystem.windows, abfrage: TestAbfrage(da: false)).geraetWaehlen(k);
      expect(ohne.app, isNull);
      expect(ohne.huelle, isA<SchluesselbundHuelle>());
      final linux = await u(DesktopSystem.linux).geraetWaehlen(k);
      expect(linux.app, isNull);
      expect(linux.huelle, isA<SchluesselbundHuelle>());
      expect(linux.worte, GeraetWorte.computerKonto);
    });

    test('schon eingerichtet: bleibt bei seinem Weg', () async {
      // Schlüssel da, Abfrage gerade nicht verfügbar: bleibt Art app (die App meldet den Fehler beim Entsperren)
      final a = SpeicherAblage(dauerhaft: true);
      await DesktopSchluessel(ablage: a, abfrage: TestAbfrage(), geraetName: 't', worte: GeraetWorte.mac)
          .einschliessen(kontoId: 'k', geraetId: 'g', geheimnis: Uint8List(32));
      expect((await u(DesktopSystem.macos, ablage: a, abfrage: TestAbfrage(da: false)).geraetWaehlen(k)).app, isNotNull);
      // Konto-Hülle da, Abfrage inzwischen verfügbar: bleibt Konto-Hülle
      final b = SpeicherAblage(dauerhaft: true);
      await SchluesselbundHuelle(krypto: k, ablage: b, geraetName: 't')
          .einpacken(kontoId: 'k', geraetId: 'g', innen: Uint8List(8), aad: Uint8List(1));
      final w = await u(DesktopSystem.windows, ablage: b, abfrage: TestAbfrage()).geraetWaehlen(k);
      expect(w.app, isNull);
      expect(w.huelle, isA<SchluesselbundHuelle>());
    });

    test('Gerätename', () {
      expect(DesktopUmgebung.standardName(DesktopSystem.linux), matches(RegExp(r'^App auf .*Linux\)?$')));
    });
  });

  group('Anmeldung mit Rücksprung auf 127.0.0.1', () {
    const issuer = 'https://authentik.test/application/o/passwort/';
    final oidc = OidcEinstellungen(issuer: issuer, clientId: 'passwort', scopes: 'openid email profile offline_access');

    ({AppAnmeldung a, LoopbackRueckweg r, GeheimTokenAblage t, List<http.Request> anfragen}) bauen(Future<bool> Function(Uri) oeffnen,
        {void Function()? angekommen}) {
      final anfragen = <http.Request>[];
      final client = MockClient((req) async {
        anfragen.add(req);
        if (req.url.path.endsWith('openid-configuration')) {
          return http.Response(jsonEncode({'authorization_endpoint': 'https://authentik.test/autorisieren/', 'token_endpoint': 'https://authentik.test/token/'}), 200);
        }
        return http.Response(jsonEncode({'access_token': 'zugang', 'refresh_token': 'refresh', 'id_token': 'id', 'expires_in': 600}), 200);
      });
      final r = LoopbackRueckweg(angekommen: angekommen);
      final t = GeheimTokenAblage(SpeicherAblage());
      final a = AppAnmeldung(oidc, rueckweg: r, ablage: t, client: client, abbruchErkennen: false, oeffnen: oeffnen);
      return (a: a, r: r, t: t, anfragen: anfragen);
    }

    Future<(int, String)> holen(Uri u) async {
      final c = HttpClient();
      try {
        final antwort = await (await c.getUrl(u)).close();
        return (antwort.statusCode, await antwort.transform(utf8.decoder).join());
      } finally {
        c.close(force: true);
      }
    }

    test('redirect_uri auf einem freien Port, Rückkehr per HTTP, Port danach zu', () async {
      Uri? ziel;
      var vorne = 0;
      late ({AppAnmeldung a, LoopbackRueckweg r, GeheimTokenAblage t, List<http.Request> anfragen}) b;
      b = bauen((u) async {
        ziel = u;
        final rueck = Uri.parse(u.queryParameters['redirect_uri']!);
        expect(b.r.port, rueck.port);
        unawaited(() async {
          // fremde Anfragen: 404, zählen nicht
          expect((await holen(rueck.replace(path: '/anders', query: 'code=x'))).$1, 404);
          expect((await holen(rueck)).$1, 404, reason: 'ohne code/error');
          // T3: fremder oder fehlender state → 400, Port bleibt offen, die echte Rückkehr zählt danach
          expect((await holen(rueck.replace(queryParameters: {'code': 'fremd', 'state': 'falsch'}))).$1, 400);
          expect((await holen(rueck.replace(queryParameters: {'code': 'fremd'}))).$1, 400);
          expect((await holen(rueck.replace(queryParameters: {'error': 'access_denied', 'state': 'falsch'}))).$1, 400,
              reason: 'fremdes error bricht die Anmeldung nicht ab');
          final (status, text) = await holen(rueck.replace(queryParameters: {'code': 'abc', 'state': u.queryParameters['state']}));
          expect(status, 200);
          expect(text, contains('Angemeldet'));
        }());
        return true;
      }, angekommen: () => vorne++);
      await b.a.anmelden();
      final rueck = ziel!.queryParameters['redirect_uri']!;
      expect(rueck, matches(RegExp(r'^http://127\.0\.0\.1:[0-9]+/anmeldung$')));
      expect(ziel!.queryParameters['code_challenge_method'], 'S256');
      final token = b.anfragen.last.bodyFields;
      expect(token['code'], 'abc');
      expect(token['redirect_uri'], rueck, reason: 'gleiche redirect_uri beim Token-Tausch');
      expect(token.containsKey('client_secret'), isFalse);
      expect(base64Url.encode(sha256.convert(utf8.encode(token['code_verifier']!)).bytes).replaceAll('=', ''), ziel!.queryParameters['code_challenge']);
      expect(await b.a.zugangsToken(), 'zugang');
      expect(await b.t.lesen('oidc.refresh'), isNotNull);
      expect(vorne, 1);
      expect(b.r.port, isNull, reason: 'Port wieder zu');
      await expectLater(holen(Uri.parse(rueck)), throwsA(isA<SocketException>()));
    });

    test('Fehler von authentik und Abbrechen', () async {
      final b = bauen((u) async {
        final rueck = Uri.parse(u.queryParameters['redirect_uri']!);
        unawaited(holen(rueck.replace(queryParameters: {'error': 'access_denied', 'state': u.queryParameters['state']})));
        return true;
      });
      await expectLater(b.a.anmelden(), throwsA(isA<AnmeldeFehler>()));
      expect(b.r.port, isNull);

      late AppAnmeldung a2;
      final b2 = bauen((u) async {
        Future<void>.delayed(Duration.zero, () => a2.abbrechen());
        return true;
      });
      a2 = b2.a;
      await expectLater(b2.a.anmelden(), throwsA(isA<AnmeldeFehler>()));
      expect(b2.r.port, isNull);
      expect(await b2.t.lesen('oidc.refresh'), isNull);
    });
  });

  group('Stille Anmeldung (Station, Kerberos)', () {
    const issuer = 'https://authentik.test/application/o/passwort/';
    final oidc = OidcEinstellungen(issuer: issuer, clientId: 'passwort', scopes: 'openid email profile offline_access');

    ({AppAnmeldung a, List<http.Request> anfragen, List<Uri> geoeffnet, List<Uri> still}) bauen({bool geht = true}) {
      final anfragen = <http.Request>[];
      final geoeffnet = <Uri>[];
      final still = <Uri>[];
      final client = MockClient((req) async {
        anfragen.add(req);
        if (req.url.path.endsWith('openid-configuration')) {
          return http.Response(jsonEncode({'authorization_endpoint': 'https://authentik.test/application/o/authorize/', 'token_endpoint': 'https://authentik.test/token/'}), 200);
        }
        return http.Response(jsonEncode({'access_token': 'zugang', 'refresh_token': 'refresh', 'id_token': 'id', 'expires_in': 600}), 200);
      });
      final a = AppAnmeldung(oidc,
          rueckweg: LoopbackRueckweg(),
          ablage: GeheimTokenAblage(SpeicherAblage()),
          client: client,
          abbruchErkennen: false,
          oeffnen: (u) async {
            geoeffnet.add(u);
            return false; // kein Browser in diesem Test
          },
          still: (ziel, rueck) async {
            still.add(ziel);
            return geht ? Uri.parse(rueck).replace(queryParameters: {'code': 'k1', 'state': ziel.queryParameters['state']}) : null;
          });
      return (a: a, anfragen: anfragen, geoeffnet: geoeffnet, still: still);
    }

    test('still mit nonce und max_age, ohne Browser; Token-Tausch mit derselben redirect_uri', () async {
      final b = bauen();
      expect(b.a.stillMoeglich, isTrue);
      await b.a.anmelden(nonce: 'n1', auftrag: '{}', maxAlter: 540);
      expect(b.geoeffnet, isEmpty);
      final z = b.still.single;
      expect(z.queryParameters['redirect_uri'], AppAnmeldung.stillerRuecksprung);
      expect(z.queryParameters['nonce'], 'n1');
      expect(z.queryParameters['max_age'], '540');
      expect(z.queryParameters.containsKey('prompt'), isFalse);
      expect(b.anfragen.last.bodyFields['redirect_uri'], AppAnmeldung.stillerRuecksprung);
      expect(b.anfragen.last.bodyFields['code'], 'k1');
      expect(b.a.frischeAnmeldungAbholen()?.auftrag, '{}');
      expect(RegExp(r'^http://127\.0\.0\.1:[0-9]+/anmeldung$').hasMatch(AppAnmeldung.stillerRuecksprung), isTrue);
    });

    test('frische Anmeldung (Entsperren, Bestätigen) an der Station still: ohne prompt=login, kurzes max_age', () async {
      final b = bauen();
      await b.a.frischAnmelden(nonce: 'n', auftrag: '{"konto":"x"}');
      expect(b.geoeffnet, isEmpty, reason: 'kein Browser-Tab');
      final z = b.still.single;
      expect(z.queryParameters.containsKey('prompt'), isFalse, reason: 'prompt=login führt authentik ins Formular');
      expect(z.queryParameters['max_age'], '${AppAnmeldung.stillFrischSekunden}');
      expect(z.queryParameters['nonce'], 'n');
      expect(b.a.frischeAnmeldungAbholen()?.auftrag, '{"konto":"x"}');
    });

    test('geht es nicht still: frisch im Browser mit prompt=login; nurStill öffnet keinen Browser', () async {
      final b = bauen(geht: false);
      await expectLater(b.a.frischAnmelden(nonce: 'n', auftrag: '{}'), throwsA(isA<AnmeldeFehler>()));
      expect(b.still, hasLength(1));
      expect(b.geoeffnet.single.queryParameters['prompt'], 'login');

      final c = bauen(geht: false);
      c.a.nurStill = true;
      await expectLater(c.a.anmelden(), throwsA(isA<AnmeldeFehler>()));
      expect(c.still, hasLength(1));
      expect(c.geoeffnet, isEmpty);
    });

    test('zweite Anmeldung, während die erste wartet: die erste bricht ab, ohne den Port der zweiten zu schliessen', () async {
      final r = LoopbackRueckweg();
      final ablage = GeheimTokenAblage(SpeicherAblage());
      final geoeffnet = <Uri>[];
      final client = MockClient((req) async {
        if (req.url.path.endsWith('openid-configuration')) {
          return http.Response(jsonEncode({'authorization_endpoint': 'https://authentik.test/application/o/authorize/', 'token_endpoint': 'https://authentik.test/token/'}), 200);
        }
        return http.Response(jsonEncode({'access_token': 'zugang', 'refresh_token': 'refresh', 'id_token': 'id', 'expires_in': 600}), 200);
      });
      final a = AppAnmeldung(oidc, rueckweg: r, ablage: ablage, client: client, abbruchErkennen: false, oeffnen: (u) async {
        geoeffnet.add(u);
        return true;
      });
      final erste = a.frischAnmelden(nonce: 'n', auftrag: 'eins');
      final ersteFehler = expectLater(erste, throwsA(isA<AnmeldeFehler>()));
      while (geoeffnet.isEmpty) {
        await Future<void>.delayed(const Duration(milliseconds: 5));
      }
      final zweite = a.frischAnmelden(nonce: 'n', auftrag: 'zwei');
      while (geoeffnet.length < 2) {
        await Future<void>.delayed(const Duration(milliseconds: 5));
      }
      await ersteFehler;
      await Future<void>.delayed(const Duration(milliseconds: 50));
      final ziel = Uri.parse(geoeffnet[1].queryParameters['redirect_uri']!);
      expect(r.port, ziel.port, reason: 'der Port der zweiten Anmeldung ist noch offen');
      expect(await ablage.lesen('oidc.unterwegs'), isNotNull, reason: 'Auftrag der zweiten bleibt');
      final h = await HttpClient().getUrl(ziel.replace(queryParameters: {'code': 'k', 'state': geoeffnet[1].queryParameters['state']}));
      await (await h.close()).drain<void>();
      await zweite;
      expect(a.frischeAnmeldungAbholen()?.auftrag, 'zwei');
      expect(r.port, isNull);
    });
  });

  group('Schnellsuche', () {
    test('Treffer nach Bewertung, gelöschte fehlen, alle Wörter müssen passen', () {
      final alle = [
        te('Mein Gitlab', urls: ['https://gitlab.com']),
        te('Git', benutzer: 'stefan'),
        te('Github', urls: ['github.com']),
        te('Arbeit', urls: ['https://git.rosenweg4303.ch']),
        te('Bank', notiz: 'git irgendwo'),
        te('Gitea', geloescht: true),
        te('Post', benutzer: 'gitte@example.ch'),
      ];
      expect(schnellsucheTreffer(alle, 'git').map((t) => t.zustand.eintrag!.titel),
          ['Git', 'Github', 'Arbeit', 'Mein Gitlab', 'Post', 'Bank']);
      expect(schnellsucheTreffer(alle, 'git stefan').map((t) => t.zustand.eintrag!.titel), ['Git']);
      expect(schnellsucheTreffer(alle, 'gitea'), isEmpty);
      expect(schnellsucheTreffer(alle, '', hoechstens: 3), hasLength(3));
    });

    test('Zwischenablage nach der Frist geleert, aber nur mit dem Kopierten', () async {
      final z = TestZwischenablage();
      final f = AblageMitFrist(z, frist: const Duration(milliseconds: 30));
      await f.kopieren('geheim');
      expect(z.inhalt, 'geheim');
      expect(f.wartet, isTrue);
      await Future<void>.delayed(const Duration(milliseconds: 80));
      expect(z.inhalt, '');
      expect(f.wartet, isFalse);

      await f.kopieren('geheim2');
      z.inhalt = 'etwas anderes';
      await Future<void>.delayed(const Duration(milliseconds: 80));
      expect(z.inhalt, 'etwas anderes', reason: 'inzwischen anderes kopiert: bleibt');

      await f.kopieren('geheim3');
      await f.leeren();
      expect(z.inhalt, '');

      final ohne = AblageMitFrist(z, frist: const Duration(milliseconds: 10), pruefen: false);
      await ohne.kopieren('x');
      z.inhalt = 'y';
      await Future<void>.delayed(const Duration(milliseconds: 50));
      expect(z.inhalt, '', reason: 'ohne Lesen immer leeren');
    });

    test('Tastenkürzel: aktiv, belegt, Wayland, aus', () async {
      final sys = TestKuerzel();
      final gemerkt = <bool>[];
      final s = SchnellsucheKuerzel(system: sys, wayland: false, speichern: (an) async => gemerkt.add(an));
      await s.setzen(true);
      expect(s.stand, KuerzelStand.aktiv);
      expect(sys.belegt, isTrue);
      final vorher = schnellsucheAnfrage.value;
      sys.ausloesen!();
      expect(schnellsucheAnfrage.value, vorher + 1);
      await s.setzen(false);
      expect(s.stand, KuerzelStand.aus);
      expect(sys.belegt, isFalse);
      expect(gemerkt, [true, false]);

      sys.fremd = true;
      await s.setzen(true, merken: false);
      expect(s.stand, KuerzelStand.nichtMoeglich);
      expect(s.hinweis, contains('Strg+K'));
      expect(gemerkt, [true, false]);

      final w = SchnellsucheKuerzel(system: TestKuerzel(), wayland: true);
      await w.setzen(true);
      expect(w.stand, KuerzelStand.nichtMoeglich);
      expect(w.hinweis, contains('Wayland'));
      expect(w.gewuenscht, isTrue);

      final ohne = SchnellsucheKuerzel(system: null, wayland: false);
      await ohne.setzen(true);
      expect(ohne.stand, KuerzelStand.nichtMoeglich);
    });

    test('Wayland erkennen', () {
      expect(istWayland({'WAYLAND_DISPLAY': 'wayland-0'}), isTrue);
      expect(istWayland({'XDG_SESSION_TYPE': 'wayland'}), isTrue);
      expect(istWayland({'WAYLAND_DISPLAY': 'wayland-0', 'GDK_BACKEND': 'x11'}), isFalse);
      expect(istWayland({'DISPLAY': ':0', 'XDG_SESSION_TYPE': 'x11'}), isFalse);
      expect(istWayland({}), isFalse);
    });
  });
}
