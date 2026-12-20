// SPDX-License-Identifier: GPL-3.0-or-later
//
// Android-App aus Sicht der Logik: Geräteschlüssel (Keystore hinter
// AppSchluessel, hier im Speicher) nach dem ersten Entsperren anlegen, danach
// mit der Bildschirmsperre entsperren, Abbrechen, Entfernen in der
// Geräteliste, Schlüssel ungültig, ohne Bildschirmsperre, Freigabe; die
// Anmeldung mit Rücksprung in die App (AppAnmeldung) gegen ein authentik im
// Speicher; Sperren im Hintergrund.
import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:material_ui/material_ui.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart' show rosenwegThema;
import 'package:rosenweg_passwort/app.dart';
import 'package:rosenweg_passwort/dienste/anmeldung.dart';
import 'package:rosenweg_passwort/dienste/anmeldung_app.dart';
import 'package:rosenweg_passwort/dienste/app_schluessel.dart';
import 'package:rosenweg_passwort/dienste/geraeteschluessel.dart';
import 'package:rosenweg_passwort/dienste/passkey.dart';
import 'package:rosenweg_passwort/dienste/tresor_dienst.dart';
import 'package:rosenweg_passwort/seiten/entsperren_seite.dart';
import 'package:sodium/sodium_sumo.dart';

import 'fake_server.dart';

const schnell = Argon2Parameter(ops: 1, mem: 8 * 1024 * 1024);

/// Keystore im Speicher: hält den Geräteschlüssel nur «eingeschlossen» und gibt
/// ihn erst nach der (gespielten) Bildschirmsperre heraus.
class TestAppSchluessel implements AppSchluessel {
  TestAppSchluessel({this.vorgabe = true, this.sperre = true});

  /// Antwort auf «persönliches Handy?» für Konten ohne eigene Antwort.
  final bool? vorgabe;
  final Map<String, bool> antworten = {};

  /// Hat das Handy eine Bildschirmsperre?
  bool sperre;

  /// Die nächste Abfrage bricht die Person ab.
  bool abbrechen = false;

  /// Android hat den Schlüssel gelöscht (Bildschirmsperre entfernt).
  bool ungueltig = false;

  int abfragen = 0;
  Uint8List? _wert;
  GespeicherteHuelle? _huelle;

  @override
  String get geraetName => 'Testhandy';
  @override
  Future<bool> verfuegbar() async => sperre;
  @override
  Future<GespeicherteHuelle?> laden() async => _huelle;

  Future<void> _abfrage() async {
    abfragen++;
    if (abbrechen) {
      abbrechen = false;
      throw AppSchluesselAbgebrochen();
    }
  }

  @override
  Future<void> einschliessen({required String kontoId, required String geraetId, required Uint8List geheimnis}) async {
    await _abfrage();
    _wert = Uint8List.fromList(geheimnis);
    _huelle = GespeicherteHuelle(kontoId: kontoId, geraetId: geraetId);
  }

  @override
  Future<Uint8List> aufschliessen({required String geraetId}) async {
    if (ungueltig) throw GeraeteSchluesselFehler('Der Geräteschlüssel gilt nicht mehr.', ungueltig: true);
    if (_huelle?.geraetId != geraetId || _wert == null) throw GeraeteSchluesselFehler('Kein passender Schlüssel.', ungueltig: true);
    await _abfrage();
    return Uint8List.fromList(_wert!);
  }

  @override
  Future<void> vergessen() async {
    _wert = null;
    _huelle = null;
  }

  @override
  Future<bool?> persoenlich(String kontoId) async => antworten[kontoId] ?? vorgabe;
  @override
  Future<void> persoenlichSetzen(String kontoId, bool wert) async => antworten[kontoId] = wert;
}

/// Anmeldung wie in der App: kehrt nach authentik zurück (kein Neuladen).
class AppTestAnmeldung implements Anmeldung {
  String? art;
  String? nonce;
  String? auftrag;
  ({String auftrag, String idToken})? _frisch;

  @override
  bool get bleibtInApp => true;
  @override
  Future<bool> beimStart() async => true;
  @override
  Future<void> anmelden({String? nonce, String? auftrag, int? maxAlter}) async => art = 'anmelden';
  @override
  Future<void> frischAnmelden({required String nonce, required String auftrag}) async {
    art = 'frisch';
    this.nonce = nonce;
    this.auftrag = auftrag;
    _frisch = (auftrag: auftrag, idToken: 'id-token-$nonce');
  }

  @override
  ({String auftrag, String idToken})? frischeAnmeldungAbholen() {
    final f = _frisch;
    _frisch = null;
    return f;
  }

  @override
  Future<String?> zugangsToken() async => 't';
  @override
  void abmelden() {}
}

/// Rückkehr von authentik im Speicher.
class TestRueckweg implements Rueckweg {
  final _c = StreamController<String>.broadcast();
  String? beimNeustart;
  void zurueck(String uri) => _c.add(uri);
  @override
  Stream<String> get rueckkehr => _c.stream;
  @override
  Future<String?> abholen() async {
    final r = beimNeustart;
    beimNeustart = null;
    return r;
  }
}

class TestAblage implements TokenAblage {
  final werte = <String, String>{};
  @override
  Future<String?> lesen(String schluessel) async => werte[schluessel];
  @override
  Future<void> schreiben(String schluessel, String wert) async => werte[schluessel] = wert;
  @override
  Future<void> loeschen(String schluessel) async => werte.remove(schluessel);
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

  ({TresorDienst d, TestAppSchluessel s, AppTestAnmeldung a}) handy(String sub, {TestAppSchluessel? s, bool? persoenlich = true}) {
    s ??= TestAppSchluessel(vorgabe: persoenlich);
    final a = AppTestAnmeldung();
    final d = TresorDienst(krypto: k, api: server.als(sub), anmeldung: a, passkeys: Passkeys(), appSchluessel: s);
    return (d: d, s: s, a: a);
  }

  Future<String> einrichten(TresorDienst d) async {
    await d.starten();
    expect(d.phase, AppPhase.einrichten);
    final code = d.einrichtungVorbereiten(parameter: schnell);
    await d.einrichtungAbschliessen();
    return code;
  }

  group('Geräteschlüssel im Keystore', () {
    test('nach dem Einrichten angelegt, danach mit der Bildschirmsperre entsperren', () async {
      final h = handy('stefan');
      final code = await einrichten(h.d);
      expect(h.d.phase, AppPhase.offen);
      final gId = h.d.diesesGeraet;
      expect(gId, isNotNull);
      expect(h.s.abfragen, 1, reason: 'Einrichten fragt die Bildschirmsperre einmal ab');
      final g = server.geraete[h.d.kontoId]!.single;
      expect(g['art'], 'app');
      expect(g['name'], 'Testhandy');
      expect(g['serverHaelfte'], isNull);
      expect(h.d.kontoEntsperrenMoeglich, isFalse, reason: 'keine Konto-Hülle in der App');

      // Der Umschlag beim Server allein öffnet nichts; nur mit dem Geräteschlüssel aus dem Keystore.
      final umschlag = ausB64(g['umschlag'] as String);
      expect(() => k.vonGeraet(umschlag, k.neuerSchluessel(), h.d.kontoId!, gId!), throwsA(isA<KryptoFehler>()));
      final d = SecureKey.fromList(sodium, await h.s.aufschliessen(geraetId: gId!));
      expect(() => k.vonGeraet(umschlag, d, h.d.kontoId!, gId), returnsNormally);

      h.d.sperren();
      expect(h.d.phase, AppPhase.gesperrt);
      expect(h.d.appEntsperrenMoeglich, isTrue);
      await h.d.mitAppEntsperren();
      expect(h.d.phase, AppPhase.offen);
      expect(server.geraete[h.d.kontoId], hasLength(1), reason: 'kein zweites Gerät');

      // App neu gestartet: Gerät aus dem Keystore erkannt
      final h2 = handy('stefan', s: h.s);
      await h2.d.starten();
      expect(h2.d.phase, AppPhase.gesperrt);
      expect(h2.d.appEntsperrenMoeglich, isTrue);
      await h2.d.mitAppEntsperren();
      expect(h2.d.phase, AppPhase.offen);

      // Code geht weiterhin
      h2.d.sperren();
      await h2.d.mitCodeEntsperren(code);
      expect(h2.d.phase, AppPhase.offen);
    });

    test('Abfrage abgebrochen: beim Einrichten nichts angelegt, beim Entsperren bleibt es gesperrt', () async {
      final h = handy('anna', persoenlich: null);
      final code = await einrichten(h.d);
      expect(h.d.geraetFrage, isTrue);
      h.s.abbrechen = true;
      await expectLater(h.d.persoenlichSetzen(true), throwsA(isA<AppSchluesselAbgebrochen>()));
      expect(server.geraete[h.d.kontoId] ?? const [], isEmpty);
      expect(await h.s.laden(), isNull);
      expect(h.d.diesesGeraet, isNull);

      // nochmals, diesmal bestätigt
      await h.d.persoenlichSetzen(true);
      expect(h.d.diesesGeraet, isNotNull);

      h.d.sperren();
      h.s.abbrechen = true;
      await expectLater(h.d.mitAppEntsperren(), throwsA(isA<AppSchluesselAbgebrochen>()));
      expect(h.d.phase, AppPhase.gesperrt);
      expect(h.d.abfrageLaeuft, isFalse);
      expect(h.d.appEntsperrenMoeglich, isTrue, reason: 'Gerät bleibt eingerichtet');
      await h.d.mitCodeEntsperren(code);
      expect(h.d.phase, AppPhase.offen);
    });

    test('«Nein» auf geteilten Handys: kein Geräteschlüssel, keine Frage mehr', () async {
      final h = handy('bert', persoenlich: null);
      final code = await einrichten(h.d);
      await h.d.persoenlichSetzen(false);
      expect(h.s.abfragen, 0);
      h.d.sperren();
      await h.d.mitCodeEntsperren(code);
      expect(h.d.geraetFrage, isFalse);
      expect(h.d.appEntsperrenMoeglich, isFalse);
      expect(server.geraete[h.d.kontoId] ?? const [], isEmpty);
    });

    test('in der Geräteliste eines anderen Geräts entfernt: Umschlag weg, Hülle auf dem Handy gelöscht', () async {
      final h = handy('cleo');
      final code = await einrichten(h.d);
      final alt = h.d.diesesGeraet!;
      h.d.sperren();
      // z. B. Handy gestohlen: im Browser entfernt
      await server.als('cleo').geraetEntfernen(alt);
      expect(server.geraete[h.d.kontoId], isEmpty);
      await h.d.mitAppEntsperren();
      expect(h.d.phase, AppPhase.gesperrt);
      expect(h.s.abfragen, 1, reason: 'beim Entfernten keine Abfrage mehr');
      expect(h.d.kontoMeldung, contains('entfernt'));
      expect(await h.s.laden(), isNull);
      expect(h.d.appEntsperrenMoeglich, isFalse);

      // Beim Start ebenso erkannt
      await h.d.mitCodeEntsperren(code);
      final neu = h.d.diesesGeraet;
      expect(neu, isNotNull, reason: 'nach dem Code neu eingerichtet');
      expect(neu, isNot(alt));
      await server.als('cleo').geraetEntfernen(neu!);
      final h2 = handy('cleo', s: h.s);
      await h2.d.starten();
      expect(h2.d.kontoMeldung, contains('entfernt'));
      expect(await h.s.laden(), isNull);
    });

    test('Gerät selbst entfernt: Hülle weg und nicht gleich wieder angelegt', () async {
      final h = handy('dora');
      final code = await einrichten(h.d);
      await h.d.geraetEntfernen(h.d.diesesGeraet!);
      expect(await h.s.laden(), isNull);
      expect(h.d.persoenlichesGeraet, isFalse);
      h.d.sperren();
      await h.d.mitCodeEntsperren(code);
      expect(h.d.diesesGeraet, isNull);
      expect(server.geraete[h.d.kontoId], isEmpty);
    });

    test('Keystore-Schlüssel ungültig (Bildschirmsperre entfernt): Gerät abgemeldet, Code hilft weiter', () async {
      final h = handy('emil');
      final code = await einrichten(h.d);
      h.d.sperren();
      h.s.ungueltig = true;
      await h.d.mitAppEntsperren();
      expect(h.d.phase, AppPhase.gesperrt);
      expect(h.d.kontoMeldung, contains('gilt nicht mehr'));
      await Future<void>.delayed(Duration.zero);
      expect(server.geraete[h.d.kontoId], isEmpty, reason: 'beim Server abgemeldet');
      expect(h.d.appEntsperrenMoeglich, isFalse);
      h.s.ungueltig = false;
      await h.d.mitCodeEntsperren(code);
      expect(h.d.diesesGeraet, isNotNull, reason: 'neu eingerichtet');
      expect(h.d.appEntsperrenMoeglich, isTrue);
    });

    test('ohne Bildschirmsperre: keine Frage, kein Geräteschlüssel, Code und Freigabe bleiben', () async {
      final h = handy('fritz', s: TestAppSchluessel(vorgabe: null, sperre: false));
      await einrichten(h.d);
      expect(h.d.geraetEinrichtbar, isFalse);
      expect(h.d.geraetFrage, isFalse);
      expect(server.geraete[h.d.kontoId] ?? const [], isEmpty);
      await h.d.persoenlichSetzen(true);
      expect(server.geraete[h.d.kontoId] ?? const [], isEmpty);
    });

    test('Freigabe auf dem Handy: Name des Handys, danach Geräteschlüssel', () async {
      final offen = handy('gina');
      await einrichten(offen.d);
      final neu = handy('gina', s: TestAppSchluessel());
      await neu.d.starten();
      expect(neu.d.phase, AppPhase.gesperrt);
      expect(neu.d.appEntsperrenMoeglich, isFalse);
      await neu.d.freigabeStarten();
      expect(server.freigaben.values.single['name'], 'Testhandy');
      await offen.d.freigabenLaden();
      final id = offen.d.freigabeAnfragen.single.id;
      await offen.d.freigabeBeantworten(id);
      await neu.d.freigabePruefen();
      final code = await offen.d.freigabeCode(id);
      expect(code, neu.d.neueFreigabe!.code);
      await offen.d.freigeben(id);
      expect(await neu.d.freigabePruefen(), isTrue);
      expect(neu.d.phase, AppPhase.offen);
      expect(neu.d.appEntsperrenMoeglich, isTrue);
      expect(server.geraete[neu.d.kontoId]!.where((g) => g['art'] == 'app'), hasLength(2));
    });

    test('Anmelden in der App geht ohne Neuladen weiter', () async {
      final h = handy('hans');
      await h.d.anmelden();
      expect(h.a.art, 'anmelden');
      expect(h.d.phase, AppPhase.einrichten);
    });
  });

  group('Sperren im Hintergrund', () {
    test('hintergrundAbgelaufen', () {
      final t = DateTime(2026, 12, 20, 12);
      expect(hintergrundAbgelaufen(null, t, 5), isFalse);
      expect(hintergrundAbgelaufen(t, t.add(const Duration(minutes: 4, seconds: 59)), 5), isFalse);
      expect(hintergrundAbgelaufen(t, t.add(const Duration(minutes: 5)), 5), isTrue);
      expect(hintergrundAbgelaufen(t, t, 0), isTrue, reason: 'sofort');
      expect(hintergrundAbgelaufen(t, t.subtract(const Duration(minutes: 1)), 0), isFalse, reason: 'Uhr zurückgestellt');
    });

    testWidgets('App im Hintergrund länger als erlaubt: gesperrt; Bildschirmsperre wird gleich abgefragt', (tester) async {
      late ({TresorDienst d, TestAppSchluessel s, AppTestAnmeldung a}) h;
      await tester.runAsync(() async {
        h = handy('ida');
        await einrichten(h.d);
      });
      await tester.pumpWidget(MaterialApp(
        theme: rosenwegThema(Brightness.light),
        home: Huelle(dienst: h.d, mitHintergrundSperre: true),
      ));
      expect(h.d.phase, AppPhase.offen);
      // kurz weg: bleibt offen
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pump();
      expect(h.d.phase, AppPhase.offen);
      // lange weg (Wecker im Hintergrund)
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
      await tester.pump(const Duration(minutes: 6));
      expect(h.d.phase, AppPhase.gesperrt);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pump();
      expect(find.byType(EntsperrenSeite), findsOneWidget);
      expect(find.byKey(const Key('mit-bildschirmsperre')), findsOneWidget);
      // von selbst gefragt
      await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 300)));
      await tester.pump();
      expect(h.s.abfragen, greaterThanOrEqualTo(2));
      await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 300)));
      await tester.pump();
      expect(h.d.phase, AppPhase.offen);
      await tester.pumpWidget(const SizedBox());
    });
  });

  group('Anmeldung der App (authentik)', () {
    const issuer = 'https://authentik.test/application/o/passwort/';
    final oidc = OidcEinstellungen(issuer: issuer, clientId: 'passwort', scopes: 'openid email profile offline_access');

    ({AppAnmeldung a, TestRueckweg r, TestAblage t, List<http.Request> anfragen, List<Uri> geoeffnet}) bauen({
      int tokenStatus = 200,
      void Function(Uri)? beimOeffnen,
    }) {
      final anfragen = <http.Request>[];
      final geoeffnet = <Uri>[];
      final r = TestRueckweg();
      final t = TestAblage();
      final client = MockClient((req) async {
        anfragen.add(req);
        if (req.url.path.endsWith('openid-configuration')) {
          return http.Response(jsonEncode({'authorization_endpoint': 'https://authentik.test/autorisieren/', 'token_endpoint': 'https://authentik.test/token/'}), 200);
        }
        if (tokenStatus != 200) return http.Response('{"error":"invalid_grant"}', tokenStatus);
        final f = req.bodyFields;
        return http.Response(jsonEncode({
          'access_token': 'zugang-${f['grant_type']}',
          'refresh_token': 'refresh-${anfragen.length}',
          'id_token': 'id-${f['code'] ?? 'r'}',
          'expires_in': 600,
        }), 200);
      });
      final a = AppAnmeldung(oidc, rueckweg: r, ablage: t, client: client, abbruchErkennen: false, oeffnen: (u) async {
        geoeffnet.add(u);
        beimOeffnen?.call(u);
        return true;
      });
      return (a: a, r: r, t: t, anfragen: anfragen, geoeffnet: geoeffnet);
    }

    test('PKCE mit Rücksprung in die App, Refresh-Token gemerkt, nach dem Neustart still angemeldet', () async {
      late TestRueckweg rw;
      final b = bauen(beimOeffnen: (u) => Future<void>.delayed(Duration.zero,
          () => rw.zurueck('${AppAnmeldung.ruecksprung}?code=abc&state=${u.queryParameters['state']}')));
      rw = b.r;
      expect(await b.a.beimStart(), isFalse, reason: 'noch nie angemeldet');
      await b.a.anmelden();
      final u = b.geoeffnet.single;
      expect(u.queryParameters['redirect_uri'], 'ch.rosenweg4303.passwort.oidc:/anmeldung');
      expect(u.queryParameters['client_id'], 'passwort');
      expect(u.queryParameters['code_challenge_method'], 'S256');
      expect(u.queryParameters.containsKey('prompt'), isFalse);
      final token = b.anfragen.last.bodyFields;
      expect(token['grant_type'], 'authorization_code');
      expect(token['code'], 'abc');
      expect(token['redirect_uri'], AppAnmeldung.ruecksprung);
      expect(base64Url.encode(sha256Bytes(token['code_verifier']!)).replaceAll('=', ''), u.queryParameters['code_challenge']);
      expect(await b.a.zugangsToken(), 'zugang-authorization_code');
      expect(b.t.werte['oidc.refresh'], isNotNull);
      expect(b.t.werte.containsKey('oidc.unterwegs'), isFalse);

      // Neustart der App: mit dem Refresh-Token angemeldet, ohne Browser
      final b2 = bauen();
      b2.t.werte.addAll(b.t.werte);
      expect(await b2.a.beimStart(), isTrue);
      expect(b2.geoeffnet, isEmpty);
      expect(b2.anfragen.last.bodyFields['grant_type'], 'refresh_token');
      expect(await b2.a.zugangsToken(), 'zugang-refresh_token');

      // Abmelden vergisst das Refresh-Token
      b2.a.abmelden();
      await Future<void>.delayed(Duration.zero);
      expect(b2.t.werte.containsKey('oidc.refresh'), isFalse);
    });

    test('abgelaufenes Refresh-Token: nicht angemeldet und gelöscht', () async {
      final b = bauen(tokenStatus: 400);
      b.t.werte['oidc.refresh'] = 'alt';
      expect(await b.a.beimStart(), isFalse);
      expect(b.t.werte.containsKey('oidc.refresh'), isFalse);
    });

    test('frische Anmeldung: prompt=login, nonce, ID-Token für den Auftrag', () async {
      late TestRueckweg rw;
      final b = bauen(beimOeffnen: (u) => Future<void>.delayed(Duration.zero,
          () => rw.zurueck('${AppAnmeldung.ruecksprung}?code=frisch&state=${u.queryParameters['state']}')));
      rw = b.r;
      await b.a.frischAnmelden(nonce: 'n1', auftrag: '{"konto":"x"}');
      final u = b.geoeffnet.single;
      expect([u.queryParameters['prompt'], u.queryParameters['max_age'], u.queryParameters['nonce']], ['login', '0', 'n1']);
      final f = b.a.frischeAnmeldungAbholen();
      expect(f?.auftrag, '{"konto":"x"}');
      expect(f?.idToken, 'id-frisch');
      expect(b.a.frischeAnmeldungAbholen(), isNull, reason: 'nur einmal');
    });

    test('falscher state wird abgelehnt', () async {
      late TestRueckweg rw;
      final b = bauen(beimOeffnen: (u) => Future<void>.delayed(Duration.zero, () => rw.zurueck('${AppAnmeldung.ruecksprung}?code=abc&state=falsch')));
      rw = b.r;
      await expectLater(b.a.anmelden(), throwsA(isA<AnmeldeFehler>()));
      expect(b.t.werte.containsKey('oidc.refresh'), isFalse);
      expect(b.t.werte.containsKey('oidc.unterwegs'), isFalse);
    });

    test('Android beendet die App während der Anmeldung: Antwort nach dem Neustart eingelöst', () async {
      final b = bauen(beimOeffnen: (_) {});
      // anmelden() wartet auf die Rückkehr, die nie in diesem Prozess ankommt
      unawaited(b.a.anmelden().catchError((_) {}));
      await Future<void>.delayed(const Duration(milliseconds: 10));
      final unterwegs = jsonDecode(b.t.werte['oidc.unterwegs']!) as Map<String, dynamic>;
      final b2 = bauen();
      b2.t.werte['oidc.unterwegs'] = jsonEncode(unterwegs);
      b2.r.beimNeustart = '${AppAnmeldung.ruecksprung}?code=spaet&state=${unterwegs['s']}';
      expect(await b2.a.beimStart(), isTrue);
      expect(b2.anfragen.last.bodyFields['code'], 'spaet');
      expect(b2.t.werte.containsKey('oidc.unterwegs'), isFalse);
    });
  });
}

List<int> sha256Bytes(String s) => sha256.convert(ascii.encode(s)).bytes;
