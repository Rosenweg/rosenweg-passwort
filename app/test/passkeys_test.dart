// SPDX-License-Identifier: GPL-3.0-or-later
//
// Passkeys im Eintrag (Etappe 4c): Modell, Rundlauf durch die Verschlüsselung,
// ältere Apps behalten das Feld, Auswahl nach rpId und allowCredentials, Ablauf
// des Passkey-Anbieters (Erstellen und Anmelden) gegen den Server im Speicher und
// die Anzeige beim Eintrag. Signatur, authenticatorData und die Prüfung von
// Origin/rpId prüfen die Kotlin-Tests (app/android/autofill-logik, Paket passkey).
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_passwort/dienste/autofill_abgleich.dart';
import 'package:rosenweg_passwort/dienste/passkey.dart';
import 'package:rosenweg_passwort/dienste/passkey_anbieter.dart';
import 'package:rosenweg_passwort/dienste/passkeys_eintrag.dart';
import 'package:rosenweg_passwort/dienste/tresor_dienst.dart';
import 'package:rosenweg_passwort/seiten/passkey_seite.dart';
import 'package:rosenweg_passwort/seiten/passkeys_abschnitt.dart';
import 'package:sodium/sodium_sumo.dart';

import 'app_helfer.dart';
import 'fake_server.dart';

const schnell = Argon2Parameter(ops: 1, mem: 8 * 1024 * 1024);

GespeicherterPasskey pk({String rpId = 'webauthn.io', String id = 'AQIDBAUGBwgJCgsMDQ4PEA', String user = 'YW5uYQ', String name = 'anna'}) =>
    GespeicherterPasskey(
      rpId: rpId,
      credentialId: id,
      benutzerId: user,
      benutzerName: name,
      anzeigeName: 'Anna Muster',
      schluessel: 'MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg',
      erstellt: DateTime.utc(2026, 12, 22, 10),
    );

TresorEintrag te(Eintrag e, {String id = 'e', bool schreibbar = true, bool geloescht = false, String tresor = 't'}) => TresorEintrag(
  tresorId: tresor,
  tresorName: tresor,
  schreibbar: schreibbar,
  zustand: EintragZustand(id: id, eintrag: e, version: 1, geaendert: DateTime(2026), geloescht: geloescht ? DateTime(2026) : null),
);

/// Android-Teil im Speicher.
class FakePasskeyBruecke implements PasskeyBruecke {
  FakePasskeyBruecke(this.a, {this.fehler});
  PasskeyAnfrage? a;
  String? fehler;
  int erzeugt = 0;
  int registriert = 0;
  GespeicherterPasskey? angemeldet;
  ({String grund, String text})? abgelehnt;
  int geschlossen = 0;

  @override
  Future<({PasskeyAnfrage? anfrage, String? fehler})> anfrage() async => (anfrage: a, fehler: fehler);
  @override
  Future<NeuerSchluessel> erzeugen() async {
    erzeugt++;
    return (credentialId: 'bmV1LXBhc3NrZXktJGVyemV1Z3Q', schluessel: 'cHJpdmF0LXBrY3M4', format: 'pkcs8', alg: -7);
  }

  @override
  Future<void> registrieren() async => registriert++;
  @override
  Future<void> anmelden(GespeicherterPasskey p) async => angemeldet = p;
  @override
  Future<void> ablehnen(String grund, String text) async => abgelehnt = (grund: grund, text: text);
  @override
  Future<void> schliessen() async => geschlossen++;
}

void main() {
  group('Modell', () {
    test('Rundlauf JSON, unbekannte Felder bleiben, Kaputtes wird übergangen', () {
      final p = pk();
      final j = {...p.toJson(), 'neuesFeld': 7};
      final q = GespeicherterPasskey.ausJson(j)!;
      expect(q.toJson(), j);
      expect(q.rpId, 'webauthn.io');
      expect(q.alg, algEs256);
      expect(q.signCount, 0);
      expect(q.erstellt, DateTime.utc(2026, 12, 22, 10));
      expect(GespeicherterPasskey.ausJson({'rpId': 'a.ch'}), isNull);
      expect(GespeicherterPasskey.ausJson({...p.toJson(), 'credentialId': 'nicht base64url!'}), isNull);
      expect(GespeicherterPasskey.ausJson('x'), isNull);
    });

    test('im Eintrag: hinzufügen, ersetzen (gleiche Seite und Konto), entfernen; Kaputtes bleibt', () {
      final e = Eintrag(titel: 'WebAuthn');
      expect(passkeysVon(e), isEmpty);
      passkeyHinzufuegen(e, pk());
      passkeyHinzufuegen(e, pk(id: 'BBBB', user: 'Ym9i', name: 'bob'));
      expect([for (final p in passkeysVon(e)) p.konto], ['anna', 'bob']);
      // Neuer Passkey für anna auf derselben Seite ersetzt den alten
      passkeyHinzufuegen(e, pk(id: 'CCCC'));
      expect([for (final p in passkeysVon(e)) p.credentialId], ['BBBB', 'CCCC']);
      (e.weitere[passkeysFeld] as List).add({'kaputt': true});
      expect(passkeysVon(e), hasLength(2));
      expect(passkeyEntfernen(e, 'BBBB'), isTrue);
      expect(passkeyEntfernen(e, 'BBBB'), isFalse);
      expect(e.weitere[passkeysFeld], hasLength(2), reason: 'Unlesbares geht nicht verloren');
      expect(passkeyEntfernen(e, 'CCCC'), isTrue);
      expect(passkeysVon(e), isEmpty);
    });

    test('Feld verschwindet, wenn der letzte Passkey weg ist', () {
      final e = Eintrag();
      passkeyHinzufuegen(e, pk());
      passkeyEntfernen(e, pk().credentialId);
      expect(e.weitere.containsKey(passkeysFeld), isFalse);
    });

    test('ältere App (kennt das Feld nicht): Eintrag lesen, ändern, speichern – Passkeys bleiben', () {
      final e = Eintrag(titel: 'A', passwort: 'x');
      passkeyHinzufuegen(e, pk());
      // So liest und schreibt eine App ohne Passkeys: nur über Eintrag.fromJson/toJson.
      final alt = Eintrag.fromJson(e.toJson())..passwort = 'neu';
      final zurueck = Eintrag.fromJson(alt.toJson());
      expect(zurueck.passwort, 'neu');
      expect(passkeysVon(zurueck).single.toJson(), pk().toJson());
      expect(zurueck.toJson()['v'], 1, reason: 'kein Formatwechsel');
    });

    test('Rundlauf durch die Verschlüsselung des Eintrags (Server sieht nur den Umschlag)', () async {
      final sodium = await SodiumSumoInit.init();
      final k = Krypto(sodium);
      final t = k.neuerTresorschluessel('t1', 1);
      final e = Eintrag(titel: 'Passkey', urls: ['https://webauthn.io']);
      passkeyHinzufuegen(e, pk());
      final u = k.eintragVerschluesseln(t, 'e1', e.toJson());
      expect(String.fromCharCodes(u).contains('webauthn'), isFalse);
      final z = Eintrag.fromJson(k.eintragEntschluesseln(t, 'e1', u));
      expect(passkeysVon(z).single.toJson(), pk().toJson());
    });
  });

  group('Auswahl', () {
    final mitPk = Eintrag(titel: 'WebAuthn', urls: ['https://webauthn.io']);
    passkeyHinzufuegen(mitPk, pk());
    passkeyHinzufuegen(mitPk, pk(id: 'BBBB', user: 'Ym9i', name: 'bob'));
    final andere = Eintrag(titel: 'Andere', urls: ['https://passkeys.io']);
    passkeyHinzufuegen(andere, pk(rpId: 'passkeys.io', id: 'DDDD'));

    test('nur genau dieselbe rpId, ohne Papierkorb', () {
      final alle = [te(mitPk), te(andere, id: 'x'), te(mitPk.kopie(), id: 'weg', geloescht: true)];
      expect([for (final t in passkeysFuer('webauthn.io', alle)) t.passkey.konto], ['anna', 'bob']);
      expect([for (final t in passkeysFuer('WebAuthn.io', alle)) t.passkey.konto], ['anna', 'bob']);
      expect(passkeysFuer('login.webauthn.io', alle), isEmpty, reason: 'keine Unterseiten');
      expect(passkeysFuer('io', alle), isEmpty);
      expect([for (final t in passkeysFuer('passkeys.io', alle)) t.passkey.credentialId], ['DDDD']);
    });

    test('allowCredentials schränkt ein', () {
      final alle = [te(mitPk)];
      expect([for (final t in passkeysFuer('webauthn.io', alle, erlaubt: ['BBBB', 'ZZZZ'])) t.passkey.konto], ['bob']);
      expect(passkeysFuer('webauthn.io', alle, erlaubt: ['ZZZZ']), isEmpty);
    });

    test('Einträge für einen neuen Passkey: Adresse passt, beschreibbar, gleicher Benutzer zuerst', () {
      final a = Eintrag(titel: 'B Login', benutzer: 'bob', urls: ['https://login.example.ch']);
      final b = Eintrag(titel: 'A Haupt', benutzer: 'anna', urls: ['example.ch']);
      final c = Eintrag(titel: 'Fremd', urls: ['https://example.ch.boese.io']);
      final d = Eintrag(titel: 'Nur lesen', urls: ['https://example.ch']);
      final alle = [te(a, id: 'a'), te(b, id: 'b'), te(c, id: 'c'), te(d, id: 'd', schreibbar: false)];
      expect([for (final q in eintraegeFuerPasskey('example.ch', alle)) q.zustand.id], ['b', 'a']);
      expect([for (final q in eintraegeFuerPasskey('example.ch', alle, benutzer: 'Bob')) q.zustand.id], ['a', 'b']);
      expect([for (final q in eintraegeFuerPasskey('login.example.ch', alle)) q.zustand.id], ['b', 'a'], reason: 'Eintrag der Hauptseite passt');
    });

    test('öffentliche Endungen', () {
      expect(rpIdOeffentlich('github.io'), isTrue);
      expect(rpIdOeffentlich('co.uk'), isTrue);
      expect(rpIdOeffentlich('webauthn.io'), isFalse);
    });

    test('Anfrage vom Kanal', () {
      final r = PasskeyAnfrage.ausKanal({
        'modus': 'erstellen', 'art': 'web', 'domain': 'webauthn.io', 'browser': 'Chrome', 'rpId': 'webauthn.io',
        'rpName': 'WebAuthn', 'benutzerId': 'YW5uYQ', 'benutzerName': 'anna', 'anzeigeName': 'Anna', 'ausgeschlossen': ['AQID'],
      });
      expect(r.fehler, isNull);
      final a = r.anfrage!;
      expect((a.modus, a.rpId, a.benutzerName, a.wo), (PasskeyModus.erstellen, 'webauthn.io', 'anna', 'webauthn.io (Chrome)'));
      expect(a.ausgeschlossen, ['AQID']);
      expect(PasskeyAnfrage.ausKanal({'fehler': 'nein'}).fehler, 'nein');
      expect(PasskeyAnfrage.ausKanal({'art': 'web', 'domain': 'a.ch'}).anfrage, isNull, reason: 'ohne rpId');
      final app = PasskeyAnfrage.ausKanal({'modus': 'anmelden', 'art': 'app', 'paket': 'ch.bank.app', 'appName': 'Bank', 'rpId': 'bank.ch', 'erlaubt': ['AQID']});
      expect((app.anfrage!.modus, app.anfrage!.wo), (PasskeyModus.anmelden, 'Bank'));
      expect(app.anfrage!.erlaubt, ['AQID']);
    });

    test('neuer Eintrag aus einer App vermerkt das Paket', () {
      final a = PasskeyAnfrage(modus: PasskeyModus.erstellen, rpId: 'bank.ch', herkunft: const AutofillHerkunft.app('ch.bank.app'), benutzerName: 'anna');
      final e = neuerPasskeyEintrag(a);
      expect((e.titel, e.benutzer), ('bank.ch', 'anna'));
      expect(e.urls, ['https://bank.ch', 'androidapp://ch.bank.app']);
    });
  });

  group('Ablauf mit Tresor', () {
    late SodiumSumo sodium;
    late Krypto k;
    late FakeServer server;
    late TestAppSchluessel schluessel;
    late TresorDienst app;

    setUpAll(() async {
      sodium = await SodiumSumoInit.init();
      k = Krypto(sodium);
    });

    setUp(() async {
      server = FakeServer();
      server.admins.add('anna');
      schluessel = TestAppSchluessel();
      app = TresorDienst(krypto: k, api: server.als('anna'), anmeldung: AppTestAnmeldung(), passkeys: Passkeys(), appSchluessel: schluessel);
      await app.starten();
      app.einrichtungVorbereiten(parameter: schnell);
      await app.einrichtungAbschliessen();
      expect(app.phase, AppPhase.offen);
    });

    PasskeyAblauf ablauf(FakePasskeyBruecke b) => PasskeyAblauf(
      dienst: TresorDienst(krypto: k, api: server.als('anna'), anmeldung: AppTestAnmeldung(), passkeys: Passkeys(),
          appSchluessel: schluessel, nurAutofill: true),
      bruecke: b,
      uhr: () => DateTime.utc(2026, 12, 22, 12),
    );

    PasskeyAnfrage erstellen({List<String> ausgeschlossen = const []}) => PasskeyAnfrage(
      modus: PasskeyModus.erstellen,
      rpId: 'webauthn.io',
      rpName: 'WebAuthn.io',
      herkunft: const AutofillHerkunft.web('webauthn.io', browser: 'Chrome'),
      benutzerId: 'YW5uYQ',
      benutzerName: 'anna',
      anzeigeName: 'Anna',
      ausgeschlossen: ausgeschlossen,
    );

    Future<List<TresorEintrag>> alle() async {
      await app.synchronisieren();
      return app.eintraegeAllerTresore();
    }

    test('Erstellen als neuer Eintrag, danach anmelden (ein Passkey: ohne Auswahl), Tresor gesperrt', () async {
      final b = FakePasskeyBruecke(erstellen());
      final a = ablauf(b);
      await a.starten();
      expect(a.phase, PasskeyPhase.erstellen);
      expect(a.eintraege, isEmpty);
      await a.erstellen(tresorId: a.tresore.first.id, titel: '');
      expect((b.erzeugt, b.registriert), (1, 1), reason: 'erst gespeichert, dann geantwortet');
      expect(a.dienst.phase, AppPhase.gesperrt);

      final e = (await alle()).single.zustand.eintrag!;
      expect((e.titel, e.benutzer, e.passwort), ('WebAuthn.io', 'anna', ''));
      expect(e.urls, ['https://webauthn.io']);
      final p = passkeysVon(e).single;
      expect((p.rpId, p.credentialId, p.benutzerId, p.schluessel, p.alg, p.signCount), ('webauthn.io', 'bmV1LXBhc3NrZXktJGVyemV1Z3Q', 'YW5uYQ', 'cHJpdmF0LXBrY3M4', -7, 0));
      expect(p.erstellt, DateTime.utc(2026, 12, 22, 12));

      final g = FakePasskeyBruecke(PasskeyAnfrage(modus: PasskeyModus.anmelden, rpId: 'webauthn.io', herkunft: const AutofillHerkunft.web('webauthn.io')));
      final a2 = ablauf(g);
      await a2.starten();
      expect(g.angemeldet?.credentialId, p.credentialId);
      expect(g.angemeldet?.schluessel, p.schluessel);
      expect(a2.beendet, isTrue);
      expect(a2.dienst.phase, AppPhase.gesperrt);
    });

    test('Erstellen in einen bestehenden Eintrag (Passwort bleibt), excludeCredentials lehnt ab', () async {
      await app.speichern(null, Eintrag(titel: 'WebAuthn', benutzer: 'anna', passwort: 'pw', urls: ['https://webauthn.io/login']));
      final b = FakePasskeyBruecke(erstellen());
      final a = ablauf(b);
      await a.starten();
      expect([for (final q in a.eintraege) q.zustand.eintrag!.titel], ['WebAuthn']);
      await a.erstellen(ziel: a.eintraege.single);
      final e = (await alle()).single.zustand.eintrag!;
      expect((e.passwort, passkeysVon(e).length), ('pw', 1));

      final c = FakePasskeyBruecke(erstellen(ausgeschlossen: ['bmV1LXBhc3NrZXktJGVyemV1Z3Q']));
      final a2 = ablauf(c);
      await a2.starten();
      expect(c.abgelehnt?.grund, 'vorhanden');
      expect(c.erzeugt, 0);
      expect(a2.dienst.phase, AppPhase.gesperrt);
    });

    test('Anmelden: Auswahl bei mehreren, nur erlaubte, abbrechen', () async {
      final e = Eintrag(titel: 'WebAuthn', urls: ['https://webauthn.io']);
      passkeyHinzufuegen(e, pk());
      passkeyHinzufuegen(e, pk(id: 'BBBB', user: 'Ym9i', name: 'bob'));
      await app.speichern(null, e);
      final b = FakePasskeyBruecke(PasskeyAnfrage(modus: PasskeyModus.anmelden, rpId: 'webauthn.io', herkunft: const AutofillHerkunft.web('webauthn.io')));
      final a = ablauf(b);
      await a.starten();
      expect(a.phase, PasskeyPhase.auswahl);
      expect([for (final t in a.treffer) t.passkey.konto], ['anna', 'bob']);
      await a.waehlen(a.treffer.last);
      expect(b.angemeldet?.credentialId, 'BBBB');

      final c = FakePasskeyBruecke(PasskeyAnfrage(modus: PasskeyModus.anmelden, rpId: 'webauthn.io', herkunft: const AutofillHerkunft.web('webauthn.io'), erlaubt: ['ZZZZ']));
      final a2 = ablauf(c);
      await a2.starten();
      expect(a2.phase, PasskeyPhase.auswahl);
      expect(a2.treffer, isEmpty);
      await a2.abbrechen();
      expect(c.geschlossen, 1);
      expect(c.angemeldet, isNull);
    });

    test('Fehler vom Kotlin-Teil und öffentliche Endung: kein Entsperren', () async {
      final b = FakePasskeyBruecke(null, fehler: 'Die Webseite bank.ch bestätigt diese App nicht.');
      final a = ablauf(b);
      await a.starten();
      expect((a.phase, a.meldung), (PasskeyPhase.fehler, 'Die Webseite bank.ch bestätigt diese App nicht.'));
      final vorher = schluessel.abfragen;
      final c = FakePasskeyBruecke(PasskeyAnfrage(modus: PasskeyModus.anmelden, rpId: 'github.io', herkunft: const AutofillHerkunft.web('x.github.io')));
      final a2 = ablauf(c);
      await a2.starten();
      expect(a2.phase, PasskeyPhase.fehler);
      expect(schluessel.abfragen, vorher, reason: 'keine Abfrage der Bildschirmsperre');
    });

    testWidgets('Seite: Erstellen mit Wahl «Neuer Eintrag»', (tester) async {
      await tester.runAsync(() => app.speichern(null, Eintrag(titel: 'WebAuthn', urls: ['https://webauthn.io'])));
      final b = FakePasskeyBruecke(erstellen());
      final a = ablauf(b);
      await tester.runAsync(a.starten);
      await tester.pumpWidget(MaterialApp(home: PasskeySeite(ablauf: a, mitLebenslauf: false)));
      await tester.pump();
      expect(find.text('Passkey für webauthn.io'), findsOneWidget);
      await tester.tap(find.byKey(const Key('passkey-ziel-neu')));
      await tester.pump();
      expect(find.byKey(const Key('passkey-titel')), findsOneWidget);
      await tester.runAsync(() async {
        await tester.tap(find.byKey(const Key('passkey-speichern')));
        await Future<void>.delayed(const Duration(milliseconds: 500));
      });
      await tester.pump();
      expect(b.registriert, 1);
      final l = await tester.runAsync(alle);
      expect(l!.length, 2);
      expect(l.where((t) => hatPasskeys(t.zustand.eintrag!)).single.zustand.eintrag!.titel, 'WebAuthn.io');
    });
  });

  testWidgets('Eintrags-Ansicht: Passkeys anzeigen und entfernen', (tester) async {
    final e = Eintrag(titel: 'WebAuthn');
    passkeyHinzufuegen(e, pk());
    var geaendert = 0;
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: StatefulBuilder(
      builder: (c, setState) => PasskeysAbschnitt(eintrag: e, geaendert: () => setState(() => geaendert++)),
    ))));
    expect(find.text('Passkeys (1)'), findsOneWidget);
    expect(find.textContaining('webauthn.io · Anna Muster · ES256'), findsOneWidget);
    expect(find.textContaining('MIGH'), findsNothing, reason: 'Privatschlüssel nie zeigen');
    await tester.tap(find.byKey(Key('passkey-entfernen-${pk().credentialId}')));
    await tester.pumpAndSettle();
    await tester.tap(find.text('Entfernen'));
    await tester.pumpAndSettle();
    expect(geaendert, 1);
    expect(passkeysVon(e), isEmpty);
    expect(find.text('Passkeys (1)'), findsNothing);

    await tester.pumpWidget(MaterialApp(home: Scaffold(body: PasskeysAbschnitt(eintrag: Eintrag(), geaendert: () {}))));
    expect(find.textContaining('Passkeys'), findsNothing);
  });

  testWidgets('Eintrags-Ansicht nur lesen: kein Entfernen', (tester) async {
    final e = Eintrag();
    passkeyHinzufuegen(e, pk());
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: PasskeysAbschnitt(eintrag: e, geaendert: () {}, nurLesen: true))));
    expect(find.byIcon(Icons.delete_outline), findsNothing);
  });
}
