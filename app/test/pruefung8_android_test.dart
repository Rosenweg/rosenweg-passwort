// SPDX-License-Identifier: GPL-3.0-or-later
//
// Achte Prüfung (Android und Argon2), Regressionstests der App-Seite:
//  - B-2: Anlage-Provider nur, wenn er Rosenweg Gerät ist (Paket und Signatur prüft der
//    Kotlin-Teil, AnlageHerkunftTest); hier: ohne bestandene Prüfung kein Token-Abruf.
//  - B-4: Passkeys aus Apps vermerken Paket und Signatur; Einträge mit gemerkter Signatur
//    passen nur noch zur App mit dieser Signatur (Passkeys und Autofill).
//  - P1: Argon2-Parameter vom Server erst ab ops 3 / 64 MiB (Wiederherstellungscode, PIN).
//  - P8-H1: Hinweis beim Zurücksetzen auf verwaltete Tresore.
// B-1 (clientDataHash) und B-6 (Overlays) sind Kotlin: WebAuthnTest bzw. Fensterschutz.kt.
import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_passwort/dienste/argon2_grenzen.dart';
import 'package:rosenweg_passwort/dienste/autofill_abgleich.dart';
import 'package:rosenweg_passwort/dienste/geteilt.dart';
import 'package:rosenweg_passwort/dienste/passkey.dart';
import 'package:rosenweg_passwort/dienste/passkey_anbieter.dart';
import 'package:rosenweg_passwort/dienste/passkeys_eintrag.dart';
import 'package:rosenweg_passwort/dienste/tresor_dienst.dart';
import 'package:rosenweg_passwort/seiten/einrichten_seite.dart';
import 'package:sodium/sodium_sumo.dart';

import 'app_helfer.dart';
import 'fake_server.dart';
import 'geteilt_test.dart' show TestTelefon, TestFrisch;
import 'passkeys_test.dart' show FakePasskeyBruecke, pk, te;

const schnell = Argon2Parameter(ops: 1, mem: 8 * 1024 * 1024);
final echt = 'aa' * 32;
final fremd = 'bb' * 32;

/// Android-Kanal für [KanalTelefon] im Speicher.
class TestKanal implements KanalFuerTelefon {
  TestKanal({required this.echt});
  bool echt;
  int pruefungen = 0;
  @override
  String get name => 'Testtelefon';
  @override
  Future<bool> anlageEcht() async {
    pruefungen++;
    return echt;
  }

  @override
  Future<bool> geteiltPin() async => false;
  @override
  Future<Uint8List> geteiltEinpacken({required String geraetId, required Uint8List innen, required Uint8List aad}) => throw UnimplementedError();
  @override
  Future<Uint8List?> geteiltAuspacken({required String geraetId, required Uint8List aussen, required Uint8List aad}) => throw UnimplementedError();
  @override
  Future<bool> geteiltVorhanden(String geraetId) async => false;
  @override
  Future<void> geteiltVergessen(String geraetId) async {}
}

void main() {
  late SodiumSumo sodium;
  late Krypto k;

  setUpAll(() async {
    sodium = await SodiumSumoInit.init();
    k = Krypto(sodium);
  });

  group('B-2: Anlage-Provider nur nach der Prüfung', () {
    test('falscher Provider (fremdes Paket/Signatur): kein Aufruf, klarer Fehler', () async {
      final kanal = TestKanal(echt: false);
      var gerufen = 0;
      final t = KanalTelefon(kanal, rufen: (m, {arg}) async {
        gerufen++;
        return {'token': 'von-der-falschen-app', 'bis': 0, 'sitzung': 'x'};
      }, personWechsel: const Stream.empty());
      await expectLater(t.token(), throwsA(isA<GeraetFehler>().having((e) => e.meldung, 'meldung', contains('nicht echt'))));
      expect(gerufen, 0, reason: 'nie eine Verbindung zum falschen Provider');
      expect(kanal.pruefungen, 1);
    });

    test('echter Provider: Token wie bisher, Prüfung vor jedem Abruf', () async {
      final kanal = TestKanal(echt: true);
      var gerufen = 0;
      final t = KanalTelefon(kanal, rufen: (m, {arg}) async {
        gerufen++;
        expect((m, arg), ('passwort_token', '1'));
        return {'token': 'anlage-token', 'bis': DateTime.now().add(const Duration(minutes: 5)).millisecondsSinceEpoch, 'sitzung': '7'};
      }, personWechsel: const Stream.empty());
      expect((await t.token())!.token, 'anlage-token');
      // Provider zwischendurch ersetzt (deinstalliert, fremde App installiert): wieder abgelehnt
      kanal.echt = false;
      await expectLater(t.token(), throwsA(isA<GeraetFehler>()));
      expect((gerufen, kanal.pruefungen), (1, 2));
    });
  });

  group('B-4: App-Signatur bei Passkeys', () {
    final app = AutofillHerkunft.app('ch.bank.app', appName: 'Bank', zertifikate: [echt]);
    final nachbau = AutofillHerkunft.app('ch.bank.app', appName: 'Bank', zertifikate: [fremd]);

    test('Anfrage vom Kanal bringt die Signatur mit', () {
      final r = PasskeyAnfrage.ausKanal({'modus': 'erstellen', 'art': 'app', 'paket': 'ch.bank.app', 'appName': 'Bank', 'rpId': 'bank.ch', 'zertifikate': [echt]});
      expect(r.anfrage!.herkunft.zertifikate, [echt]);
    });

    test('neuer Passkey-Eintrag aus einer App: Paket und Signatur, Autofill nur für die echte App', () {
      final a = PasskeyAnfrage(modus: PasskeyModus.erstellen, rpId: 'bank.ch', herkunft: app, benutzerName: 'anna');
      final e = neuerPasskeyEintrag(a)..passwort = 'pw';
      expect(e.urls, ['https://bank.ch', 'androidapp://ch.bank.app']);
      expect(appSignaturen(e), {'ch.bank.app': [echt]});
      // vorher: nur Paketname → «nurPaket» (mit Warnung) auch für den Nachbau
      expect(appZuordnung('ch.bank.app', [echt], e), Zuordnung.appSignatur);
      expect(appZuordnung('ch.bank.app', [fremd], e), isNull, reason: 'Nachbau mit gleichem Paketnamen');
      expect(auswaehlen(nachbau, [te(e)]), isEmpty);
      // Rundlauf: unbekannte Felder bleiben, `apps` wird von älteren Apps erhalten
      final zurueck = Eintrag.fromJson(e.toJson());
      expect(appSignaturen(zurueck), {'ch.bank.app': [echt]});
    });

    test('Passkey-Auswahl: Einträge mit gemerkter Signatur nur für die passende App', () {
      final mitSig = Eintrag(titel: 'Bank (App)', urls: ['https://bank.ch', 'androidapp://ch.bank.app'])..weitere['apps'] = {'ch.bank.app': [echt]};
      passkeyHinzufuegen(mitSig, pk(rpId: 'bank.ch', id: 'AAAA', name: 'anna'));
      final ohneSig = Eintrag(titel: 'Bank (Web)', urls: ['https://bank.ch']);
      passkeyHinzufuegen(ohneSig, pk(rpId: 'bank.ch', id: 'BBBB', user: 'Ym9i', name: 'bob'));
      final alle = [te(mitSig, id: 'a'), te(ohneSig, id: 'b')];
      expect([for (final t in passkeysFuer('bank.ch', alle, herkunft: app)) t.passkey.credentialId], ['AAAA', 'BBBB']);
      expect([for (final t in passkeysFuer('bank.ch', alle, herkunft: nachbau)) t.passkey.credentialId], ['BBBB'],
          reason: 'gemerkte Signatur passt nicht; ohne gemerkte Signatur wie bisher (Asset Links)');
      expect([for (final t in passkeysFuer('bank.ch', alle, herkunft: const AutofillHerkunft.web('bank.ch'))) t.passkey.credentialId], ['AAAA', 'BBBB'],
          reason: 'Browser: Passkeys gelten für die rpId');
      // Signaturverlauf (Schlüsselwechsel der App): eine der Signaturen genügt
      expect(appSignaturPasst('ch.bank.app', [fremd, echt], mitSig), isTrue);
    });

    group('Ablauf', () {
      late FakeServer server;
      late TestAppSchluessel schluessel;
      late TresorDienst app0;

      setUp(() async {
        server = FakeServer();
        schluessel = TestAppSchluessel();
        app0 = TresorDienst(krypto: k, api: server.als('anna'), anmeldung: AppTestAnmeldung(), passkeys: Passkeys(), appSchluessel: schluessel);
        await app0.starten();
        app0.einrichtungVorbereiten(parameter: schnell);
        await app0.einrichtungAbschliessen();
      });

      PasskeyAblauf ablauf(FakePasskeyBruecke b) => PasskeyAblauf(
        dienst: TresorDienst(krypto: k, api: server.als('anna'), anmeldung: AppTestAnmeldung(), passkeys: Passkeys(), appSchluessel: schluessel, nurAutofill: true),
        bruecke: b,
        uhr: () => DateTime.utc(2026, 12, 22, 12),
      );

      test('in bestehenden Eintrag: Signatur nachgetragen; danach Nachbau ohne Treffer', () async {
        await app0.speichern(null, Eintrag(titel: 'Bank', benutzer: 'anna', passwort: 'pw', urls: ['https://bank.ch']));
        final b = FakePasskeyBruecke(PasskeyAnfrage(modus: PasskeyModus.erstellen, rpId: 'bank.ch', herkunft: app, benutzerId: 'YW5uYQ', benutzerName: 'anna'));
        final a = ablauf(b);
        await a.starten();
        await a.erstellen(ziel: a.eintraege.single);
        await app0.synchronisieren();
        final e = (await app0.eintraegeAllerTresore()).single.zustand.eintrag!;
        expect(e.urls, ['https://bank.ch', 'androidapp://ch.bank.app']);
        expect(appSignaturen(e), {'ch.bank.app': [echt]});

        final n = FakePasskeyBruecke(PasskeyAnfrage(modus: PasskeyModus.anmelden, rpId: 'bank.ch', herkunft: nachbau));
        final a2 = ablauf(n);
        await a2.starten();
        expect(a2.treffer, isEmpty);
        expect(n.angemeldet, isNull);
      });
    });
  });

  group('P1: Argon2-Mindestwerte', () {
    tearDown(() => Argon2Grenzen.mindest = schnell);

    test('Grenzen', () {
      Argon2Grenzen.mindest = Argon2Grenzen.standard;
      expect(Argon2Grenzen.pruefen(Argon2Parameter.standard), Argon2Parameter.standard);
      for (final p in const [
        Argon2Parameter(ops: 1, mem: 64 * 1024 * 1024),
        Argon2Parameter(ops: 2, mem: 64 * 1024 * 1024),
        Argon2Parameter(ops: 3, mem: 64 * 1024 * 1024 - 1),
        Argon2Parameter(ops: 3, mem: 8192),
        Argon2Parameter(ops: 21, mem: 64 * 1024 * 1024),
        Argon2Parameter(ops: 3, mem: 2 * 1024 * 1024 * 1024),
      ]) {
        expect(() => Argon2Grenzen.pruefen(p), throwsA(isA<KryptoFehler>()), reason: 'ops ${p.ops}, mem ${p.mem}');
      }
      expect(() => Argon2Grenzen.ausServer({'ops': '3', 'mem': 64 * 1024 * 1024}), throwsA(isA<KryptoFehler>()));
      expect(() => Argon2Grenzen.ausServer({'mem': 64 * 1024 * 1024}), throwsA(isA<KryptoFehler>()));
      expect(() => GeteiltKrypto(k).pinSchluessel('4711', Uint8List(16), schnell), throwsA(isA<KryptoFehler>()));
    });

    test('Wiederherstellungscode: schwache Parameter vom Server werden abgelehnt', () async {
      final server = FakeServer();
      final d = TresorDienst(krypto: k, api: server.als('anna'), anmeldung: AppTestAnmeldung(), passkeys: Passkeys());
      await d.kontoLaden();
      final code = d.einrichtungVorbereiten(parameter: schnell);
      await d.einrichtungAbschliessen();
      d.sperren();
      Argon2Grenzen.mindest = Argon2Grenzen.standard;
      await expectLater(d.mitCodeEntsperren(code), throwsA(isA<KryptoFehler>().having((e) => '$e', 'text', contains('zu schwache'))));
      expect(d.phase, AppPhase.gesperrt);
      Argon2Grenzen.mindest = schnell;
      await d.mitCodeEntsperren(code);
      expect(d.phase, AppPhase.offen);
    });

    test('PIN am geteilten Telefon: Server senkt die Parameter → kein Nachweis an ihn', () async {
      final server = FakeServer();
      final anders = TresorDienst(krypto: k, api: server.als('stefan'), anmeldung: TestFrisch(), passkeys: Passkeys());
      await anders.kontoLaden();
      final code = anders.einrichtungVorbereiten(parameter: schnell);
      await anders.einrichtungAbschliessen();

      final t = TestTelefon(k);
      final d = TresorDienst(krypto: k, api: server.als('stefan', telefon: '201'), anmeldung: GeteiltAnmeldung(t, frisch: TestFrisch()), passkeys: Passkeys(), geteilt: t);
      await d.starten();
      await d.mitCodeEntsperren(code);
      await d.pinEinrichten('4711');
      d.sperren();
      final g = server.geraete[d.kontoId]!.single;
      final pin = g['pin'] as Map<String, dynamic>;
      expect((pin['ops'], pin['mem']), (3, 64 * 1024 * 1024), reason: 'die App legt mit den Standardwerten an');

      // böswilliger Server: schwache Parameter (Nachweis wäre offline in Sekunden zu knacken)
      Argon2Grenzen.mindest = Argon2Grenzen.standard;
      pin['ops'] = 1;
      pin['mem'] = 8192;
      await expectLater(d.mitPinEntsperren('4711'), throwsA(isA<KryptoFehler>()));
      expect(pin['fehler'], 0, reason: 'kein Nachweis beim Server angekommen');
      expect(d.phase, AppPhase.gesperrt);
    });
  });

  group('P8-H1: Hinweis beim Zurücksetzen', () {
    testWidgets('Neu einrichten nach «Konto zurücksetzen» nennt verwaltete Tresore und Admin', (tester) async {
      final d = TresorDienst(krypto: k, api: FakeServer().als('anna'), anmeldung: AppTestAnmeldung(), passkeys: Passkeys());
      d.zuruecksetzen = true;
      await tester.pumpWidget(MaterialApp(home: EinrichtenSeite(dienst: d)));
      expect(find.byKey(const Key('zuruecksetzen-verwaltet')), findsOneWidget);
      expect(TresorDienst.zuruecksetzenHinweisVerwaltet, allOf(contains('alten Schlüssel offen'), contains('Admin')));
      d.zuruecksetzen = false;
      await tester.pumpWidget(MaterialApp(home: EinrichtenSeite(dienst: d)));
      expect(find.byKey(const Key('zuruecksetzen-verwaltet')), findsNothing);
    });
  });
}
