// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lokales Passkey-Verzeichnis (Folgearbeit Etappe 4c): was die App dem Android-Teil
// schreibt (nur rpId, credentialId, Namen – keine Schlüssel), wann sie es schreibt und
// löscht, Vorauswahl aus dem Auswahlblatt von Android, Hinweis bei Gruppentresoren.
// Verschlüsselung und Auswahl auf Android: PasskeyVerzeichnisTest (autofill-logik).
import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_passwort/dienste/autofill_abgleich.dart';
import 'package:rosenweg_passwort/dienste/geteilt.dart';
import 'package:rosenweg_passwort/dienste/passkey.dart';
import 'package:rosenweg_passwort/dienste/passkey_anbieter.dart';
import 'package:rosenweg_passwort/dienste/passkey_verzeichnis.dart';
import 'package:rosenweg_passwort/dienste/passkeys_eintrag.dart';
import 'package:rosenweg_passwort/dienste/tresor_dienst.dart';
import 'package:rosenweg_passwort/seiten/passkey_seite.dart';
import 'package:sodium/sodium_sumo.dart';

import 'app_helfer.dart';
import 'fake_server.dart';
import 'geteilt_test.dart' show TestTelefon;
import 'passkeys_test.dart' show FakePasskeyBruecke, pk, schnell, te;

/// Android-Teil im Speicher.
class TestVerzeichnis implements VerzeichnisSpeicher {
  String? json;
  int geschrieben = 0;
  int geloescht = 0;

  @override
  Future<void> schreiben(String j) async {
    json = j;
    geschrieben++;
  }

  @override
  Future<void> loeschen() async {
    json = null;
    geloescht++;
  }

  List<Map<String, Object?>> get passkeys =>
      [for (final p in (jsonDecode(json!) as Map)['passkeys'] as List) (p as Map).cast<String, Object?>()];
}

Future<void> ruhe(PasskeyVerzeichnisPflege p) async {
  // Timer (Verzögerung 0), Laden aller Tresore, Schreiben
  for (var i = 0; i < 5; i++) {
    await Future<void>.delayed(const Duration(milliseconds: 5));
    await p.fertig();
  }
}

void main() {
  group('Verzeichnis aus Einträgen', () {
    test('nur rpId, credentialId und Namen; ohne Papierkorb, ohne Doppelte, sortiert', () {
      final a = Eintrag(titel: 'A');
      passkeyHinzufuegen(a, pk(rpId: 'webauthn.io', id: 'BBBB', user: 'Ym9i', name: 'bob'));
      passkeyHinzufuegen(a, pk(rpId: 'webauthn.io', id: 'AAAA'));
      final b = Eintrag(titel: 'B');
      passkeyHinzufuegen(b, pk(rpId: 'bank.example.ch', id: 'CCCC'));
      passkeyHinzufuegen(b, pk(rpId: 'webauthn.io', id: 'AAAA'));
      final weg = Eintrag(titel: 'weg');
      passkeyHinzufuegen(weg, pk(rpId: 'geloescht.example', id: 'DDDD'));
      final l = verzeichnisAus([te(a, id: 'a'), te(b, id: 'b'), te(weg, id: 'w', geloescht: true), te(Eintrag(titel: 'ohne'), id: 'o')]);
      expect([for (final e in l) '${e.rpId}/${e.credentialId}/${e.benutzerName}'],
          ['bank.example.ch/CCCC/anna', 'webauthn.io/AAAA/anna', 'webauthn.io/BBBB/bob']);
      final j = verzeichnisJson(l);
      expect(jsonDecode(j), {
        'v': 1,
        'passkeys': [
          {'rpId': 'bank.example.ch', 'credentialId': 'CCCC', 'userName': 'anna', 'displayName': 'Anna Muster'},
          {'rpId': 'webauthn.io', 'credentialId': 'AAAA', 'userName': 'anna', 'displayName': 'Anna Muster'},
          {'rpId': 'webauthn.io', 'credentialId': 'BBBB', 'userName': 'bob', 'displayName': 'Anna Muster'},
        ],
      });
      expect(j, isNot(contains(pk().schluessel)), reason: 'nie ein Privatschlüssel');
      expect(j, isNot(contains('userHandle')));
    });
  });

  group('Mit Tresor', () {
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
      expect(app.appEntsperrenMoeglich, isTrue);
    });

    Eintrag mitPasskey(String titel, GespeicherterPasskey p) {
      final e = Eintrag(titel: titel, urls: ['https://${p.rpId}']);
      passkeyHinzufuegen(e, p);
      return e;
    }

    test('App: schreibt beim Entsperren und nach Änderungen, Sperren lässt es stehen, Abmelden löscht', () async {
      final v = TestVerzeichnis();
      final p = PasskeyVerzeichnisPflege(dienst: app, speicher: v, verzoegerung: Duration.zero)..anhaengen();
      await ruhe(p);
      expect(v.passkeys, isEmpty);
      expect(v.geschrieben, 1);

      await app.speichern(null, mitPasskey('WebAuthn', pk()));
      await ruhe(p);
      expect([for (final x in v.passkeys) x['credentialId']], [pk().credentialId]);
      expect(v.json, isNot(contains(pk().schluessel)));

      // Eintrag ohne Passkey: kein neues Laden, nichts geschrieben
      final n = v.geschrieben;
      await app.speichern(null, Eintrag(titel: 'Nur Passwort', passwort: 'x'));
      await ruhe(p);
      expect(v.geschrieben, n);

      app.sperren();
      await ruhe(p);
      expect((v.geloescht, v.passkeys.length), (0, 1), reason: 'gesperrt: dafür ist es da');

      await app.mitAppEntsperren();
      await ruhe(p);
      expect(v.geschrieben, n, reason: 'gleicher Inhalt: nicht neu schreiben');

      await app.abmelden();
      await ruhe(p);
      expect((v.json, v.geloescht), (null, 1));
      p.abhaengen();
    });

    test('App: dieses Gerät entfernt → gelöscht', () async {
      await app.speichern(null, mitPasskey('WebAuthn', pk()));
      final v = TestVerzeichnis();
      final p = PasskeyVerzeichnisPflege(dienst: app, speicher: v, verzoegerung: Duration.zero)..anhaengen();
      await ruhe(p);
      expect(v.passkeys.length, 1);
      await app.geraetEntfernen(app.diesesGeraet!);
      await ruhe(p);
      expect((v.json, v.geloescht), (null, 1));
      p.abhaengen();
    });

    test('Passkey-Seite: Verzeichnis nach dem Erstellen, Vorauswahl aus dem Auswahlblatt', () async {
      await app.speichern(null, mitPasskey('Bob', pk(id: 'BBBB', user: 'Ym9i', name: 'bob')));
      final v = TestVerzeichnis();
      PasskeyAblauf ablauf(FakePasskeyBruecke b) {
        final d = TresorDienst(krypto: k, api: server.als('anna'), anmeldung: AppTestAnmeldung(), passkeys: Passkeys(),
            appSchluessel: schluessel, nurAutofill: true);
        return PasskeyAblauf(dienst: d, bruecke: b, verzeichnis: PasskeyVerzeichnisPflege(dienst: d, speicher: v));
      }

      final b = FakePasskeyBruecke(PasskeyAnfrage(
        modus: PasskeyModus.erstellen,
        rpId: 'webauthn.io',
        herkunft: const AutofillHerkunft.web('webauthn.io'),
        benutzerId: 'YW5uYQ',
        benutzerName: 'anna',
      ));
      final a = ablauf(b);
      await a.starten();
      expect([for (final x in v.passkeys) x['credentialId']], ['BBBB'], reason: 'nach dem Laden aller Einträge');
      await a.erstellen(ziel: a.eintraege.single);
      expect(b.registriert, 1);
      expect({for (final x in v.passkeys) x['credentialId']}, {'BBBB', 'bmV1LXBhc3NrZXktJGVyemV1Z3Q'}, reason: 'neuer Passkey gleich drin');

      // Zwei Passkeys für webauthn.io: im Auswahlblatt «bob» gewählt → ohne zweite Auswahl angemeldet
      final g = FakePasskeyBruecke(PasskeyAnfrage(
          modus: PasskeyModus.anmelden, rpId: 'webauthn.io', herkunft: const AutofillHerkunft.web('webauthn.io'), gewaehlt: 'BBBB'));
      final a2 = ablauf(g);
      await a2.starten();
      expect(g.angemeldet?.credentialId, 'BBBB');
      expect(a2.beendet, isTrue);

      // Unbekannte Vorauswahl (Verzeichnis veraltet): normale Auswahl
      final h = FakePasskeyBruecke(PasskeyAnfrage(
          modus: PasskeyModus.anmelden, rpId: 'webauthn.io', herkunft: const AutofillHerkunft.web('webauthn.io'), gewaehlt: 'ZZZZ'));
      final a3 = ablauf(h);
      await a3.starten();
      expect(a3.phase, PasskeyPhase.auswahl);
      expect(a3.treffer.length, 2);
      await a3.abbrechen();
    });

    test('Vorauswahl aus dem Kanal', () {
      final r = PasskeyAnfrage.ausKanal({'modus': 'anmelden', 'rpId': 'webauthn.io', 'art': 'web', 'domain': 'webauthn.io', 'gewaehlt': 'AAAA'});
      expect(r.anfrage?.gewaehlt, 'AAAA');
      expect(PasskeyAnfrage.ausKanal({'modus': 'anmelden', 'rpId': 'webauthn.io', 'art': 'web', 'domain': 'webauthn.io'}).anfrage?.gewaehlt, isNull);
    });

    testWidgets('Gruppentresor: Hinweis «Alle Mitglieder …», persönlicher Tresor: keiner', (tester) async {
      final familie = await tester.runAsync(() async {
        await app.tresorAnlegen('Familie');
        final id = app.tresore.firstWhere((t) => !t.persoenlich).id;
        await app.tresorWaehlen(id);
        await app.speichern(null, Eintrag(titel: 'WebAuthn Familie', urls: ['https://webauthn.io']));
        return id;
      });
      final b = FakePasskeyBruecke(PasskeyAnfrage(
        modus: PasskeyModus.erstellen,
        rpId: 'webauthn.io',
        herkunft: const AutofillHerkunft.web('webauthn.io'),
        benutzerId: 'YW5uYQ',
        benutzerName: 'anna',
      ));
      final a = PasskeyAblauf(
        dienst: TresorDienst(krypto: k, api: server.als('anna'), anmeldung: AppTestAnmeldung(), passkeys: Passkeys(),
            appSchluessel: schluessel, nurAutofill: true),
        bruecke: b,
      );
      await tester.runAsync(a.starten);
      expect(a.phase, PasskeyPhase.erstellen);
      expect(a.gemeinsamerTresor(familie), isTrue);
      expect(a.gemeinsamerTresor(a.tresore.firstWhere((t) => t.persoenlich).id), isFalse);

      await tester.pumpWidget(MaterialApp(home: PasskeySeite(ablauf: a, mitLebenslauf: false)));
      await tester.pump();
      // «Neuer Eintrag» im persönlichen Tresor: kein Hinweis
      await tester.tap(find.byKey(const Key('passkey-ziel-neu')));
      await tester.pump();
      expect(find.byKey(const Key('passkey-gemeinsam')), findsNothing);
      // Der passende Eintrag im Gruppentresor: Hinweis
      await tester.tap(find.byKey(Key('passkey-ziel-${a.eintraege.single.zustand.id}')));
      await tester.pump();
      expect(find.text('Alle Mitglieder dieses Tresors können sich damit anmelden.'), findsOneWidget);
      await tester.runAsync(a.abbrechen);
    });
  });

  test('Geteiltes Telefon: nie ein Verzeichnis, ein altes wird gelöscht', () async {
    final sodium = await SodiumSumoInit.init();
    final k = Krypto(sodium);
    final server = FakeServer();
    final GeteiltesTelefon t = TestTelefon(k);
    final d = TresorDienst(krypto: k, api: server.als('stefan', telefon: '201'), anmeldung: AppTestAnmeldung(), passkeys: Passkeys(), geteilt: t);
    final v = TestVerzeichnis()..json = '{"v":1,"passkeys":[]}';
    final p = PasskeyVerzeichnisPflege(dienst: d, speicher: v, verzoegerung: Duration.zero)..anhaengen();
    await ruhe(p);
    expect((v.json, v.geloescht), (null, 1));
    final e = Eintrag(titel: 'x');
    passkeyHinzufuegen(e, pk());
    await p.ausEintraegen([te(e)]);
    expect((v.json, v.geschrieben), (null, 0));
    p.abhaengen();
  });
}
