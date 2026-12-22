// SPDX-License-Identifier: GPL-3.0-or-later
//
// Passwort-Gesundheit, Stärke-Schätzung und Generator (alles nur im Client),
// dazu «passwortSeit» und der Verlauf beim Speichern gegen den Server im Speicher.
import 'dart:math';

import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_passwort/dienste/generator.dart';
import 'package:rosenweg_passwort/dienste/gesundheit.dart';
import 'package:rosenweg_passwort/dienste/passkey.dart';
import 'package:rosenweg_passwort/dienste/passwort_staerke.dart';
import 'package:rosenweg_passwort/dienste/tresor_dienst.dart';
import 'package:rosenweg_passwort/seiten/eintrag_seite.dart';
import 'package:rosenweg_passwort/seiten/generator_dialog.dart';
import 'package:rosenweg_passwort/seiten/gesundheit_seite.dart';
import 'package:sodium/sodium_sumo.dart';

import 'app_helfer.dart';
import 'fake_server.dart';

const schnell = Argon2Parameter(ops: 1, mem: 8 * 1024 * 1024);

TresorEintrag te(String id, Eintrag? e, {DateTime? geaendert, DateTime? geloescht, String tresor = 'T', bool verwaltet = false}) => TresorEintrag(
  tresorId: tresor,
  tresorName: tresor,
  schreibbar: true,
  verwaltet: verwaltet,
  zustand: EintragZustand(
    id: id,
    eintrag: e,
    version: 1,
    geaendert: geaendert ?? DateTime(2026, 12, 1),
    geloescht: geloescht,
    kaputt: e == null,
  ),
);

void main() {
  group('Stärke', () {
    test('bekannte und musterhafte Passwörter sind schwach', () {
      for (final p in ['123456', 'passwort', 'Passwort1', 'qwertz', 'P@ssw0rd', 'hallo123', 'Sommer2024!', 'aaaaaaaaaaaa', 'abcdefgh',
          '12345678', 'asdfghjkl', 'Schalke04', '01011990', 'Rosenweg2026']) {
        expect(staerkeSchaetzen(p).schwach, isTrue, reason: '$p (${staerkeSchaetzen(p).bits.toStringAsFixed(1)} Bit)');
      }
      expect(staerkeSchaetzen('123456').punkte, 0);
      expect(staerkeSchaetzen('passwort').hinweis, 'bekanntes Passwort');
      expect(staerkeSchaetzen('').punkte, 0);
    });

    test('Teile aus Titel und Benutzername zählen kaum', () {
      final ohne = staerkeSchaetzen('Bruderholz#77');
      final mit = staerkeSchaetzen('Bruderholz#77', eigene: ['bruderholz']);
      expect(mit.bits, lessThan(ohne.bits));
      expect(mit.schwach, isTrue);
    });

    test('Zufall und Passphrasen sind stark', () {
      for (final p in ['h7#Kq2!vZr9xLm4@Tp8w', 'xT4m-9qLz.Wv2!', 'Gesund-Klinisch7-Nebel-Vitamine-Sensation']) {
        expect(staerkeSchaetzen(p).punkte, greaterThanOrEqualTo(3), reason: '$p (${staerkeSchaetzen(p).bits.toStringAsFixed(1)} Bit)');
      }
      // Wörter aus der Liste zählen als Wort, nicht als Zufall
      expect(staerkeSchaetzen('gesundnebelvitamine').bits, lessThan(45));
    });

    test('Länge hilft, Muster bremsen', () {
      expect(staerkeSchaetzen('k8Xq').bits, lessThan(staerkeSchaetzen('k8Xq9vLt').bits));
      expect(staerkeSchaetzen('1234567890123').bits, lessThan(staerkeSchaetzen('8402917365812').bits));
    });
  });

  group('Generator', () {
    final r = Random(4711);
    int z(int n) => r.nextInt(n);

    test('Passwort: Länge und alle gewählten Zeichenarten', () {
      for (var i = 0; i < 50; i++) {
        final p = erzeugen(GeneratorWahl(laenge: 12), z);
        expect(p.length, 12);
        expect(RegExp('[a-z]').hasMatch(p) && RegExp('[A-Z]').hasMatch(p) && RegExp('[2-9]').hasMatch(p), isTrue, reason: p);
        expect(RegExp(r'[-_.!?+*#%@=]').hasMatch(p), isTrue, reason: p);
        expect(RegExp('[lIO01]').hasMatch(p), isFalse, reason: 'keine verwechselbaren Zeichen: $p');
      }
      final nurZiffern = erzeugen(GeneratorWahl(laenge: 30, klein: false, gross: false, sonderzeichen: false), z);
      expect(nurZiffern, matches(RegExp(r'^[2-9]{30}$')));
      expect(erzeugen(GeneratorWahl(laenge: 3), z).length, GeneratorWahl.laengeMin);
      final keine = erzeugen(GeneratorWahl(klein: false, gross: false, ziffern: false, sonderzeichen: false), z);
      expect(keine, matches(RegExp(r'^[a-z]+$')), reason: 'ohne Wahl: Kleinbuchstaben');
    });

    test('Passphrase: Wörter aus der Liste, Trennzeichen, Ziffer', () {
      expect(wortliste.length, 7776);
      final p = erzeugen(GeneratorWahl(art: GeneratorArt.passphrase, woerter: 6, trenner: '.', grossAnfang: false, mitZahl: false), z);
      final w = p.split('.');
      expect(w.length, 6);
      expect(w.every(wortliste.contains), isTrue, reason: p);
      final q = erzeugen(GeneratorWahl(art: GeneratorArt.passphrase, woerter: 4), z);
      expect(q.split('-').length, 4);
      expect(RegExp(r'\d').allMatches(q).length, 1, reason: q);
      expect(q.split('-').every((t) => t[0] == t[0].toUpperCase()), isTrue, reason: q);
      expect(zufallsBits(GeneratorWahl(art: GeneratorArt.passphrase, woerter: 5, mitZahl: false)), closeTo(64.6, 0.1));
      expect(zufallsBits(GeneratorWahl(laenge: 20)), closeTo(20 * log(68) / ln2, 0.01));
    });

    testWidgets('Dialog: Übernehmen gibt den Wert zurück, Passphrase umschalten', (tester) async {
      String? ergebnis;
      await tester.pumpWidget(MaterialApp(home: Builder(builder: (c) => TextButton(
        onPressed: () async => ergebnis = await generatorZeigen(c, z, uebernehmen: true),
        child: const Text('los'),
      ))));
      await tester.tap(find.text('los'));
      await tester.pumpAndSettle();
      final vorher = tester.widget<SelectableText>(find.byKey(const Key('generator-wert'))).data!;
      expect(vorher.length, GeneratorWahl.zuletzt.laenge);
      await tester.tap(find.text('Passphrase'));
      await tester.pumpAndSettle();
      final satz = tester.widget<SelectableText>(find.byKey(const Key('generator-wert'))).data!;
      expect(satz.split('-').length, GeneratorWahl.zuletzt.woerter);
      expect(find.byKey(const Key('staerke-text')), findsOneWidget);
      await tester.tap(find.byKey(const Key('generator-uebernehmen')));
      await tester.pumpAndSettle();
      expect(ergebnis, satz);
      GeneratorWahl.zuletzt = GeneratorWahl();
    });
  });

  group('Gesundheit', () {
    final jetzt = DateTime(2026, 12, 22);

    test('doppelt, schwach, alt; Papierkorb und Unlesbares zählen nicht', () {
      final g = gesundheitPruefen([
        te('a', Eintrag(titel: 'Bank', passwort: 'Zq8#vT2!mK9x')),
        te('b', Eintrag(titel: 'Arbeit', passwort: 'Zq8#vT2!mK9x')),
        te('c', Eintrag(titel: 'Shop', passwort: 'Zq8#vT2!mK9x'), tresor: 'Team'),
        te('d', Eintrag(titel: 'Forum', passwort: 'hallo123')),
        te('e', Eintrag(titel: 'Mail', passwort: 'Lq4!xW9#pR2z'), geaendert: DateTime(2025, 1, 2)),
        te('f', Eintrag(titel: 'Neu', passwort: 'Mv7?kD3%sT8y', weitere: {passwortSeitFeld: '2024-03-01T00:00:00.000Z'}),
            geaendert: DateTime(2026, 12, 20)),
        te('g', Eintrag(titel: 'Ohne', passwort: '')),
        te('h', Eintrag(titel: 'Weg', passwort: 'hallo123'), geloescht: DateTime(2026, 12, 2)),
        te('i', null),
      ], jetzt: jetzt);
      expect(g.geprueft, 6);
      expect([for (final x in g.doppelt) [for (final t in x) t.zustand.eintrag!.titel]], [['Arbeit', 'Bank', 'Shop']]);
      expect(g.doppeltEintraege, 3);
      expect([for (final s in g.schwach) s.eintrag.zustand.id], ['d']);
      expect([for (final a in g.alt) (a.eintrag.zustand.id, a.seit.year)], [('f', 2024), ('e', 2025)],
          reason: 'passwortSeit vor der letzten Änderung, sonst die Änderung des Eintrags');
      expect(g.allesGut, isFalse);
      expect(gesundheitPruefen([te('a', Eintrag(titel: 'A', passwort: 'Zq8#vT2!mK9x'))], jetzt: jetzt).allesGut, isTrue);
      expect(g.codeMitPasswort, isEmpty);
    });

    test('Hinweis «Code und Passwort im selben Tresor» nur in verwalteten AD-Tresoren', () {
      const totp = 'JBSWY3DPEHPK3PXP';
      final g = gesundheitPruefen([
        te('v1', Eintrag(titel: 'Kopierer', passwort: 'Zq8#vT2!mK9x', totp: totp), tresor: 'AD', verwaltet: true),
        te('v2', Eintrag(titel: 'Drucker', passwort: 'Lq4!xW9#pR2z'), tresor: 'AD', verwaltet: true), // ohne Code
        te('v3', Eintrag(titel: 'Nur Code', passwort: '', totp: totp), tresor: 'AD', verwaltet: true), // ohne Passwort
        te('v4', Eintrag(titel: 'Alt', passwort: 'Mv7?kD3%sT8y', totp: totp), tresor: 'AD', verwaltet: true, geloescht: DateTime(2026, 12, 2)),
        te('p1', Eintrag(titel: 'Bank', passwort: 'Hw3%nB7!qZ5c', totp: totp)), // persönlich
        te('g1', Eintrag(titel: 'Team', passwort: 'Rt6&yU1#oP4a', totp: totp), tresor: 'Gruppe'), // eigene Gruppe
      ], jetzt: jetzt);
      expect([for (final t in g.codeMitPasswort) t.zustand.id], ['v1']);
      expect(g.allesGut, isTrue, reason: 'nur Hinweis, kein Mangel');
      // Schwellen unverändert: schwach < 36 Bit, alt ab 365 Tagen
      expect(altNach, const Duration(days: 365));
      expect(Staerke.grenzen[1], 36.0);
    });
  });

  group('mit Server', () {
    late Krypto k;
    late FakeServer server;

    setUpAll(() async => k = Krypto(await SodiumSumoInit.init()));
    setUp(() => server = FakeServer());

    Future<TresorDienst> offen(String sub) async {
      final d = TresorDienst(krypto: k, api: server.als(sub), anmeldung: AppTestAnmeldung(), passkeys: Passkeys(), appSchluessel: TestAppSchluessel());
      await d.starten();
      d.einrichtungVorbereiten(parameter: schnell);
      await d.einrichtungAbschliessen();
      expect(d.phase, AppPhase.offen);
      return d;
    }

    test('Speichern setzt passwortSeit (neu und bei geändertem Passwort), Verlauf gilt bis jetzt', () async {
      final d = await offen('anna');
      final vorher = DateTime.now().toUtc().subtract(const Duration(seconds: 1));
      await d.speichern(null, Eintrag(titel: 'Bank', passwort: 'eins', totp: 'JBSWY3DPEHPK3PXP'));
      var z = d.eintraege().single;
      final seit1 = DateTime.parse(z.eintrag!.weitere[passwortSeitFeld] as String);
      expect(seit1.isAfter(vorher), isTrue);
      expect(z.eintrag!.totp, 'JBSWY3DPEHPK3PXP', reason: 'TOTP verschlüsselt gespeichert und wieder gelesen');

      // nur der Titel ändert: passwortSeit bleibt
      await d.speichern(z, z.eintrag!.kopie()..titel = 'Bank 2');
      z = d.eintraege().single;
      expect(z.eintrag!.weitere[passwortSeitFeld], seit1.toIso8601String());
      expect(z.eintrag!.verlauf, isEmpty);

      await d.speichern(z, z.eintrag!.kopie()..passwort = 'zwei');
      z = d.eintraege().single;
      final seit2 = DateTime.parse(z.eintrag!.weitere[passwortSeitFeld] as String);
      expect(seit2.isBefore(seit1), isFalse);
      expect(z.eintrag!.verlauf.single.passwort, 'eins');
      expect(z.eintrag!.verlauf.single.bis.isBefore(vorher), isFalse, reason: 'bis jetzt, nicht bis zur letzten Änderung');
      expect(passwortSeit(z), seit2.toLocal());

      expect(d.eintraegeDiesesTresors().single.zustand.id, z.id);
    });

    testWidgets('Eintrag: Einmalcode mit Restzeit, falsches Geheimnis wird abgewiesen, Stärke sichtbar', (tester) async {
      late TresorDienst d;
      await tester.runAsync(() async {
        d = await offen('anna');
        await d.speichern(null, Eintrag(titel: 'Bank', passwort: '123456', totp: 'otpauth://totp/Bank:anna?secret=JBSWY3DPEHPK3PXP'));
      });
      await tester.pumpWidget(MaterialApp(home: EintragSeite(dienst: d, zustand: d.eintraege().single)));
      await tester.pump();
      final code = tester.widget<SelectableText>(find.byKey(const Key('totp-code'))).data!;
      expect(code, matches(RegExp(r'^\d{3} \d{3}$')));
      expect(find.textContaining('Einmalcode · Bank'), findsOneWidget);
      expect(find.text('Stärke: sehr schwach (bekanntes Passwort)'), findsOneWidget);

      await tester.enterText(find.byKey(const Key('feld-totp')), 'kein-base32!');
      await tester.pump();
      expect(find.byKey(const Key('totp-code')), findsNothing);
      expect(find.textContaining('erlaubt sind nur A–Z und 2–7'), findsOneWidget);
      await tester.pumpWidget(const SizedBox());
    });

    testWidgets('Seite zeigt Befund für diesen und alle Tresore', (tester) async {
      late TresorDienst d;
      await tester.runAsync(() async {
        d = await offen('anna');
        await d.speichern(null, Eintrag(titel: 'Forum', passwort: '123456'));
        await d.speichern(null, Eintrag(titel: 'Bank', passwort: 'Zq8#vT2!mK9x'));
        await d.speichern(null, Eintrag(titel: 'Shop', passwort: 'Zq8#vT2!mK9x'));
      });
      await tester.pumpWidget(MaterialApp(home: GesundheitSeite(dienst: d)));
      await tester.pumpAndSettle();
      expect(find.byKey(const Key('gesundheit-zusammenfassung')), findsOneWidget);
      expect(find.textContaining('3 Passwörter geprüft: 2 doppelt, 1 schwach, 0 alt'), findsOneWidget);
      expect(find.text('Forum'), findsOneWidget);

      await tester.tap(find.text('Alle offenen Tresore'));
      await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 200)));
      await tester.pumpAndSettle();
      expect(find.textContaining('3 Passwörter geprüft'), findsOneWidget);
      await tester.pumpWidget(const SizedBox());
    });
  });
}
