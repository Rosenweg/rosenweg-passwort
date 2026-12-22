// SPDX-License-Identifier: GPL-3.0-or-later
//
// Achte Prüfung B-5: Passkeys aus Gruppen- und verwalteten Tresoren wählt die Passkey-Seite
// nie von selbst. Ein Mitglied könnte dort einen Passkey für dieselbe rpId anlegen; mit
// automatischer Wahl landete die Person still in dessen Konto. Immer Auswahl mit Kontoname
// und Tresorname.
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_passwort/dienste/autofill_abgleich.dart';
import 'package:rosenweg_passwort/dienste/passkey.dart';
import 'package:rosenweg_passwort/dienste/passkey_anbieter.dart';
import 'package:rosenweg_passwort/dienste/passkeys_eintrag.dart';
import 'package:rosenweg_passwort/dienste/tresor_dienst.dart';
import 'package:rosenweg_passwort/seiten/passkey_seite.dart';
import 'package:sodium/sodium_sumo.dart';

import 'app_helfer.dart';
import 'fake_server.dart';
import 'passkeys_test.dart' show FakePasskeyBruecke, pk;

TresorEintrag te(Eintrag e, {required String id, required bool persoenlich, required String tresor}) => TresorEintrag(
  tresorId: tresor,
  tresorName: tresor,
  schreibbar: true,
  persoenlich: persoenlich,
  zustand: EintragZustand(id: id, eintrag: e, version: 1, geaendert: DateTime(2026)),
);

void main() {
  final eigen = Eintrag(titel: 'Bank', urls: ['https://bank.ch']);
  passkeyHinzufuegen(eigen, pk(rpId: 'bank.ch', id: 'EIGEN', name: 'anna'));
  final untergeschoben = Eintrag(titel: 'Bank', urls: ['https://bank.ch']);
  passkeyHinzufuegen(untergeschoben, pk(rpId: 'bank.ch', id: 'FREMD', user: 'bWFsbG9yeQ', name: 'anna'));

  test('nur ein Passkey im persönlichen Tresor wird ohne Auswahl verwendet', () {
    final p = passkeysFuer('bank.ch', [te(eigen, id: 'a', persoenlich: true, tresor: 'Persönlich')]);
    expect(ohneAuswahl(p)?.passkey.credentialId, 'EIGEN');
    expect(ausGemeinsamemTresor(p), isFalse);
  });

  test('einziger Treffer in einem Gruppentresor: trotzdem Auswahl', () {
    final p = passkeysFuer('bank.ch', [te(untergeschoben, id: 'g', persoenlich: false, tresor: 'Familie')]);
    expect(ohneAuswahl(p), isNull);
    expect(ausGemeinsamemTresor(p), isTrue);
  });

  test('eigener und untergeschobener Passkey mit gleichem Kontonamen: Auswahl, Tresor sichtbar', () {
    final p = passkeysFuer('bank.ch', [
      te(eigen, id: 'a', persoenlich: true, tresor: 'Persönlich'),
      te(untergeschoben, id: 'g', persoenlich: false, tresor: 'Familie'),
    ]);
    expect(ohneAuswahl(p), isNull);
    expect([for (final t in p) (t.passkey.konto, t.quelle.tresorName)], [('anna', 'Familie'), ('anna', 'Persönlich')]);
  });

  group('Seite', () {
    late Krypto k;
    setUpAll(() async => k = Krypto(await SodiumSumoInit.init()));

    testWidgets('Auswahl zeigt Konto, Tresor und den Hinweis auf gemeinsame Tresore', (tester) async {
      final server = FakeServer();
      final a = PasskeyAblauf(
        dienst: TresorDienst(krypto: k, api: server.als('anna'), anmeldung: AppTestAnmeldung(), passkeys: Passkeys(), appSchluessel: TestAppSchluessel()),
        bruecke: FakePasskeyBruecke(null),
      );
      a.anfrage = PasskeyAnfrage(modus: PasskeyModus.anmelden, rpId: 'bank.ch', herkunft: const AutofillHerkunft.web('bank.ch'));
      a.treffer = passkeysFuer('bank.ch', [te(untergeschoben, id: 'g', persoenlich: false, tresor: 'Familie')]);
      a.phase = PasskeyPhase.auswahl;
      await tester.pumpWidget(MaterialApp(home: PasskeySeite(ablauf: a, mitLebenslauf: false)));
      await tester.pump();
      expect(find.byKey(const Key('passkey-gemeinsam')), findsOneWidget);
      expect(find.text('anna'), findsOneWidget);
      expect(find.textContaining('Tresor «Familie» (gemeinsam)'), findsOneWidget);
      a.dispose();
    });
  });
}
