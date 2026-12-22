// SPDX-License-Identifier: GPL-3.0-or-later
//
// Mail bei offenen Bestätigungen (0.8.8): Admins sehen in den Einstellungen einen Schalter
// und können sich abmelden; andere sehen nichts; ältere Server ohne das Feld auch nicht.
import 'package:flutter_test/flutter_test.dart';
import 'package:material_ui/material_ui.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_passwort/dienste/anmeldung.dart';
import 'package:rosenweg_passwort/dienste/passkey.dart';
import 'package:rosenweg_passwort/dienste/tresor_dienst.dart';
import 'package:rosenweg_passwort/seiten/einstellungen.dart';
import 'package:sodium/sodium_sumo.dart';

import 'fake_server.dart';

const schnell = Argon2Parameter(ops: 1, mem: 8 * 1024 * 1024);

void main() {
  late SodiumSumo sodium;
  late Krypto k;
  late FakeServer server;

  setUpAll(() async {
    sodium = await SodiumSumoInit.init();
    k = Krypto(sodium);
  });
  setUp(() => server = FakeServer());

  Future<TresorDienst> person(String sub, {bool admin = false}) async {
    if (admin) server.admins.add(sub);
    final d = TresorDienst(
      krypto: k,
      api: server.als(sub),
      anmeldung: Anmeldung(const OidcEinstellungen(issuer: 'https://x.test/', clientId: 'passwort', scopes: 'openid')),
      passkeys: Passkeys(),
    );
    await d.kontoLaden();
    final code = d.einrichtungVorbereiten(parameter: schnell);
    final g = code.split('-');
    expect(d.bestaetigungPasst(g[1], g[5]), isTrue);
    await d.einrichtungAbschliessen();
    await d.kontoLaden();
    return d;
  }

  test('Admin: an/ab, bleibt nach dem Neuladen; andere und ältere Server: kein Schalter', () async {
    final anna = await person('anna', admin: true);
    expect(anna.mailHinweisAn, isTrue);
    expect(anna.mailHinweisEingerichtet, isTrue);
    await anna.mailHinweisSetzen(false);
    expect(anna.mailHinweisAn, isFalse);
    await anna.kontoLaden();
    expect(anna.mailHinweisAn, isFalse);
    expect(server.mailHinweisAus, contains(anna.kontoId));
    await anna.mailHinweisSetzen(true);
    await anna.kontoLaden();
    expect(anna.mailHinweisAn, isTrue);

    final bert = await person('bert');
    expect(bert.mailHinweisAn, isNull);

    server.mailHinweisAus = null; // Server vor 0.8.8
    await anna.kontoLaden();
    expect(anna.mailHinweisAn, isNull);
  });

  testWidgets('Einstellungen: Schalter nur für Admins, Hinweis wenn der Server nicht sendet', (tester) async {
    late TresorDienst anna;
    late TresorDienst bert;
    await tester.runAsync(() async {
      server.mailHinweisEingerichtet = false;
      anna = await person('anna', admin: true);
      bert = await person('bert');
    });
    // Hohe Fläche: die ganze Einstellungsseite passt, der Schalter ist sicher treffbar.
    tester.view.physicalSize = const Size(1200, 4000);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.reset);
    Future<void> oeffnen(TresorDienst d) async {
      // Eigener Schlüssel: sonst bliebe die Einstellungsseite des vorigen Aufrufs oben.
      await tester.pumpWidget(MaterialApp(
        key: UniqueKey(),
        home: Builder(builder: (c) => TextButton(onPressed: () => zeigePasswortEinstellungen(c, d), child: const Text('auf'))),
      ));
      await tester.tap(find.text('auf'));
      await tester.pumpAndSettle();
    }

    await oeffnen(anna);
    final schalter = find.byKey(const Key('mail-hinweis'));
    expect(schalter, findsOneWidget);
    await tester.ensureVisible(schalter);
    await tester.pumpAndSettle();
    expect(find.textContaining('Der Server sendet zurzeit keine Mails'), findsOneWidget);
    expect(tester.widget<SwitchListTile>(schalter).value, isTrue);
    await tester.tap(find.descendant(of: schalter, matching: find.byType(Switch)));
    await tester.pump();
    await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 100)));
    await tester.pump();
    expect(anna.mailHinweisAn, isFalse);
    expect(server.mailHinweisAus, contains(anna.kontoId));
    expect(tester.widget<SwitchListTile>(schalter).value, isFalse);

    await oeffnen(bert);
    expect(find.byKey(const Key('mail-hinweis'), skipOffstage: false), findsNothing);
    await tester.pumpWidget(const SizedBox());
  });
}
