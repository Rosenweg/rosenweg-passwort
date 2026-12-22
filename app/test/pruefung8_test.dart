// SPDX-License-Identifier: GPL-3.0-or-later
//
// Achte Prüfung 12/2026: Gruppentresore ohne Dienst (G1, G2). Die PoCs der Prüfung
// mit umgedrehter Erwartung – vor dem Fix gelangen sie, jetzt scheitern sie.
import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_passwort/dienste/anmeldung.dart';
import 'package:rosenweg_passwort/dienste/gruppen.dart';
import 'package:rosenweg_passwort/dienste/passkey.dart';
import 'package:rosenweg_passwort/dienste/tresor_dienst.dart';
import 'package:sodium/sodium_sumo.dart';

import 'fake_server.dart';

const schnell = Argon2Parameter(ops: 1, mem: 8 * 1024 * 1024);

void main() {
  late Krypto k;
  late FakeServer server;
  setUpAll(() async => k = Krypto(await SodiumSumoInit.init()));
  setUp(() => server = FakeServer());

  Future<(TresorDienst, String)> person(String sub) async {
    if (sub == 'anna') server.admins.add(sub);
    final d = TresorDienst(
      krypto: k,
      api: server.als(sub),
      anmeldung: Anmeldung(const OidcEinstellungen(issuer: 'https://x.test/', clientId: 'passwort', scopes: 'openid')),
      passkeys: Passkeys(),
    );
    await d.kontoLaden();
    final code = d.einrichtungVorbereiten(parameter: schnell);
    final g = code.split('-');
    d.bestaetigungPasst(g[1], g[5]);
    await d.einrichtungAbschliessen();
    return (d, code);
  }

  Future<void> neuEntsperren(TresorDienst d, String code) async {
    d.sperren();
    await d.mitCodeEntsperren(code);
    await d.gruppenPflegen();
  }

  Kontoschluessel kontoAus(TresorDienst d, String code) {
    final w = server.konten[d.kontoId!]!['wiederherstellung'] as Map<String, dynamic>;
    return k.wiederherstellen(
        Wiederherstellung(
            salz: base64.decode(w['salz'] as String),
            parameter: Argon2Parameter(ops: w['ops'] as int, mem: w['mem'] as int),
            umschlag: base64.decode(w['umschlag'] as String)),
        d.kontoId!,
        code);
  }

  group('G1: der Server entscheidet nicht mehr, wer freigeschaltet wird', () {
    test('G1a: entferntes (früher geprüftes) Mitglied – Server trägt es wieder als wartend ein', () async {
      final (anna, annaCode) = await person('anna');
      final (mallory, _) = await person('mallory');
      await anna.tresorAnlegen('Team');
      final t = anna.tresorId!;
      await anna.mitgliedHinzufuegen(t, mallory.kontoId!, Rolle.lesen);
      expect(server.mitglieder[t]![mallory.kontoId!]!['einladung'], isNotNull, reason: 'Hinzufügen stellt eine Einladung aus');
      await anna.freischalten(anna.wartende.single); // Prüfcode einmal verglichen
      await anna.mitgliedEntfernen(t, mallory.kontoId!); // Wechsel auf v2
      expect(server.tresore[t]!['version'], 2);
      await anna.speichern(null, Eintrag(titel: 'Nach dem Entfernen', passwort: 'geheim-v2'));

      // Böser Server: ohne Zutun eines Verwalters wieder «ausstehend» – auch mit der alten Einladung.
      final alteEinladung = {'von': anna.kontoId!, 'rolle': 'lesen', 'zeit': 1, 'signatur': base64.encode(List.filled(64, 0))};
      server.mitglieder[t]![mallory.kontoId!] = {'rolle': 'lesen', 'status': 'ausstehend', 'quelle': 'manuell', 'einladung': alteEinladung};
      server.entfernt[t] = [];
      await neuEntsperren(anna, annaCode);
      expect(server.mitglieder[t]![mallory.kontoId!]!['status'], 'ausstehend', reason: 'nicht still freigeschaltet');
      final w = anna.wartende.where((w) => w.mitglied.kontoId == mallory.kontoId).single;
      expect(w.entscheid, Freischaltung.entfernt);
      await expectLater(anna.freischalten(w), throwsA(isA<KryptoFehler>()), reason: 'auch nicht von Hand');

      await mallory.tresoreLaden();
      expect(mallory.tresore.firstWhere((x) => x.id == t).aktiv, isFalse);
    });

    test('G1a+: echte Einladung, aber älter als das Entfernen → nie', () async {
      final (anna, annaCode) = await person('anna');
      final (mallory, _) = await person('mallory');
      await anna.tresorAnlegen('Team');
      final t = anna.tresorId!;
      await anna.mitgliedHinzufuegen(t, mallory.kontoId!, Rolle.lesen);
      final echt = Map<String, dynamic>.from(server.mitglieder[t]![mallory.kontoId!]!['einladung'] as Map);
      await anna.freischalten(anna.wartende.single);
      await anna.mitgliedEntfernen(t, mallory.kontoId!);
      server.mitglieder[t]![mallory.kontoId!] = {'rolle': 'lesen', 'status': 'ausstehend', 'quelle': 'manuell', 'einladung': echt};
      server.entfernt[t] = [];
      await neuEntsperren(anna, annaCode);
      expect(server.mitglieder[t]![mallory.kontoId!]!['status'], 'ausstehend');
      expect(anna.wartende.single.entscheid, Freischaltung.entfernt);
    });

    test('G1a-: neu eingeladen nach dem Entfernen → wieder automatisch', () async {
      final (anna, _) = await person('anna');
      final (bert, _) = await person('bert');
      await anna.tresorAnlegen('Team');
      final t = anna.tresorId!;
      await anna.mitgliedHinzufuegen(t, bert.kontoId!, Rolle.lesen);
      await anna.freischalten(anna.wartende.single);
      await anna.mitgliedEntfernen(t, bert.kontoId!);
      await anna.mitgliedHinzufuegen(t, bert.kontoId!, Rolle.lesen);
      expect(server.mitglieder[t]![bert.kontoId!]!['status'], 'aktiv', reason: 'geprüft und neu eingeladen');
      expect(anna.bekannte.entferntSeit(t, bert.kontoIdSchluessel(server)), isNull, reason: 'wieder rechtmässig drin');
    });

    test('G1b: geprüfte Person aus Tresor A wird nicht still in Tresor B (nie eingeladen) freigeschaltet', () async {
      final (anna, annaCode) = await person('anna');
      final (mallory, _) = await person('mallory');
      await anna.tresorAnlegen('Allgemein');
      final a = anna.tresorId!;
      await anna.mitgliedHinzufuegen(a, mallory.kontoId!, Rolle.lesen);
      final einladungA = Map<String, dynamic>.from(server.mitglieder[a]![mallory.kontoId!]!['einladung'] as Map);
      await anna.freischalten(anna.wartende.single);
      await anna.tresorAnlegen('Vorstand geheim');
      final b = anna.tresorId!;
      await anna.speichern(null, Eintrag(titel: 'Bank', passwort: 'vorstand-geheim'));

      // Ohne Einladung und mit der Einladung aus Tresor A (anderer Tresor im signierten Text).
      for (final einladung in [null, einladungA]) {
        server.mitglieder[b]![mallory.kontoId!] = {'rolle': 'lesen', 'status': 'ausstehend', 'quelle': 'manuell', 'einladung': ?einladung};
        await neuEntsperren(anna, annaCode);
        expect(server.mitglieder[b]![mallory.kontoId!]!['status'], 'ausstehend');
        final w = anna.wartende.single;
        expect(w.entscheid, Freischaltung.bestaetigen, reason: 'nur mit Prüfcode-Frage und Warnung');
        expect(w.eingeladen, isNull);
      }
      await mallory.tresoreLaden();
      expect(mallory.tresore.firstWhere((x) => x.id == b).aktiv, isFalse);
    });

    test('G1b: ein Vergleich in Tresor A schaltet nicht auch in Tresor B frei', () async {
      final (anna, _) = await person('anna');
      final (mallory, _) = await person('mallory');
      await anna.tresorAnlegen('Vorstand');
      final b = anna.tresorId!;
      server.mitglieder[b]![mallory.kontoId!] = {'rolle': 'lesen', 'status': 'ausstehend', 'quelle': 'manuell'};
      await anna.tresorAnlegen('Allgemein');
      final a = anna.tresorId!;
      await anna.mitgliedHinzufuegen(a, mallory.kontoId!, Rolle.lesen);
      expect(anna.wartende, hasLength(2));
      await anna.freischalten(anna.wartende.firstWhere((w) => w.tresor.id == a));
      expect(server.mitglieder[a]![mallory.kontoId!]!['status'], 'aktiv');
      expect(server.mitglieder[b]![mallory.kontoId!]!['status'], 'ausstehend');
    });

    test('G1: Einladung eines anderen Verwalters, dem die App im Tresor vertraut, gilt; die eines Lesenden nicht', () async {
      final (anna, _) = await person('anna');
      final (bert, bertCode) = await person('bert');
      final (cleo, cleoCode) = await person('cleo');
      final (dora, _) = await person('dora');
      await anna.tresorAnlegen('Team');
      final t = anna.tresorId!;
      await anna.mitgliedHinzufuegen(t, bert.kontoId!, Rolle.verwalten);
      await anna.freischalten(anna.wartende.single);
      await anna.mitgliedHinzufuegen(t, cleo.kontoId!, Rolle.lesen);
      await anna.freischalten(anna.wartende.single);
      await bert.tresoreLaden();
      await bert.ausstellerBestaetigen(bert.tresore.firstWhere((x) => x.id == t));
      // Bert kennt Doras Prüfcode schon (aus einem anderen Zusammenhang).
      await bert.schluesselBestaetigen(Mitglied.ausJson({
        'kontoId': dora.kontoId!, 'name': 'Dora', 'rolle': 'lesen', 'status': 'ausstehend',
        'schluessel': {'boxPublic': server.konten[dora.kontoId!]!['boxPublic'], 'signPublic': server.konten[dora.kontoId!]!['signPublic'],
            'signatur': server.konten[dora.kontoId!]!['signatur']},
      }));
      // Anna (Verwalterin, Zugang von Anna = Marke bei Bert) lädt Dora ein → bei Bert automatisch.
      await anna.mitgliedHinzufuegen(t, dora.kontoId!, Rolle.lesen);
      expect(server.mitglieder[t]![dora.kontoId!]!['status'], 'ausstehend', reason: 'Anna kennt Doras Prüfcode nicht');
      await neuEntsperren(bert, bertCode);
      expect(server.mitglieder[t]![dora.kontoId!]!['status'], 'aktiv', reason: 'gültige Einladung + geprüft');

      // Dieselbe Einladung, aber angeblich von Cleo (Rolle Lesen) → nicht automatisch.
      final (eva, _) = await person('eva');
      await bert.schluesselBestaetigen(Mitglied.ausJson({
        'kontoId': eva.kontoId!, 'name': 'Eva', 'rolle': 'lesen', 'status': 'ausstehend',
        'schluessel': {'boxPublic': server.konten[eva.kontoId!]!['boxPublic'], 'signPublic': server.konten[eva.kontoId!]!['signPublic'],
            'signatur': server.konten[eva.kontoId!]!['signatur']},
      }));
      final zeit = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      final cleoKonto = kontoAus(cleo, cleoCode);
      final evaO = OeffentlicheSchluessel(
          kontoId: eva.kontoId!,
          box: base64.decode(server.konten[eva.kontoId!]!['boxPublic'] as String),
          sign: base64.decode(server.konten[eva.kontoId!]!['signPublic'] as String),
          signatur: base64.decode(server.konten[eva.kontoId!]!['signatur'] as String));
      server.mitglieder[t]![eva.kontoId!] = {
        'rolle': 'lesen', 'status': 'ausstehend', 'quelle': 'manuell',
        'einladung': {'von': cleo.kontoId!, 'rolle': 'lesen', 'zeit': zeit, 'signatur': base64.encode(k.einladungSignieren(cleoKonto, t, evaO, 'lesen', zeit))},
      };
      await neuEntsperren(bert, bertCode);
      expect(server.mitglieder[t]![eva.kontoId!]!['status'], 'ausstehend', reason: 'Cleo verwaltet nicht');
    });
  });

  group('G2: neue Schlüsselversion nur von einem Aussteller, der zur Vorversion gehörte', () {
    test('G2: entferntes, geprüftes Mitglied schiebt mit dem Server eine neue Schlüsselversion unter', () async {
      final (anna, annaCode) = await person('anna');
      final (mallory, malloryCode) = await person('mallory');
      await anna.tresorAnlegen('Team');
      final t = anna.tresorId!;
      await anna.mitgliedHinzufuegen(t, mallory.kontoId!, Rolle.bearbeiten);
      await anna.freischalten(anna.wartende.single);
      await anna.mitgliedEntfernen(t, mallory.kontoId!); // v2, Mallory draussen
      expect(server.tresore[t]!['version'], 2);

      final w = server.konten[mallory.kontoId!]!['wiederherstellung'] as Map<String, dynamic>;
      final mk = k.wiederherstellen(
          Wiederherstellung(
              salz: base64.decode(w['salz'] as String),
              parameter: Argon2Parameter(ops: w['ops'] as int, mem: w['mem'] as int),
              umschlag: base64.decode(w['umschlag'] as String)),
          mallory.kontoId!,
          malloryCode);
      final tStern = k.neuerTresorschluessel(t, 3);
      final annaO = OeffentlicheSchluessel(
          kontoId: anna.kontoId!,
          box: base64.decode(server.konten[anna.kontoId!]!['boxPublic'] as String),
          sign: base64.decode(server.konten[anna.kontoId!]!['signPublic'] as String),
          signatur: base64.decode(server.konten[anna.kontoId!]!['signatur'] as String));
      final z = k.zugangErstellen(tresor: tStern, fuer: annaO, von: mk, vonKonto: mallory.kontoId!);
      server.tresore[t]!['version'] = 3;
      server.mitglieder[t]![anna.kontoId!]!.addAll({
        'versiegelt': base64.encode(z.versiegelt), 'signatur': base64.encode(z.signatur), 'bindung': base64.encode(z.bindung!),
        'von': mallory.kontoId!, 'version': 3});
      // Der Server führt Mallory sogar als aktives Mitglied mit einem echten (alten) Zugang von Anna.
      server.mitglieder[t]![mallory.kontoId!] = {'rolle': 'verwalten', 'status': 'aktiv', 'quelle': 'manuell'};
      anna.sperren();
      await anna.mitCodeEntsperren(annaCode);
      final info = anna.tresore.firstWhere((x) => x.id == t);
      expect(info.problem, isNotNull, reason: 'Anna nimmt den Zugang von Mallory nicht an');
      await anna.tresorWaehlen(t);
      expect(anna.tresorId, isNot(t));
      expect(info.problem, contains('selbst aus dem Tresor entfernt'));
      expect(info.aussteller, isNull, reason: 'nicht einmal von Hand annehmbar');
    });

    test('G2: geprüfter Fremder ohne Zugang zur Vorversion → wartet auf Prüfung', () async {
      final (anna, annaCode) = await person('anna');
      final (bert, _) = await person('bert');
      final (mallory, malloryCode) = await person('mallory');
      await anna.tresorAnlegen('Allgemein');
      await anna.mitgliedHinzufuegen(anna.tresorId!, mallory.kontoId!, Rolle.lesen);
      await anna.freischalten(anna.wartende.single); // Mallory geprüft
      await anna.tresorAnlegen('Team');
      final t = anna.tresorId!;
      await anna.mitgliedHinzufuegen(t, bert.kontoId!, Rolle.verwalten);
      await anna.mitgliedEntfernen(t, bert.kontoId!); // nur damit es eine Marke v2 von Anna gibt
      final w = server.konten[mallory.kontoId!]!['wiederherstellung'] as Map<String, dynamic>;
      final mk = k.wiederherstellen(
          Wiederherstellung(
              salz: base64.decode(w['salz'] as String),
              parameter: Argon2Parameter(ops: w['ops'] as int, mem: w['mem'] as int),
              umschlag: base64.decode(w['umschlag'] as String)),
          mallory.kontoId!,
          malloryCode);
      final v = server.tresore[t]!['version'] as int;
      final tStern = k.neuerTresorschluessel(t, v + 1);
      final annaO = OeffentlicheSchluessel(
          kontoId: anna.kontoId!,
          box: base64.decode(server.konten[anna.kontoId!]!['boxPublic'] as String),
          sign: base64.decode(server.konten[anna.kontoId!]!['signPublic'] as String),
          signatur: base64.decode(server.konten[anna.kontoId!]!['signatur'] as String));
      final z = k.zugangErstellen(tresor: tStern, fuer: annaO, von: mk, vonKonto: mallory.kontoId!);
      server.tresore[t]!['version'] = v + 1;
      server.mitglieder[t]![anna.kontoId!]!.addAll({
        'versiegelt': base64.encode(z.versiegelt), 'signatur': base64.encode(z.signatur), 'bindung': base64.encode(z.bindung!),
        'von': mallory.kontoId!, 'version': v + 1});
      server.mitglieder[t]![mallory.kontoId!] = {'rolle': 'verwalten', 'status': 'aktiv', 'quelle': 'manuell'};
      anna.sperren();
      await anna.mitCodeEntsperren(annaCode);
      final info = anna.tresore.firstWhere((x) => x.id == t);
      expect(info.aussteller?.schluessel.kontoId, mallory.kontoId, reason: 'geprüft reicht nicht: wartet auf Prüfung');
    });

    test('G2: Wechsel durch einen Verwalter mit vertrautem Zugang zur Vorversion wird angenommen', () async {
      final (anna, annaCode) = await person('anna');
      final (bert, bertCode) = await person('bert');
      final (cleo, _) = await person('cleo');
      await anna.tresorAnlegen('Team');
      final t = anna.tresorId!;
      await anna.mitgliedHinzufuegen(t, bert.kontoId!, Rolle.verwalten);
      await anna.freischalten(anna.wartende.single);
      await anna.mitgliedHinzufuegen(t, cleo.kontoId!, Rolle.lesen);
      await anna.freischalten(anna.wartende.single);
      await neuEntsperren(bert, bertCode);
      await bert.ausstellerBestaetigen(bert.tresore.firstWhere((x) => x.id == t));
      await bert.mitgliedEntfernen(t, cleo.kontoId!); // v2 von Bert
      expect(server.tresore[t]!['version'], 2);
      anna.sperren();
      await anna.mitCodeEntsperren(annaCode);
      final info = anna.tresore.firstWhere((x) => x.id == t);
      expect(info.problem, isNull, reason: 'Bert hatte einen Zugang zu v1 von Anna');
      expect(anna.bekannte.marke(t)?.von, bert.kontoId);
    });
  });
}

extension on TresorDienst {
  OeffentlicheSchluessel kontoIdSchluessel(FakeServer s) => OeffentlicheSchluessel(
      kontoId: kontoId!,
      box: base64.decode(s.konten[kontoId!]!['boxPublic'] as String),
      sign: base64.decode(s.konten[kontoId!]!['signPublic'] as String),
      signatur: base64.decode(s.konten[kontoId!]!['signatur'] as String));
}
