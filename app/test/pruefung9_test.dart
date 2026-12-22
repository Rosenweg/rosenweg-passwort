// SPDX-License-Identifier: GPL-3.0-or-later
//
// Neunte Prüfung 12/2026:
// W1 – beim (vom Server ausgelösten) Schlüsselwechsel reicht «geprüft» nicht mehr; mit
//      muss nur, wer nachweislich zum Tresor gehört (gebundener Zugang eines dort
//      vertrauten Ausstellers oder gültige Einladung für genau diesen Tresor).
// T1 – persönlich ist nur der Tresor, dessen ID die eigene Ablage kennt, nicht, was der
//      Server als Art meldet.
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_passwort/dienste/anmeldung.dart';
import 'package:rosenweg_passwort/dienste/api.dart';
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

  TresorDienst dienst(String sub) => TresorDienst(
    krypto: k,
    api: server.als(sub),
    anmeldung: Anmeldung(const OidcEinstellungen(issuer: 'https://x.test/', clientId: 'passwort', scopes: 'openid')),
    passkeys: Passkeys(),
  );

  Future<(TresorDienst, String)> person(String sub) async {
    if (sub == 'anna') server.admins.add(sub);
    final d = dienst(sub);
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

  String? status(String t, TresorDienst d) => server.mitglieder[t]![d.kontoId!]?['status'] as String?;

  group('W1: Schlüsselwechsel nimmt nur nachweislich dazugehörige Mitglieder mit', () {
    test('G1b über den Wechsel: geprüftes Fremdkonto aus Tresor A, vom Server in B als aktiv gemeldet, bekommt den neuen Schlüssel nicht', () async {
      final (anna, annaCode) = await person('anna');
      final (bert, _) = await person('bert');
      final (mallory, _) = await person('mallory');
      final (xaver, _) = await person('xaver');
      await anna.tresorAnlegen('Allgemein');
      await anna.mitgliedHinzufuegen(anna.tresorId!, mallory.kontoId!, Rolle.lesen);
      await anna.freischalten(anna.wartende.single); // Mallorys Prüfcode in «Allgemein» verglichen
      expect(
        anna.schluesselStand(
          Mitglied.ausJson({
            'kontoId': mallory.kontoId!,
            'name': 'Mallory',
            'rolle': 'lesen',
            'status': 'aktiv',
            'schluessel': {
              'boxPublic': server.konten[mallory.kontoId!]!['boxPublic'],
              'signPublic': server.konten[mallory.kontoId!]!['signPublic'],
              'signatur': server.konten[mallory.kontoId!]!['signatur'],
            },
          }),
        ),
        SchluesselStand.geprueft,
      );

      await anna.tresorAnlegen('Vorstand');
      final v = anna.tresorId!;
      await anna.mitgliedHinzufuegen(v, bert.kontoId!, Rolle.bearbeiten);
      await anna.freischalten(anna.wartende.single);
      await anna.speichern(null, Eintrag(titel: 'Bank', passwort: 'vorstand-geheim'));

      // Böser Server: Mallory «aktiv» in Vorstand (ohne Zugang oder mit selbst ausgestelltem),
      // dazu ein angeblich entferntes Mitglied → wechselNoetig → Anna wechselt automatisch.
      server.mitglieder[v]![mallory.kontoId!] = {'rolle': 'verwalten', 'status': 'aktiv', 'quelle': 'manuell'};
      server.entfernt[v] = [xaver.kontoId!];
      await neuEntsperren(anna, annaCode);

      expect(server.tresore[v]!['version'], 2, reason: 'der Wechsel lief');
      expect(status(v, mallory), 'ausstehend', reason: 'ausgelassen statt still mitgenommen');
      expect(server.mitglieder[v]![mallory.kontoId!]!['versiegelt'], isNull);
      expect(status(v, bert), 'aktiv', reason: 'Bert hat einen gebundenen Zugang von Anna');
      expect(server.mitglieder[v]![bert.kontoId!]!['version'], 2);
      expect(server.mitglieder[v]![anna.kontoId!]!['version'], 2, reason: 'die Wechselnde sperrt sich nicht aus');
      final e = anna.wechsel.where((w) => w.tresorId == v).single;
      expect(e.ausgelassen, ['Person mallory']);
      // Für Verwalter sichtbar: Rückfrage mit Prüfcode, nicht automatisch.
      final w = anna.wartende.where((w) => w.tresor.id == v && w.mitglied.kontoId == mallory.kontoId).single;
      expect(w.entscheid, Freischaltung.bestaetigen);
      expect(w.eingeladen, isNull);

      await mallory.tresoreLaden();
      expect(mallory.tresore.firstWhere((x) => x.id == v).aktiv, isFalse);
    });

    test('Normaler Wechsel nach dem Entfernen verliert keine legitimen Mitglieder (Kette, Marke = Ersteller)', () async {
      final (anna, _) = await person('anna');
      final (bert, bertCode) = await person('bert');
      final (cleo, _) = await person('cleo');
      final (dora, _) = await person('dora');
      await anna.tresorAnlegen('Team');
      final t = anna.tresorId!;
      for (final (p, r) in [(bert, Rolle.verwalten), (cleo, Rolle.lesen), (dora, Rolle.bearbeiten)]) {
        await anna.mitgliedHinzufuegen(t, p.kontoId!, r);
        await anna.freischalten(anna.wartende.single);
      }
      await neuEntsperren(bert, bertCode);
      await bert.ausstellerBestaetigen(bert.tresore.firstWhere((x) => x.id == t));
      // Bert hat keinen Prüfcode von Dora verglichen; sie ist über Annas Zugang (Marke) vertraut.
      await bert.mitgliedEntfernen(t, cleo.kontoId!);
      expect(server.tresore[t]!['version'], 2);
      expect(status(t, anna), 'aktiv', reason: 'Ersteller (selbst ausgestellt) = Marke');
      expect(server.mitglieder[t]![anna.kontoId!]!['version'], 2);
      expect(status(t, dora), 'aktiv', reason: 'gebundener Zugang von Anna');
      expect(server.mitglieder[t]![dora.kontoId!]!['version'], 2);
      expect(bert.wechsel.where((w) => w.tresorId == t).single.ausgelassen, isEmpty);
    });

    test('Gültige Einladung für genau diesen Tresor genügt (ohne gebundenen Zugang)', () async {
      final (anna, annaCode) = await person('anna');
      final (eva, _) = await person('eva');
      final (xaver, _) = await person('xaver');
      await anna.tresorAnlegen('Team');
      final t = anna.tresorId!;
      await anna.mitgliedHinzufuegen(t, eva.kontoId!, Rolle.lesen); // Einladung von Anna, Prüfcode nicht verglichen
      expect(status(t, eva), 'ausstehend');
      server.mitglieder[t]![eva.kontoId!]!['status'] = 'aktiv'; // z. B. von einer alten App ohne Bindung freigeschaltet
      server.entfernt[t] = [xaver.kontoId!];
      await neuEntsperren(anna, annaCode);
      expect(server.tresore[t]!['version'], 2);
      expect(status(t, eva), 'aktiv');
      expect(server.mitglieder[t]![eva.kontoId!]!['version'], 2);
    });

    test('Einladung aus einem anderen Tresor zählt nicht', () async {
      final (anna, annaCode) = await person('anna');
      final (mallory, _) = await person('mallory');
      final (xaver, _) = await person('xaver');
      await anna.tresorAnlegen('Allgemein');
      final a = anna.tresorId!;
      await anna.mitgliedHinzufuegen(a, mallory.kontoId!, Rolle.lesen);
      final einladungA = Map<String, dynamic>.from(server.mitglieder[a]![mallory.kontoId!]!['einladung'] as Map);
      await anna.freischalten(anna.wartende.single);
      await anna.tresorAnlegen('Vorstand');
      final v = anna.tresorId!;
      server.mitglieder[v]![mallory.kontoId!] = {'rolle': 'lesen', 'status': 'aktiv', 'quelle': 'manuell', 'einladung': einladungA};
      server.entfernt[v] = [xaver.kontoId!];
      await neuEntsperren(anna, annaCode);
      expect(server.tresore[v]!['version'], 2);
      expect(status(v, mallory), 'ausstehend');
    });

    test('Altes Mitglied mit v1-Zugang (ohne Bindung), geprüft: Rückfrage statt stiller Aufnahme, kein Datenverlust', () async {
      final (anna, annaCode) = await person('anna');
      final (bert, _) = await person('bert');
      final (xaver, _) = await person('xaver');
      await anna.tresorAnlegen('Alt');
      final t = anna.tresorId!;
      await anna.mitgliedHinzufuegen(t, bert.kontoId!, Rolle.lesen);
      await anna.freischalten(anna.wartende.single);
      await anna.speichern(null, Eintrag(titel: 'Alt', passwort: 'p'));
      await bert.tresoreLaden();
      await bert.ausstellerBestaetigen(bert.tresore.firstWhere((x) => x.id == t));
      // Zugang wie von einer App vor der Empfängerbindung, Einladung wie vor 0.9.0: keine.
      server.mitglieder[t]![bert.kontoId!]!
        ..remove('bindung')
        ..remove('einladung');
      server.entfernt[t] = [xaver.kontoId!];
      await neuEntsperren(anna, annaCode);
      expect(server.tresore[t]!['version'], 2);
      expect(status(t, bert), 'ausstehend');
      final w = anna.wartende.where((w) => w.mitglied.kontoId == bert.kontoId).single;
      expect(w.entscheid, Freischaltung.bestaetigen);
      // Anna öffnet den Tresor weiter, der Eintrag ist da; nach dem Vergleich ist Bert wieder drin.
      await anna.tresorWaehlen(t);
      expect(anna.tresorId, t);
      expect(anna.eintraege().map((e) => e.eintrag?.titel), contains('Alt'));
      await anna.freischalten(w);
      expect(status(t, bert), 'aktiv');
      await bert.tresoreLaden();
      expect(bert.tresore.firstWhere((x) => x.id == t).problem, isNull);
    });
  });

  group('Nachprüfung: Kette auch rückwärts', () {
    // Anna legt an und schaltet Bert (Verwalten) frei; Bert lädt Emil ein und schaltet ihn
    // frei (Emils Marke = Bert); Anna nimmt Dora auf. Danach wechselt Emil.
    Future<(TresorDienst, TresorDienst, TresorDienst, TresorDienst, String, String, String)> aufbau({Rolle emilRolle = Rolle.verwalten}) async {
      final (anna, _) = await person('anna');
      final (bert, bertCode) = await person('bert');
      final (emil, emilCode) = await person('emil');
      final (dora, _) = await person('dora');
      await anna.tresorAnlegen('Team');
      final t = anna.tresorId!;
      await anna.mitgliedHinzufuegen(t, bert.kontoId!, Rolle.verwalten);
      await anna.freischalten(anna.wartende.single);
      await neuEntsperren(bert, bertCode);
      await bert.ausstellerBestaetigen(bert.tresore.firstWhere((x) => x.id == t));
      await bert.mitgliedHinzufuegen(t, emil.kontoId!, emilRolle);
      await bert.freischalten(bert.wartende.single);
      await anna.mitgliedHinzufuegen(t, dora.kontoId!, Rolle.lesen);
      await anna.freischalten(anna.wartende.single);
      await emil.tresoreLaden();
      await emil.ausstellerBestaetigen(emil.tresore.firstWhere((x) => x.id == t));
      expect(emil.bekannte.marke(t)?.von, bert.kontoId);
      return (anna, bert, emil, dora, t, emilCode, bertCode);
    }

    Mitglied mitglied(TresorDienst d) => Mitglied.ausJson({
      'kontoId': d.kontoId!,
      'name': 'x',
      'rolle': 'lesen',
      'status': 'aktiv',
      'schluessel': {
        'boxPublic': server.konten[d.kontoId!]!['boxPublic'],
        'signPublic': server.konten[d.kontoId!]!['signPublic'],
        'signatur': server.konten[d.kontoId!]!['signatur'],
      },
    });

    test('Ersteller mit geprüftem Schlüssel: über Berts Zugang rückwärts vertraut, Dora dann vorwärts', () async {
      final (anna, _, emil, dora, t, emilCode, _) = await aufbau();
      final (xaver, _) = await person('xaver');
      await emil.schluesselBestaetigen(mitglied(anna)); // Emil kennt Annas Prüfcode
      server.entfernt[t] = [xaver.kontoId!];
      await neuEntsperren(emil, emilCode);
      expect(server.tresore[t]!['version'], 2);
      for (final p in [anna, dora]) {
        expect(status(t, p), 'aktiv');
        expect(server.mitglieder[t]![p.kontoId!]!['version'], 2);
      }
      expect(emil.wechsel.where((w) => w.tresorId == t).single.ausgelassen, isEmpty);
    });

    test('Ersteller ungeprüft: rückwärts nicht (Signatur beweist keinen echten Zugang) – Rückfrage statt Aufnahme', () async {
      final (anna, _, emil, dora, t, emilCode, _) = await aufbau();
      final (xaver, _) = await person('xaver');
      server.entfernt[t] = [xaver.kontoId!];
      await neuEntsperren(emil, emilCode);
      expect(server.tresore[t]!['version'], 2);
      expect(status(t, anna), 'ausstehend');
      expect(status(t, dora), 'ausstehend');
      expect(emil.wartende.map((w) => w.mitglied.kontoId), containsAll([anna.kontoId, dora.kontoId]));
    });

    test('Angriff: Server meldet Berts Zugang als von einem eigenen Konto gebunden → dieses wird nicht vertraut', () async {
      final (_, bert, emil, _, t, emilCode, _) = await aufbau();
      final (mallory, malloryCode) = await person('mallory');
      final (xaver, _) = await person('xaver');
      final w = server.konten[mallory.kontoId!]!['wiederherstellung'] as Map<String, dynamic>;
      final mk = k.wiederherstellen(
        Wiederherstellung(
          salz: base64.decode(w['salz'] as String),
          parameter: Argon2Parameter(ops: w['ops'] as int, mem: w['mem'] as int),
          umschlag: base64.decode(w['umschlag'] as String),
        ),
        mallory.kontoId!,
        malloryCode,
      );
      final falsch = k.neuerTresorschluessel(t, 1);
      final bo = mitglied(bert).schluessel;
      final z = k.zugangErstellen(tresor: falsch, fuer: bo, von: mk, vonKonto: mallory.kontoId!);
      server.mitglieder[t]![bert.kontoId!]!.addAll({
        'versiegelt': base64.encode(z.versiegelt),
        'signatur': base64.encode(z.signatur),
        'bindung': base64.encode(z.bindung!),
        'von': mallory.kontoId!,
      });
      server.mitglieder[t]![mallory.kontoId!] = {'rolle': 'lesen', 'status': 'aktiv', 'quelle': 'manuell'};
      server.entfernt[t] = [xaver.kontoId!];
      await neuEntsperren(emil, emilCode);
      expect(server.tresore[t]!['version'], 2);
      expect(status(t, mallory), 'ausstehend');
      expect(server.mitglieder[t]![mallory.kontoId!]!['versiegelt'], isNull);
    });

    test('Nicht-Verwalter, der einen Verwalter auslassen müsste: kein Wechsel, keine Vorarbeit, ein gesammelter Hinweis', () async {
      final (anna, bert, emil, _, t, emilCode, _) = await aufbau(emilRolle: Rolle.bearbeiten);
      final (xaver, _) = await person('xaver');
      // Zweiter Tresor mit demselben Problem: Bert legt an, ein Verwalter mit selbst
      // ausgestelltem (nicht nachweisbarem) Zugang ist dabei.
      server.admins.add('bert');
      await bert.tresorAnlegen('Zweit');
      final t2 = bert.tresorId!;
      await bert.mitgliedHinzufuegen(t2, emil.kontoId!, Rolle.bearbeiten); // Emil bei Bert geprüft + Einladung → automatisch
      expect(status(t2, emil), 'aktiv');
      await emil.tresoreLaden();
      expect(emil.tresore.firstWhere((x) => x.id == t2).problem, isNull);
      final (bert2, _) = await person('bert2');
      server.mitglieder[t2]![bert2.kontoId!] = {'rolle': 'verwalten', 'status': 'aktiv', 'quelle': 'manuell'};
      server.entfernt[t] = [xaver.kontoId!];
      server.entfernt[t2] = [xaver.kontoId!];
      var eintraegeGeholt = 0;
      server.beiEintraegen = (x) {
        if (x == t || x == t2) eintraegeGeholt++;
      };
      await neuEntsperren(emil, emilCode);
      expect(server.tresore[t]!['version'], 1);
      expect(server.tresore[t2]!['version'], 1);
      expect(status(t, anna), 'aktiv', reason: 'nichts ausgelassen');
      expect(eintraegeGeholt, 0, reason: 'nichts neu verschlüsselt');
      expect(emil.gruppenHinweis, allOf(contains('«Team»'), contains('«Zweit»')));
    });
  });

  group('T1: persönlich nur nach eigener Ablage', () {
    test('Einrichtung merkt den persönlichen Tresor in der Ablage', () async {
      final (anna, _) = await person('anna');
      final p = anna.tresore.singleWhere((t) => t.art == 'persoenlich');
      expect(anna.bekannte.persoenlich, p.id);
      expect(p.persoenlich, isTrue);
      expect(anna.persoenlichWarnung, isNull);
    });

    test('Server meldet einen Gruppentresor als persönlich → Gruppentresor + Warnung, nicht Standardziel', () async {
      final (anna, annaCode) = await person('anna');
      final echt = anna.tresorId!;
      await anna.tresorAnlegen('Vorstand');
      final v = anna.tresorId!;
      server.tresore[v]!['art'] = 'persoenlich';
      anna.sperren();
      await anna.mitCodeEntsperren(annaCode);
      final info = anna.tresore.firstWhere((t) => t.id == v);
      expect(info.persoenlich, isFalse);
      expect(info.gruppe, isTrue);
      expect(info.persoenlichWiderspruch, isTrue);
      expect(info.artText, isNot('Persönlicher Tresor'));
      expect(anna.persoenlichWarnung, isNotNull);
      expect(anna.tresore.firstWhere((t) => t.id == echt).persoenlich, isTrue);
      expect(anna.tresorId, echt, reason: 'Standardtresor bleibt der echte persönliche');
      expect(anna.schreibbareTresore.first.id, echt, reason: 'Standardziel');
    });

    test('Konto von vor 0.9.1 (Ablage ohne persönlichen Tresor): Trust on first use, nur ein selbst ausgestellter Kandidat', () async {
      final (anna, annaCode) = await person('anna');
      final echt = anna.tresorId!;
      await anna.tresorAnlegen('Vorstand');
      final v = anna.tresorId!;
      // Ablage wie vor 0.9.1: ohne «persoenlich».
      final j = anna.bekannte.toJson()..remove('persoenlich');
      expect(BekannteSchluessel.ausJson(j).persoenlich, isNull);
      server.ablage.clear();
      // Neues Gerät (kein lokaler Ablage-Stand).
      final neu = dienst('anna');
      await neu.kontoLaden();
      await neu.mitCodeEntsperren(annaCode);
      expect(neu.bekannte.persoenlich, echt, reason: 'TOFU: genau ein Kandidat');
      expect(neu.tresore.firstWhere((t) => t.id == v).persoenlich, isFalse);

      // Zwei Kandidaten (Server meldet auch «Vorstand» als persönlich): keiner gilt, Warnung.
      server.ablage.clear();
      server.tresore[v]!['art'] = 'persoenlich';
      final dritt = dienst('anna');
      await dritt.kontoLaden();
      await dritt.mitCodeEntsperren(annaCode);
      expect(dritt.bekannte.persoenlich, isNull);
      expect(dritt.tresore.where((t) => t.persoenlich), isEmpty);
      expect(dritt.persoenlichWarnung, isNotNull);
    });

    test('Nachprüfung: Widerspruch beim persönlichen Tresor bricht das Laden nicht ab', () async {
      final (anna, annaCode) = await person('anna');
      final (bert, _) = await person('bert');
      final p = anna.tresorId!;
      await anna.tresorAnlegen('Team');
      final t = anna.tresorId!;
      // Server: Zugang zum persönlichen Tresor angeblich von Bert.
      server.mitglieder[p]![anna.kontoId!]!['von'] = bert.kontoId!;
      anna.sperren();
      await anna.mitCodeEntsperren(annaCode);
      final pi = anna.tresore.firstWhere((x) => x.id == p);
      expect(pi.problem, isNotNull);
      expect(anna.persoenlichWarnung, isNotNull);
      expect(anna.tresore.firstWhere((x) => x.id == t).problem, isNull, reason: 'der Rest bleibt nutzbar');
      expect(anna.tresorId, t);
    });

    test('Nachprüfung: TOFU nur, was auch der lokale Gerätestand kennt; Kandidat ohne andere Mitglieder', () async {
      final (anna, annaCode) = await person('anna');
      final (bert, _) = await person('bert');
      final echt = anna.tresorId!;
      await anna.tresorAnlegen('Vorstand');
      final v = anna.tresorId!;
      // Gleiches Gerät (lokaler Stand kennt «echt»), Ablage weg, Server vertauscht die Arten.
      server.ablage.clear();
      server.tresore[echt]!['art'] = 'eigen';
      server.tresore[v]!['art'] = 'persoenlich';
      anna.sperren();
      await anna.mitCodeEntsperren(annaCode);
      expect(anna.tresore.firstWhere((x) => x.id == v).persoenlich, isFalse, reason: 'Gerät kennt einen anderen');
      expect(anna.persoenlichWarnung, isNotNull);

      // Neues Gerät: der einzige gemeldete «persönliche» hat ein weiteres Mitglied → kein Kandidat.
      server.tresore[echt]!['art'] = 'persoenlich';
      server.mitglieder[echt]!.remove(anna.kontoId!); // echter Tresor verschwiegen
      server.mitglieder[v]![bert.kontoId!] = {'rolle': 'lesen', 'status': 'aktiv', 'quelle': 'manuell'};
      server.ablage.clear();
      final neu = dienst('anna');
      await neu.kontoLaden();
      await neu.mitCodeEntsperren(annaCode);
      expect(neu.bekannte.persoenlich, isNull);
      expect(neu.tresore.firstWhere((x) => x.id == v).persoenlich, isFalse);
    });

    test('Ablage: persönlicher Tresor übersteht JSON und Zusammenführen, einmal gesetzt bleibt er', () {
      final a = BekannteSchluessel()..persoenlichSetzen('p1');
      expect(a.persoenlichSetzen('p2'), isFalse);
      expect(BekannteSchluessel.ausJson(jsonDecode(jsonEncode(a.toJson())) as Map<String, Object?>).persoenlich, 'p1');
      final b = BekannteSchluessel();
      b.zusammenfuehren(k, a);
      expect(b.persoenlich, 'p1');
      final c = BekannteSchluessel()..persoenlichSetzen('p3');
      c.zusammenfuehren(k, a);
      expect(c.persoenlich, 'p3');
    });
  });

  test('App-Version im Header entspricht pubspec.yaml', () async {
    final pubspec = await File('pubspec.yaml').readAsString();
    final v = RegExp(r'^version:\s*([0-9.]+)\+', multiLine: true).firstMatch(pubspec)!.group(1);
    expect(appVersion, v);
  });
}
