// SPDX-License-Identifier: GPL-3.0-or-later
//
// Dienst-Logik der Gruppentresore: bekannte Schlüssel, Entscheid beim
// Freischalten, Schlüsselwechsel – rein und mit dem ganzen TresorDienst gegen
// einen Server im Speicher (test/fake_server.dart).
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_passwort/dienste/anmeldung.dart';
import 'package:rosenweg_passwort/dienste/gruppen.dart';
import 'package:rosenweg_passwort/dienste/passkey.dart';
import 'package:rosenweg_passwort/dienste/tresor_dienst.dart';
import 'package:sodium/sodium_sumo.dart';

import 'fake_server.dart';

/// Kleine Argon2-Parameter, damit die Tests schnell laufen.
const schnell = Argon2Parameter(ops: 1, mem: 8 * 1024 * 1024);

void main() {
  late SodiumSumo sodium;
  late Krypto k;

  setUpAll(() async {
    sodium = await SodiumSumoInit.init();
    k = Krypto(sodium);
  });

  OeffentlicheSchluessel neuePerson([String? id]) => k.oeffentlich(k.neueKontoschluessel(), id ?? k.neueId());

  Mitglied mitglied(OeffentlicheSchluessel o, {String? ersetzt, bool aktiv = false}) => Mitglied(
    kontoId: o.kontoId, name: 'P', rolle: Rolle.bearbeiten, aktiv: aktiv, quelle: 'manuell', schluessel: o, ersetzt: ersetzt);

  group('Bekannte Schlüssel', () {
    test('unbekannt → gesehen → geprüft; anderer Schlüssel = geändert und nie überschrieben', () {
      final b = BekannteSchluessel();
      final a = neuePerson();
      expect(b.stand(k, a), SchluesselStand.unbekannt);
      expect(b.merken(k, a, geprueft: false), isTrue);
      expect(b.stand(k, a), SchluesselStand.gesehen);
      expect(b.merken(k, a, geprueft: false), isFalse, reason: 'nichts Neues');
      expect(b.merken(k, a, geprueft: true), isTrue);
      expect(b.stand(k, a), SchluesselStand.geprueft);
      expect(b.merken(k, a, geprueft: false), isFalse, reason: 'geprüft bleibt geprüft');

      final falsch = k.oeffentlich(k.neueKontoschluessel(), a.kontoId);
      expect(b.stand(k, falsch), SchluesselStand.geaendert);
      expect(b.merken(k, falsch, geprueft: true), isFalse);
      expect(b.stand(k, a), SchluesselStand.geprueft, reason: 'alter Schlüssel bleibt');
    });

    test('JSON hin und zurück, Zusammenführen zweier Geräte', () {
      final a = neuePerson(), c = neuePerson(), d = neuePerson();
      final g1 = BekannteSchluessel()..merken(k, a, geprueft: false, name: 'Anna')..merken(k, c, geprueft: true);
      final g2 = BekannteSchluessel()..merken(k, a, geprueft: true)..merken(k, d, geprueft: false);
      final zurueck = BekannteSchluessel.ausJson(g1.toJson());
      expect(zurueck.anzahl, 2);
      expect(zurueck.stand(k, a), SchluesselStand.gesehen);
      expect(zurueck.stand(k, c), SchluesselStand.geprueft);
      zurueck.zusammenfuehren(k, g2);
      expect(zurueck.anzahl, 3);
      expect(zurueck.stand(k, a), SchluesselStand.geprueft, reason: 'geprüft gewinnt');
      // Widerspruch: das andere Gerät kennt einen anderen Schlüssel → der bisherige bleibt
      final g3 = BekannteSchluessel()..merken(k, k.oeffentlich(k.neueKontoschluessel(), c.kontoId), geprueft: true);
      zurueck.zusammenfuehren(k, g3);
      expect(zurueck.stand(k, c), SchluesselStand.geprueft);
    });
  });

  group('Freischalten: Entscheid', () {
    test('geprüft → automatisch, unbekannt → bestätigen, neues Konto einer bekannten Person → Warnung', () {
      final b = BekannteSchluessel();
      final a = neuePerson();
      expect(freischaltungFuer(k, b, mitglied(a)), Freischaltung.bestaetigen);
      b.merken(k, a, geprueft: false);
      expect(freischaltungFuer(k, b, mitglied(a)), Freischaltung.bestaetigen, reason: 'nur gesehen reicht nicht');
      b.merken(k, a, geprueft: true);
      expect(freischaltungFuer(k, b, mitglied(a)), Freischaltung.bestaetigen, reason: 'achte Prüfung: ohne Einladung nicht automatisch');
      expect(freischaltungFuer(k, b, mitglied(a), eingeladen: true, einladungZeit: 5), Freischaltung.automatisch);
      expect(freischaltungFuer(k, b, mitglied(a), eingeladen: true, einladungZeit: 5, entferntSeit: 5), Freischaltung.entfernt);
      expect(freischaltungFuer(k, b, mitglied(a), eingeladen: true, einladungZeit: 6, entferntSeit: 5), Freischaltung.automatisch);
      final neu = neuePerson();
      expect(freischaltungFuer(k, b, mitglied(neu, ersetzt: a.kontoId)), Freischaltung.warnungNeuerSchluessel);
      expect(freischaltungFuer(k, b, mitglied(neu, ersetzt: k.neueId())), Freischaltung.bestaetigen);
    });

    test('geänderter Schlüssel oder falsche Selbstsignatur → sperren', () {
      final b = BekannteSchluessel();
      final a = neuePerson();
      b.merken(k, a, geprueft: true);
      expect(freischaltungFuer(k, b, mitglied(k.oeffentlich(k.neueKontoschluessel(), a.kontoId))), Freischaltung.sperren);
      final x = neuePerson();
      final kaputt = OeffentlicheSchluessel(kontoId: x.kontoId, box: neuePerson().box, sign: x.sign, signatur: x.signatur);
      expect(freischaltungFuer(k, b, mitglied(kaputt)), Freischaltung.sperren);
    });
  });

  group('Schlüsselwechsel vorbereiten', () {
    test('Einträge umgeschlüsselt, Zugänge für alle aktiven, Name mit neuer Version', () {
      final ich = k.neueKontoschluessel();
      final ichId = k.neueId();
      final anna = k.neueKontoschluessel();
      final annaO = k.oeffentlich(anna, k.neueId());
      final tId = k.neueId();
      final alt = k.neuerTresorschluessel(tId, 3);
      final ids = [k.neueId(), k.neueId()];
      final roh = [
        for (final (i, id) in ids.indexed)
          EintragRoh(id: id, version: i + 1, schluesselVersion: 3,
              umschlag: k.eintragVerschluesseln(alt, id, Eintrag(titel: 'E$i', passwort: 'p$i', weitere: {'neu': i}).toJson())),
      ];
      final w = schluesselwechselVorbereiten(
          k: k, alt: alt, name: 'Team', eintraege: roh, aktive: [k.oeffentlich(ich, ichId), annaO], ich: ich, meinKonto: ichId);
      expect(w.neu.version, 4);
      expect(w.body['basisVersion'], 3);
      final e = (w.body['eintraege'] as List).cast<Map<String, Object?>>();
      expect(e.map((x) => x['basisVersion']), [1, 2]);
      final d = k.eintragEntschluesseln(w.neu, ids[1], ausB64(e[1]['umschlag'] as String));
      expect(d['passwort'], 'p1');
      expect(d['neu'], 1, reason: 'unbekannte Felder bleiben');
      expect(() => k.eintragEntschluesseln(alt, ids[1], ausB64(e[1]['umschlag'] as String)), throwsA(isA<KryptoFehler>()));
      expect(k.tresornameEntschluesseln(w.neu, ausB64(w.body['name'] as String)), 'Team');
      final z = (w.body['zugaenge'] as List).cast<Map<String, Object?>>().firstWhere((z) => z['kontoId'] == annaO.kontoId);
      final geoeffnet = k.zugangOeffnen(
        zugang: TresorZugang(versiegelt: ausB64(z['versiegelt'] as String), signatur: ausB64(z['signatur'] as String), vonKonto: ichId),
        tresorId: tId, version: 4, ich: anna, meinKonto: annaO.kontoId, signierer: k.oeffentlich(ich, ichId));
      expect(geoeffnet.schluessel.extractBytes(), w.neu.schluessel.extractBytes());
    });

    test('Version des Servers zählt nicht; veränderter Umschlag wird verworfen (P4-4), Platzhalter im Papierkorb', () {
      final ich = k.neueKontoschluessel();
      final alt = k.neuerTresorschluessel(k.neueId(), 1);
      final id = k.neueId();
      final u = k.eintragVerschluesseln(alt, id, {'titel': 'x'});
      // Falsche Versionsangabe des Servers: lässt sich trotzdem öffnen, wird normal umgeschlüsselt.
      final w1 = schluesselwechselVorbereiten(k: k, alt: alt, name: 'T', ich: ich, meinKonto: k.neueId(), aktive: const [],
          eintraege: [EintragRoh(id: id, version: 1, umschlag: u, schluesselVersion: 2)]);
      expect(w1.verworfen, isEmpty);
      expect(w1.body.containsKey('verwerfen'), isFalse);
      final e1 = (w1.body['eintraege'] as List).single as Map<String, Object?>;
      expect(k.eintragEntschluesseln(w1.neu, id, ausB64(e1['umschlag'] as String))['titel'], 'x');
      // Veränderter Umschlag: verworfen, Platzhalter mit dem neuen Schlüssel, nichts wirft.
      final kaputt = Uint8List.fromList(u)..[30] ^= 1;
      final w2 = schluesselwechselVorbereiten(k: k, alt: alt, name: 'T', ich: ich, meinKonto: k.neueId(), aktive: const [],
          eintraege: [EintragRoh(id: id, version: 1, umschlag: kaputt, schluesselVersion: 1)]);
      expect(w2.verworfen, ['Eintrag $id']);
      expect((w2.body['verwerfen'] as Map)['eintraege'], [id]);
      final e2 = (w2.body['eintraege'] as List).single as Map<String, Object?>;
      expect(k.eintragEntschluesseln(w2.neu, id, ausB64(e2['umschlag'] as String))['titel'], unlesbarVerworfenTitel);
    });
  });

  group('Tresorinfo', () {
    test('Status, Rolle, Warnung bei weniger als zwei Verwaltern', () {
      final t = TresorInfo.ausJson({
        'id': 'a', 'art': 'eigen', 'rolle': 'verwalten', 'status': 'aktiv', 'schluesselVersion': 2, 'verwalter': 1, 'wartend': 3,
        'name': null, 'zugang': null,
      });
      expect(t.rolle.darfVerwalten, isTrue);
      expect(t.wartend, 3);
      expect(verwalterWarnung(t), contains('nur einen'));
      final w = TresorInfo.ausJson({'id': 'b', 'art': 'ad', 'adGruppe': 'technik', 'rolle': 'bearbeiten', 'status': 'ausstehend', 'schluesselVersion': 1});
      expect(w.aktiv, isFalse);
      expect(w.anzeigeName, 'Gruppentresor «technik»');
      expect(verwalterWarnung(w), isNull, reason: 'wartend: keine Warnung');
      expect(Rolle.lesen.darfSchreiben, isFalse);
      expect(Rolle.bearbeiten.darfFreischalten, isTrue);
      expect(Rolle.bearbeiten.darfVerwalten, isFalse);
    });
  });

  group('TresorDienst mit Server im Speicher', () {
    late FakeServer server;

    Future<(TresorDienst, String)> person(String sub, {bool admin = false}) async {
      if (admin) server.admins.add(sub);
      final d = TresorDienst(
        krypto: k,
        api: server.als(sub),
        anmeldung: Anmeldung(const OidcEinstellungen(issuer: 'https://x.test/', clientId: 'passwort', scopes: 'openid')),
        passkeys: Passkeys(),
      );
      await d.kontoLaden();
      expect(d.phase, AppPhase.einrichten);
      final code = d.einrichtungVorbereiten(parameter: schnell);
      final g = code.split('-');
      expect(d.bestaetigungPasst(g[1], g[5]), isTrue);
      await d.einrichtungAbschliessen();
      expect(d.phase, AppPhase.offen);
      return (d, code);
    }

    setUp(() => server = FakeServer());

    test('Anlegen, Hinzufügen, Freischalten mit Prüfcode, Schlüsselwechsel nach Entfernen', () async {
      final (anna, _) = await person('anna', admin: true);
      final (bert, bertCode) = await person('bert');
      expect(anna.admin, isTrue);
      expect(bert.admin, isFalse);

      await anna.tresorAnlegen('Technik');
      final tId = anna.tresorId!;
      expect(anna.tresorName, 'Technik');
      expect(anna.rolle, Rolle.verwalten);
      expect(anna.aktiver!.zuWenigVerwalter, isTrue);
      await anna.speichern(null, Eintrag(titel: 'Router', passwort: 'alt-1'));

      // Bert hinzufügen → wartet; Anna kennt seinen Schlüssel nicht → Prüfcode nötig
      await anna.mitgliedHinzufuegen(tId, bert.kontoId!, Rolle.bearbeiten);
      expect(anna.wartende, hasLength(1));
      final w = anna.wartende.single;
      expect(w.entscheid, Freischaltung.bestaetigen);
      expect(w.pruefcode, bert.meinPruefcode, reason: 'gleicher Prüfcode auf beiden Seiten');

      await bert.tresoreLaden();
      final tb = bert.tresore.firstWhere((t) => t.id == tId);
      expect(tb.aktiv, isFalse, reason: 'wartet auf Freischaltung');
      expect(tb.anzeigeName, 'Gruppentresor');

      await anna.freischalten(w);
      expect(anna.wartende, isEmpty);
      expect(anna.bekannte.stand(k, w.mitglied.schluessel), SchluesselStand.geprueft);
      expect(server.ablage[anna.kontoId]!.$1, greaterThan(0), reason: 'Ablage gespeichert');

      // Bert kennt Annas Schlüssel noch nicht: erst Prüfcode vergleichen (H1), dann sieht er Tresor und Eintrag
      await bert.tresoreLaden();
      final unbekannt = bert.tresore.firstWhere((t) => t.id == tId);
      expect(unbekannt.aussteller?.schluessel.kontoId, anna.kontoId);
      expect(bert.pruefcodeVonSchluessel(unbekannt.aussteller!.schluessel), anna.meinPruefcode);
      await bert.ausstellerBestaetigen(unbekannt);
      expect(bert.tresore.firstWhere((t) => t.id == tId).name, 'Technik');
      await bert.tresorWaehlen(tId);
      expect(bert.eintraege().single.eintrag!.passwort, 'alt-1');
      expect(bert.bekannte.kennt(anna.kontoId!), isTrue);
      await bert.speichern(null, Eintrag(titel: 'Drucker', passwort: 'alt-2'));

      // Sperren vergisst alles; nach dem Entsperren kommen die bekannten Schlüssel aus der Ablage
      bert.sperren();
      expect(bert.phase, AppPhase.gesperrt);
      expect(bert.tresore, isEmpty);
      expect(bert.bekannte.anzahl, 0);
      await bert.mitCodeEntsperren(bertCode);
      expect(bert.bekannte.kennt(anna.kontoId!), isTrue);
      expect(bert.tresore.firstWhere((t) => t.id == tId).aktiv, isTrue);
    });

    test('Entfernen wechselt den Schlüssel; Entfernte sehen nichts mehr', () async {
      final (anna, _) = await person('anna', admin: true);
      final (bert, _) = await person('bert');
      final (cleo, _) = await person('cleo');
      await anna.tresorAnlegen('Verwaltung');
      final tId = anna.tresorId!;
      for (final p in [bert, cleo]) {
        await anna.mitgliedHinzufuegen(tId, p.kontoId!, Rolle.bearbeiten);
        await anna.freischalten(anna.wartende.single);
      }
      await anna.speichern(null, Eintrag(titel: 'Bank', passwort: 'b-1'));
      await anna.speichern(null, Eintrag(titel: 'Post', passwort: 'p-1'));

      final e = await anna.mitgliedEntfernen(tId, bert.kontoId!);
      expect(e, isNotNull);
      expect(e!.entfernte, ['Person bert']);
      expect(e.zuAendern.map((x) => x.$2).toSet(), {'Bank', 'Post'});
      expect(anna.wechsel, hasLength(1), reason: 'Hinweis bleibt, bis gesehen');
      expect(server.tresore[tId]!['version'], 2);
      expect(anna.aktiver!.schluesselVersion, 2);
      expect(anna.eintraege().map((z) => z.eintrag!.passwort).toSet(), {'b-1', 'p-1'}, reason: 'mit neuem Schlüssel lesbar');
      anna.wechselGesehen(e);
      expect(anna.wechsel, isEmpty);

      // Bert hat keinen Zugriff mehr, Cleo liest mit Version 2
      await bert.tresoreLaden();
      expect(bert.tresore.where((t) => t.id == tId), isEmpty);
      await cleo.tresoreLaden();
      await cleo.ausstellerBestaetigen(cleo.tresore.firstWhere((t) => t.id == tId));
      await cleo.tresorWaehlen(tId);
      expect(cleo.aktiver!.schluesselVersion, 2);
      expect(cleo.eintraege().where((z) => !z.kaputt), hasLength(2));

      // Speichern mit veraltetem Schlüssel: der Dienst lädt neu und speichert nochmals
      final (dora, _) = await person('dora');
      await anna.mitgliedHinzufuegen(tId, dora.kontoId!, Rolle.bearbeiten);
      await anna.freischalten(anna.wartende.single);
      await expectLater(cleo.mitgliedEntfernen(tId, dora.kontoId!), throwsA(predicate((f) => '$f'.contains('403'))),
          reason: 'cleo darf nicht verwalten');
      final e2 = await anna.mitgliedEntfernen(tId, dora.kontoId!);
      expect(e2!.zuAendern, hasLength(2));
      expect(await cleo.speichern(null, Eintrag(titel: 'Neu nach Wechsel')), Gespeichert.ok);
      expect(cleo.aktiver!.schluesselVersion, 3);
    });

    test('Offener Schlüsselwechsel wird beim Entsperren erledigt (z. B. nach AD-Abgleich)', () async {
      final (anna, annaCode) = await person('anna', admin: true);
      final (bert, _) = await person('bert');
      await anna.tresorAnlegen('AD');
      final tId = anna.tresorId!;
      await anna.mitgliedHinzufuegen(tId, bert.kontoId!, Rolle.bearbeiten);
      await anna.freischalten(anna.wartende.single);
      await anna.speichern(null, Eintrag(titel: 'WLAN'));
      // Der Abgleich entfernt bert (ohne App)
      server.mitglieder[tId]!.remove(bert.kontoId);
      server.entfernt[tId] = [bert.kontoId!];
      anna.sperren();
      await anna.mitCodeEntsperren(annaCode);
      await anna.gruppenPflegen();
      expect(server.tresore[tId]!['version'], 2);
      expect(anna.wechsel.single.zuAendern.single.$2, 'WLAN');
      expect(anna.gruppenHinweis, isNull);
    });

    test('Bekannte, geprüfte Person wird ohne Rückfrage freigeschaltet (zweiter Tresor)', () async {
      final (anna, _) = await person('anna', admin: true);
      final (bert, _) = await person('bert');
      await anna.tresorAnlegen('Eins');
      final eins = anna.tresorId!;
      await anna.mitgliedHinzufuegen(eins, bert.kontoId!, Rolle.lesen);
      await anna.freischalten(anna.wartende.single);
      await anna.tresorAnlegen('Zwei');
      final zwei = anna.tresorId!;
      await anna.mitgliedHinzufuegen(zwei, bert.kontoId!, Rolle.bearbeiten);
      expect(anna.wartende, isEmpty, reason: 'automatisch freigeschaltet');
      expect(server.mitglieder[zwei]![bert.kontoId]!['status'], 'aktiv');
    });

    test('Später: bis zum nächsten Entsperren nicht mehr fragen', () async {
      final (anna, _) = await person('anna', admin: true);
      final (bert, _) = await person('bert');
      await anna.tresorAnlegen('Team');
      await anna.mitgliedHinzufuegen(anna.tresorId!, bert.kontoId!, Rolle.bearbeiten);
      anna.spaeter(anna.wartende.single);
      await anna.wartendePruefen();
      expect(anna.wartende, isEmpty);
    });
  });
}
