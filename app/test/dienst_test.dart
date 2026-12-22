// SPDX-License-Identifier: GPL-3.0-or-later
//
// Verwaltete AD-Tresore aus Sicht der App: eingebauter Dienstschlüssel (N2),
// Bestätigen mit frischer Anmeldung, Widerruf, untergeschobener Dienst,
// neuer Dienstschlüssel (braucht eine neue App-Version), «diese Passwörter ändern» nach einem Wechsel durch
// den Dienst. Der Tresor-Dienst selbst wird hier im Test nachgespielt.
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_passwort/dienste/anmeldung.dart';
import 'package:rosenweg_passwort/dienste/dienst_pin.dart';
import 'package:rosenweg_passwort/dienste/gruppen.dart';
import 'package:rosenweg_passwort/dienste/passkey.dart';
import 'package:rosenweg_passwort/dienste/tresor_dienst.dart';
import 'package:sodium/sodium_sumo.dart';

import 'fake_server.dart';

const schnell = Argon2Parameter(ops: 1, mem: 8 * 1024 * 1024);

/// Anmeldung ohne Browser: merkt sich die frische Anmeldung und liefert sie
/// nach einem «Seitenwechsel» (starten) wieder.
class FakeAnmeldung implements Anmeldung {
  @override
  bool get bleibtInApp => false;
  String? nonce;
  String? _auftrag;
  String? get auftrag => _auftrag;
  bool zurueck = false;

  @override
  Future<bool> beimStart() async => true;
  @override
  Future<void> anmelden({String? nonce, String? auftrag, int? maxAlter}) async {}
  @override
  Future<String?> zugangsToken() async => 't';
  @override
  void abmelden() {}
  @override
  Future<void> frischAnmelden({required String nonce, required String auftrag}) async {
    this.nonce = nonce;
    _auftrag = auftrag;
  }

  @override
  ({String auftrag, String idToken})? frischeAnmeldungAbholen() {
    if (!zurueck || _auftrag == null) return null;
    zurueck = false;
    return (auftrag: _auftrag!, idToken: 'id-token-$nonce');
  }
}

/// Wie die App auf dem Computer: [frischAnmelden] kehrt nach der Anmeldung
/// zurück, die App läuft weiter (kein Seitenwechsel).
class AppFakeAnmeldung extends FakeAnmeldung {
  @override
  bool get bleibtInApp => true;
  @override
  Future<void> frischAnmelden({required String nonce, required String auftrag}) async {
    await super.frischAnmelden(nonce: nonce, auftrag: auftrag);
    zurueck = true;
  }
}

void main() {
  late SodiumSumo sodium;
  late Krypto k;

  setUpAll(() async {
    sodium = await SodiumSumoInit.init();
    k = Krypto(sodium);
  });

  group('Kette Admin → Dienst (rein)', () {
    test('nonce wie beim Server', () {
      final box = Uint8List(32)..fillRange(0, 32, 1);
      final sign = Uint8List(32)..fillRange(0, 32, 2);
      // Werte aus server/lib/dienst.js bestaetigungNonce bzw. widerrufNonce (achte Prüfung: mit Zufall)
      const id = '5d4c3b2a-1908-4f7e-8d5c-4b3a29180f7e';
      const z = 'zufall-zufall-zufall-zufall';
      expect(bestaetigungNonce(id, box, sign, z), 'dtEAM4ny1E-sq5twghayltMjvbhV3F39zfs6plWuVXY');
      expect(widerrufNonce(id, box, sign, z), 'kyZW1KXibCXTO5d4M-tl-1UMyv3iIzeGAfrn29vUnSg');
      expect(widerrufNonce(id, box, sign, z, zurueck: true), 'VZELfe8BZNCQ6XFFxwkpiCw7GSesE1kFzQ0ePR3Iw5M');
    });

    test('nur der eingebaute Dienstschlüssel, bestätigt und nicht widerrufen (N2)', () {
      final adminK = k.neueKontoschluessel();
      final admin = k.oeffentlich(adminK, k.neueId());
      final dienst = k.oeffentlich(k.neueKontoschluessel(), k.neueId());
      final pin = DienstPin.schluessel(dienst);
      final sig = k.schluesselBestaetigen(adminK, admin.kontoId, dienst);
      Map<String, dynamic> j({Object? b, bool ersetzt = false, String art = 'dienst'}) => {'art': art, 'ersetzt': ersetzt, 'bestaetigung': b};
      Map<String, dynamic> b({String zweck = 'dienst', Object? widerrufen}) => {
        'zweck': zweck, 'vonKonto': admin.kontoId, 'signatur': b64(sig), 'bestaetigt': '2026-12-20T10:00:00Z', 'widerrufen': widerrufen,
      };
      expect(dienstKetteFehler(k, dienst, j(b: b()), pin), isNull);
      expect(dienstKetteFehler(k, dienst, j(), pin), contains('keinem Admin'));
      expect(dienstKetteFehler(k, dienst, j(b: b(widerrufen: 'x')), pin), contains('widerrufen'));
      expect(dienstKetteFehler(k, dienst, j(b: b(), ersetzt: true), pin), contains('ersetzt'));
      expect(dienstKetteFehler(k, dienst, j(b: b(), art: 'person'), pin), contains('nicht der Tresor-Dienst'));
      expect(dienstKetteFehler(k, dienst, j(b: b(zweck: 'konto')), pin), contains('keinem Admin'));
      // Ein anderer Schlüssel (vom Server untergeschoben), auch mit gültiger Admin-Bestätigung
      final fremd = k.oeffentlich(k.neueKontoschluessel(), dienst.kontoId);
      expect(dienstKetteFehler(k, fremd, j(b: b()), pin), contains('eingebaute'));
      // Pin als Prüfcode (Vorgabe der App) und als hex
      expect(DienstPin('pruefcode:${k.pruefcodeVon(dienst)}').passt(k, dienst), isTrue);
      expect(DienstPin('pruefcode:${k.pruefcodeVon(dienst)}').passt(k, fremd), isFalse);
      expect(DienstPin(hex(dienst.box) + hex(dienst.sign)).passt(k, dienst), isTrue);
      expect(const DienstPin('pruefcode:123').passt(k, dienst), isFalse);
      expect(const DienstPin('').passt(k, dienst), isFalse);
      expect(DienstPin.vorgabe.anzeige, '39069 24985 76392 83530 74797 40560');
    });

    test('Tresorinfo verwaltet', () {
      final t = TresorInfo.ausJson({
        'id': 'v', 'art': 'verwaltet', 'adGruppe': 'technik', 'rolle': 'bearbeiten', 'status': 'aktiv', 'schluesselVersion': 1, 'verwalter': 0,
      });
      expect(t.verwaltet, isTrue);
      expect(t.artText, 'Verwaltet durch Rosenweg (AD-Gruppe technik)');
      expect(t.zuWenigVerwalter, isFalse, reason: 'keine Verwalter nötig');
      final w = TresorInfo.ausJson({'id': 'w', 'art': 'verwaltet', 'adGruppe': 'x', 'rolle': 'bearbeiten', 'status': 'ausstehend',
        'schluesselVersion': 1, 'wartetAuf': 'admin'});
      expect(w.wartetText, contains('Admin'));
    });
  });

  group('TresorDienst mit verwalteten Tresoren', () {
    late FakeServer server;
    final anmeldungen = <String, FakeAnmeldung>{};
    // Der «echte» Tresor-Dienst, dessen Schlüssel die App im Test eingebaut hat (N2).
    late (Kontoschluessel, OeffentlicheSchluessel) echt;

    Future<(TresorDienst, String)> person(String sub, {bool admin = false, bool app = false}) async {
      if (admin) server.admins.add(sub);
      final a = anmeldungen[sub] = app ? AppFakeAnmeldung() : FakeAnmeldung();
      final d = TresorDienst(krypto: k, api: server.als(sub), anmeldung: a, passkeys: Passkeys(), dienstPin: DienstPin.schluessel(echt.$2));
      await d.kontoLaden();
      final code = d.einrichtungVorbereiten(parameter: schnell);
      await d.einrichtungAbschliessen();
      return (d, code);
    }

    /// Den Tresor-Dienst nachspielen: eigenes Konto mit Schlüssel ([neu]: ein
    /// anderer als der eingebaute).
    (Kontoschluessel, OeffentlicheSchluessel) dienstKonto({bool neu = false}) {
      final ks = neu ? k.neueKontoschluessel() : echt.$1;
      final o = neu ? k.oeffentlich(ks, k.neueId()) : echt.$2;
      server.konten[o.kontoId] = {
        'id': o.kontoId, 'name': 'Rosenweg Tresor-Dienst', 'art': 'dienst',
        'boxPublic': b64(o.box), 'signPublic': b64(o.sign), 'signatur': b64(o.signatur),
      };
      server.bestaetigungen[o.kontoId] = {'zweck': 'dienst', 'angefragt': '2026-12-20T09:00:00Z'};
      return (ks, o);
    }

    void zugangGeben(String tId, Tresorschluessel t, (Kontoschluessel, OeffentlicheSchluessel) dienst, OeffentlicheSchluessel fuer,
        {String quelle = 'ad', String rolle = 'bearbeiten'}) {
      final z = k.zugangErstellen(tresor: t, fuer: fuer, von: dienst.$1, vonKonto: dienst.$2.kontoId);
      server.mitglieder[tId]![fuer.kontoId] = {
        'rolle': rolle, 'status': 'aktiv', 'quelle': quelle, 'versiegelt': b64(z.versiegelt), 'signatur': b64(z.signatur),
        'von': dienst.$2.kontoId, 'version': t.version,
      };
    }

    OeffentlicheSchluessel oeffentlich(TresorDienst p) {
      final j = server.konten[p.kontoId]!;
      return OeffentlicheSchluessel(kontoId: p.kontoId!, box: ausB64(j['boxPublic'] as String), sign: ausB64(j['signPublic'] as String),
          signatur: ausB64(j['signatur'] as String));
    }

    setUp(() {
      server = FakeServer();
      anmeldungen.clear();
      final ks = k.neueKontoschluessel();
      echt = (ks, k.oeffentlich(ks, k.neueId()));
    });

    test('Bestätigen, Zugang vom Dienst, Widerruf, geänderter Admin, Hinweis nach Wechsel', () async {
      final (anna, annaCode) = await person('anna', admin: true);
      final (bert, bertCode) = await person('bert');
      final dienst = dienstKonto();

      // Anna legt den verwalteten Tresor an; sie wird dadurch nicht Mitglied
      await anna.verwaltetAnlegen('team');
      final tId = server.tresore.entries.firstWhere((e) => e.value['art'] == 'verwaltet').key;
      expect(server.mitglieder[tId]!.keys, [dienst.$2.kontoId]);
      await expectLater(anna.verwaltetAnlegen('team'), throwsA(predicate((f) => '$f'.contains('gruppe_vergeben'))));

      // Der Dienst richtet ein und gibt Bert Zugang (Dienst noch nicht bestätigt)
      final t1 = k.neuerTresorschluessel(tId, 1);
      server.tresore[tId]!['name'] = b64(k.tresornameVerschluesseln(t1, 'team'));
      zugangGeben(tId, t1, dienst, dienst.$2, quelle: 'dienst', rolle: 'verwalten');
      zugangGeben(tId, t1, dienst, oeffentlich(bert));
      await bert.tresoreLaden();
      final tb = bert.tresore.firstWhere((t) => t.id == tId);
      expect(tb.problem, contains('keinem Admin'), reason: 'ohne Bestätigung nimmt die App nichts vom Dienst an');

      // Anna bestätigt: Fingerabdruck, frische Anmeldung (Seitenwechsel), Entsperren, Signatur
      final offen = (await anna.bestaetigungenLaden()).single;
      expect(offen.dienst && offen.offen, isTrue);
      expect(anna.offeneBestaetigungen, 1);
      expect(anna.fingerabdruckVon(offen), k.pruefcodeVon(dienst.$2));
      await anna.bestaetigenStarten(offen);
      final zufall = (jsonDecode(anmeldungen['anna']!.auftrag!) as Map<String, dynamic>)['zufall'] as String;
      expect(anmeldungen['anna']!.nonce, bestaetigungNonce(dienst.$2.kontoId, dienst.$2.box, dienst.$2.sign, zufall));
      anna.sperren();
      anmeldungen['anna']!.zurueck = true;
      await anna.starten();
      expect(anna.phase, AppPhase.gesperrt);
      expect(anna.bestaetigungWartet, isTrue);
      await anna.mitCodeEntsperren(annaCode);
      expect(anna.dienstMeldung, contains('bestätigt'));
      expect(anna.offeneBestaetigungen, 0);
      final b = server.bestaetigungen[dienst.$2.kontoId]!;
      expect(b['vonKonto'], anna.kontoId);
      expect(server.bestaetigt.single.$3, startsWith('id-token-'), reason: 'ID-Token der frischen Anmeldung geht mit');
      expect(k.bestaetigungPruefen(oeffentlich(anna), dienst.$2, ausB64(b['signatur'] as String)), isTrue);
      expect(anna.bekannte.stand(k, dienst.$2), SchluesselStand.geprueft);

      // Jetzt öffnet Bert den Tresor (eingebauter Dienstschlüssel); Annas Schlüssel braucht er nicht (N2: kein TOFU)
      await bert.tresoreLaden();
      final offenB = bert.tresore.firstWhere((t) => t.id == tId);
      expect(offenB.problem, isNull);
      expect(offenB.name, 'team');
      expect(offenB.artText, 'Verwaltet durch Rosenweg (AD-Gruppe team)');
      expect(bert.bekannte.stand(k, oeffentlich(anna)), SchluesselStand.unbekannt);
      expect(bert.bekannte.stand(k, dienst.$2), SchluesselStand.geprueft, reason: 'eingebaut = geprüft');

      // Wechsel durch den Dienst: Bert bekommt die Liste «diese Passwörter ändern»
      await bert.tresorWaehlen(tId);
      await bert.speichern(null, Eintrag(titel: 'Alarmanlage', passwort: '1234'));
      final eId = bert.eintraege().single.id;
      final t2 = k.neuerTresorschluessel(tId, 2);
      final e = server.eintraege[tId]![eId]!;
      e['umschlag'] = b64(k.eintragUmschluesseln(t1, t2, eId, ausB64(e['umschlag'] as String)));
      e['schluesselVersion'] = 2;
      server.tresore[tId]!
        ..['version'] = 2
        ..['name'] = b64(k.tresornameVerschluesseln(t2, 'team'));
      zugangGeben(tId, t2, dienst, dienst.$2, quelle: 'dienst', rolle: 'verwalten');
      zugangGeben(tId, t2, dienst, oeffentlich(bert));
      server.hinweisFuer(bert.kontoId!, tId, {'version': 2, 'eintraege': [eId], 'entfernt': ['Person cleo']});
      await bert.tresoreLaden();
      await bert.hinweiseLaden();
      final w = bert.wechsel.single;
      expect(w.zuAendern.single.$2, 'Alarmanlage');
      expect(w.entfernte, ['Person cleo']);
      await bert.hinweiseLaden();
      expect(bert.wechsel, hasLength(1), reason: 'nicht doppelt');
      bert.wechselGesehen(w);
      await Future<void>.delayed(Duration.zero);
      expect(server.hinweise[bert.kontoId], isEmpty);

      // Eine neue Person kennt Anna nicht: der eingebaute Dienstschlüssel genügt
      final (dora, _) = await person('dora');
      zugangGeben(tId, t2, dienst, oeffentlich(dora));
      await dora.tresoreLaden();
      expect(dora.tresore.firstWhere((t) => t.id == tId).problem, isNull);

      // Der Server schiebt einen anderen Schlüssel für das Dienstkonto unter: Bert nimmt nichts mehr an
      final dienstEcht = Map<String, dynamic>.of(server.konten[dienst.$2.kontoId]!);
      final fremd = k.oeffentlich(k.neueKontoschluessel(), dienst.$2.kontoId);
      server.konten[dienst.$2.kontoId]!.addAll({'boxPublic': b64(fremd.box), 'signPublic': b64(fremd.sign), 'signatur': b64(fremd.signatur)});
      bert.sperren();
      await bert.mitCodeEntsperren(bertCode);
      expect(bert.tresore.firstWhere((t) => t.id == tId).problem, contains('hat sich geändert'));
      server.konten[dienst.$2.kontoId] = dienstEcht;

      // Widerruf (achte Prüfung: frische Anmeldung und Signatur): Apps nehmen nichts mehr an
      await anna.widerrufenStarten((await anna.bestaetigungenLaden()).single);
      final wz = (jsonDecode(anmeldungen['anna']!.auftrag!) as Map<String, dynamic>)['zufall'] as String;
      expect(anmeldungen['anna']!.nonce, widerrufNonce(dienst.$2.kontoId, dienst.$2.box, dienst.$2.sign, wz));
      expect(server.bestaetigungen[dienst.$2.kontoId]!['widerrufen'], isNull, reason: 'erst nach der Rückkehr');
      anna.sperren();
      anmeldungen['anna']!.zurueck = true;
      await anna.starten();
      await anna.mitCodeEntsperren(annaCode);
      expect(anna.dienstMeldung, contains('widerrufen'));
      final wr = server.widerrufe.single;
      expect(k.widerrufPruefen(oeffentlich(anna), dienst.$2, wr.zeit, ausB64(wr.signatur)), isTrue);
      bert.sperren();
      await bert.mitCodeEntsperren(bertCode);
      expect(bert.tresore.firstWhere((t) => t.id == tId).problem, contains('widerrufen'));
    });

    test('App (Computer): Bestätigen bei offenem Tresor signiert gleich nach der Rückkehr', () async {
      final (anna, _) = await person('anna', admin: true, app: true);
      final dienst = dienstKonto();
      final offen = (await anna.bestaetigungenLaden()).single;
      await anna.bestaetigenStarten(offen);
      expect(anna.dienstMeldung, contains('bestätigt'));
      expect(server.bestaetigungen[dienst.$2.kontoId]!['vonKonto'], anna.kontoId);
      expect(anna.bestaetigungWartet, isFalse);
    });

    test('App: zweimal Bestätigen mit der alten Liste meldet «schon bestätigt», keinen Fehler', () async {
      // station-test 21.12.: Bestätigt um 09:57:56, die Seite zeigte weiter «wartet», zweiter Versuch
      // brach mit «Bad state: Diese Bestätigung ist nicht mehr offen.» ab.
      final (anna, _) = await person('anna', admin: true, app: true);
      final dienst = dienstKonto();
      final alteListe = (await anna.bestaetigungenLaden()).single;
      await anna.bestaetigenStarten(alteListe);
      expect(anna.dienstMeldung, contains('bestätigt'));
      await anna.bestaetigenStarten(alteListe);
      expect(anna.dienstMeldung, isNot(contains('ging nicht')));
      expect(anna.dienstMeldung, contains('schon bestätigt'));
      expect(server.bestaetigt, hasLength(1));
      expect(server.bestaetigungen[dienst.$2.kontoId]!['vonKonto'], anna.kontoId);
    });

    test('Neuer Dienstschlüssel: Mitglieder schalten ihn nie frei, auch nicht mit Admin-Bestätigung (N2: neue App-Version)', () async {
      final (anna, _) = await person('anna', admin: true);
      final (bert, _) = await person('bert');
      final alt = dienstKonto();
      await anna.verwaltetAnlegen('team');
      final tId = server.tresore.entries.firstWhere((e) => e.value['art'] == 'verwaltet').key;
      final t1 = k.neuerTresorschluessel(tId, 1);
      server.tresore[tId]!['name'] = b64(k.tresornameVerschluesseln(t1, 'team'));
      zugangGeben(tId, t1, alt, alt.$2, quelle: 'dienst', rolle: 'verwalten');
      zugangGeben(tId, t1, alt, oeffentlich(bert));
      // Bestätigung des alten Dienstes direkt (wie oben über die App)
      final adminK = k.neueKontoschluessel();
      final admin = k.oeffentlich(adminK, k.neueId());
      server.konten[admin.kontoId] = {
        'id': admin.kontoId, 'name': 'Admin Zwei', 'boxPublic': b64(admin.box), 'signPublic': b64(admin.sign), 'signatur': b64(admin.signatur),
      };
      server.bestaetigungen[alt.$2.kontoId]!.addAll({
        'vonKonto': admin.kontoId, 'signatur': b64(k.schluesselBestaetigen(adminK, admin.kontoId, alt.$2)), 'bestaetigt': '2026-12-20T10:00:00Z',
      });
      await bert.tresoreLaden();
      expect(bert.tresore.firstWhere((t) => t.id == tId).problem, isNull);

      // Ein zweites Dienstkonto taucht auf (neu eingerichtet oder vom Server untergeschoben) und wartet.
      // Den bisherigen lässt der Test aktiv, damit Bert den Tresor offen hat und freischalten könnte.
      final neu = dienstKonto(neu: true);
      server.mitglieder[tId]![neu.$2.kontoId] = {'rolle': 'verwalten', 'status': 'ausstehend', 'quelle': 'dienst'};
      await bert.tresoreLaden();
      await bert.wartendePruefen();
      expect(server.mitglieder[tId]![neu.$2.kontoId]!['status'], 'ausstehend', reason: 'noch nicht bestätigt');
      expect(bert.wartende, isEmpty, reason: 'keine Prüfcode-Frage für verwaltete Tresore');

      server.bestaetigungen[neu.$2.kontoId]!.addAll({
        'vonKonto': admin.kontoId, 'signatur': b64(k.schluesselBestaetigen(adminK, admin.kontoId, neu.$2)), 'bestaetigt': '2026-12-20T11:00:00Z',
      });
      await bert.wartendePruefen();
      expect(server.mitglieder[tId]![neu.$2.kontoId]!['status'], 'ausstehend', reason: 'nicht der eingebaute Dienstschlüssel');
      expect(server.mitglieder[tId]![neu.$2.kontoId]!['versiegelt'], isNull);

      // Ein Admin kann ihn in der App gar nicht erst bestätigen.
      server.bestaetigungen[neu.$2.kontoId]!.removeWhere((k, _) => k != 'zweck' && k != 'angefragt');
      final offen = (await anna.bestaetigungenLaden()).firstWhere((b) => b.kontoId == neu.$2.kontoId);
      await expectLater(anna.bestaetigenStarten(offen), throwsA(predicate((f) => '$f'.contains('eingebaute'))));
    });

    test('Eigenen Schlüssel bestätigen geht nicht; wer wartet, sieht warum', () async {
      final (anna, _) = await person('anna', admin: true);
      final (cleo, _) = await person('cleo', admin: true);
      dienstKonto();
      await anna.verwaltetAnlegen('team');
      final tId = server.tresore.entries.firstWhere((e) => e.value['art'] == 'verwaltet').key;
      // Der Dienst hat Cleos neuen Schlüssel erkannt und bittet um Bestätigung
      server.bestaetigungen[cleo.kontoId!] = {'zweck': 'konto', 'grund': 'schluessel_geaendert', 'angefragt': '2026-12-20T12:00:00Z'};
      server.mitglieder[tId]![cleo.kontoId!] = {'rolle': 'bearbeiten', 'status': 'ausstehend', 'quelle': 'ad'};
      final eigen = (await cleo.bestaetigungenLaden()).firstWhere((b) => b.kontoId == cleo.kontoId);
      expect(eigen.selbst, isTrue);
      expect(cleo.offeneBestaetigungen, 1, reason: 'nur die des Dienstes, nicht die eigene');
      await expectLater(cleo.bestaetigenStarten(eigen), throwsStateError);
      await cleo.tresoreLaden();
      final t = cleo.tresore.firstWhere((t) => t.id == tId);
      expect(t.wartetAuf, 'admin');
      expect(t.wartetText, contains('Admin'));
      // Anna darf; nach der Bestätigung gilt Zweck «Kontoschlüssel»
      final fuerAnna = (await anna.bestaetigungenLaden()).firstWhere((b) => b.kontoId == cleo.kontoId);
      expect(fuerAnna.selbst, isFalse);
      expect(fuerAnna.kryptoZweck, Krypto.zweckKontoSub);
      expect(fuerAnna.sub, isNotNull, reason: 'Server liefert den sub (fünfte Prüfung)');
    });
  });
}
