// SPDX-License-Identifier: GPL-3.0-or-later
//
// Signale (Etappe 3d): Ereignis-Strom lesen, Wiederverbinden mit Abgleich,
// älterer Server ohne Signale, und was die App mit einem Signal tut (nur
// nachladen, was neu ist; fremde Konten verwerfen; Freigaben sofort; auf
// Android Token und Thema an das eigene Gerät).
import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_passwort/dienste/passkey.dart';
import 'package:rosenweg_passwort/dienste/push.dart';
import 'package:rosenweg_passwort/dienste/signale.dart';
import 'package:rosenweg_passwort/dienste/tresor_dienst.dart';
import 'package:sodium/sodium_sumo.dart';

import 'app_helfer.dart';
import 'fake_server.dart';

const schnell = Argon2Parameter(ops: 1, mem: 8 * 1024 * 1024);

/// Strom-Attrappe: jede Verbindung ist ein StreamController, den der Test füttert.
class TestStroeme {
  final verbindungen = <(Uri, StreamController<(String, String)>)>[];
  Stream<(String, String)> oeffnen(Uri url) {
    final c = StreamController<(String, String)>();
    verbindungen.add((url, c));
    return c.stream;
  }

  StreamController<(String, String)> get letzte => verbindungen.last.$2;
}

class TestPush implements PushZustellung {
  final ein = <(String, String)>[];
  var aus = 0;
  @override
  Future<void> einschalten({required String kontoId, required String geraetId}) async => ein.add((kontoId, geraetId));
  @override
  Future<void> ausschalten() async => aus++;
}

Future<void> warten([int ms = 0]) => Future<void>.delayed(Duration(milliseconds: ms));

void main() {
  late SodiumSumo sodium;
  late Krypto k;
  late FakeServer server;

  setUpAll(() async {
    sodium = await SodiumSumoInit.init();
    k = Krypto(sodium);
  });

  setUp(() => server = FakeServer());

  group('SseLeser', () {
    test('Ereignisse, mehrzeilige Daten, Kommentare, ohne Leerzeichen', () {
      final aus = <(String, String)>[];
      final l = SseLeser((e, d) => aus.add((e, d)));
      for (final z in [': ping', '', 'event: bereit', 'data: {"a":1}', '', 'data:x', 'data: y', '', 'event: signal', 'data:{"art":"freigabe"}', '']) {
        l.zeile(z);
      }
      expect(aus, [('bereit', '{"a":1}'), ('message', 'x\ny'), ('signal', '{"art":"freigabe"}')]);
    });

    test('Signal aus JSON und aus FCM-Text', () {
      final a = Signal.ausJson({'art': 'eintraege', 'tresor': 't1', 'stand': 7, 'konto': 'k', 'version': 12});
      final b = Signal.ausJson({'art': 'eintraege', 'tresor': 't1', 'stand': '7', 'konto': 'k', 'version': '12'});
      expect((a.stand, a.version), (7, 12));
      expect((b.stand, b.version, b.tresor, b.konto), (7, 12, 't1', 'k'));
      expect(Signal.ausJson({'art': 'freigabe', 'offen': '0'}).offen, 0);
    });
  });

  group('SignalVerbindung', () {
    test('verbindet mit Karte, meldet Signale, verbindet nach Abbruch neu und gleicht dann alles ab', () async {
      final s = TestStroeme();
      var karten = 0;
      final v = SignalVerbindung(basis: 'https://x/api/v1', karteHolen: () async => 'k${++karten}', oeffnen: s.oeffnen,
          hoechstePause: const Duration(milliseconds: 20));
      final empfangen = <Signal>[];
      v.signale.listen(empfangen.add);
      v.starten();
      await warten();
      expect(s.verbindungen.single.$1.toString(), 'https://x/api/v1/signale?karte=k1');
      expect(v.live, isFalse);
      s.letzte.add(('bereit', '{}'));
      await warten();
      expect(v.live, isTrue);
      s.letzte.add(('signal', '{"art":"freigabe","offen":1,"konto":"a"}'));
      s.letzte.add(('signal', 'kein json'));
      await warten();
      expect(empfangen.map((e) => e.art), ['freigabe']);

      // Abbruch: nicht mehr live, neue Karte, nach «bereit» einmal alles abgleichen
      unawaited(s.letzte.close());
      await warten(10);
      expect(v.live, isFalse);
      await warten(1100);
      expect(s.verbindungen, hasLength(2));
      expect(s.verbindungen.last.$1.query, 'karte=k2');
      s.letzte.add(('bereit', '{}'));
      await warten();
      expect(v.live, isTrue);
      expect(empfangen.last.art, Signal.neu);
      v.stoppen();
      expect(v.live, isFalse);
      v.dispose();
    });

    test('Server ohne Signale: nicht live, keine Verbindung', () async {
      final s = TestStroeme();
      final v = SignalVerbindung(basis: 'https://x/api/v1', karteHolen: () async => throw KeineSignale(), oeffnen: s.oeffnen);
      v.starten();
      await warten(10);
      expect(s.verbindungen, isEmpty);
      expect(v.live, isFalse);
      v.dispose();
    });
  });

  group('App und Signale', () {
    ({TresorDienst d, TestAppSchluessel s, TestStroeme st, TestPush p}) handy(String sub, {TestAppSchluessel? s}) {
      s ??= TestAppSchluessel();
      final st = TestStroeme();
      final api = server.als(sub);
      final p = TestPush();
      final d = TresorDienst(
        krypto: k, api: api, anmeldung: AppTestAnmeldung(), passkeys: Passkeys(), appSchluessel: s, push: p,
        signale: SignalVerbindung(basis: api.basis, karteHolen: api.signalKarte, oeffnen: st.oeffnen),
      );
      return (d: d, s: s, st: st, p: p);
    }

    Future<void> einrichten(TresorDienst d) async {
      await d.starten();
      d.einrichtungVorbereiten(parameter: schnell);
      await d.einrichtungAbschliessen();
    }

    test('Strom läuft gesperrt und offen, nicht abgemeldet; Push nur mit Geräteschlüssel', () async {
      final h = handy('stefan');
      await einrichten(h.d);
      expect(h.d.phase, AppPhase.offen);
      await warten();
      expect(h.st.verbindungen, isNotEmpty);
      expect(h.d.signale!.an, isTrue);
      h.st.letzte.add(('bereit', '{}'));
      await warten();
      expect(h.d.signaleLive, isTrue);
      expect(h.p.ein, [(h.d.kontoId!, h.d.diesesGeraet!)]);
      h.d.sperren();
      expect(h.d.signale!.an, isTrue, reason: 'gesperrt: Freigaben kommen weiter');
      server.zustellung[h.d.diesesGeraet!] = {'fcmToken': 'fcm-1', 'thema': 'zustellung/7/ch.rosenweg4303.passwort'};
      await h.d.abmelden();
      expect(h.d.signale!.an, isFalse);
      expect(h.p.aus, 1);
      expect(server.zustellung.values.single, {'fcmToken': null, 'thema': null}, reason: 'beim Server gelöscht');
      expect(h.d.phase, AppPhase.abgemeldet);
    });

    test('Abmelden geht auch, wenn der Server das Löschen ablehnt (offline, Gerät weg)', () async {
      final h = handy('anna');
      await einrichten(h.d);
      server.geraete[h.d.kontoId]!.clear();
      await h.d.abmelden();
      expect(h.d.phase, AppPhase.abgemeldet);
      expect(h.p.aus, 1);
    });

    test('Eintrags-Signal lädt nur, wenn der Server weiter ist; fremdes Konto wird verworfen', () async {
      final h = handy('stefan');
      await einrichten(h.d);
      final tId = h.d.tresorId!;
      // Ein zweites Gerät derselben Person legt einen Eintrag an.
      final h2 = handy('stefan', s: h.s);
      await h2.d.starten();
      await h2.d.mitAppEntsperren();
      await h2.d.speichern(null, Eintrag(titel: 'Router', passwort: 'geheim'));
      final stand = server.eintraege[tId]!.values.map((e) => e['aenderung'] as int).reduce((a, b) => a > b ? a : b);
      expect(h.d.eintraege(), isEmpty);

      await h.d.signalEmpfangen(Signal(art: 'eintraege', tresor: tId, stand: stand, konto: 'jemand-anders'));
      expect(h.d.eintraege(), isEmpty, reason: 'Signal an ein anderes Konto');
      await h.d.signalEmpfangen(Signal(art: 'eintraege', tresor: tId, stand: stand, konto: h.d.kontoId));
      expect(h.d.eintraege().map((e) => e.eintrag!.titel), ['Router']);

      // Eigene Änderung (Stand schon bekannt): kein Abruf
      var abrufe = 0;
      final vorher = server.eintraege[tId]!.length;
      await h.d.speichern(null, Eintrag(titel: 'Drucker', passwort: 'x'));
      expect(server.eintraege[tId]!.length, vorher + 1);
      final eigen = server.eintraege[tId]!.values.map((e) => e['aenderung'] as int).reduce((a, b) => a > b ? a : b);
      h.d.addListener(() => abrufe++);
      await h.d.signalEmpfangen(Signal(art: 'eintraege', tresor: tId, stand: eigen, konto: h.d.kontoId));
      expect(abrufe, 0);
    });

    test('Freigabe-Signal: zählt, lädt Anfragen; nach dem Wiederverbinden alles abgleichen', () async {
      final h = handy('stefan');
      await einrichten(h.d);
      final neu = handy('stefan');
      await neu.d.starten();
      expect(neu.d.phase, AppPhase.gesperrt);
      await neu.d.freigabeStarten();
      expect(h.d.freigabeAnfragen, isEmpty);
      final zaehler = h.d.freigabeSignal.value;
      await h.d.signalEmpfangen(Signal(art: 'freigabe', offen: 1, konto: h.d.kontoId));
      expect(h.d.freigabeSignal.value, zaehler + 1);
      expect(h.d.freigabeAnfragen, hasLength(1));
      // Das neue Gerät (gesperrt) zählt mit, damit die Seite sofort nachsieht
      final z2 = neu.d.freigabeSignal.value;
      await neu.d.signalEmpfangen(Signal(art: 'freigabe', offen: 1, konto: neu.d.kontoId));
      expect(neu.d.freigabeSignal.value, z2 + 1);
      await h.d.signalEmpfangen(const Signal(art: Signal.neu));
      expect(h.d.phase, AppPhase.offen);
    });

    test('Mitgliedschaft geändert: Tresorliste neu', () async {
      final h = handy('stefan');
      await einrichten(h.d);
      final anzahl = h.d.tresore.length;
      await h.d.signalEmpfangen(Signal(art: 'tresore', konto: h.d.kontoId));
      expect(h.d.tresore, hasLength(anzahl));
      expect(h.d.phase, AppPhase.offen);
    });
  });

  group('Meldungen im Hintergrund', () {
    test('nur Freigabe und Bestätigung, ohne Inhalt; offen 0 nimmt sie weg', () {
      expect(meldungFuer({'art': 'eintraege', 'tresor': 't', 'stand': '3'}), isNull);
      expect(meldungFuer({'art': 'freigabe'}), isNull);
      final f = meldungFuer({'art': 'freigabe', 'offen': '1'})!;
      expect(f.titel, 'Neues Gerät wartet auf Freigabe');
      expect(meldungFuer({'art': 'freigabe', 'offen': '0'})!.titel, isEmpty);
      expect(meldungFuer({'art': 'bestaetigung', 'offen': '2'})!.id, 4402);
    });
  });
}
