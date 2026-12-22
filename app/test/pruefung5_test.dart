// SPDX-License-Identifier: GPL-3.0-or-later
//
// Fünfte Prüfung 12/2026, App-Seite:
//   D  – Ein Mitglied schiebt (mit dem Server) einen eigenen Tresorschlüssel K′ höherer
//        Version unter. Wer damit wechselt, fände alle echten Stücke «unlesbar» und würde
//        sie verwerfen. Jetzt: Plausibilitätsgrenze, der Wechsel bricht ab, nichts geht weg.
//   Erstzuordnung – die Bestätigung einer Person bindet den authentik-sub (Zweck
//        kontoschluessel-bestaetigt2); die alte Bestätigung gilt nicht als neue.
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_passwort/dienste/anhaenge.dart';
import 'package:rosenweg_passwort/dienste/gruppen.dart';
import 'package:sodium/sodium_sumo.dart';

void main() {
  late Krypto k;

  setUpAll(() async {
    k = Krypto(await SodiumSumoInit.init());
  });

  EintragRoh eintrag(Tresorschluessel t, {String? titel}) {
    final id = k.neueId();
    return EintragRoh(id: id, version: 1, schluesselVersion: t.version, umschlag: k.eintragVerschluesseln(t, id, {'titel': titel ?? id}));
  }

  FassungRoh fassung(Tresorschluessel t) {
    final id = k.neueId();
    return FassungRoh(eintragId: id, version: 1, schluesselVersion: t.version, umschlag: k.eintragVerschluesseln(t, id, {'titel': 'alt'}));
  }

  Uint8List muell() => Uint8List.fromList([1, ...List.filled(24 + 16 + 40, 7)]);

  group('D: Plausibilitätsgrenze beim Verwerfen', () {
    test('Fremder Schlüssel K′ höherer Version: alle echten Einträge «unlesbar» → Abbruch, nichts verworfen', () {
      final ich = k.neueKontoschluessel();
      final echt = k.neuerTresorschluessel(k.neueId(), 1);
      final fremd = k.neuerTresorschluessel(echt.tresorId, 2); // K′, vom Mitglied mit dem Server untergeschoben
      final roh = [for (var i = 0; i < 3; i++) eintrag(echt)];
      final verlauf = [fassung(echt)];
      expect(
        () => schluesselwechselVorbereiten(
            k: k, alt: fremd, name: 'T', ich: ich, meinKonto: k.neueId(), aktive: const [], eintraege: roh, verlauf: verlauf),
        throwsA(isA<ZuVielUnlesbar>()
            .having((e) => e.unlesbar, 'unlesbar', 4)
            .having((e) => e.meldung, 'meldung', contains('nichts verworfen'))),
      );
    });

    test('Einzelne unlesbare Fassung, auch als einzige ihrer Sorte (P4-4): erlaubt, wird verworfen', () {
      final ich = k.neueKontoschluessel();
      final alt = k.neuerTresorschluessel(k.neueId(), 1);
      final id = k.neueId();
      final w = schluesselwechselVorbereiten(k: k, alt: alt, name: 'T', ich: ich, meinKonto: k.neueId(), aktive: const [],
          eintraege: [eintrag(alt), eintrag(alt)],
          verlauf: [FassungRoh(eintragId: id, version: 1, schluesselVersion: 1, umschlag: muell())]);
      expect((w.body['verwerfen'] as Map)['verlauf'], [
        {'eintragId': id, 'version': 1},
      ]);
    });

    test('4 von 10 unlesbar → Abbruch; 4 von 100 → erlaubt', () {
      final ich = k.neueKontoschluessel();
      final alt = k.neuerTresorschluessel(k.neueId(), 1);
      List<EintragRoh> mischung(int gut, int schlecht) => [
            for (var i = 0; i < gut; i++) eintrag(alt),
            for (var i = 0; i < schlecht; i++) EintragRoh(id: k.neueId(), version: 1, schluesselVersion: 1, umschlag: muell()),
          ];
      expect(
          () => schluesselwechselVorbereiten(
              k: k, alt: alt, name: 'T', ich: ich, meinKonto: k.neueId(), aktive: const [], eintraege: mischung(6, 4)),
          throwsA(isA<ZuVielUnlesbar>()));
      final w = schluesselwechselVorbereiten(
          k: k, alt: alt, name: 'T', ich: ich, meinKonto: k.neueId(), aktive: const [], eintraege: mischung(96, 4));
      expect(w.verworfen, hasLength(4));
    });

    test('2 von 2 Anhängen unlesbar → Abbruch', () {
      final ich = k.neueKontoschluessel();
      final alt = k.neuerTresorschluessel(k.neueId(), 1);
      final anhaenge = [
        for (var i = 0; i < 2; i++) AnhangRoh(id: k.neueId(), eintragId: k.neueId(), kopf: muell(), schluesselVersion: 1, groesse: 10),
      ];
      expect(
          () => schluesselwechselVorbereiten(k: k, alt: alt, name: 'T', ich: ich, meinKonto: k.neueId(), aktive: const [],
              eintraege: [for (var i = 0; i < 20; i++) eintrag(alt)], anhaenge: anhaenge),
          throwsA(isA<ZuVielUnlesbar>()));
    });

    test('Regel zuVielUnlesbar', () {
      expect(zuVielUnlesbar(unlesbar: 0, gesamt: 0, jeSorte: const {}), isFalse);
      expect(zuVielUnlesbar(unlesbar: 1, gesamt: 1, jeSorte: const {'verlauf': (1, 1)}), isFalse);
      expect(zuVielUnlesbar(unlesbar: 2, gesamt: 2, jeSorte: const {'verlauf': (2, 2)}), isTrue);
      expect(zuVielUnlesbar(unlesbar: 3, gesamt: 10, jeSorte: const {'eintraege': (3, 10)}), isFalse);
      expect(zuVielUnlesbar(unlesbar: 4, gesamt: 40, jeSorte: const {'eintraege': (4, 40)}), isFalse);
      expect(zuVielUnlesbar(unlesbar: 5, gesamt: 40, jeSorte: const {'eintraege': (5, 40)}), isTrue);
    });
  });

  group('Erstzuordnung: Bestätigung mit sub', () {
    test('bindet sub; alter Zweck gilt nicht als neuer und umgekehrt', () {
      final admin = k.neueKontoschluessel();
      final adminId = k.neueId();
      final adminO = k.oeffentlich(admin, adminId);
      final person = k.oeffentlich(k.neueKontoschluessel(), k.neueId());
      final sig = k.kontoBestaetigen(admin, adminId, person, 'anna');
      expect(k.kontoBestaetigungPruefen(adminO, person, 'anna', sig), isTrue);
      expect(k.kontoBestaetigungPruefen(adminO, person, 'eve', sig), isFalse);
      expect(k.bestaetigungPruefen(adminO, person, sig, zweck: Krypto.zweckKonto), isFalse);
      final alt = k.schluesselBestaetigen(admin, adminId, person, zweck: Krypto.zweckKonto);
      expect(k.kontoBestaetigungPruefen(adminO, person, 'anna', alt), isFalse);
    });

    test('Bestaetigung liest den sub vom Server', () {
      final o = k.oeffentlich(k.neueKontoschluessel(), k.neueId());
      final b = Bestaetigung.ausJson({
        'kontoId': o.kontoId, 'name': 'Anna', 'zweck': 'konto', 'sub': 'ak-anna',
        'schluessel': {'boxPublic': b64(o.box), 'signPublic': b64(o.sign), 'signatur': b64(o.signatur)},
      });
      expect(b.sub, 'ak-anna');
      expect(b.kryptoZweck, Krypto.zweckKontoSub);
    });
  });
}
