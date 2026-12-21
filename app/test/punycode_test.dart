// SPDX-License-Identifier: GPL-3.0-or-later
//
// Punycode (RFC 3492) und Umlaut-Adressen in Einträgen beim Abgleich.
import 'package:flutter_test/flutter_test.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_passwort/dienste/autofill_abgleich.dart';
import 'package:rosenweg_passwort/dienste/punycode.dart';

void main() {
  group('Punycode (RFC 3492)', () {
    test('Testvektoren aus RFC 3492, Abschnitt 7.1', () {
      // (A) Arabisch (Ägypten)
      expect(punycodeKodieren('ليهمابتكلموشعربي؟'), 'egbpdaj6bu4bxfgehfvwxn');
      // (B) Chinesisch (vereinfacht)
      expect(punycodeKodieren('他们为什么不说中文'), 'ihqwcrb4cv8a8dqg056pqjye');
      // (I) Russisch (Kleinschreibung; das RFC zeigt Grossbuchstaben als Hinweis)
      expect(punycodeKodieren('почемужеонинеговорятпорусски'), 'b1abfaaepdrnnbgefbadotcwatmq2g4l');
      // (L) Japanisch mit ASCII-Anteil
      expect(punycodeKodieren('3年B組金八先生'), '3B-ww4c5e180e575a65lsy2b');
      // (S) nur ASCII
      expect(punycodeKodieren(r'-> $1.00 <-'), r'-> $1.00 <--');
    });

    test('deutsche Namen', () {
      expect(punycodeKodieren('zürich'), 'zrich-kva');
      expect(punycodeKodieren('bücher'), 'bcher-kva');
      expect(punycodeKodieren('münchen'), 'mnchen-3ya');
      expect(punycodeKodieren('straße'), 'strae-oqa', reason: 'ß bleibt (nicht «ss»), wie in UTS #46 ohne Übergangsregeln');
    });

    test('Rechnername nach ASCII', () {
      expect(hostNachAscii('zürich.ch'), 'xn--zrich-kva.ch');
      expect(hostNachAscii('ZÜRICH.CH'), 'xn--zrich-kva.ch', reason: 'Kleinschreibung auch für Umlaute');
      expect(hostNachAscii('zürich.ch'), 'xn--zrich-kva.ch', reason: 'zerlegtes ü');
      expect(hostNachAscii('login.bücher.de'), 'login.xn--bcher-kva.de');
      expect(hostNachAscii('zürich。ch'), 'xn--zrich-kva.ch', reason: 'Punkt-Variante');
      expect(hostNachAscii('Bank.CH'), 'bank.ch');
      expect(hostNachAscii('xn--zrich-kva.ch'), 'xn--zrich-kva.ch');
    });
  });

  group('Umlaut-Adressen beim Abgleich', () {
    test('hostVon liefert Punycode', () {
      expect(hostVon('https://zürich.ch/login'), 'xn--zrich-kva.ch');
      expect(hostVon('Zürich.ch'), 'xn--zrich-kva.ch');
      expect(hostVon('https://www.bücher.de:8443/x'), 'www.xn--bcher-kva.de');
      expect(hostVon('https://xn--zrich-kva.ch'), 'xn--zrich-kva.ch');
    });

    test('Eintrag mit Umlauten passt zur Domain von Android', () {
      final e = Eintrag(titel: 'Stadt', benutzer: 'anna', passwort: 'x', urls: ['https://zürich.ch']);
      Zuordnung? beste(String seite) =>
          e.urls.map(hostVon).whereType<String>().map((h) => domainZuordnung(seite, h)).whereType<Zuordnung>().firstOrNull;
      expect(beste('xn--zrich-kva.ch'), Zuordnung.domain);
      expect(beste('www.xn--zrich-kva.ch'), Zuordnung.domain);
      expect(beste('login.xn--zrich-kva.ch'), Zuordnung.subdomain);
      expect(beste('zurich.ch'), isNull, reason: 'ähnlicher Name ohne Umlaut ist eine andere Seite');
      expect(beste('xn--zrich-kva.ch.boese.example'), isNull);
    });
  });
}
