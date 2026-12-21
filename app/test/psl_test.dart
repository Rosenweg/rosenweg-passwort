// SPDX-License-Identifier: GPL-3.0-or-later
//
// Eingebaute Public Suffix List (lib/dienste/psl.dart) und ihre Wirkung auf den
// Abgleich beim Ausfüllen: Einträge einer öffentlichen Endung passen nie auf
// fremde Unterseiten.
import 'package:flutter_test/flutter_test.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_passwort/dienste/autofill_abgleich.dart';
import 'package:rosenweg_passwort/dienste/psl.dart';
import 'package:rosenweg_passwort/dienste/psl_daten.dart';

void main() {
  group('Public Suffix List', () {
    test('Daten: vollständig und mit Stand', () {
      final regeln = pslRegeln.split('\n').where((z) => z.trim().isNotEmpty).toList();
      expect(regeln.length, greaterThan(5000));
      expect(regeln, containsAll(['ch', 'com', 'co.uk', 'github.io', '*.ck', '!www.ck']));
      expect(RegExp(r'^\d{4}-\d{2}-\d{2}$').hasMatch(pslStand), isTrue);
      expect(regeln.every((r) => RegExp(r'^[!*a-z0-9._-]+$').hasMatch(r)), isTrue, reason: 'nur ASCII (Punycode)');
    });

    test('.ch und gewöhnliche Endungen', () {
      expect(oeffentlicheEndung('bank.ch'), 'ch');
      expect(oeffentlicheEndung('login.bank.ch'), 'ch');
      expect(registrierbareDomain('login.bank.ch'), 'bank.ch');
      expect(registrierbareDomain('www.rosenweg4303.ch'), 'rosenweg4303.ch');
      expect(registrierbareDomain('ch'), isNull);
      expect(istOeffentlicheEndung('ch'), isTrue);
      expect(istOeffentlicheEndung('bank.ch'), isFalse);
      expect(registrierbareDomain('example.com'), 'example.com');
      expect(registrierbareDomain('LOGIN.Example.COM.'), 'example.com', reason: 'Gross/klein und Punkt am Ende');
    });

    test('mehrteilige Endungen: co.uk, com.au, gv.at', () {
      expect(oeffentlicheEndung('bank.co.uk'), 'co.uk');
      expect(registrierbareDomain('login.bank.co.uk'), 'bank.co.uk');
      expect(istOeffentlicheEndung('co.uk'), isTrue);
      expect(registrierbareDomain('shop.com.au'), 'shop.com.au');
      expect(istOeffentlicheEndung('gv.at'), isTrue);
    });

    test('private Endungen: github.io, blogspot, netlify', () {
      expect(oeffentlicheEndung('ich.github.io'), 'github.io');
      expect(registrierbareDomain('seite.ich.github.io'), 'ich.github.io');
      expect(istOeffentlicheEndung('github.io'), isTrue);
      expect(istOeffentlicheEndung('netlify.app'), isTrue);
      expect(istOeffentlicheEndung('blogspot.com'), isTrue);
      expect(registrierbareDomain('github.com'), 'github.com', reason: 'github.com selbst ist keine Endung');
    });

    test('Platzhalter und Ausnahmen (*.ck, !www.ck)', () {
      expect(oeffentlicheEndung('irgendwas.ck'), 'irgendwas.ck');
      expect(istOeffentlicheEndung('irgendwas.ck'), isTrue);
      expect(registrierbareDomain('seite.irgendwas.ck'), 'seite.irgendwas.ck');
      expect(oeffentlicheEndung('www.ck'), 'ck', reason: 'Ausnahme geht vor');
      expect(registrierbareDomain('www.ck'), 'www.ck');
    });

    test('unbekannte Endung: das letzte Glied zählt', () {
      expect(oeffentlicheEndung('rechner.intern'), 'intern');
      expect(registrierbareDomain('a.b.rechner.intern'), 'rechner.intern');
    });

    test('Unicode-Endungen als Punycode', () {
      // 公司.cn (xn--55qx5d.cn) ist eine öffentliche Endung
      expect(istOeffentlicheEndung('xn--55qx5d.cn'), isTrue);
      expect(registrierbareDomain('firma.xn--55qx5d.cn'), 'firma.xn--55qx5d.cn');
    });
  });

  group('Abgleich mit der Public Suffix List', () {
    test('Einträge einer öffentlichen Endung passen nur genau', () {
      for (final endung in ['github.io', 'co.uk', 'ch', 'gv.at', 'netlify.app', 'irgendwas.ck', 'pages.dev']) {
        expect(domainZuordnung('fremd.$endung', endung), isNull, reason: endung);
      }
      expect(domainZuordnung('github.io', 'github.io'), Zuordnung.domain);
    });

    test('gewöhnliche Seiten unter öffentlichen Endungen bleiben nutzbar', () {
      expect(domainZuordnung('ich.github.io', 'ich.github.io'), Zuordnung.domain);
      expect(domainZuordnung('blog.ich.github.io', 'ich.github.io'), Zuordnung.subdomain);
      expect(domainZuordnung('du.github.io', 'ich.github.io'), isNull);
      expect(domainZuordnung('login.bank.co.uk', 'bank.co.uk'), Zuordnung.subdomain);
      expect(domainZuordnung('login.bank.ch', 'bank.ch'), Zuordnung.subdomain);
    });

    test('Digital Asset Links: Kern ist die registrierbare Domain', () {
      final eintraege = [
        Eintrag(urls: ['https://seite.ich.github.io', 'https://login.bank.co.uk', 'https://konto.bank.ch']),
      ];
      expect(verknuepfbareDomains('io.github.ich.app', eintraege), ['seite.ich.github.io']);
      expect(verknuepfbareDomains('uk.co.bank.app', eintraege), ['login.bank.co.uk']);
      expect(verknuepfbareDomains('ch.bank.mobile', eintraege), ['konto.bank.ch']);
      expect(verknuepfbareDomains('io.github', eintraege), isEmpty, reason: 'nur die Endung reicht nicht');
    });
  });
}
