// SPDX-License-Identifier: GPL-3.0-or-later
//
// Einmalcodes (TOTP): Testvektoren aus RFC 6238 (Anhang B) für SHA-1, SHA-256
// und SHA-512 mit 8 Stellen, dazu das Lesen von otpauth-Adressen und Base32.
import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:rosenweg_passwort/dienste/totp.dart';

void main() {
  group('RFC 6238 Anhang B', () {
    // Seeds: ASCII «1234567890» wiederholt auf 20, 32 bzw. 64 Byte.
    final seeds = {
      TotpAlgorithmus.sha1: utf8.encode('12345678901234567890'),
      TotpAlgorithmus.sha256: utf8.encode('12345678901234567890123456789012'),
      TotpAlgorithmus.sha512: utf8.encode('1234567890123456789012345678901234567890123456789012345678901234'),
    };
    const vektoren = <(int, String, String, String)>[
      (59, '94287082', '46119246', '90693936'),
      (1111111109, '07081804', '68084774', '25091201'),
      (1111111111, '14050471', '67062674', '99943326'),
      (1234567890, '89005924', '91819424', '93441116'),
      (2000000000, '69279037', '90698825', '38618901'),
      (20000000000, '65353130', '77737706', '47863826'),
    ];
    for (final (zeit, s1, s256, s512) in vektoren) {
      test('T = $zeit', () {
        final t = DateTime.fromMillisecondsSinceEpoch(zeit * 1000, isUtc: true);
        for (final (alg, erwartet) in [(TotpAlgorithmus.sha1, s1), (TotpAlgorithmus.sha256, s256), (TotpAlgorithmus.sha512, s512)]) {
          final totp = Totp(geheimnis: seeds[alg]!, algorithmus: alg, stellen: 8);
          expect(totp.code(t), erwartet, reason: alg.name);
        }
      });
    }

    test('über die otpauth-Adresse dieselben Werte', () {
      final t = DateTime.fromMillisecondsSinceEpoch(1111111109 * 1000, isUtc: true);
      final b32 = base32Schreiben(seeds[TotpAlgorithmus.sha256]!);
      expect(Totp.lesen('otpauth://totp/x?secret=$b32&algorithm=SHA256&digits=8').code(t), '68084774');
      final b512 = base32Schreiben(seeds[TotpAlgorithmus.sha512]!);
      expect(Totp.lesen('otpauth://totp/x?secret=$b512&algorithm=sha512&digits=8').code(t), '25091201');
      // 6 Stellen = die letzten 6 der 8 (gleicher Wert mod 10⁶)
      expect(Totp.lesen(base32Schreiben(seeds[TotpAlgorithmus.sha1]!)).code(t), '081804');
    });
  });

  group('Lesen', () {
    test('otpauth mit Aussteller, Konto und Vorgaben', () {
      final t = Totp.lesen('otpauth://totp/ACME%20Co:john.doe@email.com?secret=HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ&issuer=ACME%20Co&period=30');
      expect([t.aussteller, t.konto, t.algorithmus, t.stellen, t.periode], ['ACME Co', 'john.doe@email.com', TotpAlgorithmus.sha1, 6, 30]);
      final u = Totp.lesen('otpauth://totp/Bank:anna?secret=JBSWY3DPEHPK3PXP&digits=7&period=60');
      expect([u.aussteller, u.konto, u.stellen, u.periode], ['Bank', 'anna', 7, 60]);
      final ohne = Totp.lesen('OTPAUTH://TOTP/nur-konto?SECRET=JBSWY3DPEHPK3PXP');
      expect([ohne.aussteller, ohne.konto], ['', 'nur-konto']);
    });

    test('Base32: Gross/Klein, Leerzeichen, Striche, Füllzeichen egal', () {
      final a = Totp.lesen('JBSWY3DPEHPK3PXP').geheimnis;
      expect(Totp.lesen('jbsw y3dp ehpk 3pxp').geheimnis, a);
      expect(Totp.lesen('JBSW-Y3DP-EHPK-3PXP====').geheimnis, a);
      expect(a, [...utf8.encode('Hello!'), 0xde, 0xad, 0xbe, 0xef]);
      expect(base32Schreiben(utf8.encode('foobar')), 'MZXW6YTBOI');
      expect(utf8.decode(base32Lesen('MZXW6YTBOI======')), 'foobar');
    });

    test('Fehler mit verständlichem Satz', () {
      expect(Totp.pruefen(''), isNull, reason: 'leer ist erlaubt');
      expect(Totp.pruefen('JBSWY3DPEHPK3PXP'), isNull);
      expect(Totp.pruefen('JBSW1'), contains('Base32'));
      expect(Totp.pruefen('otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP&counter=1'), contains('HOTP'));
      expect(Totp.pruefen('otpauth://totp/x?issuer=y'), contains('secret'));
      expect(Totp.pruefen('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=9'), contains('6 bis 8'));
      expect(Totp.pruefen('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5'), contains('MD5'));
      expect(Totp.pruefen('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=abc'), contains('keine Zahl'));
      expect(Totp.versuchen('kein geheimnis!'), isNull);
    });
  });

  test('Restzeit und Gruppierung', () {
    final t = Totp.lesen('JBSWY3DPEHPK3PXP');
    expect(t.restSekunden(DateTime.fromMillisecondsSinceEpoch(0, isUtc: true)), 30);
    expect(t.restSekunden(DateTime.fromMillisecondsSinceEpoch(29 * 1000, isUtc: true)), 1);
    expect(t.restSekunden(DateTime.fromMillisecondsSinceEpoch(31 * 1000, isUtc: true)), 29);
    expect(codeGruppiert('123456'), '123 456');
    expect(codeGruppiert('1234567'), '123 4567');
    expect(codeGruppiert('12345678'), '1234 5678');
  });
}
