// SPDX-License-Identifier: GPL-3.0-or-later
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:sodium/sodium_sumo.dart';
import 'package:test/test.dart';

/// Kleine Argon2-Parameter, damit die Tests schnell laufen.
const schnell = Argon2Parameter(ops: 1, mem: 8 * 1024 * 1024);

void main() {
  late SodiumSumo sodium;
  late Krypto k;
  late Map<String, dynamic> v;

  setUpAll(() async {
    sodium = await SodiumSumoInit.init();
    k = Krypto(sodium);
    v = jsonDecode(File('test/testvektoren.json').readAsStringSync()) as Map<String, dynamic>;
  });

  /// Krypto mit vorgegebenem «Zufall» für die Testvektoren.
  Krypto mitZufall(List<Uint8List> folge) {
    final q = [...folge];
    return Krypto(sodium, zufall: (n) {
      final b = q.removeAt(0);
      expect(b.length, n);
      return b;
    });
  }

  group('Testvektoren', () {
    test('Kontoschlüssel und Prüfcode', () {
      final kv = v['konto'];
      final konto = k.kontoschluesselAus(ausHex(kv['geheimnis']));
      expect(hex(konto.boxPublic), kv['boxPublic']);
      expect(hex(konto.signPublic), kv['signPublic']);
      final o = k.oeffentlich(konto, kv['kontoId']);
      expect(hex(o.signatur), kv['signatur']);
      expect(k.pruefcode(konto.boxPublic, konto.signPublic), kv['pruefcode']);
      k.oeffentlichePruefen(o);
    });

    test('Wiederherstellungscode', () {
      final kv = v['konto'], w = v['wiederherstellung'];
      expect(k.codeAus(ausHex(w['codeBytes'])), w['code']);
      expect(hex(k.codeLesen(w['code'])), w['codeBytes']);
      final p = Argon2Parameter(ops: w['ops'], mem: w['mem']);
      expect(hex(k.codeSchluessel(ausHex(w['codeBytes']), ausHex(w['salz']), p).extractBytes()), w['schluessel']);
      final konto = k.kontoschluesselAus(ausHex(kv['geheimnis']));
      final kz = mitZufall([ausHex(w['salz']), ausHex(w['nonce'])]);
      final wh = kz.wiederherstellungErstellen(konto, kv['kontoId'], ausHex(w['codeBytes']), parameter: p);
      expect(hex(wh.umschlag), w['umschlag']);
      final zurueck = k.wiederherstellen(wh, kv['kontoId'], w['code']);
      expect(hex(zurueck.signPublic), kv['signPublic']);
    });

    test('Geräteschlüssel', () {
      final kv = v['konto'], g = v['geraet'];
      final konto = k.kontoschluesselAus(ausHex(kv['geheimnis']));
      final schl = SecureKey.fromList(sodium, ausHex(g['schluessel']));
      final u = mitZufall([ausHex(g['nonce'])]).fuerGeraet(konto, schl, kv['kontoId'], g['geraetId']);
      expect(hex(u), g['umschlag']);
      expect(hex(k.vonGeraet(u, schl, kv['kontoId'], g['geraetId']).boxPublic), kv['boxPublic']);
    });

    test('Passkey-PRF', () {
      final p = v['passkey'];
      expect(hex(k.passkeyPrfSalz), p['prfSalz']);
      expect(hex(k.passkeySchluessel(ausHex(p['prfAusgabe'])).extractBytes()), p['schluessel']);
    });

    test('Tresorname und Eintrag', () {
      final t = v['tresor'];
      final ts = Tresorschluessel(t['tresorId'], t['version'], SecureKey.fromList(sodium, ausHex(t['schluessel'])));
      final name = mitZufall([ausHex(t['nameNonce'])]).tresornameVerschluesseln(ts, t['name']);
      expect(hex(name), t['nameUmschlag']);
      expect(k.tresornameEntschluesseln(ts, name), t['name']);
      final daten = jsonDecode(t['eintragKlartext']) as Map<String, Object?>;
      final e = mitZufall([ausHex(t['eintragNonce'])]).eintragVerschluesseln(ts, t['eintragId'], daten);
      expect(hex(e), t['eintragUmschlag']);
      expect(jsonEncode(k.eintragEntschluesseln(ts, t['eintragId'], e)), t['eintragKlartext']);
    });

    test('Tresorzugang (versiegelt, signiert)', () {
      final kv = v['konto'], t = v['tresor'], z = v['zugang'];
      final konto = k.kontoschluesselAus(ausHex(kv['geheimnis']));
      final o = k.oeffentlich(konto, kv['kontoId']);
      final zugang = TresorZugang(versiegelt: ausHex(z['versiegelt']), signatur: ausHex(z['signatur']), vonKonto: z['vonKonto']);
      final ts = k.zugangOeffnen(
        zugang: zugang, tresorId: t['tresorId'], version: t['version'], ich: konto, meinKonto: kv['kontoId'], signierer: o);
      expect(hex(ts.schluessel.extractBytes()), t['schluessel']);
    });

    test('Tresorzugang Format 2: Empfängerbindung (box ‖ sign des Empfängers)', () {
      final kv = v['konto'], t = v['tresor'], z = v['zugang'];
      final konto = k.kontoschluesselAus(ausHex(kv['geheimnis']));
      final o = k.oeffentlich(konto, kv['kontoId']);
      final versiegelt = ausHex(z['versiegelt']);
      expect(hex(Krypto.zugangBindungText(t['tresorId'], t['version'], kv['kontoId'], o.box, o.sign, versiegelt)), z['bindungText']);
      // Ed25519 ist deterministisch: gleiche Bindung wie im Vektor
      expect(hex(sodium.crypto.sign.detached(message: ausHex(z['bindungText']), secretKey: konto.sign.secretKey)), z['bindung']);
      expect(
          k.zugangBindungPruefen(
              tresorId: t['tresorId'], version: t['version'], empfaenger: o, versiegelt: versiegelt, bindung: ausHex(z['bindung']), signierer: o),
          isTrue);
      final mitBindung =
          TresorZugang(versiegelt: versiegelt, signatur: ausHex(z['signatur']), vonKonto: z['vonKonto'], bindung: ausHex(z['bindung']));
      final ts = k.zugangOeffnen(
        zugang: mitBindung, tresorId: t['tresorId'], version: t['version'], ich: konto, meinKonto: kv['kontoId'], signierer: o);
      expect(hex(ts.schluessel.extractBytes()), t['schluessel']);
      // Andere Empfängerschlüssel (gleiche Konto-ID): Bindung passt nicht
      final fremd = k.oeffentlich(k.neueKontoschluessel(), kv['kontoId']);
      expect(
          k.zugangBindungPruefen(
              tresorId: t['tresorId'], version: t['version'], empfaenger: fremd, versiegelt: versiegelt, bindung: ausHex(z['bindung']), signierer: o),
          isFalse);
    });
  });

  group('Testvektoren Etappe 2', () {
    test('Ablage der bekannten Schlüssel', () {
      final kv = v['konto'], a = v['ablage'];
      final konto = k.kontoschluesselAus(ausHex(kv['geheimnis']));
      expect(hex(k.ablageSchluessel(konto).extractBytes()), a['schluessel']);
      final daten = jsonDecode(a['klartext']) as Map<String, Object?>;
      final u = mitZufall([ausHex(a['nonce'])]).ablageVerschluesseln(konto, kv['kontoId'], a['version'], daten);
      expect(hex(u), a['umschlag']);
      expect(jsonEncode(k.ablageEntschluesseln(konto, kv['kontoId'], a['version'], u)), a['klartext']);
      expect(() => k.ablageEntschluesseln(konto, kv['kontoId'], 2, u), throwsA(isA<KryptoFehler>()));
      expect(() => k.ablageEntschluesseln(konto, k.neueId(), 1, u), throwsA(isA<KryptoFehler>()));
    });

    test('Schlüsselwechsel: Eintrag umschlüsseln, Name und Zugang mit Version 2', () {
      final kv = v['konto'], t = v['tresor'], w = v['wechsel'];
      final konto = k.kontoschluesselAus(ausHex(kv['geheimnis']));
      final alt = Tresorschluessel(t['tresorId'], 1, SecureKey.fromList(sodium, ausHex(t['schluessel'])));
      final neu = Tresorschluessel(t['tresorId'], 2, SecureKey.fromList(sodium, ausHex(w['neuerSchluessel'])));
      final e = mitZufall([ausHex(w['eintragNonce'])]).eintragUmschluesseln(alt, neu, t['eintragId'], ausHex(t['eintragUmschlag']));
      expect(hex(e), w['eintragUmschlag']);
      expect(jsonEncode(k.eintragEntschluesseln(neu, t['eintragId'], e)), t['eintragKlartext']);
      expect(() => k.eintragEntschluesseln(alt, t['eintragId'], e), throwsA(isA<KryptoFehler>()));
      final name = mitZufall([ausHex(w['nameNonce'])]).tresornameVerschluesseln(neu, w['name']);
      expect(hex(name), w['nameUmschlag']);
      final z = TresorZugang(
          versiegelt: ausHex(w['zugangVersiegelt']), signatur: ausHex(w['zugangSignatur']), vonKonto: kv['kontoId'], bindung: ausHex(w['zugangBindung']));
      final o = k.oeffentlich(konto, kv['kontoId']);
      expect(hex(Krypto.zugangBindungText(t['tresorId'], 2, kv['kontoId'], o.box, o.sign, z.versiegelt)), w['zugangBindungText']);
      final geoeffnet = k.zugangOeffnen(zugang: z, tresorId: t['tresorId'], version: 2, ich: konto, meinKonto: kv['kontoId'], signierer: o);
      expect(hex(geoeffnet.schluessel.extractBytes()), w['neuerSchluessel']);
      expect(() => k.zugangOeffnen(zugang: z, tresorId: t['tresorId'], version: 1, ich: konto, meinKonto: kv['kontoId'], signierer: o),
          throwsA(isA<KryptoFehler>()));
    });

    test('Umschlüsseln nur vorwärts und im gleichen Tresor', () {
      final t = v['tresor'];
      final alt = Tresorschluessel(t['tresorId'], 2, SecureKey.fromList(sodium, ausHex(t['schluessel'])));
      final zurueck = Tresorschluessel(t['tresorId'], 1, k.neuerSchluessel());
      final fremd = Tresorschluessel(k.neueId(), 3, k.neuerSchluessel());
      expect(() => k.eintragUmschluesseln(alt, zurueck, t['eintragId'], ausHex(t['eintragUmschlag'])), throwsA(isA<KryptoFehler>()));
      expect(() => k.eintragUmschluesseln(alt, fremd, t['eintragId'], ausHex(t['eintragUmschlag'])), throwsA(isA<KryptoFehler>()));
    });

    test('Prüfcode und Schlüsselvergleich', () {
      final a = k.oeffentlich(k.neueKontoschluessel(), k.neueId());
      final b = k.oeffentlich(k.neueKontoschluessel(), k.neueId());
      expect(k.pruefcodeVon(a), matches(RegExp(r'^(\d{5} ){5}\d{5}$')));
      expect(k.pruefcodeVon(a), isNot(k.pruefcodeVon(b)));
      expect(k.gleicheSchluessel(a, a.box, a.sign), isTrue);
      expect(k.gleicheSchluessel(a, b.box, a.sign), isFalse);
      expect(k.gleicheSchluessel(a, a.box, b.sign), isFalse);
    });
  });

  group('Tresor-Dienst', () {
    test('Bestätigung des Dienstschlüssels durch einen Admin (Testvektor)', () {
      final kv = v['konto'], d = v['dienst'];
      final admin = k.kontoschluesselAus(ausHex(kv['geheimnis']));
      final dienst = k.kontoschluesselAus(ausHex(d['geheimnis']));
      final o = k.oeffentlich(dienst, d['kontoId']);
      expect(hex(o.box), d['boxPublic']);
      expect(hex(o.sign), d['signPublic']);
      expect(hex(o.signatur), d['signatur']);
      final sig = k.schluesselBestaetigen(admin, kv['kontoId'], o);
      expect(hex(sig), d['bestaetigung']);
      final adminOeff = k.oeffentlich(admin, kv['kontoId']);
      expect(k.bestaetigungPruefen(adminOeff, o, sig), isTrue);
    });

    test('Einladung in einen Gruppentresor (Testvektor, achte Prüfung G1)', () {
      final kv = v['konto'], d = v['dienst'], e = v['einladung'];
      final von = k.kontoschluesselAus(ausHex(kv['geheimnis']));
      final vonOeff = k.oeffentlich(von, kv['kontoId']);
      final o = k.oeffentlich(k.kontoschluesselAus(ausHex(d['geheimnis'])), d['kontoId']);
      final zeit = e['zeit'] as int;
      expect(hex(Krypto.einladungText(e['tresorId'], o.kontoId, e['rolle'], zeit, o.box, o.sign)), e['signText']);
      final sig = k.einladungSignieren(von, e['tresorId'], o, e['rolle'], zeit);
      expect(hex(sig), e['signatur']);
      expect(k.einladungPruefen(vonOeff, e['tresorId'], o, e['rolle'], zeit, sig), isTrue);
      expect(k.einladungPruefen(vonOeff, '00000000-0000-4000-8000-000000000000', o, e['rolle'], zeit, sig), isFalse, reason: 'anderer Tresor');
      expect(k.einladungPruefen(vonOeff, e['tresorId'], o, 'verwalten', zeit, sig), isFalse, reason: 'andere Rolle');
      expect(k.einladungPruefen(vonOeff, e['tresorId'], o, e['rolle'], zeit + 1, sig), isFalse, reason: 'andere Zeit');
      expect(k.einladungPruefen(vonOeff, e['tresorId'], vonOeff, e['rolle'], zeit, sig), isFalse, reason: 'anderer Schlüssel');
      expect(k.einladungPruefen(o, e['tresorId'], o, e['rolle'], zeit, sig), isFalse, reason: 'anderer Aussteller');
      expect(k.einladungPruefen(vonOeff, e['tresorId'], o, e['rolle'], zeit, Uint8List(64)), isFalse);
      // Kontext getrennt: dieselbe Signatur gilt nicht als Bestätigung.
      expect(k.bestaetigungPruefen(vonOeff, o, sig), isFalse);
    });

    test('Bestätigung einer Person mit sub (Testvektor, fünfte Prüfung)', () {
      final kv = v['konto'], d = v['dienst'], ks = v['dienst']['kontoSub'];
      final admin = k.kontoschluesselAus(ausHex(kv['geheimnis']));
      final adminOeff = k.oeffentlich(admin, kv['kontoId']);
      final o = k.oeffentlich(k.kontoschluesselAus(ausHex(d['geheimnis'])), d['kontoId']);
      final sub = ks['sub'] as String;
      expect(hex(Krypto.signText(Krypto.zweckKontoSub, [o.kontoId, kv['kontoId'], sub], [o.box, o.sign])), ks['signText']);
      final sig = k.kontoBestaetigen(admin, kv['kontoId'], o, sub);
      expect(hex(sig), ks['bestaetigung']);
      expect(k.kontoBestaetigungPruefen(adminOeff, o, sub, sig), isTrue);
      // anderer sub, anderes Admin-Konto, leerer sub: nein
      expect(k.kontoBestaetigungPruefen(adminOeff, o, '${sub}x', sig), isFalse);
      expect(k.kontoBestaetigungPruefen(k.oeffentlich(admin, d['kontoId']), o, sub, sig), isFalse);
      expect(k.kontoBestaetigungPruefen(adminOeff, o, '', sig), isFalse);
      expect(() => k.kontoBestaetigen(admin, kv['kontoId'], o, ''), throwsA(isA<KryptoFehler>()));
      // alter Zweck gilt nicht als neuer und umgekehrt
      expect(k.bestaetigungPruefen(adminOeff, o, sig, zweck: Krypto.zweckKonto), isFalse);
      final alt = k.schluesselBestaetigen(admin, kv['kontoId'], o, zweck: Krypto.zweckKonto);
      expect(k.kontoBestaetigungPruefen(adminOeff, o, sub, alt), isFalse);
      expect(k.bestaetigungPruefen(adminOeff, o, alt, zweck: Krypto.zweckKonto), isTrue);
    });

    test('Widerruf und Rücknahme (Testvektor, achte Prüfung)', () {
      final kv = v['konto'], d = v['dienst'];
      final admin = k.kontoschluesselAus(ausHex(kv['geheimnis']));
      final adminOeff = k.oeffentlich(admin, kv['kontoId']);
      final o = k.oeffentlich(k.kontoschluesselAus(ausHex(d['geheimnis'])), d['kontoId']);
      for (final (w, zurueck) in [(d['widerruf'], false), (d['widerrufZurueck'], true)]) {
        final zeit = w['zeit'] as String;
        final zweck = zurueck ? Krypto.zweckWiderrufZurueck : Krypto.zweckWiderruf;
        expect(hex(Krypto.signText(zweck, [o.kontoId, kv['kontoId'], zeit], [o.box, o.sign])), w['signText']);
        final sig = k.widerrufSignieren(admin, kv['kontoId'], o, zeit, zurueck: zurueck);
        expect(hex(sig), w['signatur']);
        expect(k.widerrufPruefen(adminOeff, o, zeit, sig, zurueck: zurueck), isTrue);
        expect(k.widerrufPruefen(adminOeff, o, '${zeit}x', sig, zurueck: zurueck), isFalse);
        expect(k.widerrufPruefen(adminOeff, o, zeit, sig, zurueck: !zurueck), isFalse, reason: 'Widerruf ≠ Rücknahme');
        expect(k.bestaetigungPruefen(adminOeff, o, sig), isFalse, reason: 'keine Bestätigung');
      }
      expect(() => k.widerrufSignieren(admin, kv['kontoId'], o, ''), throwsA(isA<KryptoFehler>()));
      expect(() => k.widerrufSignieren(admin, kv['kontoId'], o, 'a|b'), throwsA(isA<KryptoFehler>()));
    });

    test('Bestätigung gilt nur für diesen Dienst, diesen Admin und diese Schlüssel', () {
      final admin = k.neueKontoschluessel();
      final adminId = k.neueId();
      final adminOeff = k.oeffentlich(admin, adminId);
      final dienst = k.oeffentlich(k.neueKontoschluessel(), k.neueId());
      final anderer = k.oeffentlich(k.neueKontoschluessel(), dienst.kontoId);
      final sig = k.schluesselBestaetigen(admin, adminId, dienst);
      expect(k.bestaetigungPruefen(adminOeff, anderer, sig), isFalse, reason: 'anderer Schlüssel');
      final fremderAdmin = k.oeffentlich(k.neueKontoschluessel(), adminId);
      expect(k.bestaetigungPruefen(fremderAdmin, dienst, sig), isFalse, reason: 'anderer Admin-Schlüssel');
      final andereId = OeffentlicheSchluessel(kontoId: k.neueId(), box: adminOeff.box, sign: adminOeff.sign, signatur: adminOeff.signatur);
      expect(k.bestaetigungPruefen(andereId, dienst, sig), isFalse, reason: 'andere Admin-ID');
      expect(k.bestaetigungPruefen(adminOeff, dienst, Uint8List(64)), isFalse);
      expect(k.bestaetigungPruefen(adminOeff, dienst, sig, zweck: Krypto.zweckKonto), isFalse, reason: 'anderer Zweck');
      final kontoSig = k.schluesselBestaetigen(admin, adminId, dienst, zweck: Krypto.zweckKonto);
      expect(k.bestaetigungPruefen(adminOeff, dienst, kontoSig, zweck: Krypto.zweckKonto), isTrue);
      expect(() => k.schluesselBestaetigen(admin, adminId, dienst, zweck: 'irgendwas'), throwsA(isA<KryptoFehler>()));
    });
  });

  group('Entsperren mit dem Rosenweg-Konto', () {
    test('Konto-Hülle, innere Schicht (Testvektor)', () {
      final kv = v['konto'], hv = v['kontoHuelle'];
      final konto = k.kontoschluesselAus(ausHex(kv['geheimnis']));
      final s = SecureKey.fromList(sodium, ausHex(hv['serverHaelfte']));
      final innen = mitZufall([ausHex(hv['nonce'])]).kontoHuelleInnen(konto, s, kv['kontoId'], hv['geraetId']);
      expect(hex(innen), hv['innen']);
      expect(utf8.decode(Krypto.kontoHuelleGeraetAad(kv['kontoId'], hv['geraetId'])), hv['geraetAad']);
      expect(hex(k.vonKontoHuelle(innen, s, kv['kontoId'], hv['geraetId']).signPublic), kv['signPublic']);
      // anderes Gerät, andere Serverhälfte
      expect(() => k.vonKontoHuelle(innen, s, kv['kontoId'], k.neueId()), throwsA(isA<KryptoFehler>()));
      expect(() => k.vonKontoHuelle(innen, k.neuerSchluessel(), kv['kontoId'], hv['geraetId']), throwsA(isA<KryptoFehler>()));
    });

    test('Freigabe: Kommitment, Prüfcode, Siegel (Testvektor)', () {
      final kv = v['konto'], f = v['freigabe'];
      final paar = mitZufall([ausHex(f['seed'])]).freigabePaar();
      expect(hex(paar.publicKey), f['boxPublic']);
      expect(hex(k.freigabeKommitment(f['freigabeId'], paar.publicKey)), f['kommitment']);
      expect(k.freigabeKommitmentPasst(f['freigabeId'], paar.publicKey, ausHex(f['kommitment'])), isTrue);
      expect(k.freigabeCode(f['freigabeId'], paar.publicKey, ausHex(f['zufall'])), f['code']);
      expect(f['code'], matches(RegExp(r'^\d{3} \d{3}$')));
      final konto = k.freigabeOeffnen(paar, ausHex(f['versiegelt']), f['freigabeId'], kv['kontoId']);
      expect(hex(konto.signPublic), kv['signPublic']);
    });

    test('Freigabe: fremde Freigabe, fremdes Konto, anderer Schlüssel', () {
      final konto = k.neueKontoschluessel();
      final kontoId = k.neueId(), fId = k.neueId();
      final paar = k.freigabePaar();
      final versiegelt = k.freigabeVersiegeln(konto, fId, kontoId, paar.publicKey);
      expect(hex(k.freigabeOeffnen(paar, versiegelt, fId, kontoId).boxPublic), hex(konto.boxPublic));
      expect(() => k.freigabeOeffnen(paar, versiegelt, k.neueId(), kontoId), throwsA(isA<KryptoFehler>()));
      expect(() => k.freigabeOeffnen(paar, versiegelt, fId, k.neueId()), throwsA(isA<KryptoFehler>()));
      expect(() => k.freigabeOeffnen(k.freigabePaar(), versiegelt, fId, kontoId), throwsA(isA<KryptoFehler>()));
      // Kommitment bindet Schlüssel und Freigabe-ID; Code hängt am Zufall des offenen Geräts
      final c = k.freigabeKommitment(fId, paar.publicKey);
      expect(k.freigabeKommitmentPasst(fId, k.freigabePaar().publicKey, c), isFalse);
      expect(k.freigabeKommitmentPasst(k.neueId(), paar.publicKey, c), isFalse);
      final z = k.zufall(32);
      expect(k.freigabeCode(fId, paar.publicKey, z), k.freigabeCode(fId, paar.publicKey, z));
      final andere = {for (var i = 0; i < 20; i++) k.freigabeCode(fId, paar.publicKey, k.zufall(32))};
      expect(andere.length, greaterThan(15));
    });
  });

  group('Manipulation wird erkannt', () {
    late Kontoschluessel konto;
    late OeffentlicheSchluessel o;
    const kontoId = '11111111-2222-4333-8444-555555555555';
    const tresorId = '22222222-3333-4444-8555-666666666666';
    setUp(() {
      konto = k.neueKontoschluessel();
      o = k.oeffentlich(konto, kontoId);
    });

    test('Eintrag in anderen Eintrag oder Tresor verschoben', () {
      final t = k.neuerTresorschluessel(tresorId, 1);
      final e1 = k.neueId(), e2 = k.neueId();
      final u = k.eintragVerschluesseln(t, e1, Eintrag(passwort: 'geheim').toJson());
      expect(() => k.eintragEntschluesseln(t, e2, u), throwsA(isA<KryptoFehler>()));
      final anderer = Tresorschluessel(k.neueId(), 1, t.schluessel);
      expect(() => k.eintragEntschluesseln(anderer, e1, u), throwsA(isA<KryptoFehler>()));
      final alteVersion = Tresorschluessel(tresorId, 2, t.schluessel);
      expect(() => k.eintragEntschluesseln(alteVersion, e1, u), throwsA(isA<KryptoFehler>()));
    });

    test('verändertes Byte', () {
      final t = k.neuerTresorschluessel(tresorId, 1);
      final id = k.neueId();
      final u = k.eintragVerschluesseln(t, id, {'a': 1});
      for (final i in [0, 5, 30, u.length - 1]) {
        final kaputt = Uint8List.fromList(u)..[i] ^= 1;
        expect(() => k.eintragEntschluesseln(t, id, kaputt), throwsA(isA<KryptoFehler>()), reason: 'Byte $i');
      }
    });

    test('Einträge sind auf 256 Bytes aufgefüllt', () {
      final t = k.neuerTresorschluessel(tresorId, 1);
      final a = k.eintragVerschluesseln(t, k.neueId(), Eintrag(passwort: 'x').toJson());
      final b = k.eintragVerschluesseln(t, k.neueId(), Eintrag(passwort: 'x' * 60).toJson());
      expect(a.length, b.length);
      expect((a.length - 1 - 24 - 16) % 256, 0);
    });

    test('Tresorzugang: falsche Signatur, fremder Empfänger, andere Version', () {
      final t = k.neuerTresorschluessel(tresorId, 1);
      final z = k.zugangErstellen(tresor: t, fuer: o, von: konto, vonKonto: kontoId);
      expect(
        k.zugangOeffnen(zugang: z, tresorId: tresorId, version: 1, ich: konto, meinKonto: kontoId, signierer: o)
            .schluessel.extractBytes(),
        t.schluessel.extractBytes(),
      );
      // Server schiebt einen selbst versiegelten Schlüssel unter (ohne gültige Signatur)
      final boese = k.neueKontoschluessel();
      final boeseO = k.oeffentlich(boese, '99999999-2222-4333-8444-555555555555');
      final untergeschoben = k.zugangErstellen(tresor: k.neuerTresorschluessel(tresorId, 1), fuer: o, von: boese, vonKonto: kontoId);
      expect(() => k.zugangOeffnen(zugang: untergeschoben, tresorId: tresorId, version: 1, ich: konto, meinKonto: kontoId, signierer: o),
          throwsA(isA<KryptoFehler>()));
      expect(() => k.zugangOeffnen(zugang: z, tresorId: tresorId, version: 1, ich: konto, meinKonto: kontoId, signierer: boeseO),
          throwsA(isA<KryptoFehler>()));
      expect(() => k.zugangOeffnen(zugang: z, tresorId: tresorId, version: 2, ich: konto, meinKonto: kontoId, signierer: o),
          throwsA(isA<KryptoFehler>()));
      expect(() => k.zugangOeffnen(zugang: z, tresorId: k.neueId(), version: 1, ich: konto, meinKonto: kontoId, signierer: o),
          throwsA(isA<KryptoFehler>()));
      // Format 2: veränderte Bindung hält den Zugang zu; ohne Bindung (ältere Apps) lesbar
      final kaputt = TresorZugang(versiegelt: z.versiegelt, signatur: z.signatur, vonKonto: z.vonKonto, bindung: Uint8List.fromList(z.bindung!)..[3] ^= 1);
      expect(() => k.zugangOeffnen(zugang: kaputt, tresorId: tresorId, version: 1, ich: konto, meinKonto: kontoId, signierer: o),
          throwsA(isA<KryptoFehler>()));
      final alt = TresorZugang(versiegelt: z.versiegelt, signatur: z.signatur, vonKonto: z.vonKonto);
      expect(k.zugangOeffnen(zugang: alt, tresorId: tresorId, version: 1, ich: konto, meinKonto: kontoId, signierer: o).version, 1);
    });

    test('vertauschte öffentliche Schlüssel', () {
      final fremd = k.oeffentlich(k.neueKontoschluessel(), kontoId);
      final gemischt = OeffentlicheSchluessel(kontoId: kontoId, box: fremd.box, sign: o.sign, signatur: o.signatur);
      expect(() => k.oeffentlichePruefen(gemischt), throwsA(isA<KryptoFehler>()));
      final andereId = OeffentlicheSchluessel(kontoId: k.neueId(), box: o.box, sign: o.sign, signatur: o.signatur);
      expect(() => k.oeffentlichePruefen(andereId), throwsA(isA<KryptoFehler>()));
    });
  });

  group('Wiederherstellungscode', () {
    test('Einrichtung und Wiederherstellung', () {
      final kontoId = k.neueId();
      final e = k.einrichten(kontoId, parameter: schnell);
      expect(e.code, matches(RegExp(r'^([0-9A-HJKMNP-TV-Z]{4}-){6}[0-9A-HJKMNP-TV-Z]{4}$')));
      final w = k.wiederherstellen(e.wiederherstellung, kontoId, e.code.toLowerCase().replaceAll('-', ' '));
      expect(w.boxPublic, e.schluessel.boxPublic);
      expect(() => k.wiederherstellen(e.wiederherstellung, k.neueId(), e.code), throwsA(isA<KryptoFehler>()));
    });

    test('Tippfehler werden erkannt, O/I/L verziehen', () {
      final bytes = k.zufall(16);
      final code = k.codeAus(bytes);
      expect(k.codeLesen(code.replaceAll('0', 'O').replaceAll('1', 'l')), bytes);
      var gefunden = 0;
      for (var i = 0; i < 28; i++) {
        final ohne = code.replaceAll('-', '');
        final z = ohne[i] == 'A' ? 'B' : 'A';
        final falsch = ohne.substring(0, i) + z + ohne.substring(i + 1);
        try {
          k.codeLesen(falsch);
        } on FormatFehler {
          gefunden++;
        }
      }
      // 10 Prüfbits: einzelne Tippfehler fast immer erkannt
      expect(gefunden, greaterThanOrEqualTo(26));
      expect(() => k.codeLesen('ABCD'), throwsA(isA<FormatFehler>()));
      expect(() => k.codeLesen('${code.substring(0, 33)}U'), throwsA(isA<FormatFehler>()));
    });
  });

  group('Eintrag', () {
    test('unbekannte Felder bleiben erhalten', () {
      final e = Eintrag.fromJson({'titel': 'A', 'neuesFeld': {'x': 1}});
      expect(e.toJson()['neuesFeld'], {'x': 1});
    });
    test('Passwort-Verlauf: neuestes zuerst, höchstens 10', () {
      final e = Eintrag(passwort: 'neu');
      for (var i = 0; i < 12; i++) {
        e.verlaufHinzufuegen('alt$i', DateTime.utc(2026, 1, i + 1));
      }
      final z = Eintrag.fromJson(e.toJson());
      expect(z.verlauf.length, 10);
      expect(z.verlauf.first.passwort, 'alt11');
      expect(z.verlauf.first.bis, DateTime.utc(2026, 1, 12));
    });
    test('Suche über alle Wörter', () {
      final e = Eintrag(titel: 'Bank Zürich', benutzer: 'stefan', urls: ['https://bank.example']);
      expect(e.passt('bank STEF'), isTrue);
      expect(e.passt('bank peter'), isFalse);
      expect(e.passt('  '), isTrue);
    });
  });

  group('Kodierung', () {
    test('UUID hin und zurück', () {
      final id = k.neueId();
      expect(uuidText(uuidBytes(id)), id);
      expect(id[14], '4');
    });
    test('Base32', () {
      for (var n = 1; n < 20; n++) {
        final b = k.zufall(n);
        expect(ausBase32(base32(b), n), b);
      }
    });
  });
}
