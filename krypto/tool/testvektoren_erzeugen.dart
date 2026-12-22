// SPDX-License-Identifier: GPL-3.0-or-later
//
// Erzeugt test/testvektoren.json aus festen Eingaben. Nur bei einer bewussten
// Formatänderung neu laufen lassen (dann formatVersion erhöhen!):
//   dart run tool/testvektoren_erzeugen.dart
// Die Vektoren prüft test/krypto_test.dart (Dart) und unabhängig davon
// server/test/krypto-vektoren.test.js (libsodium.js).
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:sodium/sodium_sumo.dart';

Uint8List folge(int start, int n) => Uint8List.fromList([for (var i = 0; i < n; i++) (start + i) & 0xff]);

Future<void> main() async {
  final sodium = await SodiumSumoInit.init();
  final warteschlange = <Uint8List>[];
  Uint8List zufall(int n) {
    final b = warteschlange.removeAt(0);
    if (b.length != n) throw StateError('Zufall: erwartet $n, vorgegeben ${b.length}');
    return b;
  }

  final k = Krypto(sodium, zufall: zufall);

  const kontoId = '6f1d2c3b-4a59-4e8d-9c7b-1a2b3c4d5e6f';
  final geheimnis = folge(0x10, 32);
  final konto = k.kontoschluesselAus(geheimnis);
  final oeff = k.oeffentlich(konto, kontoId);

  final codeBytes = folge(0xa0, 16);
  final salz = folge(0x30, 16);
  const param = Argon2Parameter(ops: 2, mem: 16 * 1024 * 1024);
  final nonceWh = folge(0x40, 24);
  warteschlange..add(salz)..add(nonceWh);
  final wh = k.wiederherstellungErstellen(konto, kontoId, codeBytes, parameter: param);
  final codeSchl = k.codeSchluessel(codeBytes, salz, param);

  const geraetId = '0c7f9b1e-2d3a-4b5c-8d6e-7f8091a2b3c4';
  final geraeteSchl = folge(0x60, 32);
  final nonceGeraet = folge(0x70, 24);
  warteschlange.add(nonceGeraet);
  final geraetUmschlag = k.fuerGeraet(konto, SecureKey.fromList(sodium, geraeteSchl), kontoId, geraetId);

  final prf = folge(0x80, 32);
  final passkeySchl = k.passkeySchluessel(prf);

  const tresorId = '3b2a1908-f7e6-4d5c-ab9a-8f7e6d5c4b3a';
  const version = 1;
  final tresorSchl = folge(0xc0, 32);
  final t = Tresorschluessel(tresorId, version, SecureKey.fromList(sodium, tresorSchl));
  final nonceName = folge(0xe0, 24);
  warteschlange.add(nonceName);
  final nameUmschlag = k.tresornameVerschluesseln(t, 'Persönlich');

  const eintragId = '9a8b7c6d-5e4f-4a3b-9c2d-1e0f2a3b4c5d';
  final eintrag = Eintrag(
    titel: 'Rosenweg Portal',
    benutzer: 'stefan',
    passwort: 'Korrekt-Pferd-Batterie-Heftklammer',
    urls: ['https://rosenweg4303.ch'],
    notiz: 'Grüsse aus dem Rosenweg',
  ).toJson();
  final nonceEintrag = folge(0xf0, 24);
  warteschlange.add(nonceEintrag);
  final eintragUmschlag = k.eintragVerschluesseln(t, eintragId, eintrag);

  final zugang = k.zugangErstellen(tresor: t, fuer: oeff, von: konto, vonKonto: kontoId);

  // Etappe 2: Ablage der bekannten Schlüssel
  final ablageDaten = <String, Object?>{
    'v': 1,
    'schluessel': {
      '0c7f9b1e-2d3a-4b5c-8d6e-7f8091a2b3c4': {'box': hex(folge(0x01, 32)), 'sign': hex(folge(0x21, 32)), 'geprueft': true},
    },
  };
  final nonceAblage = folge(0x50, 24);
  warteschlange.add(nonceAblage);
  final ablageUmschlag = k.ablageVerschluesseln(konto, kontoId, 1, ablageDaten);

  // Etappe 2: Schlüsselwechsel auf Version 2
  final neuSchl = folge(0x90, 32);
  final t2 = Tresorschluessel(tresorId, 2, SecureKey.fromList(sodium, neuSchl));
  final nonceUm = folge(0xa8, 24);
  warteschlange.add(nonceUm);
  final eintragV2 = k.eintragUmschluesseln(t, t2, eintragId, eintragUmschlag);
  final nonceName2 = folge(0xb0, 24);
  warteschlange.add(nonceName2);
  final nameV2 = k.tresornameVerschluesseln(t2, 'Technik');
  final zugang2 = k.zugangErstellen(tresor: t2, fuer: oeff, von: konto, vonKonto: kontoId);

  // Tresor-Dienst: eigenes Konto, von einem Admin (hier: dem Testkonto) bestätigt
  const dienstId = '5d4c3b2a-1908-4f7e-8d5c-4b3a29180f7e';
  final dienst = k.kontoschluesselAus(folge(0x33, 32));
  final dienstOeff = k.oeffentlich(dienst, dienstId);
  final bestaetigung = k.schluesselBestaetigen(konto, kontoId, dienstOeff);
  // Fünfte Prüfung: Bestätigung mit sub (Zweck kontoschluessel-bestaetigt2)
  const kontoSub = 'ak-sub|0815 Ä';
  final bestaetigungSub = k.kontoBestaetigen(konto, kontoId, dienstOeff, kontoSub);
  // Achte Prüfung (G1): Einladung in einen Gruppentresor
  const einladungZeit = 1798000000;
  final einladung = k.einladungSignieren(konto, tresorId, dienstOeff, 'bearbeiten', einladungZeit);
  // Achte Prüfung: Widerruf und Rücknahme, signiert vom Admin
  const widerrufZeit = '2026-12-22T10:15:30.123Z';
  const zurueckZeit = '2026-12-22T11:00:00.000Z';
  final widerruf = k.widerrufSignieren(konto, kontoId, dienstOeff, widerrufZeit);
  final zurueck = k.widerrufSignieren(konto, kontoId, dienstOeff, zurueckZeit, zurueck: true);

  // Entsperren mit dem Rosenweg-Konto: innere Schicht der Konto-Hülle
  final serverHaelfte = folge(0x44, 32);
  final nonceHuelle = folge(0x48, 24);
  warteschlange.add(nonceHuelle);
  final huelleInnen = k.kontoHuelleInnen(konto, SecureKey.fromList(sodium, serverHaelfte), kontoId, geraetId);

  // Freigabe eines neuen Geräts
  const freigabeId = '7e6d5c4b-3a29-4180-9f7e-6d5c4b3a2918';
  final freigabeSeed = folge(0x55, 32);
  warteschlange.add(freigabeSeed);
  final freigabePaar = k.freigabePaar();
  final freigabeZufall = folge(0x66, 32);
  final freigabeVersiegelt = k.freigabeVersiegeln(konto, freigabeId, kontoId, freigabePaar.publicKey);

  final vektoren = {
    'hinweis': 'Feste Testvektoren, erzeugt mit tool/testvektoren_erzeugen.dart. Nicht von Hand ändern.',
    'formatVersion': formatVersion,
    'konto': {
      'kontoId': kontoId,
      'geheimnis': hex(geheimnis),
      'boxPublic': hex(konto.boxPublic),
      'signPublic': hex(konto.signPublic),
      'signatur': hex(oeff.signatur),
      'pruefcode': k.pruefcode(konto.boxPublic, konto.signPublic),
    },
    'wiederherstellung': {
      'codeBytes': hex(codeBytes),
      'code': k.codeAus(codeBytes),
      'salz': hex(salz),
      'ops': param.ops,
      'mem': param.mem,
      'schluessel': hex(codeSchl.extractBytes()),
      'nonce': hex(nonceWh),
      'aad': utf8.decode(Krypto.zusatzdaten('wiederherstellung', [kontoId])),
      'umschlag': hex(wh.umschlag),
    },
    'geraet': {
      'geraetId': geraetId,
      'schluessel': hex(geraeteSchl),
      'nonce': hex(nonceGeraet),
      'aad': utf8.decode(Krypto.zusatzdaten('geraet', [kontoId, geraetId])),
      'umschlag': hex(geraetUmschlag),
    },
    'passkey': {
      'prfSalz': hex(k.passkeyPrfSalz),
      'prfAusgabe': hex(prf),
      'schluessel': hex(passkeySchl.extractBytes()),
    },
    'tresor': {
      'tresorId': tresorId,
      'version': version,
      'schluessel': hex(tresorSchl),
      'name': 'Persönlich',
      'nameNonce': hex(nonceName),
      'nameAad': utf8.decode(Krypto.zusatzdaten('tresorname', [tresorId, version])),
      'nameUmschlag': hex(nameUmschlag),
      'eintragId': eintragId,
      'eintragKlartext': jsonEncode(eintrag),
      'eintragNonce': hex(nonceEintrag),
      'eintragAad': utf8.decode(Krypto.zusatzdaten('eintrag', [tresorId, eintragId, version])),
      'eintragUmschlag': hex(eintragUmschlag),
    },
    'zugang': {
      'versiegelt': hex(zugang.versiegelt),
      'signatur': hex(zugang.signatur),
      'vonKonto': zugang.vonKonto,
      'signText': hex(verbinden([Krypto.zusatzdaten('tresorzugang', [tresorId, version, kontoId]), zugang.versiegelt])),
      // Format 2 (Empfängerbindung, App 0.6.2): zusätzlich box ‖ sign des Empfängers
      'bindung': hex(zugang.bindung!),
      'bindungText': hex(Krypto.zugangBindungText(tresorId, version, kontoId, oeff.box, oeff.sign, zugang.versiegelt)),
      'inhalt': hex(verbinden([
        Uint8List.fromList([formatVersion]), uuidBytes(tresorId), u32(version), uuidBytes(kontoId), tresorSchl,
      ])),
    },
    'ablage': {
      'schluessel': hex(k.ablageSchluessel(konto).extractBytes()),
      'version': 1,
      'klartext': jsonEncode(ablageDaten),
      'nonce': hex(nonceAblage),
      'aad': utf8.decode(Krypto.zusatzdaten('ablage', [kontoId, 1])),
      'umschlag': hex(ablageUmschlag),
    },
    'wechsel': {
      'neueVersion': 2,
      'neuerSchluessel': hex(neuSchl),
      'eintragNonce': hex(nonceUm),
      'eintragAad': utf8.decode(Krypto.zusatzdaten('eintrag', [tresorId, eintragId, 2])),
      'eintragUmschlag': hex(eintragV2),
      'name': 'Technik',
      'nameNonce': hex(nonceName2),
      'nameAad': utf8.decode(Krypto.zusatzdaten('tresorname', [tresorId, 2])),
      'nameUmschlag': hex(nameV2),
      'zugangVersiegelt': hex(zugang2.versiegelt),
      'zugangSignatur': hex(zugang2.signatur),
      'zugangSignText': hex(verbinden([Krypto.zusatzdaten('tresorzugang', [tresorId, 2, kontoId]), zugang2.versiegelt])),
      'zugangBindung': hex(zugang2.bindung!),
      'zugangBindungText': hex(Krypto.zugangBindungText(tresorId, 2, kontoId, oeff.box, oeff.sign, zugang2.versiegelt)),
      'zugangInhalt': hex(verbinden([
        Uint8List.fromList([formatVersion]), uuidBytes(tresorId), u32(2), uuidBytes(kontoId), neuSchl,
      ])),
    },
    'dienst': {
      'kontoId': dienstId,
      'geheimnis': hex(folge(0x33, 32)),
      'boxPublic': hex(dienst.boxPublic),
      'signPublic': hex(dienst.signPublic),
      'signatur': hex(dienstOeff.signatur),
      'adminKonto': kontoId,
      'signText': hex(verbinden([Krypto.zusatzdaten('dienstschluessel', [dienstId, kontoId]), dienst.boxPublic, dienst.signPublic])),
      'bestaetigung': hex(bestaetigung),
      'kontoSub': {
        'sub': kontoSub,
        'signText': hex(verbinden([Krypto.zusatzdaten(Krypto.zweckKontoSub, [dienstId, kontoId, kontoSub]), dienst.boxPublic, dienst.signPublic])),
        'bestaetigung': hex(bestaetigungSub),
      },
      'widerruf': {
        'zeit': widerrufZeit,
        'signText': hex(verbinden([Krypto.zusatzdaten(Krypto.zweckWiderruf, [dienstId, kontoId, widerrufZeit]), dienst.boxPublic, dienst.signPublic])),
        'signatur': hex(widerruf),
      },
      'widerrufZurueck': {
        'zeit': zurueckZeit,
        'signText': hex(verbinden([Krypto.zusatzdaten(Krypto.zweckWiderrufZurueck, [dienstId, kontoId, zurueckZeit]), dienst.boxPublic, dienst.signPublic])),
        'signatur': hex(zurueck),
      },
    },
    'kontoHuelle': {
      'geraetId': geraetId,
      'serverHaelfte': hex(serverHaelfte),
      'nonce': hex(nonceHuelle),
      'aad': utf8.decode(Krypto.zusatzdaten('konto-huelle', [kontoId, geraetId])),
      'innen': hex(huelleInnen),
      'geraetAad': utf8.decode(Krypto.kontoHuelleGeraetAad(kontoId, geraetId)),
    },
    'freigabe': {
      'freigabeId': freigabeId,
      'seed': hex(freigabeSeed),
      'boxPublic': hex(freigabePaar.publicKey),
      'kommitment': hex(k.freigabeKommitment(freigabeId, freigabePaar.publicKey)),
      'zufall': hex(freigabeZufall),
      'code': k.freigabeCode(freigabeId, freigabePaar.publicKey, freigabeZufall),
      'inhalt': hex(verbinden([Uint8List.fromList([formatVersion]), uuidBytes(freigabeId), uuidBytes(kontoId), geheimnis])),
      'versiegelt': hex(freigabeVersiegelt),
    },
    'einladung': {
      'tresorId': tresorId,
      'kontoId': dienstId,
      'vonKonto': kontoId,
      'rolle': 'bearbeiten',
      'zeit': einladungZeit,
      'signText': hex(Krypto.einladungText(tresorId, dienstId, 'bearbeiten', einladungZeit, dienst.boxPublic, dienst.signPublic)),
      'signatur': hex(einladung),
    },
  };
  if (warteschlange.isNotEmpty) throw StateError('Zufall nicht aufgebraucht');
  File('test/testvektoren.json').writeAsStringSync('${const JsonEncoder.withIndent('  ').convert(vektoren)}\n');
  stdout.writeln('test/testvektoren.json geschrieben');
}
