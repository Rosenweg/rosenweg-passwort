// SPDX-License-Identifier: GPL-3.0-or-later
//
// Krypto-Schicht des Rosenweg-Passwortmanagers. Nur Bausteine aus libsodium,
// keine eigenen Verfahren. Das Format ist in docs/krypto.md beschrieben; jede
// Änderung daran braucht eine neue Formatversion und neue Testvektoren.
import 'dart:convert';
import 'dart:typed_data';

import 'package:sodium/sodium_sumo.dart';

import 'kodierung.dart';

/// Formatversion aller Umschläge und Zusatzdaten.
const formatVersion = 1;

/// Präfix der Zusatzdaten (AAD) und signierten Texte.
const _praefix = 'rwpw1';

/// Kontext für crypto_kdf (genau 8 Zeichen).
const _kdfKonto = 'rwkonto1';
const _kdfPasskey = 'rwpasky1';

/// Entschlüsseln oder Prüfen fehlgeschlagen: falscher Schlüssel, veränderte
/// Daten oder vertauschte IDs. Bewusst ohne Einzelheiten.
class KryptoFehler implements Exception {
  KryptoFehler(this.meldung);
  final String meldung;
  @override
  String toString() => 'KryptoFehler: $meldung';
}

/// Argon2id-Parameter für den Wiederherstellungscode. Der Code hat 128 Bit
/// Zufall, darum reicht ein mittlerer Aufwand; die Werte liegen beim Konto,
/// damit sie später erhöht werden können.
class Argon2Parameter {
  const Argon2Parameter({required this.ops, required this.mem});
  final int ops;
  final int mem;

  static const standard = Argon2Parameter(ops: 3, mem: 64 * 1024 * 1024);

  Map<String, Object> toJson() => {'ops': ops, 'mem': mem};
  factory Argon2Parameter.fromJson(Map<String, Object?> j) =>
      Argon2Parameter(ops: j['ops'] as int, mem: j['mem'] as int);
}

/// Das Kontoschlüsselpaar: X25519 (Verschlüsseln) und Ed25519 (Signieren),
/// beide aus einem 32-Byte-Kontogeheimnis abgeleitet. Nur das Geheimnis wird
/// (verschlüsselt) gespeichert.
class Kontoschluessel {
  Kontoschluessel._(this.geheimnis, this.box, this.sign);

  final SecureKey geheimnis;
  final KeyPair box;
  final KeyPair sign;

  Uint8List get boxPublic => box.publicKey;
  Uint8List get signPublic => sign.publicKey;

  void vernichten() {
    geheimnis.dispose();
    box.secretKey.dispose();
    sign.secretKey.dispose();
  }
}

/// Öffentliche Schlüssel eines Kontos, wie sie der Server ausliefert.
class OeffentlicheSchluessel {
  const OeffentlicheSchluessel({required this.kontoId, required this.box, required this.sign, required this.signatur});
  final String kontoId;
  final Uint8List box;
  final Uint8List sign;

  /// Ed25519-Signatur des Kontos über seine eigenen Schlüssel.
  final Uint8List signatur;
}

/// Was bei der Einrichtung beim Server landet (alles ausser [code]).
class Einrichtung {
  Einrichtung({
    required this.schluessel,
    required this.code,
    required this.oeffentlich,
    required this.wiederherstellung,
  });

  final Kontoschluessel schluessel;

  /// Wiederherstellungscode zum Ausdrucken – NIE an den Server.
  final String code;
  final OeffentlicheSchluessel oeffentlich;
  final Wiederherstellung wiederherstellung;
}

/// Kontogeheimnis, verschlüsselt mit dem Schlüssel aus dem Wiederherstellungscode.
class Wiederherstellung {
  const Wiederherstellung({required this.salz, required this.parameter, required this.umschlag});
  final Uint8List salz;
  final Argon2Parameter parameter;
  final Uint8List umschlag;
}

/// Tresorschlüssel für ein Mitglied: versiegelt mit dessen X25519-Schlüssel und
/// signiert von dem Konto, das den Zugriff gegeben hat.
///
/// [signatur] (Format 1) deckt Tresor, Version, Konto-ID des Empfängers und den
/// versiegelten Kasten ab, aber nicht, AN WELCHEN Schlüssel versiegelt wurde.
/// [bindung] (Format 2, ab App 0.6.2) signiert zusätzlich die öffentlichen
/// Schlüssel des Empfängers (box ‖ sign): Nur damit kann ein Dritter (z. B. beim
/// Schlüsselwechsel) prüfen, dass der Aussteller genau diesem Schlüssel Zugang gab.
/// Zugänge ohne [bindung] (ältere Apps) bleiben lesbar.
class TresorZugang {
  const TresorZugang({required this.versiegelt, required this.signatur, required this.vonKonto, this.bindung});
  final Uint8List versiegelt;
  final Uint8List signatur;
  final String vonKonto;
  final Uint8List? bindung;
}

/// Ein geöffneter Tresorschlüssel mit seiner Version.
class Tresorschluessel {
  Tresorschluessel(this.tresorId, this.version, this.schluessel);
  final String tresorId;
  final int version;
  final SecureKey schluessel;
  void vernichten() => schluessel.dispose();
}

class Krypto {
  /// [zufall] nur für Tests (Testvektoren); sonst libsodium randombytes.
  Krypto(this.sodium, {Uint8List Function(int laenge)? zufall})
    : _zufall = zufall ?? ((n) => sodium.randombytes.buf(n));

  final SodiumSumo sodium;
  final Uint8List Function(int) _zufall;

  Aead get _aead => sodium.crypto.aeadXChaCha20Poly1305IETF;

  Uint8List zufall(int n) => _zufall(n);
  String neueId() => uuidV4(_zufall(16));

  // ───────────────────────── Umschlag (AEAD) ─────────────────────────
  //
  // Format: 1 Byte Version | 24 Byte Nonce | Chiffrat mit 16 Byte Tag.
  // Die Zusatzdaten (AAD) sind 'rwpw1|<zweck>|<id>|<id>…' und werden NICHT
  // mitgespeichert: wer entschlüsselt, setzt sie aus dem Zusammenhang ein.
  // So kann der Server keinen Umschlag an eine andere Stelle verschieben.

  static Uint8List zusatzdaten(String zweck, List<Object> teile) =>
      utf8Bytes([_praefix, zweck, ...teile.map((t) => '$t')].join('|'));

  Uint8List verschluesseln(SecureKey schluessel, Uint8List klartext, Uint8List aad) {
    final nonce = _zufall(_aead.nonceBytes);
    final c = _aead.encrypt(message: klartext, nonce: nonce, key: schluessel, additionalData: aad);
    return verbinden([Uint8List.fromList([formatVersion]), nonce, c]);
  }

  Uint8List entschluesseln(SecureKey schluessel, Uint8List umschlag, Uint8List aad) {
    final n = _aead.nonceBytes;
    if (umschlag.length < 1 + n + _aead.aBytes || umschlag[0] != formatVersion) {
      throw KryptoFehler('Umschlag ungültig');
    }
    try {
      return _aead.decrypt(
        cipherText: umschlag.sublist(1 + n),
        nonce: umschlag.sublist(1, 1 + n),
        key: schluessel,
        additionalData: aad,
      );
    } on SodiumException {
      throw KryptoFehler('Entschlüsseln fehlgeschlagen');
    }
  }

  // ───────────────────────── Kontoschlüssel ─────────────────────────

  Kontoschluessel kontoschluesselAus(Uint8List geheimnis) {
    if (geheimnis.length != 32) throw KryptoFehler('Kontogeheimnis braucht 32 Bytes');
    final g = SecureKey.fromList(sodium, geheimnis);
    final boxSeed = sodium.crypto.kdf.deriveFromKey(masterKey: g, context: _kdfKonto, subkeyId: BigInt.one, subkeyLen: 32);
    final signSeed = sodium.crypto.kdf.deriveFromKey(masterKey: g, context: _kdfKonto, subkeyId: BigInt.two, subkeyLen: 32);
    try {
      return Kontoschluessel._(g, sodium.crypto.box.seedKeyPair(boxSeed), sodium.crypto.sign.seedKeyPair(signSeed));
    } finally {
      boxSeed.dispose();
      signSeed.dispose();
    }
  }

  Kontoschluessel neueKontoschluessel() => kontoschluesselAus(_zufall(32));

  Uint8List _schluesselText(String kontoId, Uint8List box, Uint8List sign) => signText('kontoschluessel', [kontoId], [box, sign]);

  OeffentlicheSchluessel oeffentlich(Kontoschluessel k, String kontoId) => OeffentlicheSchluessel(
    kontoId: kontoId,
    box: k.boxPublic,
    sign: k.signPublic,
    signatur: sodium.crypto.sign.detached(message: _schluesselText(kontoId, k.boxPublic, k.signPublic), secretKey: k.sign.secretKey),
  );

  /// Prüft die Selbstsignatur. Schützt nicht vor einem ganz falschen
  /// Schlüsselpaar – dafür gibt es den [pruefcode].
  void oeffentlichePruefen(OeffentlicheSchluessel o) {
    if (o.box.length != 32 || o.sign.length != 32) throw KryptoFehler('Schlüssel ungültig');
    final ok = sodium.crypto.sign.verifyDetached(
      message: _schluesselText(o.kontoId, o.box, o.sign),
      signature: o.signatur,
      publicKey: o.sign,
    );
    if (!ok) throw KryptoFehler('Signatur der Kontoschlüssel ungültig');
  }

  /// Prüfcode (Sicherheitsnummer): 6 Gruppen à 5 Ziffern aus dem Hash der
  /// öffentlichen Schlüssel. Zwei Personen vergleichen ihn beim Freischalten.
  String pruefcode(Uint8List box, Uint8List sign) {
    final h = sodium.crypto.genericHash(message: verbinden([zusatzdaten('pruefcode', const []), box, sign]), outLen: 30);
    final gruppen = <String>[];
    for (var i = 0; i < 30; i += 5) {
      var v = 0;
      for (var j = 0; j < 5; j++) {
        v = v * 256 + h[i + j];
      }
      gruppen.add((v % 100000).toString().padLeft(5, '0'));
    }
    return gruppen.join(' ');
  }

  /// Prüfcode zu öffentlichen Schlüsseln (Kurzform).
  String pruefcodeVon(OeffentlicheSchluessel o) => pruefcode(o.box, o.sign);

  /// Gleiche öffentliche Schlüssel (zeitkonstant verglichen)?
  bool gleicheSchluessel(OeffentlicheSchluessel a, Uint8List box, Uint8List sign) {
    if (a.box.length != box.length || a.sign.length != sign.length) return false;
    final boxGleich = sodium.memcmp(a.box, box);
    final signGleich = sodium.memcmp(a.sign, sign);
    return boxGleich && signGleich;
  }

  // ───────────────────────── Ablage (bekannte Schlüssel) ─────────────────────────
  //
  // Kleine private Ablage je Konto beim Server: die Liste der bekannten (und
  // per Prüfcode bestätigten) öffentlichen Schlüssel anderer Personen. Schlüssel:
  // crypto_kdf(Kontogeheimnis, id 3, "rwkonto1"). AAD bindet Konto und Version,
  // aufgefüllt auf 1024 Byte.

  static const ablageBlock = 1024;

  SecureKey ablageSchluessel(Kontoschluessel k) =>
      sodium.crypto.kdf.deriveFromKey(masterKey: k.geheimnis, context: _kdfKonto, subkeyId: BigInt.from(3), subkeyLen: 32);

  Uint8List ablageVerschluesseln(Kontoschluessel k, String kontoId, int version, Map<String, Object?> daten) {
    final s = ablageSchluessel(k);
    try {
      return verschluesseln(s, _gepolstert(utf8Bytes(jsonEncode(daten)), ablageBlock),
          zusatzdaten('ablage', [kontoId, version]));
    } finally {
      s.dispose();
    }
  }

  Map<String, Object?> ablageEntschluesseln(Kontoschluessel k, String kontoId, int version, Uint8List umschlag) {
    final s = ablageSchluessel(k);
    try {
      final roh = entschluesseln(s, umschlag, zusatzdaten('ablage', [kontoId, version]));
      final j = jsonDecode(utf8.decode(_ungepolstert(roh, ablageBlock)));
      if (j is! Map<String, Object?>) throw KryptoFehler('Ablage ist kein Objekt');
      return j;
    } finally {
      s.dispose();
    }
  }

  // ───────────────────────── Wiederherstellungscode ─────────────────────────
  //
  // 16 Byte Zufall → 26 Crockford-Zeichen, dazu 2 Prüfzeichen (10 Bit aus
  // BLAKE2b) = 28 Zeichen in 7 Vierergruppen.

  String codeAus(Uint8List bytes16) {
    if (bytes16.length != 16) throw KryptoFehler('Code braucht 16 Bytes');
    final daten = base32(bytes16);
    final h = sodium.crypto.genericHash(message: verbinden([zusatzdaten('code', const []), bytes16]), outLen: 16);
    final pruef = crockford[h[0] >> 3] + crockford[((h[0] & 7) << 2) | (h[1] >> 6)];
    final alle = daten + pruef;
    return [for (var i = 0; i < alle.length; i += 4) alle.substring(i, i + 4)].join('-');
  }

  /// Liest einen eingetippten Code (Gross/Klein, Leerzeichen und Striche egal).
  Uint8List codeLesen(String eingabe) {
    final t = eingabe.replaceAll(RegExp(r'[\s\-]'), '').toUpperCase();
    if (t.length != 28) throw FormatFehler('Der Code hat 28 Zeichen.');
    final bytes = ausBase32(t.substring(0, 26), 16);
    final normal = codeAus(bytes).replaceAll('-', '');
    if (base32Wert(t[26]) != base32Wert(normal[26]) || base32Wert(t[27]) != base32Wert(normal[27])) {
      throw FormatFehler('Der Code enthält einen Tippfehler.');
    }
    return bytes;
  }

  SecureKey codeSchluessel(Uint8List codeBytes, Uint8List salz, Argon2Parameter p) => sodium.crypto.pwhash.callRaw(
    outLen: 32,
    password: Int8List.fromList(codeBytes),
    salt: salz,
    opsLimit: p.ops,
    memLimit: p.mem,
    alg: CryptoPwhashAlgorithm.argon2id13,
  );

  Wiederherstellung wiederherstellungErstellen(
    Kontoschluessel k,
    String kontoId,
    Uint8List codeBytes, {
    Argon2Parameter parameter = Argon2Parameter.standard,
  }) {
    final salz = _zufall(sodium.crypto.pwhash.saltBytes);
    final s = codeSchluessel(codeBytes, salz, parameter);
    try {
      final umschlag = verschluesseln(s, k.geheimnis.extractBytes(), zusatzdaten('wiederherstellung', [kontoId]));
      return Wiederherstellung(salz: salz, parameter: parameter, umschlag: umschlag);
    } finally {
      s.dispose();
    }
  }

  Kontoschluessel wiederherstellen(Wiederherstellung w, String kontoId, String code) {
    final s = codeSchluessel(codeLesen(code), w.salz, w.parameter);
    try {
      return kontoschluesselAus(entschluesseln(s, w.umschlag, zusatzdaten('wiederherstellung', [kontoId])));
    } on KryptoFehler {
      throw KryptoFehler('Der Wiederherstellungscode passt nicht zu diesem Konto.');
    } finally {
      s.dispose();
    }
  }

  /// Ganze Einrichtung eines neuen Kontos.
  Einrichtung einrichten(String kontoId, {Argon2Parameter parameter = Argon2Parameter.standard}) {
    final k = neueKontoschluessel();
    final codeBytes = _zufall(16);
    return Einrichtung(
      schluessel: k,
      code: codeAus(codeBytes),
      oeffentlich: oeffentlich(k, kontoId),
      wiederherstellung: wiederherstellungErstellen(k, kontoId, codeBytes, parameter: parameter),
    );
  }

  // ───────────────────────── Signierte Anfragen ─────────────────────────
  //
  // Manche Änderungen am Konto signiert der Client mit dem Kontoschlüssel,
  // damit ein übernommenes authentik-Konto allein nichts anmelden kann.
  // Text: 'rwpw1|<zweck>|<teile…>' gefolgt von den Bytes in [anhang].

  static Uint8List signText(String zweck, List<Object> teile, [List<Uint8List> anhang = const []]) =>
      verbinden([zusatzdaten(zweck, teile), ...anhang]);

  Uint8List signieren(Kontoschluessel k, String zweck, List<Object> teile, [List<Uint8List> anhang = const []]) =>
      sodium.crypto.sign.detached(message: signText(zweck, teile, anhang), secretKey: k.sign.secretKey);

  /// Signatur zum Anmelden eines Geräts oder Passkeys beim Server.
  Uint8List geraetAnmeldungSignieren(Kontoschluessel k, String kontoId, String geraetId, String art, Uint8List umschlag,
          [Uint8List? credentialId]) =>
      signieren(k, 'geraet-anmelden', [kontoId, geraetId, art], [umschlag, credentialId ?? Uint8List(0)]);

  /// Signatur für einen neuen Wiederherstellungscode.
  Uint8List wiederherstellungSignieren(Kontoschluessel k, String kontoId, Wiederherstellung w) =>
      signieren(k, 'wiederherstellung-neu', [kontoId, w.parameter.ops, w.parameter.mem], [w.salz, w.umschlag]);

  // ───────────────────────── Geräte und Passkeys ─────────────────────────

  /// Kontogeheimnis für ein Gerät verschlüsseln. [geraeteSchluessel] liegt im
  /// Keystore/Schlüsselbund bzw. kommt aus dem Passkey ([passkeySchluessel]).
  Uint8List fuerGeraet(Kontoschluessel k, SecureKey geraeteSchluessel, String kontoId, String geraetId) =>
      verschluesseln(geraeteSchluessel, k.geheimnis.extractBytes(), zusatzdaten('geraet', [kontoId, geraetId]));

  Kontoschluessel vonGeraet(Uint8List umschlag, SecureKey geraeteSchluessel, String kontoId, String geraetId) =>
      kontoschluesselAus(entschluesseln(geraeteSchluessel, umschlag, zusatzdaten('geraet', [kontoId, geraetId])));

  /// Fester PRF-Eingabewert (WebAuthn-Erweiterung prf, «first»).
  Uint8List get passkeyPrfSalz =>
      sodium.crypto.genericHash(message: zusatzdaten('passkey-prf', const []), outLen: 32);

  /// Aus der PRF-Ausgabe (32 Bytes) den Geräteschlüssel ableiten.
  SecureKey passkeySchluessel(Uint8List prfAusgabe) {
    if (prfAusgabe.length != 32) throw KryptoFehler('PRF-Ausgabe braucht 32 Bytes');
    final m = SecureKey.fromList(sodium, prfAusgabe);
    try {
      return sodium.crypto.kdf.deriveFromKey(masterKey: m, context: _kdfPasskey, subkeyId: BigInt.one, subkeyLen: 32);
    } finally {
      m.dispose();
    }
  }

  SecureKey neuerSchluessel() => SecureKey.fromList(sodium, _zufall(32));

  // ───────────────────────── Konto-Hülle (Entsperren mit dem Rosenweg-Konto) ─────────────────────────
  //
  // Je Browser das Kontogeheimnis doppelt eingepackt: innen mit der
  // Serverhälfte (32 Byte Zufall, liegt nur beim Server, der sie nur bei
  // frischer authentik-Anmeldung herausgibt), aussen mit einem nicht
  // exportierbaren AES-GCM-Schlüssel des Browsers (WebCrypto, IndexedDB).
  // Hier nur die innere Schicht; die äussere macht die App mit WebCrypto,
  // Zusatzdaten [kontoHuelleGeraetAad].

  Uint8List kontoHuelleInnen(Kontoschluessel k, SecureKey serverHaelfte, String kontoId, String geraetId) =>
      verschluesseln(serverHaelfte, k.geheimnis.extractBytes(), zusatzdaten('konto-huelle', [kontoId, geraetId]));

  Kontoschluessel vonKontoHuelle(Uint8List innen, SecureKey serverHaelfte, String kontoId, String geraetId) =>
      kontoschluesselAus(entschluesseln(serverHaelfte, innen, zusatzdaten('konto-huelle', [kontoId, geraetId])));

  /// Zusatzdaten der äusseren Schicht (AES-GCM im Browser).
  static Uint8List kontoHuelleGeraetAad(String kontoId, String geraetId) => zusatzdaten('konto-huelle-geraet', [kontoId, geraetId]);

  // ───────────────────────── Freigabe neuer Geräte ─────────────────────────
  //
  // Das neue Gerät erzeugt ein kurzlebiges X25519-Paar und legt zuerst nur ein
  // Kommitment darauf vor. Das offene Gerät antwortet mit eigenem Zufall; erst
  // dann zeigt das neue Gerät den öffentlichen Schlüssel. Der Prüfcode hängt an
  // beidem: Ein Server, der dazwischen sitzt, muss sich auf einen Schlüssel
  // festlegen, bevor er den Zufall kennt, und kann so nicht gezielt einen
  // passenden Code suchen (Erfolg je Versuch 1:1 000 000).

  KeyPair freigabePaar() {
    final seed = SecureKey.fromList(sodium, _zufall(32));
    try {
      return sodium.crypto.box.seedKeyPair(seed);
    } finally {
      seed.dispose();
    }
  }

  Uint8List freigabeKommitment(String freigabeId, Uint8List boxPublic) =>
      sodium.crypto.genericHash(message: verbinden([zusatzdaten('freigabe-kommitment', [freigabeId]), boxPublic]), outLen: 32);

  bool freigabeKommitmentPasst(String freigabeId, Uint8List boxPublic, Uint8List kommitment) {
    if (boxPublic.length != 32 || kommitment.length != 32) return false;
    final gleich = sodium.memcmp(freigabeKommitment(freigabeId, boxPublic), kommitment);
    return gleich;
  }

  /// Prüfcode der Freigabe: 6 Ziffern («123 456»), beide Geräte zeigen ihn.
  String freigabeCode(String freigabeId, Uint8List boxPublic, Uint8List zufall) {
    if (boxPublic.length != 32 || zufall.length != 32) throw KryptoFehler('Freigabe ungültig');
    final h = sodium.crypto.genericHash(message: verbinden([zusatzdaten('freigabe-code', [freigabeId]), boxPublic, zufall]), outLen: 16);
    var v = 0;
    for (var j = 0; j < 5; j++) {
      v = v * 256 + h[j];
    }
    final z = (v % 1000000).toString().padLeft(6, '0');
    return '${z.substring(0, 3)} ${z.substring(3)}';
  }

  Uint8List _freigabeInhalt(String freigabeId, String kontoId, Uint8List geheimnis) =>
      verbinden([Uint8List.fromList([formatVersion]), uuidBytes(freigabeId), uuidBytes(kontoId), geheimnis]);

  /// Offenes Gerät: Kontogeheimnis an den Schlüssel des neuen Geräts versiegeln.
  Uint8List freigabeVersiegeln(Kontoschluessel k, String freigabeId, String kontoId, Uint8List boxPublic) {
    if (boxPublic.length != 32) throw KryptoFehler('Schlüssel ungültig');
    return sodium.crypto.box.seal(message: _freigabeInhalt(freigabeId, kontoId, k.geheimnis.extractBytes()), publicKey: boxPublic);
  }

  /// Neues Gerät: öffnen und Freigabe-ID und Konto prüfen. Ob die Schlüssel zum
  /// Konto passen, prüft der Aufrufer (wie nach dem Wiederherstellungscode).
  Kontoschluessel freigabeOeffnen(KeyPair paar, Uint8List versiegelt, String freigabeId, String kontoId) {
    final Uint8List inhalt;
    try {
      inhalt = sodium.crypto.box.sealOpen(cipherText: versiegelt, publicKey: paar.publicKey, secretKey: paar.secretKey);
    } on SodiumException {
      throw KryptoFehler('Freigabe lässt sich nicht öffnen');
    }
    final kopf = _freigabeInhalt(freigabeId, kontoId, Uint8List(0));
    if (inhalt.length != kopf.length + 32) throw KryptoFehler('Freigabe gehört nicht zu diesem Konto');
    final kopfGleich = sodium.memcmp(inhalt.sublist(0, kopf.length), kopf);
    if (!kopfGleich) throw KryptoFehler('Freigabe gehört nicht zu diesem Konto');
    return kontoschluesselAus(inhalt.sublist(kopf.length));
  }

  // ───────────────────────── Tresore ─────────────────────────

  Tresorschluessel neuerTresorschluessel(String tresorId, int version) =>
      Tresorschluessel(tresorId, version, neuerSchluessel());

  /// Klartext im versiegelten Kasten: Version | Tresor-ID | Schlüsselversion |
  /// Konto-ID des Empfängers | Schlüssel. So kann der Server einen Zugang nicht
  /// einem anderen Tresor, einer anderen Version oder Person unterschieben.
  Uint8List _zugangInhalt(String tresorId, int version, String fuerKonto, Uint8List schluessel) => verbinden([
    Uint8List.fromList([formatVersion]),
    uuidBytes(tresorId),
    u32(version),
    uuidBytes(fuerKonto),
    schluessel,
  ]);

  Uint8List _zugangSignText(String tresorId, int version, String fuerKonto, Uint8List versiegelt) =>
      signText('tresorzugang', [tresorId, version, fuerKonto], [versiegelt]);

  /// Format 2 (Empfängerbindung): 'rwpw1|tresorzugang2|<tresor>|<version>|<konto>'
  /// ‖ box ‖ sign des Empfängers ‖ versiegelt.
  static Uint8List zugangBindungText(String tresorId, int version, String fuerKonto, Uint8List box, Uint8List sign, Uint8List versiegelt) =>
      signText('tresorzugang2', [tresorId, version, fuerKonto], [box, sign, versiegelt]);

  /// Hat [signierer] den Zugang [versiegelt] in Version [version] genau an die
  /// Schlüssel [empfaenger] ausgestellt (Format 2)? Ohne [bindung] immer false.
  bool zugangBindungPruefen({
    required String tresorId,
    required int version,
    required OeffentlicheSchluessel empfaenger,
    required Uint8List versiegelt,
    required Uint8List? bindung,
    required OeffentlicheSchluessel signierer,
  }) {
    if (bindung == null || bindung.length != 64 || signierer.sign.length != 32) return false;
    if (empfaenger.box.length != 32 || empfaenger.sign.length != 32) return false;
    try {
      return sodium.crypto.sign.verifyDetached(
        message: zugangBindungText(tresorId, version, empfaenger.kontoId, empfaenger.box, empfaenger.sign, versiegelt),
        signature: bindung,
        publicKey: signierer.sign,
      );
    } on SodiumException {
      return false;
    }
  }

  // ───────────────────────── Einladung (achte Prüfung, G1) ─────────────────────────
  //
  // Wer eine Person in einen Gruppentresor aufnimmt, signiert mit seinem
  // Kontoschlüssel: 'rwpw1|einladung|<tresor>|<konto>|<rolle>|<zeit>' ‖ box ‖ sign
  // der eingeladenen Person (zeit = Unix-Sekunden). Ohne gültige Einladung eines
  // Ausstellers, dem die App für diesen Tresor vertraut, schaltet sie niemanden
  // automatisch frei.

  static Uint8List einladungText(String tresorId, String kontoId, String rolle, int zeit, Uint8List box, Uint8List sign) {
    if (rolle.isEmpty || rolle.contains('|')) throw KryptoFehler('Ungültige Rolle');
    if (zeit < 0) throw KryptoFehler('Ungültige Zeit');
    return signText('einladung', [tresorId, kontoId, rolle, zeit], [box, sign]);
  }

  /// Einladung für die Schlüssel [o] in Tresor [tresorId] signieren.
  Uint8List einladungSignieren(Kontoschluessel k, String tresorId, OeffentlicheSchluessel o, String rolle, int zeit) {
    oeffentlichePruefen(o);
    return sodium.crypto.sign.detached(
      message: einladungText(tresorId, o.kontoId, rolle, zeit, o.box, o.sign),
      secretKey: k.sign.secretKey,
    );
  }

  /// Hat [aussteller] genau diese Schlüssel [o] in Tresor [tresorId] eingeladen?
  bool einladungPruefen(OeffentlicheSchluessel aussteller, String tresorId, OeffentlicheSchluessel o, String rolle, int zeit, Uint8List signatur) {
    if (signatur.length != 64 || aussteller.sign.length != 32 || o.box.length != 32 || o.sign.length != 32) return false;
    try {
      return sodium.crypto.sign.verifyDetached(
        message: einladungText(tresorId, o.kontoId, rolle, zeit, o.box, o.sign),
        signature: signatur,
        publicKey: aussteller.sign,
      );
    } on SodiumException {
      return false;
    } on KryptoFehler {
      return false;
    }
  }

  TresorZugang zugangErstellen({
    required Tresorschluessel tresor,
    required OeffentlicheSchluessel fuer,
    required Kontoschluessel von,
    required String vonKonto,
  }) {
    oeffentlichePruefen(fuer);
    final versiegelt = sodium.crypto.box.seal(
      message: _zugangInhalt(tresor.tresorId, tresor.version, fuer.kontoId, tresor.schluessel.extractBytes()),
      publicKey: fuer.box,
    );
    final signatur = sodium.crypto.sign.detached(
      message: _zugangSignText(tresor.tresorId, tresor.version, fuer.kontoId, versiegelt),
      secretKey: von.sign.secretKey,
    );
    final bindung = sodium.crypto.sign.detached(
      message: zugangBindungText(tresor.tresorId, tresor.version, fuer.kontoId, fuer.box, fuer.sign, versiegelt),
      secretKey: von.sign.secretKey,
    );
    return TresorZugang(versiegelt: versiegelt, signatur: signatur, vonKonto: vonKonto, bindung: bindung);
  }

  /// Öffnet den eigenen Zugang. [signierer] = öffentliche Schlüssel des Kontos,
  /// das ihn ausgestellt hat (beim persönlichen Tresor das eigene).
  Tresorschluessel zugangOeffnen({
    required TresorZugang zugang,
    required String tresorId,
    required int version,
    required Kontoschluessel ich,
    required String meinKonto,
    required OeffentlicheSchluessel signierer,
  }) {
    if (signierer.kontoId != zugang.vonKonto) throw KryptoFehler('Zugang von unerwartetem Konto');
    final ok = sodium.crypto.sign.verifyDetached(
      message: _zugangSignText(tresorId, version, meinKonto, zugang.versiegelt),
      signature: zugang.signatur,
      publicKey: signierer.sign,
    );
    if (!ok) throw KryptoFehler('Signatur des Tresorzugangs ungültig');
    // Format 2: Liegt eine Bindung bei, muss sie genau meine Schlüssel nennen.
    if (zugang.bindung != null &&
        !zugangBindungPruefen(
            tresorId: tresorId,
            version: version,
            empfaenger: OeffentlicheSchluessel(kontoId: meinKonto, box: ich.boxPublic, sign: ich.signPublic, signatur: Uint8List(0)),
            versiegelt: zugang.versiegelt,
            bindung: zugang.bindung,
            signierer: signierer)) {
      throw KryptoFehler('Empfängerbindung des Tresorzugangs ungültig');
    }
    final Uint8List inhalt;
    try {
      inhalt = sodium.crypto.box.sealOpen(cipherText: zugang.versiegelt, publicKey: ich.boxPublic, secretKey: ich.box.secretKey);
    } on SodiumException {
      throw KryptoFehler('Tresorzugang lässt sich nicht öffnen');
    }
    final erwartet = _zugangInhalt(tresorId, version, meinKonto, Uint8List(0));
    if (inhalt.length != erwartet.length + 32) throw KryptoFehler('Tresorzugang gehört nicht zu diesem Tresor');
    final kopfGleich = sodium.memcmp(inhalt.sublist(0, erwartet.length), erwartet);
    if (!kopfGleich) {
      throw KryptoFehler('Tresorzugang gehört nicht zu diesem Tresor');
    }
    return Tresorschluessel(tresorId, version, SecureKey.fromList(sodium, inhalt.sublist(erwartet.length)));
  }

  Uint8List tresornameVerschluesseln(Tresorschluessel t, String name) =>
      verschluesseln(t.schluessel, _gepolstert(utf8Bytes(name), 64), zusatzdaten('tresorname', [t.tresorId, t.version]));

  String tresornameEntschluesseln(Tresorschluessel t, Uint8List umschlag) => utf8.decode(
    _ungepolstert(entschluesseln(t.schluessel, umschlag, zusatzdaten('tresorname', [t.tresorId, t.version])), 64),
  );

  // ───────────────────────── Schlüsselwechsel ─────────────────────────
  //
  // Nach dem Entfernen eines Mitglieds: neuer Tresorschlüssel mit Version + 1,
  // neue Zugänge für alle verbleibenden Mitglieder, alle Einträge und der Name
  // neu verschlüsselt. Umgeschlüsselt wird der aufgefüllte Klartext Byte für
  // Byte, damit Felder neuerer App-Versionen unverändert bleiben.

  /// Eintrag von [alt] auf [neu] umschlüsseln (gleicher Tresor, neue Version).
  Uint8List eintragUmschluesseln(Tresorschluessel alt, Tresorschluessel neu, String eintragId, Uint8List umschlag) {
    if (alt.tresorId != neu.tresorId || neu.version <= alt.version) throw KryptoFehler('Schlüsselwechsel nur vorwärts');
    final roh = entschluesseln(alt.schluessel, umschlag, zusatzdaten('eintrag', [alt.tresorId, eintragId, alt.version]));
    try {
      return verschluesseln(neu.schluessel, roh, zusatzdaten('eintrag', [neu.tresorId, eintragId, neu.version]));
    } finally {
      roh.fillRange(0, roh.length, 0);
    }
  }

  // ───────────────────────── Tresor-Dienst ─────────────────────────
  //
  // Verwaltete AD-Tresore: Den Tresorschlüssel hält ein eigener Dienst mit
  // eigenem Kontoschlüssel. Ein Admin bestätigt dessen öffentliche Schlüssel
  // einmal mit seinem Kontoschlüssel. Die Apps nehmen Zugänge vom Dienst nur
  // an, wenn diese Bestätigung von einem Admin stammt, dem sie vertrauen.
  // Text: 'rwpw1|<zweck>|<bestätigtes Konto>|<Admin-Konto>' ‖ box ‖ sign.

  // Dieselbe Bestätigung braucht es, wenn sich der Kontoschlüssel eines
  // Mitglieds ändert, dem der Dienst schon einmal Zugang gegeben hat (Konto
  // zurückgesetzt): Zweck 'kontoschluessel-bestaetigt'.

  static const zweckDienst = 'dienstschluessel';
  static const zweckKonto = 'kontoschluessel-bestaetigt';

  Uint8List _bestaetigungText(String zweck, String konto, String adminKonto, Uint8List box, Uint8List sign) {
    if (zweck != zweckDienst && zweck != zweckKonto) throw KryptoFehler('Unbekannter Zweck');
    return signText(zweck, [konto, adminKonto], [box, sign]);
  }

  /// Ein Admin bestätigt öffentliche Schlüssel (des Dienstes oder eines Mitglieds).
  Uint8List schluesselBestaetigen(Kontoschluessel admin, String adminKonto, OeffentlicheSchluessel o, {String zweck = zweckDienst}) {
    oeffentlichePruefen(o);
    return sodium.crypto.sign.detached(
      message: _bestaetigungText(zweck, o.kontoId, adminKonto, o.box, o.sign),
      secretKey: admin.sign.secretKey,
    );
  }

  /// Stimmt die Bestätigung dieser Schlüssel durch dieses Admin-Konto?
  bool bestaetigungPruefen(OeffentlicheSchluessel admin, OeffentlicheSchluessel o, Uint8List signatur, {String zweck = zweckDienst}) {
    if (signatur.length != 64 || admin.sign.length != 32) return false;
    return sodium.crypto.sign.verifyDetached(
      message: _bestaetigungText(zweck, o.kontoId, admin.kontoId, o.box, o.sign),
      signature: signatur,
      publicKey: admin.sign,
    );
  }

  // Seit der fünften Prüfung (12/2026) bindet die Bestätigung des Schlüssels einer
  // Person auch den authentik-sub: Zweck 'kontoschluessel-bestaetigt2',
  // Text 'rwpw1|kontoschluessel-bestaetigt2|<Konto>|<Admin-Konto>|<sub>' ‖ box ‖ sign.
  // Der Tresor-Dienst ordnet ein neues Konto damit nicht mehr dem sub zu, den der
  // Server gerade meldet, sondern dem, den der Admin bestätigt hat. Neue
  // Bestätigungen von Personen nur noch in diesem Format; alte bleiben prüfbar.

  static const zweckKontoSub = 'kontoschluessel-bestaetigt2';

  Uint8List _kontoBestaetigungText(String konto, String adminKonto, String sub, Uint8List box, Uint8List sign) {
    if (sub.isEmpty) throw KryptoFehler('Bestätigung ohne sub');
    return signText(zweckKontoSub, [konto, adminKonto, sub], [box, sign]);
  }

  /// Ein Admin bestätigt die Schlüssel einer Person zusammen mit ihrem authentik-sub.
  Uint8List kontoBestaetigen(Kontoschluessel admin, String adminKonto, OeffentlicheSchluessel o, String sub) {
    oeffentlichePruefen(o);
    return sodium.crypto.sign.detached(
      message: _kontoBestaetigungText(o.kontoId, adminKonto, sub, o.box, o.sign),
      secretKey: admin.sign.secretKey,
    );
  }

  /// Stimmt die sub-gebundene Bestätigung dieser Schlüssel durch dieses Admin-Konto?
  bool kontoBestaetigungPruefen(OeffentlicheSchluessel admin, OeffentlicheSchluessel o, String sub, Uint8List signatur) {
    if (signatur.length != 64 || admin.sign.length != 32 || sub.isEmpty) return false;
    return sodium.crypto.sign.verifyDetached(
      message: _kontoBestaetigungText(o.kontoId, admin.kontoId, sub, o.box, o.sign),
      signature: signatur,
      publicKey: admin.sign,
    );
  }

  // Seit der achten Prüfung (12/2026) widerruft ein Admin eine Bestätigung (den
  // Tresor-Dienst oder den Schlüssel einer Person) nur noch mit frischer Anmeldung
  // und Signatur, ebenso nimmt er einen Widerruf des Dienstes zurück:
  //   'rwpw1|bestaetigung-widerruf|<Konto>|<Admin-Konto>|<zeit>' ‖ box ‖ sign
  //   'rwpw1|bestaetigung-widerruf-zurueck|<Konto>|<Admin-Konto>|<zeit>' ‖ box ‖ sign
  // zeit = ISO 8601 (UTC) des Admins. Der Tresor-Dienst prüft sie selbst gegen seine
  // verankerten Admin-Schlüssel; ein Widerruf ohne gültige Signatur gilt dort nicht.

  static const zweckWiderruf = 'bestaetigung-widerruf';
  static const zweckWiderrufZurueck = 'bestaetigung-widerruf-zurueck';

  Uint8List _widerrufText(String zweck, String konto, String adminKonto, String zeit, Uint8List box, Uint8List sign) {
    if (zweck != zweckWiderruf && zweck != zweckWiderrufZurueck) throw KryptoFehler('Unbekannter Zweck');
    if (zeit.isEmpty || zeit.contains('|')) throw KryptoFehler('Widerruf ohne gültige Zeit');
    return signText(zweck, [konto, adminKonto, zeit], [box, sign]);
  }

  /// Ein Admin widerruft die Bestätigung dieser Schlüssel ([zurueck]: nimmt den Widerruf zurück).
  Uint8List widerrufSignieren(Kontoschluessel admin, String adminKonto, OeffentlicheSchluessel o, String zeit, {bool zurueck = false}) {
    oeffentlichePruefen(o);
    return sodium.crypto.sign.detached(
      message: _widerrufText(zurueck ? zweckWiderrufZurueck : zweckWiderruf, o.kontoId, adminKonto, zeit, o.box, o.sign),
      secretKey: admin.sign.secretKey,
    );
  }

  /// Stimmt der Widerruf (bzw. die Rücknahme) dieser Schlüssel durch dieses Admin-Konto?
  bool widerrufPruefen(OeffentlicheSchluessel admin, OeffentlicheSchluessel o, String zeit, Uint8List signatur, {bool zurueck = false}) {
    if (signatur.length != 64 || admin.sign.length != 32 || zeit.isEmpty || zeit.contains('|')) return false;
    return sodium.crypto.sign.verifyDetached(
      message: _widerrufText(zurueck ? zweckWiderrufZurueck : zweckWiderruf, o.kontoId, admin.kontoId, zeit, o.box, o.sign),
      signature: signatur,
      publicKey: admin.sign,
    );
  }

  // ───────────────────────── Einträge ─────────────────────────
  //
  // Alle Felder eines Eintrags als ein JSON-Paket, auf 256 Bytes aufgefüllt
  // (der Server sieht nur ungefähre Grössen), mit dem Tresorschlüssel
  // verschlüsselt. AAD: Tresor-ID, Eintrags-ID, Schlüsselversion.

  static const eintragBlock = 256;

  Uint8List eintragVerschluesseln(Tresorschluessel t, String eintragId, Map<String, Object?> daten) => verschluesseln(
    t.schluessel,
    _gepolstert(utf8Bytes(jsonEncode(daten)), eintragBlock),
    zusatzdaten('eintrag', [t.tresorId, eintragId, t.version]),
  );

  Map<String, Object?> eintragEntschluesseln(Tresorschluessel t, String eintragId, Uint8List umschlag) {
    final roh = entschluesseln(t.schluessel, umschlag, zusatzdaten('eintrag', [t.tresorId, eintragId, t.version]));
    final j = jsonDecode(utf8.decode(_ungepolstert(roh, eintragBlock)));
    if (j is! Map<String, Object?>) throw KryptoFehler('Eintrag ist kein Objekt');
    return j;
  }

  Uint8List _gepolstert(Uint8List b, int block) => sodium.pad(b, block);
  Uint8List _ungepolstert(Uint8List b, int block) {
    try {
      return sodium.unpad(b, block);
    } on SodiumException {
      throw KryptoFehler('Auffüllung ungültig');
    }
  }
}
