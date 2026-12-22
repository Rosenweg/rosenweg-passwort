// SPDX-License-Identifier: GPL-3.0-or-later
//
// Geteilte Rosenweg-Telefone (Etappe 3e).
//
// Auf einem geteilten Telefon (Rosenweg Gerät ist da) meldet sich die Person nur
// in Rosenweg Gerät an. Die App holt sich dort ein kurzes Token der Anlage
// (AnlageProvider «passwort_token», PBX-API, 300 s) und ist damit beim Server
// angemeldet – kein zweiter Login. Entsperrt wird mit der persönlichen PIN aus
// Rosenweg Gerät, nicht mit der Bildschirmsperre des Handys:
//
//   P      = Argon2id(PIN, Salz 16, ops, mem)
//   N      = crypto_kdf(P, id 1, "rwpwpin1")      PIN-Nachweis (an den Server, er speichert SHA-256)
//   T      = crypto_kdf(P, id 2, "rwpwpin1")      PIN-Teil (verlässt das Telefon nie)
//   K      = BLAKE2b-256(Schlüssel S, 'rwpw1|geteilt-schluessel|<kontoId>|<geraetId>' ‖ T)
//   innen  = Umschlag(K, G, AAD 'geteilt-huelle|<kontoId>|<geraetId>')
//   aussen = 1 ‖ IV (12) ‖ AES-256-GCM(Keystore-Schlüssel des Telefons, innen,
//            AAD 'rwpw1|geteilt-geraet|<kontoId>|<geraetId>')
//
// S (Serverhälfte) gibt der Server nur gegen N heraus und zählt Fehlversuche
// (5, dann frische authentik-Anmeldung). Format und Gründe: docs/krypto.md und
// docs/sicherheit.md, «Geteilte Telefone».
import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:sodium/sodium_sumo.dart';

import 'anmeldung.dart';
import 'argon2_grenzen.dart';

/// Kontext für crypto_kdf der PIN (genau 8 Zeichen).
const _kdfPin = 'rwpwpin1';

/// Was die PIN ergibt: Nachweis für den Server und Teil des inneren Schlüssels.
class PinSchluessel {
  PinSchluessel(this.nachweis, this.teil);
  final Uint8List nachweis;
  final SecureKey teil;
  void vernichten() {
    nachweis.fillRange(0, nachweis.length, 0);
    teil.dispose();
  }
}

/// Die PIN-Hülle eines geteilten Telefons (nur libsodium; die äussere Schicht macht der Keystore).
class GeteiltKrypto {
  GeteiltKrypto(this.krypto);
  final Krypto krypto;
  SodiumSumo get _s => krypto.sodium;

  /// Argon2-Parameter für neue PINs: wie beim Wiederherstellungscode (ops 3, 64 MiB).
  static const standard = Argon2Parameter.standard;

  /// Nur Ziffern, 4 bis 12 (wie die PIN in Rosenweg Gerät).
  static bool pinGueltig(String pin) => RegExp(r'^[0-9]{4,12}$').hasMatch(pin);

  PinSchluessel pinSchluessel(String pin, Uint8List salz, Argon2Parameter p) {
    // Nie mit schwachen Parametern (achte Prüfung P1), auch wenn ein Aufrufer sie durchreicht.
    Argon2Grenzen.pruefen(p, wofuer: 'die PIN');
    final roh = _s.crypto.pwhash.callRaw(
      outLen: 32,
      password: Int8List.fromList(utf8.encode(pin)),
      salt: salz,
      opsLimit: p.ops,
      memLimit: p.mem,
      alg: CryptoPwhashAlgorithm.argon2id13,
    );
    try {
      final n = _s.crypto.kdf.deriveFromKey(masterKey: roh, context: _kdfPin, subkeyId: BigInt.one, subkeyLen: 32);
      final t = _s.crypto.kdf.deriveFromKey(masterKey: roh, context: _kdfPin, subkeyId: BigInt.two, subkeyLen: 32);
      final nachweis = n.extractBytes();
      n.dispose();
      return PinSchluessel(nachweis, t);
    } finally {
      roh.dispose();
    }
  }

  SecureKey innenSchluessel(SecureKey serverHaelfte, SecureKey teil, String kontoId, String geraetId) {
    final t = teil.extractBytes();
    try {
      return SecureKey.fromList(
        _s,
        _s.crypto.genericHash(
          message: verbinden([Krypto.zusatzdaten('geteilt-schluessel', [kontoId, geraetId]), t]),
          outLen: 32,
          key: serverHaelfte,
        ),
      );
    } finally {
      t.fillRange(0, t.length, 0);
    }
  }

  static Uint8List innenAad(String kontoId, String geraetId) => Krypto.zusatzdaten('geteilt-huelle', [kontoId, geraetId]);
  static Uint8List aussenAad(String kontoId, String geraetId) => Krypto.zusatzdaten('geteilt-geraet', [kontoId, geraetId]);

  Uint8List innen(Kontoschluessel k, SecureKey schluessel, String kontoId, String geraetId) =>
      krypto.verschluesseln(schluessel, k.geheimnis.extractBytes(), innenAad(kontoId, geraetId));

  Kontoschluessel oeffnen(Uint8List innen, SecureKey schluessel, String kontoId, String geraetId) =>
      krypto.kontoschluesselAus(krypto.entschluesseln(schluessel, innen, innenAad(kontoId, geraetId)));
}

/// Fehler von Rosenweg Gerät (zu alt, Anlage weg, nicht eingerichtet).
class GeraetFehler implements Exception {
  GeraetFehler(this.meldung);
  final String meldung;
  @override
  String toString() => meldung;
}

/// Token der Anlage für den Passwortmanager.
class AnlageToken {
  const AnlageToken({required this.token, required this.bis, required this.sitzung});
  final String token;
  final DateTime bis;

  /// Marke der Anmeldung am Telefon: wechselt mit jeder An- und Abmeldung.
  final String sitzung;
}

/// Was die App vom geteilten Telefon braucht (Android: Rosenweg Gerät und
/// Keystore über den Kanal; Tests: im Speicher).
abstract class GeteiltesTelefon {
  /// Name des Telefons für die Geräteliste (z. B. «Geteiltes Telefon 201»).
  String get name;

  /// Token der gerade angemeldeten Person; null = niemand angemeldet.
  /// Wirft [GeraetFehler].
  Future<AnlageToken?> token();

  /// Hat die Person in Rosenweg Gerät eine PIN? (Sie ist dann die Bildschirmsperre.)
  Future<bool> pinVorhanden();

  /// Keystore-Schlüssel für [geraetId] erzeugen (ersetzt einen alten) und [innen] einpacken.
  Future<Uint8List> einpacken({required String geraetId, required Uint8List innen, required Uint8List aad});

  /// Mit dem Keystore-Schlüssel auspacken. Wirft [GeraeteSchluesselFehlt], wenn er fehlt.
  Future<Uint8List> auspacken({required String geraetId, required Uint8List aussen, required Uint8List aad});

  /// Hat das Telefon den Keystore-Schlüssel für [geraetId]?
  Future<bool> vorhanden(String geraetId);

  /// Keystore-Schlüssel löschen.
  Future<void> vergessen(String geraetId);

  /// An- oder Abmelden in Rosenweg Gerät (Broadcast), während die App läuft.
  Stream<void> get personWechsel;
}

class GeraeteSchluesselFehlt implements Exception {
  @override
  String toString() => 'Auf diesem Telefon fehlt der Schlüssel für deine PIN.';
}

/// Anmeldung am geteilten Telefon: das Token kommt von Rosenweg Gerät. Für die
/// frische authentik-Anmeldung (PIN gesperrt, neue PIN) nimmt sie die normale
/// App-Anmeldung [frisch] (Custom Tab), deren Tokens sie gleich wieder vergisst.
class GeteiltAnmeldung implements Anmeldung, Abbrechbar {
  GeteiltAnmeldung(this.telefon, {required this.frisch, DateTime Function()? jetzt}) : _jetzt = jetzt ?? DateTime.now;

  final GeteiltesTelefon telefon;
  final Anmeldung frisch;
  final DateTime Function() _jetzt;

  AnlageToken? _token;

  /// Marke der Anmeldung am Telefon beim Start (wechselt sie, war jemand anderes da).
  String? sitzung;

  final _wechsel = StreamController<void>.broadcast();

  /// Eine andere Person (oder niemand) ist jetzt am Telefon angemeldet.
  Stream<void> get personGewechselt => _wechsel.stream;

  @override
  bool get bleibtInApp => true;

  @override
  void abbrechen() {
    if (frisch case final Abbrechbar a) a.abbrechen();
  }

  Future<AnlageToken?> _holen() async {
    final t = await telefon.token();
    if (t == null) {
      _token = null;
      if (sitzung != null) _wechsel.add(null);
      return null;
    }
    if (sitzung != null && t.sitzung != sitzung) {
      _token = null;
      _wechsel.add(null);
      return null;
    }
    sitzung ??= t.sitzung;
    return _token = t;
  }

  @override
  Future<bool> beimStart() async {
    sitzung = null;
    _token = null;
    try {
      return await _holen() != null;
    } on GeraetFehler catch (e) {
      throw AnmeldeFehler(e.meldung);
    }
  }

  @override
  Future<void> anmelden({String? nonce, String? auftrag, int? maxAlter}) async {
    // Kein eigener Login: angemeldet wird in Rosenweg Gerät.
    if (await beimStart()) return;
    throw AnmeldeFehler('Am Telefon ist niemand angemeldet. Bitte zuerst in Rosenweg Gerät anmelden (Karte, QR-Code oder Rosenweg-Konto).');
  }

  @override
  Future<String?> zugangsToken() async {
    final t = _token;
    if (t != null && _jetzt().isBefore(t.bis.subtract(const Duration(seconds: 30)))) return t.token;
    try {
      return (await _holen())?.token;
    } on GeraetFehler {
      return null;
    }
  }

  @override
  void abmelden() {
    _token = null;
    frisch.abmelden();
  }

  @override
  Future<void> frischAnmelden({required String nonce, required String auftrag}) => frisch.frischAnmelden(nonce: nonce, auftrag: auftrag);

  /// Nur das ID-Token zählt; die authentik-Tokens der frischen Anmeldung gleich vergessen.
  @override
  ({String auftrag, String idToken})? frischeAnmeldungAbholen() {
    final f = frisch.frischeAnmeldungAbholen();
    if (f != null) frisch.abmelden();
    return f;
  }
}

/// nonce der frischen Anmeldung am geteilten Telefon (wie lib/geteilt.js des Servers):
/// `base64url(SHA-256('rwpw1|geteilt-<zweck>|<geraetId>|<zufall>'))` ohne «=».
/// Zwecke: «freigeben» (nach zu vielen falschen PINs), «ersetzen» (neue PIN).
String geteiltNonce(String zweck, String geraetId, String zufall) =>
    base64Url.encode(sha256.convert(utf8.encode('rwpw1|geteilt-$zweck|$geraetId|$zufall')).bytes).replaceAll('=', '');

/// Das geteilte Telefon auf Android: Token über Rosenweg Gerät (rosenweg_basis,
/// AnlageProvider «passwort_token»), PIN-Hülle im Keystore (GeraetKanal).
class KanalTelefon implements GeteiltesTelefon {
  KanalTelefon(this.kanal, {required this.rufen, required this.personWechsel});

  /// Keystore und Bildschirmsperre (GeraetKanal; in Tests ein Ersatz).
  final KanalFuerTelefon kanal;

  /// ContentResolver.call auf Rosenweg Gerät (RosenwegPlattform.geraetRufen).
  final Future<Map<String, Object?>> Function(String methode, {String? arg}) rufen;

  @override
  final Stream<void> personWechsel;

  @override
  String get name => 'Geteiltes Telefon (${kanal.name})';

  @override
  Future<AnlageToken?> token() async {
    // Achte Prüfung B-2: vor jeder Verbindung prüfen, dass der Provider Rosenweg Gerät ist
    // (Paket und Signatur) – nicht eine App, die die Authority belegt hat.
    if (!await kanal.anlageEcht()) {
      throw GeraetFehler('Rosenweg Gerät auf diesem Telefon ist nicht echt (anderes Paket oder andere Signatur).');
    }
    final m = await rufen('passwort_token', arg: '1');
    if (m['nicht_angemeldet'] == true) return null;
    final art = m['fehler_art'] as String?;
    if (art != null) {
      throw GeraetFehler(switch (art) {
        'nicht_installiert' => 'Rosenweg Gerät fehlt auf diesem Telefon.',
        'signatur' => 'Rosenweg Gerät lässt Rosenweg Passwort nicht zu (andere Signatur oder zu alt).',
        _ => 'Rosenweg Gerät antwortet nicht (${m['fehler'] ?? art}).',
      });
    }
    if (m['fehler'] case final String f) throw GeraetFehler(f);
    final token = m['token'];
    if (token is! String || token.isEmpty) {
      // Ältere Rosenweg Gerät kennen «passwort_token» nicht (leere Antwort).
      throw GeraetFehler('Rosenweg Gerät ist zu alt für Rosenweg Passwort. Bitte Rosenweg Gerät aktualisieren.');
    }
    final bis = m['bis'] is int ? DateTime.fromMillisecondsSinceEpoch(m['bis'] as int) : DateTime.now().add(const Duration(minutes: 4));
    return AnlageToken(token: token, bis: bis, sitzung: '${m['sitzung'] ?? ''}');
  }

  @override
  Future<bool> pinVorhanden() => kanal.geteiltPin();

  @override
  Future<Uint8List> einpacken({required String geraetId, required Uint8List innen, required Uint8List aad}) =>
      kanal.geteiltEinpacken(geraetId: geraetId, innen: innen, aad: aad);

  @override
  Future<Uint8List> auspacken({required String geraetId, required Uint8List aussen, required Uint8List aad}) async =>
      await kanal.geteiltAuspacken(geraetId: geraetId, aussen: aussen, aad: aad) ?? (throw GeraeteSchluesselFehlt());

  @override
  Future<bool> vorhanden(String geraetId) => kanal.geteiltVorhanden(geraetId);

  @override
  Future<void> vergessen(String geraetId) => kanal.geteiltVergessen(geraetId);
}

/// Was [KanalTelefon] vom Android-Kanal braucht (GeraetKanal erfüllt es).
abstract interface class KanalFuerTelefon {
  String get name;

  /// Anlage-Provider ist Rosenweg Gerät (Paket und Signatur, achte Prüfung B-2).
  Future<bool> anlageEcht();
  Future<bool> geteiltPin();
  Future<Uint8List> geteiltEinpacken({required String geraetId, required Uint8List innen, required Uint8List aad});
  Future<Uint8List?> geteiltAuspacken({required String geraetId, required Uint8List aussen, required Uint8List aad});
  Future<bool> geteiltVorhanden(String geraetId);
  Future<void> geteiltVergessen(String geraetId);
}
