// SPDX-License-Identifier: GPL-3.0-or-later
//
// Geräteschlüssel der App für Computer (Linux, Windows, macOS), Etappe 3c.
//
// Alles, was die App auf dem Computer merkt, liegt in EINEM Eintrag im
// Schlüsselbund des Systems ([GeheimAblage], rosenweg_basis `Schluesselbund`):
// macOS Schlüsselbund, Windows Anmeldeinformationen (DPAPI), Linux Secret
// Service (libsecret). Darin: Refresh-Token, Geräteschlüssel, Antwort auf
// «persönlicher Computer?».
//
// Zwei Wege, je nachdem, ob das System vor dem Herausgeben fragen kann:
//
// - macOS und Windows ([DesktopSchluessel], Geräteart `app` wie Android): ein
//   Geräteschlüssel D (32 Byte) im Schlüsselbund; die App gibt ihn erst nach
//   der Systemabfrage heraus (Touch ID bzw. Mac-Passwort, Windows Hello,
//   [SystemAbfrage]). Den Umschlag des Kontogeheimnisses hat nur der Server.
// - Linux ([SchluesselbundHuelle], Geräteart `konto` wie im Browser): Linux hat
//   keine einheitliche Systemabfrage. Darum die Konto-Hülle aus dem Web: frische
//   authentik-Anmeldung plus Serverhälfte, die äussere Schicht mit einem
//   Schlüssel aus dem Secret Service statt WebCrypto.
//
// Auf Rosenweg-Stationen (os-stationen) meldet sich jede Person mit ihrem
// AD-Konto an; ihr Home und ihr Anmelde-Schlüsselbund (gnome-keyring, entsperrt
// mit dem AD-Passwort) reisen über den Fileserver mit. Dort liegt die
// Konto-Hülle der Person für alle Stationen; das Refresh-Token bleibt im
// Arbeitsspeicher (beim Start meldet Kerberos still an).
// Format und Grenzen: docs/krypto.md, docs/sicherheit.md.
import 'dart:convert';
import 'dart:typed_data';

import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:sodium/sodium_sumo.dart' show SecureKey;
import 'package:rosenweg_basis/rosenweg_basis.dart' show Schluesselbund;

import 'anmeldung_app.dart' show TokenAblage;
import 'app_schluessel.dart';
import 'geraet_worte.dart';
import 'geraeteschluessel.dart';

/// Kleiner Speicher für Geheimnisse (Schlüsselbund des Systems oder nur im Speicher).
abstract class GeheimAblage {
  Future<String?> lesen(String schluessel);

  /// Mehrere Werte auf einmal (null = entfernen).
  Future<void> setzen(Map<String, String?> werte);

  /// Überlebt das Programmende? false = nur im Arbeitsspeicher (Station, kein
  /// Secret Service): dann legt die App keinen Geräteschlüssel an.
  bool get dauerhaft;
}

/// Ein Eintrag im Schlüsselbund des Systems (rosenweg_basis). Versagt der
/// Schlüsselbund (Linux ohne Secret Service), lebt alles nur bis Programmende.
class SchluesselbundAblage implements GeheimAblage {
  SchluesselbundAblage(this.bund);
  final Schluesselbund bund;

  @override
  Future<String?> lesen(String schluessel) => bund.lesen(schluessel);
  @override
  Future<void> setzen(Map<String, String?> werte) => bund.setzen(werte);
  @override
  bool get dauerhaft => !bund.nurImSpeicher;
}

/// Nur im Arbeitsspeicher: Stationen und Tests.
class SpeicherAblage implements GeheimAblage {
  SpeicherAblage({this.dauerhaft = false});
  final werte = <String, String>{};
  @override
  final bool dauerhaft;
  @override
  Future<String?> lesen(String schluessel) async => werte[schluessel];
  @override
  Future<void> setzen(Map<String, String?> neu) async => neu.forEach((k, v) => v == null ? werte.remove(k) : werte[k] = v);
}

/// Tokens der Anmeldung in derselben [GeheimAblage].
class GeheimTokenAblage implements TokenAblage {
  GeheimTokenAblage(this.ablage);
  final GeheimAblage ablage;
  @override
  Future<String?> lesen(String schluessel) => ablage.lesen(schluessel);
  @override
  Future<void> schreiben(String schluessel, String wert) => ablage.setzen({schluessel: wert});
  @override
  Future<void> loeschen(String schluessel) => ablage.setzen({schluessel: null});
}

/// Abfrage des Systems vor dem Herausgeben des Geräteschlüssels (macOS
/// LocalAuthentication, Windows Hello). Tests: im Speicher.
abstract class SystemAbfrage {
  /// Kann dieser Computer fragen (Touch ID/Passwort, Windows Hello eingerichtet)?
  Future<bool> verfuegbar();

  /// Fragt nach. Wirft [AppSchluesselAbgebrochen], wenn die Person abbricht,
  /// [GeraeteSchluesselFehler], wenn die Abfrage nicht geht oder misslingt.
  Future<void> bestaetigen(String grund);
}

const _persoenlichPraefix = 'persoenlich|';

Future<bool?> _persoenlich(GeheimAblage a, String kontoId) async => switch (await a.lesen('$_persoenlichPraefix$kontoId')) {
  'ja' => true,
  'nein' => false,
  _ => null,
};

Future<void> _persoenlichSetzen(GeheimAblage a, String kontoId, bool wert) =>
    a.setzen({'$_persoenlichPraefix$kontoId': wert ? 'ja' : 'nein'});

Map<String, dynamic>? _json(String? s) {
  if (s == null) return null;
  try {
    final j = jsonDecode(s);
    return j is Map<String, dynamic> ? j : null;
  } catch (_) {
    return null;
  }
}

/// macOS und Windows: Geräteschlüssel (Art `app`) im Schlüsselbund, herausgegeben
/// erst nach der Systemabfrage.
class DesktopSchluessel implements AppSchluessel {
  DesktopSchluessel({required this.ablage, required this.abfrage, required this.geraetName, required this.worte});

  final GeheimAblage ablage;
  final SystemAbfrage abfrage;
  @override
  final String geraetName;
  @override
  final GeraetWorte worte;

  static const eintrag = 'geraet';

  @override
  Future<bool> verfuegbar() async {
    if (!ablage.dauerhaft) return false;
    try {
      return await abfrage.verfuegbar();
    } catch (_) {
      return false;
    }
  }

  @override
  Future<GespeicherteHuelle?> laden() async {
    final j = _json(await ablage.lesen(eintrag));
    if (j == null || j['kontoId'] is! String || j['geraetId'] is! String) return null;
    return GespeicherteHuelle(kontoId: j['kontoId'] as String, geraetId: j['geraetId'] as String);
  }

  @override
  Future<void> einschliessen({required String kontoId, required String geraetId, required Uint8List geheimnis}) async {
    if (geheimnis.length != 32) throw GeraeteSchluesselFehler('Der Geräteschlüssel braucht 32 Byte.');
    await abfrage.bestaetigen('Diesen Computer für Rosenweg Passwort einrichten');
    await ablage.setzen({eintrag: jsonEncode({'kontoId': kontoId, 'geraetId': geraetId, 'schluessel': base64.encode(geheimnis)})});
  }

  @override
  Future<Uint8List> aufschliessen({required String geraetId}) async {
    final j = _json(await ablage.lesen(eintrag));
    final s = j?['schluessel'];
    if (j == null || j['geraetId'] != geraetId || s is! String) {
      throw GeraeteSchluesselFehler('Der Schlüssel dieses Computers fehlt im Schlüsselbund.', ungueltig: true);
    }
    final roh = base64.decode(s);
    if (roh.length != 32) throw GeraeteSchluesselFehler('Der Schlüssel dieses Computers ist beschädigt.', ungueltig: true);
    await abfrage.bestaetigen('Rosenweg Passwort entsperren');
    return roh;
  }

  @override
  Future<void> vergessen() => ablage.setzen({eintrag: null});

  @override
  Future<bool?> persoenlich(String kontoId) => _persoenlich(ablage, kontoId);
  @override
  Future<void> persoenlichSetzen(String kontoId, bool wert) => _persoenlichSetzen(ablage, kontoId, wert);
}

/// Linux: Konto-Hülle wie im Browser (Art `konto`). Die äussere Schicht
/// packt ein Schlüssel D aus dem Secret Service ein:
/// `aussen = 1 ‖ Nonce (24) ‖ XChaCha20-Poly1305(D, innen, AAD konto-huelle-geraet)`.
/// Ohne Serverhälfte (frische authentik-Anmeldung) öffnet D nichts.
class SchluesselbundHuelle implements GeraeteSchluessel {
  SchluesselbundHuelle({required this.krypto, required this.ablage, required this.geraetName, this.persoenlichVorgabe});

  final Krypto krypto;
  final GeheimAblage ablage;
  @override
  final String geraetName;

  static const eintrag = 'huelle';

  /// Antwort auf «persönlicher Computer?», solange die Person nichts gewählt hat
  /// (Station: true – der Schlüsselbund gehört ohnehin nur ihr). null = fragen.
  final bool? persoenlichVorgabe;

  @override
  bool get verfuegbar => ablage.dauerhaft;

  @override
  Future<GespeicherteHuelle?> laden() async {
    final j = _json(await ablage.lesen(eintrag));
    if (j == null || j['kontoId'] is! String || j['geraetId'] is! String) return null;
    return GespeicherteHuelle(kontoId: j['kontoId'] as String, geraetId: j['geraetId'] as String);
  }

  @override
  Future<Uint8List> einpacken({required String kontoId, required String geraetId, required Uint8List innen, required Uint8List aad}) async {
    if (!verfuegbar) throw GeraeteSchluesselFehler('Auf diesem Computer gibt es keinen Schlüsselbund, in dem die App etwas ablegen kann.');
    final d = krypto.neuerSchluessel();
    try {
      final aussen = krypto.verschluesseln(d, innen, aad);
      await ablage.setzen({eintrag: jsonEncode({'kontoId': kontoId, 'geraetId': geraetId, 'schluessel': base64.encode(d.extractBytes())})});
      return aussen;
    } finally {
      d.dispose();
    }
  }

  @override
  Future<Uint8List> auspacken({required String geraetId, required Uint8List aussen, required Uint8List aad}) async {
    final j = _json(await ablage.lesen(eintrag));
    final s = j?['schluessel'];
    if (j == null || j['geraetId'] != geraetId || s is! String) {
      throw GeraeteSchluesselFehler('Der Schlüssel dieses Computers fehlt im Schlüsselbund.', ungueltig: true);
    }
    final roh = base64.decode(s);
    if (roh.length != 32) throw GeraeteSchluesselFehler('Der Schlüssel dieses Computers ist beschädigt.', ungueltig: true);
    final d = SecureKey.fromList(krypto.sodium, roh);
    roh.fillRange(0, roh.length, 0);
    try {
      return krypto.entschluesseln(d, aussen, aad);
    } on KryptoFehler {
      throw GeraeteSchluesselFehler('Die Hülle dieses Computers passt nicht zu seinem Schlüssel.', ungueltig: true);
    } finally {
      d.dispose();
    }
  }

  @override
  Future<void> vergessen() => ablage.setzen({eintrag: null});

  @override
  Future<bool?> persoenlich(String kontoId) async => await _persoenlich(ablage, kontoId) ?? persoenlichVorgabe;
  @override
  Future<void> persoenlichSetzen(String kontoId, bool wert) => _persoenlichSetzen(ablage, kontoId, wert);
}

/// Computer ohne dauerhafte Ablage (Rosenweg-Station, Linux ohne Secret Service):
/// keine Hülle, keine Frage «persönlicher Computer?».
class KeineHuelle implements GeraeteSchluessel {
  const KeineHuelle(this.geraetName);
  @override
  final String geraetName;
  @override
  bool get verfuegbar => false;
  @override
  Future<GespeicherteHuelle?> laden() async => null;
  @override
  Future<Uint8List> einpacken({required String kontoId, required String geraetId, required Uint8List innen, required Uint8List aad}) =>
      throw GeraeteSchluesselFehler('Auf diesem Computer legt die App nichts ab.');
  @override
  Future<Uint8List> auspacken({required String geraetId, required Uint8List aussen, required Uint8List aad}) =>
      throw GeraeteSchluesselFehler('Auf diesem Computer legt die App nichts ab.');
  @override
  Future<void> vergessen() async {}
  @override
  Future<bool?> persoenlich(String kontoId) async => null;
  @override
  Future<void> persoenlichSetzen(String kontoId, bool wert) async {}
}
