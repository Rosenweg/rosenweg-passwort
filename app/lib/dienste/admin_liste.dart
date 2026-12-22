// SPDX-License-Identifier: GPL-3.0-or-later
//
// Admin-Liste des Tresor-Dienstes (App 0.7.2).
//
// Der Tresor-Dienst verankert Admin-Schlüssel selbst (N4) und veröffentlicht die
// Liste der verankerten Admins, signiert mit seinem Dienstschlüssel. Die App
// eines Admins prüft die Signatur gegen den eingebauten Dienstschlüssel
// ([DienstPin], N2), sucht ihr eigenes Konto und vergleicht den Schlüssel mit
// dem eigenen – ohne dass jemand Prüfcodes ablesen muss.
//
// Signierter Text (gleich in server/lib/pruefen.js adminListeText, docs/krypto.md):
//   'rwpw1|dienst-admins|<dienstKonto>|<version>|<zeit>|<anzahl>'
//   ‖ je Admin: u32 Länge(sub) ‖ sub (UTF-8) ‖ Konto-ID (16 Byte) ‖ box (32) ‖ sign (32)
import 'dart:convert';
import 'dart:typed_data';

import 'package:passwort_krypto/passwort_krypto.dart';

import 'dienst_pin.dart';

/// Ein verankerter Admin, wie ihn der Dienst signiert hat (Name vom Server, nicht signiert).
class VerankerterAdmin {
  const VerankerterAdmin({required this.sub, required this.kontoId, required this.box, required this.sign, this.name, this.ich = false});

  final String sub;
  final String kontoId;
  final Uint8List box;
  final Uint8List sign;

  /// Anzeigename laut Server (nur zur Anzeige).
  final String? name;

  /// Laut Server dieselbe Person wie die App (gleiche authentik-sub); nur zur Unterscheidung
  /// «anderer Schlüssel» / «nicht verankert», nie für Grün.
  final bool ich;
}

enum AdminPruefStand {
  /// Eigener Schlüssel genau so beim Dienst verankert.
  gut,

  /// Für diese Person ist beim Dienst ein anderer Schlüssel verankert.
  anderer,

  /// Kein Anker für diese Person.
  nichtVerankert,

  /// Der Dienst hat (noch) keine Liste veröffentlicht.
  keineListe,

  /// Signatur fehlt oder stimmt nicht, oder die Liste gehört zu einem anderen Dienst.
  signatur,

  /// Beim Server ist kein oder ein anderer als der eingebaute Tresor-Dienst.
  dienst,

  /// Tresor gesperrt: eigener Schlüssel nicht zur Hand.
  gesperrt,

  /// Gültig signiert, aber älter als eine Liste, die dieses Gerät schon gesehen hat
  /// (dritte Prüfung: der Server spielt einen alten Stand ein).
  veraltet,
}

class AdminPruefung {
  const AdminPruefung(this.stand, {this.admins = const [], this.version, this.zeit, this.hoechste, this.signatur});

  /// Höchste auf diesem Gerät gesehene Version (nur bei [AdminPruefStand.veraltet]).
  final int? hoechste;

  /// Signatur der Liste (Base64), um gleiche Versionen mit anderem Inhalt zu erkennen.
  final String? signatur;

  final AdminPruefStand stand;

  /// Verankerte Admins (nur bei gültiger Signatur, sonst leer).
  final List<VerankerterAdmin> admins;
  final int? version;
  final String? zeit;

  bool get gut => stand == AdminPruefStand.gut;

  /// Text für die Seite Tresor-Dienst.
  String get text => switch (stand) {
    AdminPruefStand.gut => 'Dein Admin-Schlüssel ist beim Tresor-Dienst richtig hinterlegt.',
    AdminPruefStand.anderer => 'Beim Tresor-Dienst ist für dich ein anderer Schlüssel hinterlegt – bitte der Technik melden.',
    AdminPruefStand.nichtVerankert =>
      'Dein Admin-Schlüssel ist beim Tresor-Dienst nicht hinterlegt. Ein anderer Admin muss ihn bestätigen '
          '(oder die Technik am Dienst mit «admin-verankern») – bitte melden.',
    AdminPruefStand.keineListe =>
      'Der Tresor-Dienst hat noch keine Liste der Admin-Schlüssel veröffentlicht (älterer Dienst oder noch kein Lauf) – bitte melden.',
    AdminPruefStand.signatur =>
      'Die Liste der Admin-Schlüssel ist nicht vom Tresor-Dienst signiert – sie wurde verändert. Bitte der Technik melden.',
    AdminPruefStand.dienst =>
      'Beim Server ist kein oder ein anderer als der in die App eingebaute Tresor-Dienst – bitte der Technik melden.',
    AdminPruefStand.gesperrt => 'Zum Prüfen deines Admin-Schlüssels den Tresor entsperren.',
    AdminPruefStand.veraltet =>
      'Veraltete Liste: Der Server zeigt eine ältere Liste der Admin-Schlüssel (Version ${version ?? '?'}), '
          'als dieses Gerät schon gesehen hat${hoechste == null ? '' : ' (Version $hoechste)'}. Bitte der Technik melden.',
  };

  /// Dieselbe Prüfung als «veraltet» (höchste auf diesem Gerät gesehene Version [hoechste]).
  AdminPruefung veraltetGegen(int hoechste) => AdminPruefung(AdminPruefStand.veraltet, admins: admins, version: version, zeit: zeit, hoechste: hoechste, signatur: signatur);
}

/// Text, den der Dienst signiert. Wirft [FormatFehler] bei ungültigen Feldern.
Uint8List adminListeText({required String dienstKonto, required int version, required String zeit, required List<VerankerterAdmin> admins}) {
  uuidBytes(dienstKonto);
  final teile = <Uint8List>[];
  for (final a in admins) {
    if (a.box.length != 32 || a.sign.length != 32) throw FormatFehler('Schlüssel ungültig');
    final sub = Uint8List.fromList(utf8.encode(a.sub));
    teile.add(Uint8List(4)..buffer.asByteData().setUint32(0, sub.length));
    teile.addAll([sub, uuidBytes(a.kontoId), a.box, a.sign]);
  }
  return Krypto.signText('dienst-admins', [dienstKonto, version, zeit, admins.length], teile);
}

/// Stimmt die Signatur [signatur] der Liste mit dem Dienstschlüssel [dienstSign]?
bool adminListeSignaturOk(Krypto k, Uint8List dienstSign, Map<String, dynamic> liste, Uint8List signatur) {
  try {
    if (signatur.length != 64 || dienstSign.length != 32) return false;
    final text = adminListeText(
      dienstKonto: liste['dienstKonto'] as String,
      version: liste['version'] as int,
      zeit: liste['zeit'] as String,
      admins: _admins(liste, const []),
    );
    return k.sodium.crypto.sign.verifyDetached(message: text, signature: signatur, publicKey: dienstSign);
  } catch (_) {
    return false;
  }
}

List<VerankerterAdmin> _admins(Map<String, dynamic> liste, List<dynamic> angaben) {
  final roh = (liste['admins'] as List).cast<Map<String, dynamic>>();
  return [
    for (var i = 0; i < roh.length; i++)
      VerankerterAdmin(
        sub: roh[i]['sub'] as String,
        kontoId: roh[i]['kontoId'] as String,
        box: ausB64(roh[i]['box'] as String),
        sign: ausB64(roh[i]['sign'] as String),
        name: i < angaben.length ? (angaben[i] as Map<String, dynamic>)['name'] as String? : null,
        ich: i < angaben.length && (angaben[i] as Map<String, dynamic>)['ich'] == true,
      ),
  ];
}

/// Die Admin-Liste prüfen.
///
/// [dienst]: GET /dienst/status (null = kein Dienst). [antwort]: GET /dienst/admin-liste
/// (null = keine Liste). [meinKonto]/[meine]: eigene Konto-ID und die aus dem eigenen
/// Kontoschlüssel abgeleiteten öffentlichen Schlüssel (null = gesperrt).
///
/// Grün nur, wenn die Liste mit dem eingebauten Dienstschlüssel signiert ist und für
/// die eigene Konto-ID genau die eigenen Schlüssel enthält.
AdminPruefung adminListePruefen(
  Krypto k, {
  required Map<String, dynamic>? dienst,
  required Map<String, dynamic>? antwort,
  required DienstPin pin,
  required String? meinKonto,
  required OeffentlicheSchluessel? meine,
}) {
  if (dienst == null) return const AdminPruefung(AdminPruefStand.dienst);
  final OeffentlicheSchluessel d;
  try {
    d = OeffentlicheSchluessel(
      kontoId: dienst['kontoId'] as String,
      box: ausB64(dienst['boxPublic'] as String),
      sign: ausB64(dienst['signPublic'] as String),
      signatur: ausB64(dienst['signatur'] as String),
    );
    k.oeffentlichePruefen(d);
  } catch (_) {
    return const AdminPruefung(AdminPruefStand.dienst);
  }
  if (!pin.passt(k, d)) return const AdminPruefung(AdminPruefStand.dienst);
  final liste = antwort?['liste'] as Map<String, dynamic>?;
  if (liste == null) return const AdminPruefung(AdminPruefStand.keineListe);

  final Uint8List signatur;
  final List<VerankerterAdmin> admins;
  try {
    signatur = ausB64(liste['signatur'] as String? ?? '');
    admins = _admins(liste, (antwort?['angaben'] as List?) ?? const []);
  } catch (_) {
    return const AdminPruefung(AdminPruefStand.signatur);
  }
  if (liste['dienstKonto'] != d.kontoId || !adminListeSignaturOk(k, d.sign, liste, signatur)) {
    return const AdminPruefung(AdminPruefStand.signatur);
  }
  final version = liste['version'] as int;
  final zeit = liste['zeit'] as String;
  AdminPruefung mit(AdminPruefStand s) => AdminPruefung(s, admins: admins, version: version, zeit: zeit, signatur: liste['signatur'] as String?);

  if (meine == null || meinKonto == null) return mit(AdminPruefStand.gesperrt);
  final eigen = admins.where((a) => a.kontoId == meinKonto).firstOrNull;
  if (eigen != null) {
    final gleich = hex(eigen.box) == hex(meine.box) && hex(eigen.sign) == hex(meine.sign);
    return mit(gleich ? AdminPruefStand.gut : AdminPruefStand.anderer);
  }
  return mit(admins.any((a) => a.ich) ? AdminPruefStand.anderer : AdminPruefStand.nichtVerankert);
}
