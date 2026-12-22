// SPDX-License-Identifier: GPL-3.0-or-later
//
// Entsperren mit dem Rosenweg-Konto und Freigabe neuer Geräte: Modelle und
// reine Hilfen (ohne Netz). Abläufe in tresor_dienst.dart, Format in
// docs/krypto.md.
import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart';
import 'package:sodium/sodium_sumo.dart';

/// nonce der Anmeldung zum Entsperren (wie server/lib/konto.js entsperrenNonce):
/// bindet das ID-Token an dieses Gerät und an einen Zufall dieser Anmeldung.
String entsperrenNonce(String geraetId, String zufall) =>
    base64Url.encode(sha256.convert(utf8.encode('rwpw1|konto-entsperren|$geraetId|$zufall')).bytes).replaceAll('=', '');

/// nonce der frischen Anmeldung vor «Konto zurücksetzen» (der Server verlangt
/// sie, damit ein gestohlenes Zugriffstoken allein kein Konto ersetzen kann).
String zuruecksetzenNonce(String zufall) =>
    base64Url.encode(sha256.convert(utf8.encode('rwpw1|konto-zuruecksetzen|$zufall')).bytes).replaceAll('=', '');

/// Auftrag, der die Anmeldung bei authentik überlebt (sessionStorage).
class KontoAuftrag {
  const KontoAuftrag({required this.geraetId, required this.zufall, this.bestaetigung, this.bindung});
  static const art = 'konto-entsperren';

  final String geraetId;
  final String zufall;

  /// Eine Bestätigung (Tresor-Dienst), die vor dieser Anmeldung noch offen war.
  final ({String auftrag, String idToken})? bestaetigung;

  /// Eine Bindung durch authentik (sechste Prüfung), die noch hochzuladen ist.
  final String? bindung;

  String toJson() => jsonEncode({
    'art': art,
    'geraet': geraetId,
    'zufall': zufall,
    if (bestaetigung case final b?) 'bestaetigung': {'auftrag': b.auftrag, 'idToken': b.idToken},
    'bindung': ?bindung,
  });

  /// null, wenn der Auftrag etwas anderes ist (z. B. eine Bestätigung).
  static KontoAuftrag? aus(String text) {
    try {
      final j = jsonDecode(text);
      if (j is! Map<String, dynamic> || j['art'] != art) return null;
      final b = j['bestaetigung'] as Map<String, dynamic>?;
      return KontoAuftrag(
        geraetId: j['geraet'] as String,
        zufall: j['zufall'] as String,
        bestaetigung: b == null ? null : (auftrag: b['auftrag'] as String, idToken: b['idToken'] as String),
        bindung: j['bindung'] as String?,
      );
    } on Object {
      return null;
    }
  }
}

/// Das neue Gerät wartet auf die Freigabe durch ein offenes Gerät.
class NeueFreigabe {
  NeueFreigabe(this.id, this.paar, this.ablauf);
  final String id;
  final KeyPair paar;
  final DateTime ablauf;

  /// Prüfcode, sobald das offene Gerät geantwortet hat (einmal gesetzt, nie geändert).
  String? code;

  void vernichten() => paar.secretKey.dispose();
}

/// Eine Anfrage, die ein offenes Gerät sieht.
class FreigabeAnfrage {
  FreigabeAnfrage({required this.id, required this.name, required this.erstellt, required this.ablauf, required this.beantwortet});
  final String id;
  final String name;
  final DateTime erstellt;
  final DateTime ablauf;

  /// Hat schon ein Gerät geantwortet (dieses oder ein anderes)?
  final bool beantwortet;

  factory FreigabeAnfrage.ausJson(Map<String, dynamic> j) => FreigabeAnfrage(
    id: j['id'] as String,
    name: (j['name'] as String?)?.isNotEmpty == true ? j['name'] as String : 'Neues Gerät',
    erstellt: DateTime.parse(j['erstellt'] as String).toLocal(),
    ablauf: DateTime.parse(j['ablauf'] as String).toLocal(),
    beantwortet: j['zufall'] != null,
  );
}

/// Was das offene Gerät sich zu einer beantworteten Anfrage merkt.
class FreigabeAntwort {
  FreigabeAntwort(this.kommitment, this.zufall);
  final Uint8List kommitment;
  final Uint8List zufall;
  Uint8List? boxPublic;
}
