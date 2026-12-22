// SPDX-License-Identifier: GPL-3.0-or-later
//
// Passkeys im Eintrag (Etappe 4c): Rosenweg Passwort als Passkey-Anbieter für
// Webseiten und Apps (Android 14+). Nicht verwechseln mit den Passkeys, die den
// eigenen Tresor im Browser entsperren (dienste/passkey.dart).
//
// Ein Eintrag hält im verschlüsselten Inhalt unter `passkeys` eine Liste von
// WebAuthn-Zugängen mit Privatschlüssel. Wie `apps` und `passwortSeit` ist das ein
// «unbekanntes Feld» des Formats 1: ältere Apps behalten es beim Speichern, der
// Server sieht es nie im Klartext. Format: docs/krypto.md, «Passkeys im Eintrag».
import 'package:passwort_krypto/passwort_krypto.dart';

import 'autofill_abgleich.dart';
import 'psl.dart';
import 'tresor_dienst.dart';

const passkeysFeld = 'passkeys';

/// Algorithmen (COSE): ES256 = ECDSA P-256 mit SHA-256, EdDSA = Ed25519.
const algEs256 = -7;
const algEdDsa = -8;

String algText(int alg) => switch (alg) {
  algEs256 => 'ES256',
  algEdDsa => 'EdDSA',
  _ => 'Algorithmus $alg',
};

final _b64url = RegExp(r'^[A-Za-z0-9_-]+$');

/// Ein Passkey (WebAuthn-Zugang) in einem Eintrag.
class GespeicherterPasskey {
  GespeicherterPasskey({
    required this.rpId,
    required this.credentialId,
    required this.benutzerId,
    this.benutzerName = '',
    this.anzeigeName = '',
    this.rpName = '',
    required this.schluessel,
    this.format = 'pkcs8',
    this.alg = algEs256,
    this.signCount = 0,
    required this.erstellt,
    Map<String, Object?>? weitere,
  }) : weitere = weitere ?? {};

  /// Relying Party: der Rechnername, für den der Passkey gilt (klein, ASCII).
  final String rpId;

  /// Kennung des Zugangs (base64url, ohne «=»), so wie die Seite ihn kennt.
  final String credentialId;

  /// user.id der Seite (base64url), kommt beim Anmelden als userHandle zurück.
  final String benutzerId;
  final String benutzerName;
  final String anzeigeName;
  final String rpName;

  /// Privatschlüssel (base64url). [format] «pkcs8» (DER) oder später «cose».
  final String schluessel;
  final String format;
  final int alg;

  /// Zähler der Signaturen. Synchronisierte Passkeys bleiben bei 0 (wie bei Google und
  /// Apple): ein Zähler über mehrere Geräte hinweg würde ohne Abgleich rückwärts laufen.
  final int signCount;
  final DateTime erstellt;

  /// Unbekannte Felder neuerer Apps (bleiben erhalten).
  final Map<String, Object?> weitere;

  static const _bekannt = {
    'rpId', 'credentialId', 'userHandle', 'userName', 'displayName', 'rpName', 'schluessel', 'format', 'alg', 'signCount', 'erstellt'
  };

  /// Für die Anzeige: Benutzername, sonst Anzeigename.
  String get konto => benutzerName.isNotEmpty ? benutzerName : (anzeigeName.isNotEmpty ? anzeigeName : '(ohne Namen)');

  Map<String, Object?> toJson() => {
    ...weitere,
    'rpId': rpId,
    'credentialId': credentialId,
    'userHandle': benutzerId,
    'userName': benutzerName,
    'displayName': anzeigeName,
    if (rpName.isNotEmpty) 'rpName': rpName,
    'schluessel': schluessel,
    'format': format,
    'alg': alg,
    'signCount': signCount,
    'erstellt': erstellt.toUtc().toIso8601String(),
  };

  /// null, wenn Pflichtteile fehlen oder kaputt sind (dann bleibt der Eintrag im Rohzustand erhalten).
  static GespeicherterPasskey? ausJson(Object? roh) {
    if (roh is! Map) return null;
    final j = roh.cast<String, Object?>();
    String s(String k) => j[k] is String ? j[k] as String : '';
    final rpId = s('rpId').toLowerCase();
    final id = s('credentialId');
    final schl = s('schluessel');
    if (rpId.isEmpty || !_b64url.hasMatch(id) || !_b64url.hasMatch(schl)) return null;
    return GespeicherterPasskey(
      rpId: rpId,
      credentialId: id,
      benutzerId: s('userHandle'),
      benutzerName: s('userName'),
      anzeigeName: s('displayName'),
      rpName: s('rpName'),
      schluessel: schl,
      format: s('format').isEmpty ? 'pkcs8' : s('format'),
      alg: j['alg'] is int ? j['alg'] as int : algEs256,
      signCount: j['signCount'] is int ? j['signCount'] as int : 0,
      erstellt: DateTime.tryParse(s('erstellt'))?.toUtc() ?? DateTime.utc(2000),
      weitere: {for (final e in j.entries) if (!_bekannt.contains(e.key)) e.key: e.value},
    );
  }
}

/// Lesbare Passkeys des Eintrags (Kaputtes wird übergangen, bleibt aber gespeichert).
List<GespeicherterPasskey> passkeysVon(Eintrag e) {
  final l = e.weitere[passkeysFeld];
  if (l is! List) return const [];
  return [for (final x in l) ?GespeicherterPasskey.ausJson(x)];
}

bool hatPasskeys(Eintrag e) => passkeysVon(e).isNotEmpty;

/// Passkey hinzufügen. Wie ein Authenticator ersetzt ein neuer Passkey für dieselbe Seite
/// und dasselbe Konto (rpId + user.id) den alten.
void passkeyHinzufuegen(Eintrag e, GespeicherterPasskey p) {
  final roh = e.weitere[passkeysFeld];
  final behalten = <Object?>[];
  for (final x in roh is List ? roh : const []) {
    final q = GespeicherterPasskey.ausJson(x);
    if (q != null && (q.credentialId == p.credentialId || (p.benutzerId.isNotEmpty && q.rpId == p.rpId && q.benutzerId == p.benutzerId))) continue;
    behalten.add(x);
  }
  e.weitere[passkeysFeld] = [...behalten, p.toJson()];
}

/// Passkey entfernen; true, wenn es ihn gab. Ohne Passkeys verschwindet das Feld.
bool passkeyEntfernen(Eintrag e, String credentialId) {
  final roh = e.weitere[passkeysFeld];
  if (roh is! List) return false;
  final neu = [for (final x in roh) if (GespeicherterPasskey.ausJson(x)?.credentialId != credentialId) x];
  if (neu.length == roh.length) return false;
  if (neu.isEmpty) {
    e.weitere.remove(passkeysFeld);
  } else {
    e.weitere[passkeysFeld] = neu;
  }
  return true;
}

/// Ein Passkey aus einem Tresor.
class PasskeyTreffer {
  const PasskeyTreffer(this.quelle, this.passkey);
  final TresorEintrag quelle;
  final GespeicherterPasskey passkey;
  Eintrag get eintrag => quelle.zustand.eintrag!;
}

/// Passkeys für [rpId] aus allen Einträgen (ohne Papierkorb und Unlesbares). Nur genau
/// dieselbe rpId – welche Seite bzw. App sie verwenden darf, hat der Android-Teil geprüft.
/// [erlaubt] (allowCredentials der Seite): wenn nicht leer, nur diese.
/// [herkunft] aus einer App (B-4): Hat der Eintrag für deren Paket eine Signatur gemerkt
/// (`apps`), muss sie zur App passen – sonst fällt der Eintrag weg. Ohne gemerkte Signatur
/// (Passkey aus dem Browser, ältere Einträge) entscheidet wie bisher Digital Asset Links.
List<PasskeyTreffer> passkeysFuer(String rpId, Iterable<TresorEintrag> alle, {List<String> erlaubt = const [], AutofillHerkunft? herkunft}) {
  final rp = rpId.toLowerCase();
  final aus = <PasskeyTreffer>[];
  for (final q in alle) {
    final z = q.zustand;
    final e = z.eintrag;
    if (z.geloescht != null || z.kaputt || e == null) continue;
    if (herkunft != null && !herkunft.web && !appSignaturPasst(herkunft.paket!, herkunft.zertifikate, e)) continue;
    for (final p in passkeysVon(e)) {
      if (p.rpId != rp) continue;
      if (erlaubt.isNotEmpty && !erlaubt.contains(p.credentialId)) continue;
      aus.add(PasskeyTreffer(q, p));
    }
  }
  aus.sort((a, b) {
    final k = a.passkey.konto.toLowerCase().compareTo(b.passkey.konto.toLowerCase());
    return k != 0 ? k : a.quelle.tresorName.compareTo(b.quelle.tresorName);
  });
  return aus;
}

/// Ist [rpId] eine öffentliche Endung (co.uk, github.io …)? Dann kein Passkey, auch wenn
/// der Browser sie durchliesse.
bool rpIdOeffentlich(String rpId) => istOeffentlicheEndung(rpId.toLowerCase());

/// Einträge, in die ein neuer Passkey für [rpId] passt: beschreibbar, nicht gelöscht, und
/// eine Adresse des Eintrags ist [rpId] oder liegt darunter (login.example.ch für example.ch).
/// Mit gleichem Benutzernamen zuerst.
List<TresorEintrag> eintraegeFuerPasskey(String rpId, Iterable<TresorEintrag> alle, {String benutzer = ''}) {
  final rp = rpId.toLowerCase();
  final b = benutzer.trim().toLowerCase();
  final aus = <TresorEintrag>[];
  for (final q in alle) {
    final z = q.zustand;
    final e = z.eintrag;
    if (!q.schreibbar || z.geloescht != null || z.kaputt || e == null) continue;
    final passt = e.urls.any((u) {
      final h = hostVon(u);
      // Adresse = rpId, darunter (login.example.ch), oder darüber (example.ch für login.example.ch)
      return h != null && (ohneWww(h) == rp || h.endsWith('.$rp') || domainZuordnung(rp, h) != null);
    });
    if (passt) aus.add(q);
  }
  aus.sort((x, y) {
    final gx = x.zustand.eintrag!.benutzer.trim().toLowerCase() == b && b.isNotEmpty ? 0 : 1;
    final gy = y.zustand.eintrag!.benutzer.trim().toLowerCase() == b && b.isNotEmpty ? 0 : 1;
    if (gx != gy) return gx - gy;
    return x.zustand.eintrag!.titel.toLowerCase().compareTo(y.zustand.eintrag!.titel.toLowerCase());
  });
  return aus;
}
