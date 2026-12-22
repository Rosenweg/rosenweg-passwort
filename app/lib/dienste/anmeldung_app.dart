// SPDX-License-Identifier: GPL-3.0-or-later
//
// Anmeldung der App bei authentik: derselbe Client «passwort» wie im Browser
// (PKCE, ID-Token mit nonce für frische Anmeldungen), ohne Client-Geheimnis.
//
// - Android: Rücksprung auf die App über das eigene Schema
//   ch.rosenweg4303.passwort.oidc:/anmeldung (authentik: zusätzliche
//   Redirect-URI, betrieb/AUSROLLEN.md Abschnitt 11). Die Seite von authentik
//   öffnet sich in einem Browser-Tab der App (Custom Tab).
// - Computer (Linux, Windows, macOS): Rücksprung auf einen kurzlebigen Port
//   auf 127.0.0.1 (RFC 8252, «Loopback Interface Redirection», loopback.dart),
//   authentik im Standardbrowser (Redirect-URI als Regex, AUSROLLEN.md
//   Abschnitt 13).
//
// Das Refresh-Token liegt im sicheren Speicher (Android: Keystore ohne Abfrage
// der Bildschirmsperre; Computer: Schlüsselbund des Systems, auf Stationen nur
// im Arbeitsspeicher), damit die App nach dem Start ohne Browser angemeldet
// ist. Es öffnet allein keinen Tresor: dafür braucht es den Geräteschlüssel
// oder den Wiederherstellungscode.
import 'dart:async';
import 'dart:convert';
import 'dart:math';

import 'package:crypto/crypto.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:http/http.dart' as http;
import 'package:url_launcher/url_launcher.dart';

import 'anmeldung.dart';
import 'api.dart';
import 'geraet_kanal.dart';

/// Wie die Rückkehr von authentik in die App kommt.
abstract class Rueckweg {
  /// Rückkehr, während die App läuft.
  Stream<String> get rueckkehr;

  /// Rückkehr, die vor dem Start von Dart ankam (Android hat die App neu gestartet).
  Future<String?> abholen();

  /// Vor jeder Anmeldung: Empfang vorbereiten. Ergebnis ist die redirect_uri
  /// (Android fest, Computer mit frischem Port). [state]: nur eine Antwort mit
  /// genau diesem state zählt (der Computer weist andere gleich ab).
  Future<String> vorbereiten({String? state});

  /// Nach der Anmeldung (oder dem Abbruch): Empfang beenden.
  Future<void> beenden();
}

class KanalRueckweg implements Rueckweg {
  KanalRueckweg(this.kanal, {this.ruecksprung = AppAnmeldung.ruecksprung});
  final GeraetKanal kanal;

  /// Eigenes Schema oder (geprüfter App-Link) https, siehe [OidcEinstellungen.appRuecksprung].
  final String ruecksprung;
  @override
  Stream<String> get rueckkehr => kanal.rueckkehr;
  @override
  Future<String?> abholen() => kanal.rueckkehrAbholen();
  @override
  Future<String> vorbereiten({String? state}) async => ruecksprung;
  @override
  Future<void> beenden() async {}
}

/// Kleiner Schlüssel-Wert-Speicher für Tokens (Tests: im Speicher).
abstract class TokenAblage {
  Future<String?> lesen(String schluessel);
  Future<void> schreiben(String schluessel, String wert);
  Future<void> loeschen(String schluessel);
}

/// flutter_secure_storage: verschlüsselt mit einem Keystore-Schlüssel der App.
class SichereTokenAblage implements TokenAblage {
  final _s = const FlutterSecureStorage();
  @override
  Future<String?> lesen(String schluessel) => _s.read(key: schluessel);
  @override
  Future<void> schreiben(String schluessel, String wert) => _s.write(key: schluessel, value: wert);
  @override
  Future<void> loeschen(String schluessel) => _s.delete(key: schluessel);
}

typedef BrowserOeffnen = Future<bool> Function(Uri url);

Future<bool> _customTab(Uri url) => launchUrl(url, mode: LaunchMode.inAppBrowserView);

/// Computer: authentik im Standardbrowser.
Future<bool> standardBrowser(Uri url) => launchUrl(url, mode: LaunchMode.externalApplication);

String _b64url(List<int> b) => base64Url.encode(b).replaceAll('=', '');
List<int> _zufall(int n) {
  final r = Random.secure();
  return List<int>.generate(n, (_) => r.nextInt(256));
}

/// Anmeldung ohne Browser (rosenweg_basis `StilleAnmeldung` mit dem Kerberos-Ticket
/// der Sitzung): bekommt die volle authorize-Adresse und gibt die Rücksprung-Adresse
/// samt `code` zurück, oder null = hier nicht still möglich.
typedef StillAnmelden = Future<Uri?> Function(Uri autorisierung, String rueckAdresse);

class AppAnmeldung implements Anmeldung, Abbrechbar, StillFaehig {
  AppAnmeldung(
    this.e, {
    required this.rueckweg,
    required this.ablage,
    http.Client? client,
    BrowserOeffnen? oeffnen,
    this.abbruchErkennen = true,
    this.nurGespeichert = false,
    this.still,
  }) : _http = client ?? http.Client(),
       _oeffnen = oeffnen ?? _customTab;

  final OidcEinstellungen e;
  final Rueckweg rueckweg;
  final TokenAblage ablage;
  final http.Client _http;
  final BrowserOeffnen _oeffnen;

  /// Kehrt die App ohne Antwort von authentik zurück (Tab geschlossen), gilt
  /// die Anmeldung nach 2 s als abgebrochen. Android; auf dem Computer und in
  /// Tests aus (dort bricht die Person mit [abbrechen] ab).
  final bool abbruchErkennen;

  /// Ausfüllen in anderen Apps (Autofill): nur das gespeicherte Refresh-Token benutzen.
  /// Eine Anmeldung, die in der App gerade unterwegs ist, bleibt unangetastet.
  final bool nurGespeichert;

  /// Rosenweg-Station: zuerst still mit dem Kerberos-Ticket der Sitzung anmelden,
  /// nur wenn das nicht geht, im Browser. Auch für die frische Anmeldung (Entsperren
  /// nach dem Sperren, Bestätigen): Die stille Anmeldung beginnt jedes Mal eine neue
  /// authentik-Sitzung mit dem Kerberos-Ticket, auth_time ist also jetzt. Darum dort
  /// ohne `prompt=login` (das schickt authentik in den Anmeldeablauf mit Formular),
  /// sondern mit kurzem `max_age` ([stillFrischSekunden]).
  final StillAnmelden? still;

  @override
  bool get stillMoeglich => still != null;
  @override
  bool nurStill = false;

  /// Rücksprung der stillen Anmeldung; passt auf die Regex-URI am Provider. Port 0:
  /// dort lauscht niemand, die App liest den Code aus der Weiterleitung selbst.
  static const stillerRuecksprung = 'http://127.0.0.1:0/anmeldung';

  /// max_age der stillen frischen Anmeldung: Die Kerberos-Anmeldung ist erst
  /// Sekunden alt. Wäre sie älter, verlangte authentik ein Formular, die stille
  /// Anmeldung gäbe auf, und es ginge im Browser mit `prompt=login` weiter.
  static const stillFrischSekunden = 60;

  /// Rücksprung-Adresse auf Android; muss beim authentik-Provider «Passwort»
  /// eingetragen sein. Computer: [Rueckweg.vorbereiten] (127.0.0.1 mit Port).
  static const ruecksprung = 'ch.rosenweg4303.passwort.oidc:/anmeldung';
  static const _refreshSchluessel = 'oidc.refresh';
  static const _auftragSchluessel = 'oidc.unterwegs';

  Map<String, dynamic>? _discovery;
  String? _access;
  String? _refresh;
  DateTime _ablauf = DateTime.fromMillisecondsSinceEpoch(0);
  ({String auftrag, String idToken})? _frisch;

  /// Die laufende Anmeldung (wartet auf die Rückkehr von authentik).
  Completer<Uri>? _laufend;

  /// Zählt die Anmeldungen: Eine abgebrochene ältere räumt danach nur auf, wenn
  /// keine neuere begonnen hat (sonst schlösse sie deren Port und löschte deren Auftrag).
  int _lauf = 0;

  @override
  bool get bleibtInApp => true;

  @override
  void abbrechen() {
    final l = _laufend;
    if (l != null && !l.isCompleted) l.completeError(AnmeldeFehler('Anmeldung abgebrochen.'));
  }

  Future<Map<String, dynamic>> _entdecken() async {
    if (_discovery != null) return _discovery!;
    final http.Response r;
    try {
      r = await _http.get(Uri.parse('${e.issuer}.well-known/openid-configuration'));
    } catch (f) {
      throw ServerWeg(f);
    }
    if (r.statusCode != 200) throw AnmeldeFehler('authentik ist nicht erreichbar (${r.statusCode}).');
    return _discovery = jsonDecode(r.body) as Map<String, dynamic>;
  }

  @override
  Future<bool> beimStart() async {
    if (nurGespeichert) {
      _refresh = await ablage.lesen(_refreshSchluessel);
      return _refresh != null && await _erneuern();
    }
    final zurueck = await rueckweg.abholen();
    final unterwegs = await ablage.lesen(_auftragSchluessel);
    if (unterwegs != null) await ablage.loeschen(_auftragSchluessel);
    // Android hat die App während der Anmeldung beendet und mit der Antwort neu gestartet.
    if (zurueck != null && unterwegs != null) {
      await _einloesen(Uri.parse(zurueck), jsonDecode(unterwegs) as Map<String, dynamic>);
      return true;
    }
    _refresh = await ablage.lesen(_refreshSchluessel);
    if (_refresh == null) return false;
    return _erneuern();
  }

  @override
  Future<void> anmelden({String? nonce, String? auftrag, int? maxAlter}) => _weiter(nonce: nonce, auftrag: auftrag, maxAlter: maxAlter);

  @override
  Future<void> frischAnmelden({required String nonce, required String auftrag}) => _weiter(nonce: nonce, auftrag: auftrag, frisch: true);

  /// Zu authentik und zurück; kehrt erst nach der Anmeldung (oder dem Abbruch) zurück.
  Future<void> _weiter({String? nonce, String? auftrag, bool frisch = false, int? maxAlter}) async {
    final nr = ++_lauf;
    final d = await _entdecken();
    final verifier = _b64url(_zufall(32));
    final state = _b64url(_zufall(16));
    final challenge = _b64url(sha256.convert(ascii.encode(verifier)).bytes);
    abbrechen(); // eine ältere, noch wartende Anmeldung
    if (still != null) {
      final alter = frisch ? stillFrischSekunden : maxAlter;
      final stillZiel = Uri.parse(d['authorization_endpoint'] as String).replace(queryParameters: {
        'response_type': 'code',
        'client_id': e.clientId,
        'redirect_uri': stillerRuecksprung,
        'scope': e.scopes,
        'state': state,
        'code_challenge': challenge,
        'code_challenge_method': 'S256',
        'nonce': ?nonce,
        if (alter != null) 'max_age': '$alter',
      });
      Uri? antwort;
      try {
        antwort = await still!(stillZiel, stillerRuecksprung);
      } catch (_) {
        antwort = null;
      }
      if (antwort != null && antwort.queryParameters['code'] != null) {
        await _einloesen(antwort, {'v': verifier, 's': state, 'r': stillerRuecksprung, 'n': ?nonce, 'a': ?auftrag});
        return;
      }
    }
    if (nurStill) throw AnmeldeFehler('Still nicht möglich.');
    final adresse = await rueckweg.vorbereiten(state: state);
    final merken = <String, dynamic>{'v': verifier, 's': state, 'r': adresse, 'n': ?nonce, 'a': ?auftrag};
    await ablage.schreiben(_auftragSchluessel, jsonEncode(merken));
    final ziel = Uri.parse(d['authorization_endpoint'] as String).replace(queryParameters: {
      'response_type': 'code',
      'client_id': e.clientId,
      'redirect_uri': adresse,
      'scope': e.scopes,
      'state': state,
      'code_challenge': challenge,
      'code_challenge_method': 'S256',
      'nonce': ?nonce,
      if (frisch) ...{'prompt': 'login', 'max_age': '0'} else if (maxAlter != null) 'max_age': '$maxAlter',
    });
    final antwort = _laufend = Completer<Uri>();
    final abo = rueckweg.rueckkehr.listen((u) {
      final uri = Uri.tryParse(u);
      if (uri != null && !antwort.isCompleted) antwort.complete(uri);
    });
    AppLifecycleListener? zurueck;
    if (abbruchErkennen) {
      zurueck = AppLifecycleListener(onResume: () {
        Future<void>.delayed(const Duration(seconds: 2), () {
          if (!antwort.isCompleted) antwort.completeError(AnmeldeFehler('Anmeldung abgebrochen.'));
        });
      });
    }
    try {
      if (!await _oeffnen(ziel)) throw AnmeldeFehler('Der Browser für die Anmeldung liess sich nicht öffnen.');
      final uri = await antwort.future.timeout(const Duration(minutes: 15), onTimeout: () => throw AnmeldeFehler('Anmeldung abgebrochen.'));
      await _einloesen(uri, merken);
    } finally {
      await abo.cancel();
      zurueck?.dispose();
      if (identical(_laufend, antwort)) _laufend = null;
      if (nr == _lauf) {
        await rueckweg.beenden();
        await ablage.loeschen(_auftragSchluessel);
      }
    }
  }

  Future<void> _einloesen(Uri uri, Map<String, dynamic> m) async {
    final q = uri.queryParameters;
    if (q.containsKey('error')) throw AnmeldeFehler('Anmeldung abgebrochen: ${q['error_description'] ?? q['error']}');
    if (q['state'] == null || q['state'] != m['s'] || q['code'] == null) {
      throw AnmeldeFehler('Anmeldung ungültig (state). Bitte nochmals anmelden.');
    }
    final ok = await _token({
      'grant_type': 'authorization_code',
      'code': q['code']!,
      'redirect_uri': m['r'] as String? ?? ruecksprung,
      'client_id': e.clientId,
      'code_verifier': m['v'] as String,
    }, frisch: m['a'] as String?);
    if (!ok) throw AnmeldeFehler('authentik hat die Anmeldung nicht bestätigt.');
  }

  /// Token holen. false = authentik lehnt ab (z. B. Refresh-Token abgelaufen).
  /// [genutzt]: das Refresh-Token, mit dem erneuert wird (siehe [_erneuern]).
  Future<bool> _token(Map<String, String> form, {String? frisch, String? genutzt}) async {
    final d = await _entdecken();
    final http.Response r;
    try {
      r = await _http.post(Uri.parse(d['token_endpoint'] as String), body: form);
    } catch (f) {
      throw ServerWeg(f);
    }
    if (r.statusCode != 200) {
      if (r.statusCode >= 500) throw ServerWeg('authentik ${r.statusCode}');
      if (genutzt != null) {
        // Gleichzeitig hat ein anderer Teil der App erneuert: dessen neues Token nehmen.
        final jetzt = await ablage.lesen(_refreshSchluessel);
        if (jetzt != null && jetzt != genutzt) {
          _refresh = jetzt;
          return _token({...form, 'refresh_token': jetzt}, frisch: frisch);
        }
      }
      _access = _refresh = null;
      await ablage.loeschen(_refreshSchluessel);
      return false;
    }
    final j = jsonDecode(r.body) as Map<String, dynamic>;
    _access = j['access_token'] as String;
    final id = j['id_token'] as String?;
    if (frisch != null && id != null) _frisch = (auftrag: frisch, idToken: id);
    final neu = j['refresh_token'] as String?;
    if (neu != null) {
      _refresh = neu;
      await ablage.schreiben(_refreshSchluessel, neu);
    }
    final s = (j['expires_in'] as num?)?.toInt() ?? 300;
    _ablauf = DateTime.now().add(Duration(seconds: s));
    return true;
  }

  /// Mit dem Refresh-Token erneuern. Es kann inzwischen im Speicher stehen, was ein
  /// anderer Teil der App (Ausfüllen in anderen Apps bzw. die App selbst) neu bekommen
  /// hat: authentik gibt bei jedem Erneuern ein neues aus. Darum immer das gespeicherte.
  Future<bool> _erneuern() async {
    final gespeichert = await ablage.lesen(_refreshSchluessel);
    if (gespeichert == null) {
      _access = _refresh = null;
      return false;
    }
    _refresh = gespeichert;
    return _token({'grant_type': 'refresh_token', 'refresh_token': gespeichert, 'client_id': e.clientId}, genutzt: gespeichert);
  }

  @override
  ({String auftrag, String idToken})? frischeAnmeldungAbholen() {
    final f = _frisch;
    _frisch = null;
    return f;
  }

  @override
  Future<String?> zugangsToken() async {
    if (_access == null && _refresh == null) return null;
    if (_access == null || DateTime.now().isAfter(_ablauf.subtract(const Duration(seconds: 30)))) {
      if (_refresh == null) return null;
      try {
        if (!await _erneuern()) return null;
      } on ServerWeg {
        rethrow;
      } on AnmeldeFehler {
        return null;
      }
    }
    return _access;
  }

  @override
  void abmelden() {
    _access = _refresh = null;
    _frisch = null;
    unawaited(ablage.loeschen(_refreshSchluessel));
  }
}
