// SPDX-License-Identifier: GPL-3.0-or-later
//
// Rücksprung von authentik auf dem Computer (Linux, Windows, macOS) nach
// RFC 8252, Abschnitt 7.3 «Loopback Interface Redirection»: Für jede Anmeldung
// öffnet die App einen kurzlebigen Port, den das Betriebssystem wählt, nur auf
// 127.0.0.1 (nicht «localhost», das je nach System auf ::1 zeigt oder sich
// umbiegen lässt). redirect_uri = http://127.0.0.1:<port>/anmeldung. Kein
// Client-Geheimnis; den Code schützt PKCE (S256). Beim authentik-Provider
// «Passwort» steht dafür eine Redirect-URI im Modus Regex
// (betrieb/AUSROLLEN.md Abschnitt 13).
//
// Angenommen wird nur GET auf genau diesen Pfad mit `code` oder `error` und dem
// state dieser Anmeldung. Ein anderer Pfad bekommt 404, ein falscher oder
// fehlender state 400 – der Port bleibt dann offen, damit eine fremde Anfrage
// (anderes Programm auf dem Computer, Webseite im Browser) die echte Rückkehr
// nicht verdrängen oder die Anmeldung abbrechen kann. Danach schliesst die App
// den Port wieder.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'anmeldung_app.dart';

class LoopbackRueckweg implements Rueckweg {
  LoopbackRueckweg({this.pfad = '/anmeldung', this.angekommen});

  /// Pfad der redirect_uri.
  final String pfad;

  /// Nach der Rückkehr von authentik (z. B. das Fenster der App nach vorne holen).
  final void Function()? angekommen;

  HttpServer? _server;
  final _rueckkehr = StreamController<String>.broadcast();

  /// Der Port, solange eine Anmeldung wartet (Tests).
  int? get port => _server?.port;

  @override
  Stream<String> get rueckkehr => _rueckkehr.stream;

  /// Auf dem Computer startet die App nie mit einer Antwort von authentik neu.
  @override
  Future<String?> abholen() async => null;

  @override
  Future<String> vorbereiten({String? state}) async {
    await beenden();
    final s = await HttpServer.bind(InternetAddress.loopbackIPv4, 0);
    _server = s;
    final adresse = 'http://127.0.0.1:${s.port}$pfad';
    var fertig = false;
    s.listen((r) {
      final q = r.uri.queryParameters;
      final passt = r.method == 'GET' && r.uri.path == pfad && (q.containsKey('code') || q.containsKey('error'));
      final stateOk = state == null || _gleich(q['state'], state);
      r.response.headers
        ..set(HttpHeaders.cacheControlHeader, 'no-store')
        ..set('Referrer-Policy', 'no-referrer')
        ..contentType = ContentType.html;
      if (!passt) {
        r.response.statusCode = HttpStatus.notFound;
        r.response.write(_seite('Nicht gefunden', ''));
        unawaited(r.response.close());
        return;
      }
      if (!stateOk || fertig) {
        r.response.statusCode = HttpStatus.badRequest;
        r.response.write(_seite('Ungültige Anfrage', 'Diese Antwort gehört nicht zur laufenden Anmeldung.'));
        unawaited(r.response.close());
        return;
      }
      final fehler = q.containsKey('error');
      r.response.write(fehler
          ? _seite('Anmeldung abgebrochen', 'Sie können dieses Fenster schliessen und es in Rosenweg Passwort nochmals versuchen.')
          : _seite('Angemeldet', 'Sie können dieses Fenster schliessen und zu Rosenweg Passwort zurückkehren.'));
      unawaited(r.response.close());
      fertig = true;
      _rueckkehr.add('$adresse?${r.uri.query}');
      angekommen?.call();
    }, onError: (_) {});
    return adresse;
  }

  @override
  Future<void> beenden() async {
    final s = _server;
    _server = null;
    await s?.close(force: true);
  }

  /// Vergleich ohne frühen Abbruch (state ist ein Geheimnis dieser Anmeldung).
  static bool _gleich(String? a, String b) {
    if (a == null) return false;
    final x = utf8.encode(a), y = utf8.encode(b);
    if (x.length != y.length) return false;
    var d = 0;
    for (var i = 0; i < x.length; i++) {
      d |= x[i] ^ y[i];
    }
    return d == 0;
  }

  static String _seite(String titel, String text) => '<!doctype html><html lang="de"><head><meta charset="utf-8">'
      '<meta name="viewport" content="width=device-width"><title>$titel – Rosenweg Passwort</title></head>'
      '<body style="font-family:sans-serif;text-align:center;padding:4em 1em">'
      '<h1>$titel</h1><p>$text</p></body></html>';
}
