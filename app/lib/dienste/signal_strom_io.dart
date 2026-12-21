// SPDX-License-Identifier: GPL-3.0-or-later
//
// Signal-Strom ausserhalb des Browsers (Android, Linux, Windows, macOS):
// text/event-stream über dart:io. Kommt 70 s lang nichts (der Server schickt
// alle 25 s ein Lebenszeichen), gilt die Verbindung als tot.
import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'signale.dart';

Stream<(String, String)> stromOeffnen(Uri url) async* {
  final client = HttpClient()..connectionTimeout = const Duration(seconds: 20);
  try {
    final req = await client.getUrl(url);
    req.headers.set(HttpHeaders.acceptHeader, 'text/event-stream');
    final res = await req.close();
    if (res.statusCode == 404) throw KeineSignale();
    if (res.statusCode != 200) throw HttpException('Signale: HTTP ${res.statusCode}', uri: url);
    final fertig = <(String, String)>[];
    final leser = SseLeser((e, d) => fertig.add((e, d)));
    await for (final z in res.transform(utf8.decoder).transform(const LineSplitter()).timeout(const Duration(seconds: 70))) {
      leser.zeile(z);
      if (fertig.isEmpty) continue;
      final liste = [...fertig];
      fertig.clear();
      for (final e in liste) {
        yield e;
      }
    }
  } finally {
    client.close(force: true);
  }
}
