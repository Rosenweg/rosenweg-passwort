// SPDX-License-Identifier: GPL-3.0-or-later
//
// Signal-Strom im Browser: EventSource (gleiche Herkunft, die CSP erlaubt
// connect-src 'self'). Das Wiederverbinden macht SignalVerbindung selbst (mit
// neuer Karte), darum schliesst ein Fehler die EventSource sofort.
import 'dart:async';
import 'dart:js_interop';

import 'package:web/web.dart' as web;

Stream<(String, String)> stromOeffnen(Uri url) {
  web.EventSource? es;
  late final StreamController<(String, String)> ctl;
  void schliessen() {
    es?.close();
    es = null;
  }

  ctl = StreamController<(String, String)>(
    onListen: () {
      final q = web.EventSource(url.toString());
      es = q;
      for (final name in const ['bereit', 'signal']) {
        q.addEventListener(
          name,
          ((web.MessageEvent e) {
            final d = e.data;
            ctl.add((name, d.isA<JSString>() ? (d as JSString).toDart : ''));
          }).toJS,
        );
      }
      q.onerror = ((web.Event _) {
        schliessen();
        if (!ctl.isClosed) {
          ctl.addError(StateError('Signal-Strom unterbrochen'));
          unawaited(ctl.close());
        }
      }).toJS;
    },
    onCancel: schliessen,
  );
  return ctl.stream;
}
