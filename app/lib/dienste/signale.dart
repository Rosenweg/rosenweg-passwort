// SPDX-License-Identifier: GPL-3.0-or-later
//
// Signale vom Passwort-Server (Etappe 3d): «Tresor X hat Stand Y», «Freigabe
// wartet», «Bestätigung wartet». Nie Inhalte – die App holt danach selbst ab,
// was sich geändert hat (verschlüsselt, wie bisher).
//
// Solange die App läuft (Web, Computer, Android im Vordergrund): ein Strom
// Server-Sent Events vom Passwort-Server (GET /api/v1/signale mit einer Karte,
// die nur einmal und 60 s gilt). Bricht er ab, verbindet die App wieder
// (1 s, 2 s, 4 s … höchstens 60 s) und gleicht danach einmal alles ab, weil
// sie Signale verpasst haben kann. Kennt der Server keine Signale (älterer
// Server), fragt die App wie bisher regelmässig nach.
//
// Android im Hintergrund: FCM bzw. die eigene MQTT-Verbindung (push.dart).
import 'dart:async';
import 'dart:convert';
import 'dart:math';

import 'package:flutter/foundation.dart';

import 'signal_strom_io.dart' if (dart.library.js_interop) 'signal_strom_web.dart' as plattform;

/// Ein Signal: nur IDs und Zähler (vom Strom als JSON, von FCM als Text).
@immutable
class Signal {
  const Signal({required this.art, this.tresor, this.stand, this.offen, this.konto, this.version = 0});

  /// Wie der Server es schickt (Werte als Zahl oder Text).
  factory Signal.ausJson(Map<String, Object?> j) => Signal(
    art: j['art']?.toString() ?? '',
    tresor: j['tresor']?.toString(),
    stand: _zahl(j['stand']),
    offen: _zahl(j['offen']),
    konto: j['konto']?.toString(),
    version: _zahl(j['version']) ?? 0,
  );

  /// eintraege, tresor, tresore, freigabe, bestaetigung – oder [neu] (nach dem
  /// Wiederverbinden: alles einmal abgleichen).
  final String art;
  final String? tresor;

  /// Höchster Änderungszähler der Einträge im Tresor.
  final int? stand;

  /// Offene Freigabe-Anfragen bzw. Bestätigungen.
  final int? offen;

  /// Für welches Konto (die App verwirft fremde).
  final String? konto;

  /// Zeitstempel des Servers (ms, streng steigend).
  final int version;

  static const neu = 'neu';

  static int? _zahl(Object? v) => switch (v) {
    final int i => i,
    final num n => n.toInt(),
    final String s => int.tryParse(s),
    _ => null,
  };

  @override
  String toString() => 'Signal($art${tresor == null ? '' : ' $tresor'}${stand == null ? '' : ' @$stand'}${offen == null ? '' : ' offen $offen'})';
}

/// Liest text/event-stream zeilenweise (WHATWG, ohne «id» und «retry»).
class SseLeser {
  SseLeser(this.ausgabe);
  final void Function(String ereignis, String daten) ausgabe;
  String _ereignis = '';
  final _daten = <String>[];

  void zeile(String z) {
    if (z.isEmpty) {
      if (_daten.isNotEmpty) ausgabe(_ereignis.isEmpty ? 'message' : _ereignis, _daten.join('\n'));
      _ereignis = '';
      _daten.clear();
      return;
    }
    if (z.startsWith(':')) return; // Kommentar (Lebenszeichen)
    final i = z.indexOf(':');
    final feld = i < 0 ? z : z.substring(0, i);
    var wert = i < 0 ? '' : z.substring(i + 1);
    if (wert.startsWith(' ')) wert = wert.substring(1);
    if (feld == 'event') _ereignis = wert;
    if (feld == 'data') _daten.add(wert);
  }
}

/// Öffnet einen Strom und liefert (Ereignis, Daten). Fehler oder Ende = getrennt.
typedef StromOeffner = Stream<(String, String)> Function(Uri url);

/// Der Server kennt keine Signale (404) oder lehnt die Karte ab.
class KeineSignale implements Exception {}

/// Verbindung zum Signal-Strom des Passwort-Servers, mit Wiederverbinden.
class SignalVerbindung extends ChangeNotifier {
  SignalVerbindung({
    required this.basis,
    required this.karteHolen,
    StromOeffner? oeffnen,
    this.ohneServerPause = const Duration(minutes: 10),
    this.hoechstePause = const Duration(seconds: 60),
  }) : _oeffnen = oeffnen ?? plattform.stromOeffnen;

  /// z. B. https://passwort.rosenweg4303.ch/api/v1
  final String basis;

  /// POST /signale/karte; wirft [KeineSignale], wenn der Server sie nicht kennt.
  final Future<String> Function() karteHolen;
  final StromOeffner _oeffnen;

  /// So lange wartet die App, wenn der Server keine Signale kennt.
  final Duration ohneServerPause;
  final Duration hoechstePause;

  final _signale = StreamController<Signal>.broadcast();

  /// Signale vom Server; nach dem Wiederverbinden zusätzlich [Signal.neu].
  Stream<Signal> get signale => _signale.stream;

  bool _live = false;

  /// Ist der Strom gerade verbunden? (Dann fragt die App seltener nach.)
  bool get live => _live;

  bool _an = false;
  int _lauf = 0;
  Completer<void>? _wecker;
  StreamSubscription<(String, String)>? _abo;

  bool get an => _an;

  void starten() {
    if (_an) return;
    _an = true;
    unawaited(_schleife(++_lauf));
  }

  void stoppen() {
    if (!_an) return;
    _an = false;
    _lauf++;
    unawaited(_abo?.cancel());
    _abo = null;
    if (!(_wecker?.isCompleted ?? true)) _wecker!.complete();
    _setzeLive(false);
  }

  void _setzeLive(bool l) {
    if (_live == l) return;
    _live = l;
    notifyListeners();
  }

  Future<void> _schleife(int lauf) async {
    var pause = const Duration(seconds: 1);
    var erstes = true;
    while (_an && lauf == _lauf) {
      var warten = pause;
      try {
        final karte = await karteHolen();
        if (!_an || lauf != _lauf) return;
        final ende = Completer<void>();
        _abo = _oeffnen(Uri.parse('$basis/signale?karte=${Uri.encodeQueryComponent(karte)}')).listen(
          (e) {
            if (lauf != _lauf) return;
            final (ereignis, daten) = e;
            if (ereignis == 'bereit') {
              _setzeLive(true);
              pause = const Duration(seconds: 1);
              // Nach einer Unterbrechung können Signale fehlen: einmal alles abgleichen.
              if (!erstes) _signale.add(const Signal(art: Signal.neu));
              erstes = false;
            } else if (ereignis == 'signal') {
              try {
                _signale.add(Signal.ausJson((jsonDecode(daten) as Map).cast<String, Object?>()));
              } on FormatException {
                // unlesbar: übergehen
              } on TypeError {
                // dito
              }
            }
          },
          onError: (Object _) {
            if (!ende.isCompleted) ende.complete();
          },
          onDone: () {
            if (!ende.isCompleted) ende.complete();
          },
          cancelOnError: true,
        );
        await ende.future;
      } on KeineSignale {
        warten = ohneServerPause;
      } catch (_) {
        // Netz weg, Anmeldung abgelaufen: später nochmals
      }
      if (lauf != _lauf) return;
      _abo = null;
      _setzeLive(false);
      if (!_an) return;
      await _schlafen(warten);
      pause = Duration(milliseconds: min(pause.inMilliseconds * 2, hoechstePause.inMilliseconds));
    }
  }

  Future<void> _schlafen(Duration d) {
    final w = _wecker = Completer<void>();
    final t = Timer(d, () {
      if (!w.isCompleted) w.complete();
    });
    return w.future.whenComplete(t.cancel);
  }

  @override
  void dispose() {
    stoppen();
    unawaited(_signale.close());
    super.dispose();
  }
}
