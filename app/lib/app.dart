// SPDX-License-Identifier: GPL-3.0-or-later
import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import 'dienste/geraet_kanal.dart';
import 'dienste/tresor_dienst.dart';
import 'seiten/anmelden_seite.dart';
import 'seiten/einrichten_seite.dart';
import 'seiten/einstellungen.dart';
import 'seiten/entsperren_seite.dart';
import 'seiten/tresor_seite.dart';

class PasswortApp extends StatelessWidget {
  const PasswortApp({super.key, required this.dienst});
  final TresorDienst dienst;

  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'Rosenweg Passwort',
    debugShowCheckedModeBanner: false,
    theme: rosenwegThema(Brightness.light),
    darkTheme: rosenwegThema(Brightness.dark),
    locale: const Locale('de', 'CH'),
    supportedLocales: const [Locale('de', 'CH'), Locale('de')],
    localizationsDelegates: GlobalMaterialLocalizations.delegates,
    home: Huelle(dienst: dienst),
  );
}

/// Muss die App sperren, wenn sie seit [weg] im Hintergrund ist und
/// [minuten] erlaubt sind (0 = sofort)?
bool hintergrundAbgelaufen(DateTime? weg, DateTime jetzt, int minuten) =>
    weg != null && !jetzt.difference(weg).isNegative && jetzt.difference(weg) >= Duration(minutes: minuten);

/// Zeigt je nach Phase die passende Seite und sperrt nach Untätigkeit. In der
/// App zusätzlich: sperrt nach [hintergrundMinuten] im Hintergrund und
/// verhindert Bildschirmfotos, solange der Tresor offen ist (FLAG_SECURE).
class Huelle extends StatefulWidget {
  const Huelle({super.key, required this.dienst, bool? mitHintergrundSperre})
      : mitHintergrundSperre = mitHintergrundSperre ?? !kIsWeb;
  final TresorDienst dienst;

  /// Sperren nach der Zeit im Hintergrund (App; im Browser sperrt das Neuladen).
  final bool mitHintergrundSperre;

  @override
  State<Huelle> createState() => _HuelleState();
}

class _HuelleState extends State<Huelle> {
  Timer? _sperre;
  Timer? _freigaben;
  AppPhase? _vorher;

  /// App: seit wann im Hintergrund (null = sichtbar).
  DateTime? _weg;
  Timer? _hintergrund;
  AppLifecycleListener? _leben;

  @override
  void initState() {
    super.initState();
    // Offen: regelmässig nachsehen, ob ein neues Gerät um Freigabe bittet.
    _freigaben = Timer.periodic(const Duration(seconds: 10), (_) {
      if (widget.dienst.phase == AppPhase.offen) widget.dienst.freigabenLaden().catchError((_) {});
    });
    widget.dienst.addListener(_geaendert);
    HardwareKeyboard.instance.addHandler(_taste);
    sperrMinuten.addListener(_bedient);
    if (widget.mitHintergrundSperre) _leben = AppLifecycleListener(onHide: _versteckt, onShow: _sichtbar);
    _schutz(widget.dienst.phase);
  }

  /// In den Hintergrund: Zeit merken; «sofort» sperrt gleich, sonst ein Wecker
  /// (falls Android die App nicht einfriert – sonst prüft [_sichtbar]).
  void _versteckt() {
    _weg ??= DateTime.now();
    _hintergrund?.cancel();
    final d = widget.dienst;
    if (d.phase != AppPhase.offen || d.abfrageLaeuft) return;
    final m = hintergrundMinuten.value;
    if (m == 0) {
      d.sperren();
    } else {
      _hintergrund = Timer(Duration(minutes: m), () {
        if (_weg != null && !d.abfrageLaeuft) d.sperren();
      });
    }
  }

  void _sichtbar() {
    _hintergrund?.cancel();
    final d = widget.dienst;
    if (d.phase == AppPhase.offen && !d.abfrageLaeuft && hintergrundAbgelaufen(_weg, DateTime.now(), hintergrundMinuten.value)) {
      d.sperren();
    }
    _weg = null;
  }

  /// Entsperrt (und beim Einrichten, wenn der Code zu sehen ist): keine
  /// Bildschirmfotos, keine Vorschau in «Zuletzt verwendet».
  void _schutz(AppPhase p) =>
      GeraetKanal.android?.bildschirmSchutz(p == AppPhase.offen || p == AppPhase.einrichten).catchError((Object _) {});

  @override
  void dispose() {
    widget.dienst.removeListener(_geaendert);
    HardwareKeyboard.instance.removeHandler(_taste);
    sperrMinuten.removeListener(_bedient);
    _sperre?.cancel();
    _freigaben?.cancel();
    _hintergrund?.cancel();
    _leben?.dispose();
    super.dispose();
  }

  bool _taste(KeyEvent _) {
    _bedient();
    return false;
  }

  void _geaendert() {
    final p = widget.dienst.phase;
    if (p != _vorher) {
      // Beim Sperren alle offenen Seiten (Eintrag, Einstellungen) schliessen.
      Navigator.of(context).popUntil((r) => r.isFirst);
      _vorher = p;
      _schutz(p);
    }
    _bedient();
    setState(() {});
  }

  void _bedient() {
    _sperre?.cancel();
    if (widget.dienst.phase == AppPhase.offen) {
      _sperre = Timer(Duration(minutes: sperrMinuten.value), widget.dienst.sperren);
    }
  }

  @override
  Widget build(BuildContext context) {
    final d = widget.dienst;
    return Listener(
      behavior: HitTestBehavior.translucent,
      onPointerDown: (_) => _bedient(),
      child: switch (d.phase) {
        AppPhase.laden => const Scaffold(body: LadeAnzeige(text: 'Wird geladen …')),
        AppPhase.abgemeldet => AnmeldenSeite(dienst: d),
        AppPhase.einrichten => EinrichtenSeite(dienst: d),
        AppPhase.gesperrt => EntsperrenSeite(dienst: d),
        AppPhase.offen => TresorSeite(dienst: d),
        AppPhase.fehler => Scaffold(body: FehlerAnzeige(text: d.fehler ?? 'Unbekannter Fehler', nochmals: d.starten)),
      },
    );
  }
}
