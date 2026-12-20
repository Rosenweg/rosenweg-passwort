// SPDX-License-Identifier: GPL-3.0-or-later
import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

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

/// Zeigt je nach Phase die passende Seite und sperrt nach Untätigkeit.
class Huelle extends StatefulWidget {
  const Huelle({super.key, required this.dienst});
  final TresorDienst dienst;

  @override
  State<Huelle> createState() => _HuelleState();
}

class _HuelleState extends State<Huelle> {
  Timer? _sperre;
  Timer? _freigaben;
  AppPhase? _vorher;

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
  }

  @override
  void dispose() {
    widget.dienst.removeListener(_geaendert);
    HardwareKeyboard.instance.removeHandler(_taste);
    sperrMinuten.removeListener(_bedient);
    _sperre?.cancel();
    _freigaben?.cancel();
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
