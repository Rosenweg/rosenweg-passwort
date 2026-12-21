// SPDX-License-Identifier: GPL-3.0-or-later
import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import 'dienste/desktop_umgebung.dart';
import 'dienste/fenster.dart';
import 'dienste/geraet_kanal.dart';
import 'dienste/schnellsuche.dart';
import 'dienste/tresor_dienst.dart';
import 'seiten/anmelden_seite.dart';
import 'seiten/einrichten_seite.dart';
import 'seiten/einstellungen.dart';
import 'seiten/entsperren_seite.dart';
import 'seiten/schnellsuche_dialog.dart';
import 'seiten/tresor_seite.dart';

class PasswortApp extends StatelessWidget {
  const PasswortApp({super.key, required this.dienst, this.aktualisierung});
  final TresorDienst dienst;

  /// Computer: Updater aus rosenweg_basis (Leiste oben bei neuer Fassung).
  final RosenwegAktualisierung? aktualisierung;

  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'Rosenweg Passwort',
    debugShowCheckedModeBanner: false,
    theme: rosenwegThema(Brightness.light),
    darkTheme: rosenwegThema(Brightness.dark),
    locale: const Locale('de', 'CH'),
    supportedLocales: const [Locale('de', 'CH'), Locale('de')],
    localizationsDelegates: GlobalMaterialLocalizations.delegates,
    builder: aktualisierung == null ? null : (_, kind) => AktualisierungsLeiste(aktualisierung: aktualisierung!, child: kind!),
    home: Huelle(dienst: dienst),
  );
}

/// Mit verbundenem Signal-Strom fragt die App nur noch so selten selbst nach.
const abfrageMitSignalen = Duration(minutes: 5);

/// Muss die App sperren, wenn sie seit [weg] im Hintergrund ist und
/// [minuten] erlaubt sind (0 = sofort)?
bool hintergrundAbgelaufen(DateTime? weg, DateTime jetzt, int minuten) =>
    weg != null && !jetzt.difference(weg).isNegative && jetzt.difference(weg) >= Duration(minutes: minuten);

/// Zeigt je nach Phase die passende Seite und sperrt nach Untätigkeit. In der
/// App zusätzlich: sperrt nach [hintergrundMinuten] im Hintergrund (Computer:
/// minimiert) und verhindert auf Android Bildschirmfotos, solange der Tresor
/// offen ist (FLAG_SECURE). Computer: öffnet die Schnellsuche (Tastenkürzel,
/// Strg+K), nach dem Entsperren, falls der Tresor gesperrt war.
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
  DateTime _freigabenGeprueft = DateTime.now();
  AppPhase? _vorher;

  /// App: seit wann im Hintergrund (null = sichtbar).
  DateTime? _weg;

  /// Computer: Schnellsuche angefragt (Tastenkürzel), aber der Tresor war gesperrt.
  DateTime? _sucheAngefragt;
  bool _sucheOffen = false;
  Timer? _hintergrund;
  AppLifecycleListener? _leben;

  @override
  void initState() {
    super.initState();
    // Offen: nachsehen, ob ein neues Gerät um Freigabe bittet – alle 10 s, mit
    // verbundenem Signal-Strom nur alle 5 min (die Signale melden es sofort).
    _freigaben = Timer.periodic(const Duration(seconds: 10), (_) {
      final d = widget.dienst;
      if (d.phase != AppPhase.offen) return;
      final jetzt = DateTime.now();
      if (d.signaleLive && jetzt.difference(_freigabenGeprueft) < abfrageMitSignalen) return;
      _freigabenGeprueft = jetzt;
      d.freigabenLaden().catchError((_) {});
    });
    widget.dienst.addListener(_geaendert);
    HardwareKeyboard.instance.addHandler(_taste);
    sperrMinuten.addListener(_bedient);
    if (widget.mitHintergrundSperre) _leben = AppLifecycleListener(onHide: _versteckt, onShow: _sichtbar);
    schnellsucheAnfrage.addListener(_sucheVonAussen);
    _schutz(widget.dienst.phase);
  }

  /// Tastenkürzel für das ganze System: Fenster nach vorne, Schnellsuche (nach
  /// dem Entsperren, wenn das innert 2 Minuten passiert).
  void _sucheVonAussen() {
    Fenster.nachVorne?.call();
    _sucheAngefragt = DateTime.now();
    _sucheWennMoeglich(vonAussen: true);
  }

  void _sucheWennMoeglich({bool vonAussen = false}) {
    final a = _sucheAngefragt;
    if (a == null || _sucheOffen || widget.dienst.phase != AppPhase.offen) return;
    _sucheAngefragt = null;
    if (DateTime.now().difference(a) > const Duration(minutes: 2)) return;
    _sucheOffen = true;
    WidgetsBinding.instance.addPostFrameCallback((_) {
      if (!mounted) {
        _sucheOffen = false;
        return;
      }
      schnellsucheZeigen(context, widget.dienst, vonAussen: vonAussen).whenComplete(() => _sucheOffen = false);
    });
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
  /// Bildschirmfotos, keine Vorschau in «Zuletzt verwendet» (Android), keine
  /// Bildschirmfotos und -freigabe des Fensters (Windows, macOS).
  void _schutz(AppPhase p) {
    final an = p == AppPhase.offen || p == AppPhase.einrichten;
    GeraetKanal.android?.bildschirmSchutz(an).catchError((Object _) {});
    try {
      Fenster.schutz?.call(an);
    } catch (_) {}
  }

  @override
  void dispose() {
    widget.dienst.removeListener(_geaendert);
    HardwareKeyboard.instance.removeHandler(_taste);
    sperrMinuten.removeListener(_bedient);
    schnellsucheAnfrage.removeListener(_sucheVonAussen);
    _sperre?.cancel();
    _freigaben?.cancel();
    _hintergrund?.cancel();
    _leben?.dispose();
    super.dispose();
  }

  bool _taste(KeyEvent e) {
    _bedient();
    // Computer: Strg+K (macOS ⌘K) öffnet die Schnellsuche in der App.
    final k = HardwareKeyboard.instance;
    if (DesktopUmgebung.aktuell != null && e is KeyDownEvent && e.logicalKey == LogicalKeyboardKey.keyK &&
        (k.isControlPressed || k.isMetaPressed) && widget.dienst.phase == AppPhase.offen && !_sucheOffen) {
      _sucheAngefragt = DateTime.now();
      _sucheWennMoeglich();
      return true;
    }
    return false;
  }

  void _geaendert() {
    final p = widget.dienst.phase;
    if (p != _vorher) {
      // Beim Sperren alle offenen Seiten (Eintrag, Einstellungen) schliessen.
      Navigator.of(context).popUntil((r) => r.isFirst);
      _vorher = p;
      _schutz(p);
      if (p == AppPhase.offen) _sucheWennMoeglich(vonAussen: true);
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
