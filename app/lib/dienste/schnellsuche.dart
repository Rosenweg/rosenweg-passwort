// SPDX-License-Identifier: GPL-3.0-or-later
//
// Schnellsuche (Computer, Etappe 3c): Statt in fremden Programmen auszufüllen
// (Autofill gibt es nur auf Android) holt ein Tastenkürzel für das ganze System
// Rosenweg Passwort nach vorne, mit einem Suchfeld über alle Tresore. Enter
// kopiert das Passwort, die Zwischenablage wird nach 30 s wieder geleert (nur,
// wenn sie dann noch das Kopierte enthält).
//
// Hier nur die Logik (Treffer, Zwischenablage, Tastenkürzel an/aus); die
// Oberfläche ist seiten/schnellsuche_dialog.dart, das Tastenkürzel selbst
// (hotkey_manager) desktop/einbau_io.dart.
import 'dart:async';

import 'package:flutter/foundation.dart';

import 'tresor_dienst.dart';

/// Jede Auslösung (Tastenkürzel, Strg+K in der App) zählt eins hoch; die Hülle
/// der App öffnet dann die Schnellsuche (nach dem Entsperren, falls gesperrt).
final schnellsucheAnfrage = ValueNotifier<int>(0);

/// Das Tastenkürzel für die Schnellsuche, wie es die Einstellungen zeigen.
String kuerzelText({required bool mac}) => mac ? '⌘ ⇧ Leertaste' : 'Strg + Umschalt + Leertaste';

/// Treffer der Schnellsuche, bester zuerst (höchstens [hoechstens]).
///
/// Alle Wörter der Suche müssen vorkommen (Titel, Benutzer, Adressen, Notiz –
/// wie die Suche im Tresor). Reihenfolge: Titel gleich > Titel beginnt mit >
/// Domain beginnt mit > Titel enthält > Benutzer/Adresse enthält > nur Notiz;
/// bei Gleichstand nach Titel. Gelöschte und kaputte Einträge fehlen.
List<TresorEintrag> schnellsucheTreffer(List<TresorEintrag> alle, String suche, {int hoechstens = 30}) {
  final woerter = suche.toLowerCase().split(RegExp(r'\s+')).where((w) => w.isNotEmpty).toList();
  final bewertet = <(int, TresorEintrag)>[];
  for (final t in alle) {
    final z = t.zustand;
    final e = z.eintrag;
    if (z.kaputt || z.geloescht != null || e == null) continue;
    if (!e.passt(suche)) continue;
    final titel = e.titel.toLowerCase();
    final benutzer = e.benutzer.toLowerCase();
    final hosts = [for (final u in e.urls) _host(u)];
    final adressen = [for (final u in e.urls) u.toLowerCase()];
    var punkte = 0;
    for (final w in woerter) {
      punkte += titel == w
          ? 100
          : titel.startsWith(w)
          ? 80
          : hosts.any((h) => h.startsWith(w) || h.startsWith('www.$w'))
          ? 70
          : titel.contains(w)
          ? 50
          : benutzer.contains(w) || adressen.any((a) => a.contains(w))
          ? 30
          : 10;
    }
    bewertet.add((punkte, t));
  }
  bewertet.sort((a, b) {
    final p = b.$1.compareTo(a.$1);
    if (p != 0) return p;
    final ta = a.$2.zustand.eintrag!.titel.toLowerCase(), tb = b.$2.zustand.eintrag!.titel.toLowerCase();
    final t = ta.compareTo(tb);
    return t != 0 ? t : a.$2.tresorName.compareTo(b.$2.tresorName);
  });
  return [for (final (_, t) in bewertet.take(hoechstens)) t];
}

String _host(String url) {
  final u = Uri.tryParse(url.contains('://') ? url : 'https://$url');
  return (u?.host ?? url).toLowerCase();
}

/// Zugriff auf die Zwischenablage (Tests: im Speicher).
abstract class Zwischenablage {
  Future<String?> lesen();
  Future<void> schreiben(String text);
}

/// Kopieren mit Frist: Nach [frist] wird die Zwischenablage geleert – aber nur,
/// wenn sie dann noch den kopierten Text enthält (hat die Person inzwischen etwas
/// anderes kopiert, bleibt das). Im Browser lässt sich die Zwischenablage nicht
/// ohne Rückfrage lesen: dort [pruefen] = false (immer leeren).
class AblageMitFrist {
  AblageMitFrist(this.ablage, {this.frist = const Duration(seconds: 30), this.pruefen = true});

  final Zwischenablage ablage;
  final Duration frist;
  final bool pruefen;

  Timer? _uhr;
  String? _kopiert;

  /// Läuft die Frist noch?
  bool get wartet => _uhr?.isActive ?? false;

  Future<void> kopieren(String text) async {
    await ablage.schreiben(text);
    _kopiert = text;
    _uhr?.cancel();
    _uhr = Timer(frist, () => unawaited(leeren()));
  }

  /// Jetzt leeren (z. B. beim Sperren), wenn noch das Kopierte drin ist.
  Future<void> leeren() async {
    _uhr?.cancel();
    _uhr = null;
    final k = _kopiert;
    _kopiert = null;
    if (k == null) return;
    try {
      if (!pruefen || await ablage.lesen() == k) await ablage.schreiben('');
    } catch (_) {
      // Zwischenablage gerade nicht erreichbar: nichts zu machen
    }
  }
}

/// Stand des Tastenkürzels für die Schnellsuche.
enum KuerzelStand { aus, aktiv, nichtMoeglich }

/// Das Tastenkürzel für das ganze System (hotkey_manager), hinter einer
/// Schnittstelle für Tests.
abstract class KuerzelSystem {
  /// Belegen; wirft, wenn es nicht geht (schon belegt, nicht erlaubt).
  Future<void> belegen(void Function() ausgeloest);
  Future<void> freigeben();
}

/// Schnellsuche per Tastenkürzel ein- und ausschalten. Unter Wayland kann eine
/// App kein Tastenkürzel für das ganze System belegen (nur über ein Portal der
/// Arbeitsumgebung, das nicht überall geht): dort verzichtet die App darauf und
/// zeigt einen Hinweis; in der App selbst bleibt Strg+K.
class SchnellsucheKuerzel extends ChangeNotifier {
  SchnellsucheKuerzel({required this.system, required this.wayland, this.speichern});

  final KuerzelSystem? system;
  final bool wayland;

  /// Einstellung merken (an/aus).
  final Future<void> Function(bool an)? speichern;

  KuerzelStand stand = KuerzelStand.aus;
  String? hinweis;

  /// Wollte die Person es an haben (Einstellung)?
  bool gewuenscht = true;

  /// Einschalten bzw. beim Start mit der gemerkten Einstellung.
  Future<void> setzen(bool an, {bool merken = true}) async {
    gewuenscht = an;
    if (merken) await speichern?.call(an);
    final s = system;
    if (!an) {
      if (stand == KuerzelStand.aktiv && s != null) {
        try {
          await s.freigeben();
        } catch (_) {}
      }
      stand = KuerzelStand.aus;
      hinweis = null;
    } else if (wayland) {
      stand = KuerzelStand.nichtMoeglich;
      hinweis = 'Unter Wayland kann eine App kein Tastenkürzel für das ganze System belegen. Öffnen Sie Rosenweg Passwort '
          'und drücken Sie dort Strg+K für die Schnellsuche.';
    } else if (s == null) {
      stand = KuerzelStand.nichtMoeglich;
      hinweis = 'Auf diesem System gibt es kein Tastenkürzel für das ganze System. In der App öffnet Strg+K die Schnellsuche.';
    } else if (stand != KuerzelStand.aktiv) {
      try {
        await s.belegen(() => schnellsucheAnfrage.value++);
        stand = KuerzelStand.aktiv;
        hinweis = null;
      } catch (e) {
        stand = KuerzelStand.nichtMoeglich;
        hinweis = 'Das Tastenkürzel liess sich nicht belegen (vielleicht nutzt es schon ein anderes Programm). '
            'In der App öffnet Strg+K die Schnellsuche.';
      }
    }
    notifyListeners();
  }
}

/// Die Schnellsuche dieser App (Computer), gesetzt in main; sonst null.
SchnellsucheKuerzel? schnellsucheKuerzel;

/// Läuft die App unter Wayland (ohne X11-Rückfall von GTK)?
bool istWayland(Map<String, String> umgebung) {
  final gdk = umgebung['GDK_BACKEND'] ?? '';
  if (gdk.startsWith('x11')) return false;
  return (umgebung['WAYLAND_DISPLAY'] ?? '').isNotEmpty || umgebung['XDG_SESSION_TYPE'] == 'wayland';
}
