// SPDX-License-Identifier: GPL-3.0-or-later
//
// Computer (Linux, Windows, macOS): Fenster (window_manager), Tastenkürzel für
// die Schnellsuche (hotkey_manager), Abfrage des Systems vor dem Herausgeben des
// Geräteschlüssels (local_auth: macOS LocalAuthentication, Windows Hello) und
// der Schlüsselbund (rosenweg_basis Schluesselbund). Die Logik dahinter liegt in
// lib/dienste/ (desktop_umgebung.dart, desktop_schluessel.dart, schnellsuche.dart).
import 'dart:io';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:hotkey_manager/hotkey_manager.dart';
import 'package:local_auth_platform_interface/local_auth_platform_interface.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';
import 'package:window_manager/window_manager.dart';

import '../dienste/anmeldung_app.dart' show StillAnmelden;
import '../dienste/app_schluessel.dart';
import '../dienste/desktop_schluessel.dart';
import '../dienste/desktop_umgebung.dart';
import '../dienste/fenster.dart';
import '../dienste/geraeteschluessel.dart';
import '../dienste/schnellsuche.dart';

/// Auf dem Computer: Fenster vorbereiten, Station erkennen, Schlüsselbund und
/// Systemabfrage einrichten. Sonst (Android, Tests) null.
Future<DesktopUmgebung?> desktopVorbereiten() async {
  final system = DesktopUmgebung.systemHier;
  if (kIsWeb || system == null) return null;
  try {
    final fenster = WindowManager.instance.getCurrent();
    if (fenster != null) {
      Fenster.nachVorne = () {
        if (fenster.isMinimized) fenster.restore();
        fenster.show();
        fenster.focus();
      };
      Fenster.minimieren = fenster.minimize;
      // Wie FLAG_SECURE auf Android: offen keine Bildschirmfotos und keine
      // Bildschirmfreigabe des Fensters (Windows, macOS; Linux kann das nicht).
      if (Window.isContentProtectionSupported()) Fenster.schutz = (an) => fenster.setContentProtection(an);
    }
  } catch (e) {
    Protokoll.schreiben('Fenstersteuerung nicht verfügbar', e);
  }
  final station = RosenwegStation.erkannt;
  // Station: der Anmelde-Schlüsselbund der Person (gnome-keyring, reist über den
  // Fileserver mit) hält die Konto-Hülle; das Refresh-Token bleibt im Arbeitsspeicher.
  final bund = Schluesselbund('rosenweg-passwort');
  await bund.lesen('-'); // einmal lesen: danach weiss nurImSpeicher, ob der Schlüsselbund geht
  final ablage = SchluesselbundAblage(bund);
  return DesktopUmgebung.aktuell = DesktopUmgebung(
    system: system,
    station: station,
    ablage: ablage,
    tokenAblage: station ? SpeicherAblage() : null,
    abfrage: system == DesktopSystem.linux ? null : LocalAuthAbfrage(),
    still: station ? kerberosStill() : null,
  );
}

/// Stille Anmeldung mit dem Kerberos-Ticket der Sitzung (Station, sssd), wie die
/// übrigen Rosenweg-Apps (rosenweg_basis, Kerberos-Quelle `ad-kerberos`).
StillAnmelden kerberosStill() {
  const k = RosenwegKonfig();
  final quelle = k.kerberosQuelle;
  return (autorisierung, rueck) async {
    if (quelle == null) return null;
    final s = StilleAnmeldung(authentik: Uri(scheme: autorisierung.scheme, host: autorisierung.host, port: autorisierung.port, path: '/'), quelle: quelle, dienst: k.kerberosDienst);
    final u = await s.ausfuehren(autorisierung, rueck);
    if (u == null) Protokoll.schreiben('Stille Anmeldung nicht möglich: ${s.grund}');
    return u;
  };
}

/// macOS (Touch ID bzw. Passwort des Macs, LocalAuthentication) und Windows
/// (Windows Hello: Gesicht, Finger oder PIN) über local_auth.
class LocalAuthAbfrage implements SystemAbfrage {
  LocalAuthPlatform get _p => LocalAuthPlatform.instance;

  @override
  Future<bool> verfuegbar() async {
    try {
      return await _p.isDeviceSupported();
    } catch (_) {
      return false;
    }
  }

  @override
  Future<void> bestaetigen(String grund) async {
    final bool ok;
    try {
      ok = await _p.authenticate(
        localizedReason: grund,
        authMessages: const [],
        options: const AuthenticationOptions(biometricOnly: false, stickyAuth: true),
      );
    } on LocalAuthException catch (e) {
      throw switch (e.code) {
        LocalAuthExceptionCode.userCanceled || LocalAuthExceptionCode.systemCanceled || LocalAuthExceptionCode.timeout =>
          AppSchluesselAbgebrochen(),
        _ => GeraeteSchluesselFehler('Die Abfrage des Systems ging nicht (${e.description ?? e.code.name}).'),
      };
    } on PlatformException catch (e) {
      throw GeraeteSchluesselFehler('Die Abfrage des Systems ging nicht (${e.message ?? e.code}).');
    }
    if (!ok) throw GeraeteSchluesselFehler('Nicht bestätigt.');
  }
}

/// Tastenkürzel für das ganze System: Strg+Umschalt+Leertaste (macOS ⌘⇧Leertaste).
class HotkeyKuerzel implements KuerzelSystem {
  HotkeyKuerzel(this.mac);
  final bool mac;
  HotKey? _kuerzel;

  @override
  Future<void> belegen(void Function() ausgeloest) async {
    final k = HotKey(
      identifier: 'rosenweg-passwort-schnellsuche',
      key: PhysicalKeyboardKey.space,
      modifiers: [mac ? HotKeyModifier.meta : HotKeyModifier.control, HotKeyModifier.shift],
      scope: HotKeyScope.system,
    );
    await hotKeyManager.register(k, keyDownHandler: (_) => ausgeloest());
    _kuerzel = k;
  }

  @override
  Future<void> freigeben() async {
    final k = _kuerzel;
    _kuerzel = null;
    if (k != null) await hotKeyManager.unregister(k);
  }
}

/// Schnellsuche einrichten (Einstellung gemerkt in [AppSpeicher], Standard: an).
Future<void> schnellsucheVorbereiten(DesktopUmgebung d) async {
  final wayland = d.system == DesktopSystem.linux && istWayland(Platform.environment);
  AppSpeicher? speicher;
  try {
    speicher = await AppSpeicher.app();
  } catch (_) {}
  final k = schnellsucheKuerzel = SchnellsucheKuerzel(
    system: wayland ? null : HotkeyKuerzel(d.system == DesktopSystem.macos),
    wayland: wayland,
    speichern: (an) async => speicher?.schreiben('schnellsuche', an),
  );
  if (!wayland) {
    try {
      await hotKeyManager.unregisterAll(); // Reste nach einem Neustart im Entwickeln
    } catch (_) {}
  }
  final an = await speicher?.lesen('schnellsuche');
  await k.setzen(an is bool ? an : true, merken: false);
}
