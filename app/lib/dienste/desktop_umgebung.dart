// SPDX-License-Identifier: GPL-3.0-or-later
//
// Die App auf dem Computer (Linux, Windows, macOS, Etappe 3c): Welcher Weg zum
// Geräteschlüssel gilt hier, und wo liegen Tokens und Einstellungen?
//
// | Wo | Geräteschlüssel | Entsperren im Alltag |
// |---|---|---|
// | macOS | Art `app`, Schlüsselbund | Touch ID oder Mac-Passwort (LocalAuthentication) |
// | Windows | Art `app`, Anmeldeinformationen/DPAPI | Windows Hello (Gesicht, Finger, PIN) |
// | Linux, macOS/Windows ohne Systemabfrage | Art `konto` (Konto-Hülle), Secret Service | frische authentik-Anmeldung + Serverhälfte |
// | Rosenweg-Station, Linux ohne Secret Service | keiner | Wiederherstellungscode oder Freigabe |
//
// Ein Computer, der schon eine Hülle hat, bleibt bei ihrem Weg (z. B. Windows
// Hello später ausgeschaltet: die App fragt dann nach dem Code und richtet neu ein).
import 'dart:io';

import 'package:passwort_krypto/passwort_krypto.dart';

import 'app_schluessel.dart';
import 'desktop_schluessel.dart';
import 'geraet_worte.dart';
import 'geraeteschluessel.dart';

enum DesktopSystem { linux, macos, windows }

/// Der gewählte Weg zum Geräteschlüssel.
class DesktopGeraet {
  const DesktopGeraet({required this.app, required this.huelle, required this.worte, this.hinweis});

  /// macOS/Windows mit Systemabfrage (Art `app`), sonst null.
  final AppSchluessel? app;

  /// Linux: Konto-Hülle; sonst [KeineHuelle].
  final GeraeteSchluessel huelle;
  final GeraetWorte worte;

  /// Warum dieser Computer sich nichts merkt (Station, kein Schlüsselbund).
  final String? hinweis;
}

class DesktopUmgebung {
  DesktopUmgebung({required this.system, required this.station, required this.ablage, this.abfrage, String? geraetName})
      : geraetName = geraetName ?? standardName(system);

  /// Die laufende App auf dem Computer (gesetzt in main), sonst null.
  static DesktopUmgebung? aktuell;

  final DesktopSystem system;

  /// Rosenweg-Station (os-stationen): geteilter Computer, nichts dauerhaft ablegen.
  final bool station;

  /// Schlüsselbund des Systems bzw. (Station) nur der Arbeitsspeicher.
  final GeheimAblage ablage;

  /// Touch ID/Mac-Passwort bzw. Windows Hello; null unter Linux.
  final SystemAbfrage? abfrage;

  /// Name in der Geräteliste.
  final String geraetName;

  static DesktopSystem? get systemHier {
    if (Platform.isLinux) return DesktopSystem.linux;
    if (Platform.isMacOS) return DesktopSystem.macos;
    if (Platform.isWindows) return DesktopSystem.windows;
    return null;
  }

  static String standardName(DesktopSystem s) {
    final art = switch (s) {
      DesktopSystem.linux => 'Linux',
      DesktopSystem.macos => 'Mac',
      DesktopSystem.windows => 'Windows',
    };
    String rechner;
    try {
      rechner = Platform.localHostname.split('.').first.trim();
    } catch (_) {
      rechner = '';
    }
    return rechner.isEmpty ? 'App auf $art' : 'App auf $rechner ($art)';
  }

  /// Welcher Weg gilt hier (siehe Tabelle oben)?
  Future<DesktopGeraet> geraetWaehlen(Krypto krypto) async {
    if (station || !ablage.dauerhaft) {
      return DesktopGeraet(
        app: null,
        huelle: KeineHuelle(geraetName),
        worte: GeraetWorte.computerKonto,
        hinweis: station
            ? 'Das ist eine Rosenweg-Station, ein geteilter Computer: Die App merkt sich hier weder dich noch einen '
                  'Geräteschlüssel. Entsperre mit dem Wiederherstellungscode oder lass die Station von einem anderen Gerät '
                  'freigeben. Beim Schliessen der App bist du abgemeldet.'
            : 'Auf diesem Computer gibt es keinen Schlüsselbund (Secret Service), in dem die App etwas ablegen kann. '
                  'Entsperre mit dem Wiederherstellungscode oder per Freigabe. Mit einem Schlüsselbund (z. B. GNOME Keyring '
                  'oder KeePassXC) entsperrst du danach mit deinem Rosenweg-Konto.',
      );
    }
    final huelle = SchluesselbundHuelle(krypto: krypto, ablage: ablage, geraetName: geraetName);
    final abf = abfrage;
    if (abf != null && system != DesktopSystem.linux) {
      final app = DesktopSchluessel(
          ablage: ablage, abfrage: abf, geraetName: geraetName, worte: system == DesktopSystem.macos ? GeraetWorte.mac : GeraetWorte.windows);
      final hatHuelle = await huelle.laden() != null;
      if (!hatHuelle && (await app.laden() != null || await app.verfuegbar())) {
        return DesktopGeraet(app: app, huelle: KeineHuelle(geraetName), worte: app.worte);
      }
    }
    return DesktopGeraet(app: null, huelle: huelle, worte: GeraetWorte.computerKonto);
  }
}
