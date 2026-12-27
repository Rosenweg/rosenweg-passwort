// SPDX-License-Identifier: GPL-3.0-or-later
//
// Geräteschlüssel der App (Android; Computer: desktop_schluessel.dart): 32 Byte Zufall, die beim Server den
// Umschlag des Kontogeheimnisses öffnen (geraet.art = 'app', AAD
// geraet|<kontoId>|<geraetId>, wie Passkeys). Auf dem Handy liegt er nur
// eingeschlossen von einem Schlüssel im Android-Keystore, der sich erst nach der
// Bildschirmsperre (Fingerabdruck, Gesicht oder PIN des Handys) benutzen lässt.
// Der Umschlag liegt nur beim Server: Wird das Gerät in der Geräteliste
// entfernt, ist der Geräteschlüssel wertlos. Format: docs/krypto.md.
//
// Die Logik (TresorDienst) sieht nur diese Schnittstelle; die Tests ersetzen
// den Keystore durch einen Schlüssel im Speicher.

import 'package:flutter/services.dart';

import 'geraet_kanal.dart';
import 'geraet_worte.dart';
import 'geraeteschluessel.dart';

/// Die Person hat die Abfrage der Bildschirmsperre abgebrochen.
class AppSchluesselAbgebrochen implements Exception {
  @override
  String toString() => 'Abgebrochen.';
}

abstract class AppSchluessel {
  /// Name für die Geräteliste, z. B. «Google Pixel 8».
  String get geraetName;

  /// Wie die Oberfläche das Gerät und seine Abfrage nennt (Handy, Mac, Windows).
  GeraetWorte get worte;

  /// Hat das Handy eine Bildschirmsperre, mit der sich der Schlüssel schützen lässt?
  Future<bool> verfuegbar();

  /// Welche Hülle liegt auf diesem Handy (ohne Abfrage)? null = keine.
  Future<GespeicherteHuelle?> laden();

  /// Nach der Abfrage der Bildschirmsperre [geheimnis] im Keystore einschliessen
  /// (ersetzt eine alte Hülle). Wirft [AppSchluesselAbgebrochen] oder
  /// [GeraeteSchluesselFehler].
  Future<void> einschliessen({required String kontoId, required String geraetId, required Uint8List geheimnis});

  /// Nach der Abfrage der Bildschirmsperre den eingeschlossenen Geräteschlüssel
  /// holen. Wirft [AppSchluesselAbgebrochen] oder [GeraeteSchluesselFehler]
  /// ([GeraeteSchluesselFehler.ungueltig]: Android hat den Schlüssel gelöscht,
  /// z. B. weil die Bildschirmsperre entfernt wurde).
  Future<Uint8List> aufschliessen({required String geraetId});

  /// Hülle und Keystore-Schlüssel löschen.
  Future<void> vergessen();

  /// Antwort auf «Ist das Ihr persönliches Gerät?» (null = noch nicht gefragt).
  Future<bool?> persoenlich(String kontoId);
  Future<void> persoenlichSetzen(String kontoId, bool wert);
}

/// Android-Keystore über [GeraetKanal].
class KeystoreSchluessel implements AppSchluessel {
  KeystoreSchluessel(this.kanal);
  final GeraetKanal kanal;

  @override
  String get geraetName => kanal.name;

  @override
  GeraetWorte get worte => GeraetWorte.handy;

  @override
  Future<bool> verfuegbar() async {
    try {
      return await kanal.sperreVorhanden();
    } on PlatformException {
      return false;
    }
  }

  @override
  Future<GespeicherteHuelle?> laden() async {
    try {
      final m = await kanal.huelleLaden();
      if (m == null || m['kontoId'] == null || m['geraetId'] == null) return null;
      return GespeicherteHuelle(kontoId: m['kontoId']!, geraetId: m['geraetId']!);
    } on PlatformException {
      return null;
    }
  }

  Exception _fehler(PlatformException e) => switch (e.code) {
    'abgebrochen' => AppSchluesselAbgebrochen(),
    _ => GeraeteSchluesselFehler(e.message ?? 'Der Geräteschlüssel funktioniert nicht.', ungueltig: e.code == 'ungueltig' || e.code == 'fehlt'),
  };

  @override
  Future<void> einschliessen({required String kontoId, required String geraetId, required Uint8List geheimnis}) async {
    try {
      await kanal.einschliessen(
        kontoId: kontoId,
        geraetId: geraetId,
        geheimnis: geheimnis,
        titel: 'Dieses Handy einrichten',
        text: 'Bestätigen Sie mit Fingerabdruck, Gesicht oder der PIN Ihres Handys.',
      );
    } on PlatformException catch (e) {
      throw _fehler(e);
    }
  }

  @override
  Future<Uint8List> aufschliessen({required String geraetId}) async {
    try {
      return await kanal.aufschliessen(geraetId: geraetId, titel: 'Tresor entsperren', text: 'Rosenweg Passwort');
    } on PlatformException catch (e) {
      throw _fehler(e);
    }
  }

  @override
  Future<void> vergessen() async {
    try {
      await kanal.vergessen();
    } on PlatformException {
      // nichts mehr da
    }
  }

  static String _persoenlich(String kontoId) => 'persoenlich|$kontoId';

  @override
  Future<bool?> persoenlich(String kontoId) async => switch (await kanal.wert(_persoenlich(kontoId))) {
    'ja' => true,
    'nein' => false,
    _ => null,
  };

  @override
  Future<void> persoenlichSetzen(String kontoId, bool wert) => kanal.wertSetzen(_persoenlich(kontoId), wert ? 'ja' : 'nein');
}
