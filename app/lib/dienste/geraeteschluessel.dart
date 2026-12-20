// SPDX-License-Identifier: GPL-3.0-or-later
//
// Geräteschlüssel für die Konto-Hülle (Entsperren mit dem Rosenweg-Konto, nur
// im Browser; die Android-App nutzt app_schluessel.dart).
// Im Browser ein nicht exportierbarer AES-GCM-Schlüssel (WebCrypto), in
// IndexedDB abgelegt: Er verlässt den Browser nie, auch nicht als Bytes für
// diese App. Damit packt die App die innere Hülle (Kontogeheimnis mit der
// Serverhälfte) ein zweites Mal ein. Weder das Gerät allein (ohne
// Serverhälfte) noch der Server allein (ohne diesen Schlüssel) kann öffnen.
import 'dart:typed_data';

import 'geraeteschluessel_stub.dart' if (dart.library.js_interop) 'geraeteschluessel_web.dart' as plattform;

class GeraeteSchluesselFehler implements Exception {
  GeraeteSchluesselFehler(this.meldung, {this.ungueltig = false});
  final String meldung;

  /// Der Schlüssel ist weg oder gilt nicht mehr (App: Android hat ihn gelöscht,
  /// z. B. weil die Bildschirmsperre entfernt wurde). Die Hülle ist dann wertlos.
  final bool ungueltig;
  @override
  String toString() => meldung;
}

/// Welche Konto-Hülle dieser Browser hat (der Schlüssel selbst bleibt in IndexedDB).
class GespeicherteHuelle {
  const GespeicherteHuelle({required this.kontoId, required this.geraetId});
  final String kontoId;
  final String geraetId;
}

abstract class GeraeteSchluessel {
  /// Kann dieser Browser nicht exportierbare Schlüssel speichern (WebCrypto + IndexedDB)?
  bool get verfuegbar;

  /// Name für die Geräteliste, z. B. «Firefox auf Linux».
  String get geraetName;

  /// Gespeicherte Hülle dieses Browsers oder null.
  Future<GespeicherteHuelle?> laden();

  /// Neuen Geräteschlüssel erzeugen und speichern (ersetzt einen alten), damit
  /// [innen] einpacken: `1 ‖ IV (12) ‖ AES-256-GCM(innen, Zusatzdaten [aad])`.
  Future<Uint8List> einpacken({required String kontoId, required String geraetId, required Uint8List innen, required Uint8List aad});

  /// Mit dem gespeicherten Schlüssel auspacken. Wirft [GeraeteSchluesselFehler].
  Future<Uint8List> auspacken({required String geraetId, required Uint8List aussen, required Uint8List aad});

  /// Schlüssel löschen (Gerät entfernt oder Hülle ungültig).
  Future<void> vergessen();

  /// Hat diese Person (Konto) in diesem Browser gesagt, ob es ihr persönliches
  /// Gerät ist? null = noch nicht gefragt. Nur auf persönlichen Geräten legt
  /// die App eine Konto-Hülle an.
  Future<bool?> persoenlich(String kontoId);

  /// Antwort auf «Ist das dein persönliches Gerät?» für diesen Browser merken.
  Future<void> persoenlichSetzen(String kontoId, bool wert);

  factory GeraeteSchluessel() => plattform.erstellen();
}
