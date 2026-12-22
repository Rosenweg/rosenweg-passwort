// SPDX-License-Identifier: GPL-3.0-or-later
import 'dart:typed_data';

import 'ablage_stand.dart';
import 'geraeteschluessel.dart';

GeraeteSchluessel erstellen() => _Keiner();

/// Ausserhalb des Browsers wählt main.dart den Speicher (Keystore, Schlüsselbund).
AblageStandSpeicher? ablageStandSpeicher() => null;

/// Ohne Browser (Tests, Etappe 3 folgt mit Keystore/Schlüsselbund): keine Konto-Hülle.
class _Keiner implements GeraeteSchluessel {
  @override
  bool get verfuegbar => false;
  @override
  String get geraetName => 'Gerät';
  @override
  Future<GespeicherteHuelle?> laden() async => null;
  @override
  Future<Uint8List> einpacken({required String kontoId, required String geraetId, required Uint8List innen, required Uint8List aad}) =>
      throw GeraeteSchluesselFehler('Auf diesem Gerät gibt es keine Konto-Hülle.');
  @override
  Future<Uint8List> auspacken({required String geraetId, required Uint8List aussen, required Uint8List aad}) =>
      throw GeraeteSchluesselFehler('Auf diesem Gerät gibt es keine Konto-Hülle.');
  @override
  Future<void> vergessen() async {}
  @override
  Future<bool?> persoenlich(String kontoId) async => null;
  @override
  Future<void> persoenlichSetzen(String kontoId, bool wert) async {}
}
