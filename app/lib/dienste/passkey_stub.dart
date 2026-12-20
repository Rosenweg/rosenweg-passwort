// SPDX-License-Identifier: GPL-3.0-or-later
import 'dart:typed_data';

import 'passkey.dart';

Passkeys erstellen() => _Keine();

class _Keine implements Passkeys {
  @override
  bool get verfuegbar => false;
  @override
  Future<NeuerPasskey> erstellen({required Uint8List benutzerId, required String name, required String anzeigename, required Uint8List prfSalz}) =>
      throw PasskeyFehler('Passkeys gibt es nur im Browser.');
  @override
  Future<(Uint8List, Uint8List)> prfHolen({required List<Uint8List> credentialIds, required Uint8List prfSalz}) =>
      throw PasskeyFehler('Passkeys gibt es nur im Browser.');
  @override
  Future<void> verwerfen(Uint8List credentialId) async {}
}
