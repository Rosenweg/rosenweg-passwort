// SPDX-License-Identifier: GPL-3.0-or-later
//
// Passkey mit WebAuthn-Erweiterung «prf»: liefert 32 geheime Bytes, aus denen
// der Geräteschlüssel abgeleitet wird (Krypto.passkeySchluessel). Der Server
// prüft die Passkey-Signatur nicht – er braucht es nicht: ohne PRF-Ausgabe
// lässt sich der Umschlag nicht öffnen.
import 'dart:typed_data';

import 'passkey_stub.dart' if (dart.library.js_interop) 'passkey_web.dart' as plattform;

class PasskeyFehler implements Exception {
  PasskeyFehler(this.meldung);
  final String meldung;
  @override
  String toString() => meldung;
}

class NeuerPasskey {
  NeuerPasskey(this.credentialId, this.prf);
  final Uint8List credentialId;

  /// PRF-Ausgabe, falls schon beim Erstellen geliefert (sonst null → [Passkeys.prfHolen]).
  final Uint8List? prf;
}

abstract class Passkeys {
  /// Kann dieser Browser überhaupt Passkeys?
  bool get verfuegbar;

  Future<NeuerPasskey> erstellen({
    required Uint8List benutzerId,
    required String name,
    required String anzeigename,
    required Uint8List prfSalz,
  });

  /// PRF-Ausgabe eines der [credentialIds] (der Browser fragt, welcher).
  /// Liefert die benutzte Credential-ID und die PRF-Ausgabe.
  Future<(Uint8List, Uint8List)> prfHolen({required List<Uint8List> credentialIds, required Uint8List prfSalz});

  /// Einen eben erstellten, aber unbrauchbaren Passkey (kein PRF) beim
  /// Anbieter als unbekannt melden, damit er ihn löschen kann. Best effort.
  Future<void> verwerfen(Uint8List credentialId);

  factory Passkeys() => plattform.erstellen();
}
