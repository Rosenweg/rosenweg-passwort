# Krypto-Format (Version 1)

Umsetzung: `krypto/lib/src/krypto.dart`. Feste Testvektoren: `krypto/test/testvektoren.json`,
geprüft in Dart (`krypto/test/krypto_test.dart`) und unabhängig mit libsodium.js
(`server/test/krypto-vektoren.test.js`). Jede Änderung am Format braucht eine neue
`formatVersion` und neue Vektoren.

Nur libsodium-Bausteine: `crypto_kdf` (BLAKE2b), `crypto_box_seed_keypair` (X25519),
`crypto_sign_seed_keypair` / `crypto_sign_detached` (Ed25519), `crypto_box_seal`,
`crypto_aead_xchacha20poly1305_ietf`, `crypto_pwhash` (Argon2id 1.3), `crypto_generichash`
(BLAKE2b), `sodium_pad`.

## Bausteine

### Zusatzdaten und signierte Texte

`zusatzdaten(zweck, teile) = UTF-8("rwpw1|" + zweck + "|" + teil1 + "|" + teil2 …)`

Signierte Texte: `zusatzdaten(zweck, teile) ‖ bytes…`.

### Umschlag

`1 (Formatversion) ‖ Nonce (24) ‖ XChaCha20-Poly1305(Klartext, AAD)` – die AAD wird nicht
mitgespeichert, der Empfänger setzt sie aus dem Zusammenhang ein. Ein Umschlag lässt sich darum
nicht an eine andere Stelle (anderer Eintrag, anderer Tresor, andere Schlüsselversion, anderes
Konto) verschieben.

## Schlüssel

| Was | Ableitung | AAD / signierter Text |
|---|---|---|
| Kontogeheimnis `G` | 32 Byte Zufall | – |
| X25519-Paar | `crypto_box_seed_keypair(crypto_kdf(G, id 1, "rwkonto1"))` | – |
| Ed25519-Paar | `crypto_sign_seed_keypair(crypto_kdf(G, id 2, "rwkonto1"))` | – |
| Selbstsignatur | Ed25519 | `kontoschluessel|<kontoId>` ‖ boxPk ‖ signPk |
| Prüfcode | BLAKE2b-240 über `pruefcode|` ‖ boxPk ‖ signPk → 6 × (5 Byte mod 100000) | – |

## Wiederherstellungscode

- 16 Byte Zufall → Crockford-Base32 (26 Zeichen, 2 Füllbits 0) ‖ 2 Prüfzeichen
  (10 Bit aus BLAKE2b-128 über `code|` ‖ Bytes) → 7 Vierergruppen, z. B. `R80M-2T4J-…`.
- Lesen: Gross/Klein, Leerzeichen und Striche egal, `O`→`0`, `I`/`L`→`1`; falsche
  Prüfzeichen = Tippfehler.
- Schlüssel: `Argon2id(Code-Bytes, Salz 16, ops, mem)`, Standard ops 3, mem 64 MiB
  (128 Bit Zufall brauchen keinen höheren Aufwand). Salz und Parameter liegen beim Konto.
- Umschlag des Kontogeheimnisses, AAD `wiederherstellung|<kontoId>`.
- Neuer Code: Server verlangt eine Ed25519-Signatur über
  `wiederherstellung-neu|<kontoId>|<ops>|<mem>` ‖ Salz ‖ Umschlag.

## Geräte und Passkeys

- Geräteschlüssel (32 Byte): App → Keystore/Schlüsselbund (Etappe 3); Web → Passkey:
  `crypto_kdf(PRF-Ausgabe, id 1, "rwpasky1")`, PRF-Eingabe `BLAKE2b-256("rwpw1|passkey-prf|")`.
- Umschlag des Kontogeheimnisses, AAD `geraet|<kontoId>|<geraetId>`.
- Anmelden beim Server nur mit Signatur über `geraet-anmelden|<kontoId>|<geraetId>|<art>` ‖
  Umschlag ‖ Credential-ID (leer bei Apps). Ein übernommenes authentik-Konto allein kann so
  keine Geräte anmelden.
- Geteilte Telefone (Etappe 3): Geräteschlüssel doppelt gesichert (PIN-Argon2id + Keystore),
  `geraet.art = 'geteilt'`.

## Tresore

- Tresorschlüssel `T`: 32 Byte Zufall, mit Version (Schlüsselwechsel beim Entfernen → Version + 1).
- Zugang je Mitglied: `crypto_box_seal(1 ‖ tresorId(16) ‖ version(u32 BE) ‖ kontoId(16) ‖ T, boxPk)`
  plus Ed25519-Signatur des Ausstellers über `tresorzugang|<tresorId>|<version>|<kontoId>` ‖ versiegelt.
  Der Empfänger prüft Signatur, Tresor-ID, Version und eigene Konto-ID. So kann der Server keinen
  selbst erzeugten Schlüssel unterschieben (er könnte sonst später mitlesen).
- Tresorname: Umschlag mit `T`, aufgefüllt auf 64 Byte, AAD `tresorname|<tresorId>|<version>`.

## Einträge

- JSON (UTF-8) mit `v, titel, benutzer, passwort, urls, notiz, totp, verlauf` und unbekannten
  Feldern neuerer Versionen (bleiben erhalten), `sodium_pad` auf 256 Byte, Umschlag mit `T`,
  AAD `eintrag|<tresorId>|<eintragId>|<version>`.
- Die Eintrags-ID erzeugt der Client (UUID v4), damit sie vor dem Hochladen in der AAD stehen kann.
