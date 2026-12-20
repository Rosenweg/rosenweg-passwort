# Krypto-Format (Version 1)

Umsetzung: `krypto/lib/src/krypto.dart`. Feste Testvektoren: `krypto/test/testvektoren.json`
(Etappe 2 ergänzt die Abschnitte `ablage` und `wechsel`; am Format 1 ändert sich nichts),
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
| Prüfcode (Sicherheitsnummer) | BLAKE2b-240 über `pruefcode|` ‖ boxPk ‖ signPk → 6 × (5 Byte mod 100000) | – |
| Ablageschlüssel | `crypto_kdf(G, id 3, "rwkonto1")` | – |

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

## Gruppentresore (Etappe 2)

Keine neuen Verfahren: Freischalten und Schlüsselwechsel benutzen den Tresorzugang oben.
Neu sind nur die Ablage, das Umschlüsseln und die Regeln, wann die App wem vertraut.

### Prüfcode (Sicherheitsnummer)

- Je Konto ein Code aus den beiden öffentlichen Schlüsseln (Tabelle oben): 30 Ziffern in
  6 Fünfergruppen, z. B. `10830 28159 08817 70883 25784 93293`. Jede Gruppe ist ein 40-Bit-Wert
  mod 100 000 – zusammen knapp 100 Bit, genug gegen gezieltes Nachbauen eines passenden Schlüssels.
- Die Person sieht ihren eigenen Code in den Einstellungen («Mein Prüfcode»); wer freischaltet,
  sieht den Code aus dem Schlüssel, den der Server liefert. Stimmen beide überein (persönlich oder
  am Telefon verglichen), gehört der Schlüssel wirklich dieser Person.

### Freischalten (Zugangssignatur)

- Ein Mitglied mit Zugriff (Rolle Bearbeiten oder Verwalten) erstellt für eine wartende Person
  einen Tresorzugang wie oben: `crypto_box_seal(1 ‖ tresorId ‖ version ‖ kontoId ‖ T, boxPk)` plus
  Ed25519-Signatur des Freischaltenden über `tresorzugang|<tresorId>|<version>|<kontoId>` ‖ versiegelt.
- Vorher prüft die App die Selbstsignatur der Wartenden und sucht den Schlüssel in der Ablage:
  geprüft → ohne Rückfrage; unbekannt oder nur gesehen → Prüfcode bestätigen; das Konto ersetzt
  ein bekanntes (zurückgesetzt) → Prüfcode mit Warnung; gleiche Konto-ID mit anderem Schlüssel →
  nie (ein Konto behält seine Schlüssel für immer, das kann nur der Server sein).
- Der Server prüft die Signatur mit dem Schlüssel des hochladenden Kontos (Plausibilität) und die
  Rolle. Der Empfänger prüft beim Öffnen Signatur, Tresor-ID, Version und eigene Konto-ID.
- Aussteller fremder Zugänge: Die App holt deren öffentliche Schlüssel, prüft die Selbstsignatur
  und merkt sie sich beim ersten Mal als «gesehen» (ohne Prüfcode). Ändert sich der Schlüssel
  später, bleibt der Tresor zu.

### Ablage der bekannten Schlüssel

- JSON `{"v":1,"schluessel":{"<kontoId>":{"box":hex,"sign":hex,"geprueft":bool,"name":…}}}`,
  `sodium_pad` auf 1024 Byte, Umschlag mit dem Ablageschlüssel, AAD `ablage|<kontoId>|<version>`.
- Die Version zählt der Server (`konto.ablage_version`); gespeichert wird mit `basisVersion`, bei
  einem Konflikt führt die App beide Stände zusammen (geprüft gewinnt, ein bekannter Schlüssel wird
  nie ersetzt).

### Schlüsselwechsel

- Neuer Zufallsschlüssel `T'` mit Version `v + 1`.
- Jeder Eintrag (auch im Papierkorb) wird umgeschlüsselt: mit `T`, AAD
  `eintrag|<tresorId>|<eintragId>|<v>` entschlüsseln, den aufgefüllten Klartext unverändert mit
  `T'`, AAD `eintrag|<tresorId>|<eintragId>|<v+1>`, neu verschlüsseln (Felder neuerer Versionen
  bleiben so erhalten).
- Neuer Tresorname mit `T'`, neue Zugänge für alle aktiven Mitglieder mit Version `v + 1`.
- Der Server übernimmt alles in einer Transaktion, nur wenn `basisVersion = v`, die Zugänge genau
  die aktiven Mitglieder abdecken und jeder Eintrag mit seiner aktuellen Version dabei ist.
  Danach weist er Schreiben mit Version `v` ab.


## Einträge

- JSON (UTF-8) mit `v, titel, benutzer, passwort, urls, notiz, totp, verlauf` und unbekannten
  Feldern neuerer Versionen (bleiben erhalten), `sodium_pad` auf 256 Byte, Umschlag mit `T`,
  AAD `eintrag|<tresorId>|<eintragId>|<version>`.
- Die Eintrags-ID erzeugt der Client (UUID v4), damit sie vor dem Hochladen in der AAD stehen kann.
