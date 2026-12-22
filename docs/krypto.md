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

- Geräteschlüssel (32 Byte): Android-App → Keystore (siehe «Android-App»); Desktop → Schlüsselbund
  des Systems (siehe «Desktop-App»); Web → Passkey (oder die Konto-Hülle, siehe unten):
  `crypto_kdf(PRF-Ausgabe, id 1, "rwpasky1")`, PRF-Eingabe `BLAKE2b-256("rwpw1|passkey-prf|")`.
- Umschlag des Kontogeheimnisses, AAD `geraet|<kontoId>|<geraetId>`.
- Anmelden beim Server nur mit Signatur über `geraet-anmelden|<kontoId>|<geraetId>|<art>` ‖
  Umschlag ‖ Credential-ID (leer bei Apps). Ein übernommenes authentik-Konto allein kann so
  keine Geräte anmelden.
- Geteilte Telefone (Etappe 3): Geräteschlüssel doppelt gesichert (PIN-Argon2id + Keystore),
  `geraet.art = 'geteilt'`.

## Android-App (Geräteschlüssel im Keystore, Art `app`)

Das Handy hält das Kontogeheimnis nicht selbst. Es hält nur einen zufälligen Geräteschlüssel, der
ohne die Bildschirmsperre des Handys nicht herauskommt; der passende Umschlag liegt beim Server.

- Einrichten (nach dem ersten Entsperren mit Code oder Freigabe, wenn die Person «persönliches
  Handy» bejaht und das Handy eine Bildschirmsperre hat): `D = randombytes(32)`,
  Umschlag `U = fuerGeraet(G, D, kontoId, geraetId)` (AAD `geraet|<kontoId>|<geraetId>`, wie oben).
- `D` wird mit einem AES-256-GCM-Schlüssel des Android-Keystores eingeschlossen
  (Alias `rosenweg-passwort-geraet`, AAD `rwpw1|app-geraet|<kontoId>|<geraetId>`) und als
  `IV ‖ Chiffrat` in den privaten Einstellungen der App abgelegt. Keystore-Parameter:
  `setUserAuthenticationRequired(true)`; ab Android 11
  `setUserAuthenticationParameters(0, BIOMETRIC_STRONG | DEVICE_CREDENTIAL)` (jede Benutzung
  verlangt eine Abfrage, gebunden an die Operation über ein `CryptoObject`); Android 8–10 mit
  einer Gültigkeit von 15 s nach der Abfrage (dort lässt sich «Gerät-PIN» nicht an ein
  `CryptoObject` binden). `setInvalidatedByBiometricEnrollment(false)`: ein neu angelernter Finger
  macht den Schlüssel nicht ungültig, eine entfernte Bildschirmsperre schon (Android löscht ihn).
- Beim Server: `geraet.art = 'app'`, `umschlag = U`, keine Serverhälfte, Signatur wie bei allen
  Geräten über `geraet-anmelden|<kontoId>|<geraetId>|app` ‖ `U`.
- Entsperren: Geräteliste frisch holen (gibt es das Gerät nicht mehr, ist es entfernt worden: `D`
  vergessen), Bildschirmsperre abfragen, `D` aufschliessen, `G = vonGeraet(U, D, …)` und wie bei
  jedem Entsperren gegen die eigenen öffentlichen Schlüssel prüfen.
- Gerät entfernen löscht `U` beim Server. `D` allein öffnet danach nichts.
- Der Server allein (hat `U`, nicht `D`) und das Handy allein (hat `D`, nicht `U`) öffnen beide
  nichts. Dazu kommt die authentik-Anmeldung, ohne die die API `U` nicht herausgibt.

### Signale an das Handy (Etappe 3d)

Signale (FCM, MQTT, Strom) tragen keine Krypto-Daten und ändern am Format nichts: nur
Tresor-ID, Änderungszähler, Zahl offener Freigaben, Empfänger-Konto-ID und Zeitstempel. Darum sind
sie weder verschlüsselt noch signiert; sie lösen nur ein Nachladen über die angemeldete API aus,
und alles Geladene prüft die App wie oben. Ein gefälschtes Signal bewirkt höchstens unnötiges
Nachladen oder eine Meldung ohne Grund. FCM-Token und MQTT-Thema stehen im Klartext am
Geräteeintrag (Art `app`) und gehören nicht zur Gerätesignatur.

## Desktop-App (Schlüsselbund, Etappe 3c)

Alles, was die App auf einem Computer merkt, steht in **einem** Eintrag im Schlüsselbund des
Systems (rosenweg-basis `Schluesselbund('rosenweg-passwort')`: macOS Schlüsselbund, Windows
Anmeldeinformationen mit DPAPI, Linux Secret Service über libsecret): Refresh-Token, Geräteschlüssel
bzw. Hüllenschlüssel und die Antwort `persoenlich|<kontoId>` = `ja`/`nein`.

**macOS und Windows, Art `app`** (wie Android): `D = randombytes(32)`, Umschlag
`U = fuerGeraet(G, D, kontoId, geraetId)` beim Server, Signatur über
`geraet-anmelden|<kontoId>|<geraetId>|app` ‖ `U`. `D` liegt base64 im Eintrag `geraet`
(`{kontoId, geraetId, schluessel}`); die App gibt ihn erst nach Touch ID/Mac-Passwort bzw.
Windows Hello heraus (beim Einrichten und bei jedem Entsperren eine Abfrage). Das ist ein Tor der
App, keine Verschlüsselung durch das System über die des Schlüsselbunds hinaus (siehe
`docs/sicherheit.md`). Gilt nur, wenn das System eine solche Abfrage hat; sonst wie Linux.

**Linux, Art `konto`** (Konto-Hülle wie im Browser, Abschnitt unten): `innen` und Serverhälfte `S`
genau wie im Web; nur die äussere Schicht nimmt statt WebCrypto einen Schlüssel aus dem
Secret Service:

```
aussen = 1 ‖ Nonce (24) ‖ XChaCha20-Poly1305(D, innen, AAD 'rwpw1|konto-huelle-geraet|<kontoId>|<geraetId>')   (Umschlag, libsodium)
```

`D` (32 Byte Zufall) liegt base64 im Eintrag `huelle` (`{kontoId, geraetId, schluessel}`). Der
Server prüft bei `art = 'konto'` nur Formatversion 1 und Länge; welches Verfahren die äussere
Schicht hat, entscheidet allein das Gerät, das sie auch wieder öffnet. Entsperren wie im Web mit
frischer authentik-Anmeldung (nonce, `max_age` bzw. `prompt=login`), die Anmeldung kehrt aber in
die laufende App zurück statt die Seite neu zu laden.

**Rosenweg-Station:** wie Linux (Art `konto`), aber der Eintrag liegt im Anmelde-Schlüsselbund der
Person, der mit ihrem Home über den Fileserver an jede Station mitreist: **eine** Hülle
(«Rosenweg-Stationen») für alle Stationen, `persoenlich` gilt ohne Frage als «ja». Die frische
Anmeldung beim Öffnen holt die App still mit dem Kerberos-Ticket der Sitzung (authentik-Quelle
`ad-kerberos`, `redirect_uri = http://127.0.0.1:0/anmeldung`, dieselbe nonce und `max_age`); der Server
prüft wie immer `nonce` und `auth_time`. Auch die frische Anmeldung nach dem automatischen Sperren
und beim Bestätigen (Tresor-Dienst) geht an der Station still (seit App 0.3.1): Die stille Anmeldung
beginnt jedes Mal eine neue authentik-Sitzung mit dem Kerberos-Ticket, `auth_time` ist also jetzt.
Dafür ohne `prompt=login` (das schickt authentik ins Anmeldeformular) und mit `max_age = 60`. Erst wenn
Kerberos nicht geht, `prompt=login` im Browser. Das Refresh-Token lebt nur im Arbeitsspeicher.

**Linux ohne Secret Service** (auch eine Station, deren Schlüsselbund gerade nicht bereit ist): kein
`D`, kein Eintrag, nur Code oder Freigabe; das Refresh-Token lebt nur im Arbeitsspeicher.

**Anmeldung:** OIDC mit PKCE (S256) und `redirect_uri = http://127.0.0.1:<port>/anmeldung`
(RFC 8252, Port je Anmeldung vom System); beim Token-Tausch dieselbe `redirect_uri`.

## Entsperren mit dem Rosenweg-Konto (Konto-Hülle)

Für Passkey-Anbieter ohne PRF (z. B. Bitwarden): entsperrt wird mit einer **frischen
authentik-Anmeldung** (dort darf auch ein Passkey ohne PRF stehen). Kein Masterpasswort.

Je Browser eine doppelt eingepackte Hülle des Kontogeheimnisses `G`, `geraet.art = 'konto'`:

```
innen  = Umschlag(S, G, AAD 'konto-huelle|<kontoId>|<geraetId>')            (XChaCha20-Poly1305, libsodium)
aussen = 1 ‖ IV (12) ‖ AES-256-GCM(D, innen, AAD 'rwpw1|konto-huelle-geraet|<kontoId>|<geraetId>')   (WebCrypto)
```

- `S` (Serverhälfte): 32 Byte Zufall, im Browser erzeugt, beim Anmelden des Geräts an den Server
  geschickt und dort in `geraet.server_haelfte` gespeichert; der Browser vergisst sie sofort.
- `D` (Gerätehälfte): AES-256-GCM-Schlüssel, im Browser mit `extractable: false` erzeugt und als
  `CryptoKey` in IndexedDB (`rosenweg-passwort` / `geraet` / `konto-huelle`) abgelegt. Er lässt
  sich nie als Bytes auslesen, auch nicht von der App.
- `aussen` liegt in `geraet.umschlag`. Anmelden wie jedes Gerät mit der Kontosignatur über
  `geraet-anmelden|<kontoId>|<geraetId>|konto` ‖ `aussen` (ohne Credential-ID).
- Öffnen braucht beides: `D` (nur dieser Browser) und `S` (nur der Server, nur bei frischer
  Anmeldung). Der Server sieht nie `G`, der Browser ohne `S` auch nicht.

**Frische Anmeldung:** Die App schickt zu authentik eine nonce, die das ID-Token an dieses Gerät
bindet:

```
zufall = 24 Byte Zufall, base64url (ohne «=»), überlebt die Weiterleitung im sessionStorage
nonce  = base64url(SHA-256('rwpw1|konto-entsperren|<geraetId>|<zufall>'))   (ohne «=»)
```

`POST /geraete/:id/entsperren` mit `idToken` und `zufall` gibt `S` nur heraus, wenn das ID-Token
gültig signiert ist (Aussteller, `aud` = unser Client), `sub` = angemeldete Person, das Gerät ihr
gehört und `art = 'konto'` hat, `nonce` stimmt und `auth_time` höchstens `KONTO_FRISCH_S`
(Standard 600 s) alt ist. Gleiche Prüfung wie bei der Bestätigung durch Admins
(`auth.js`, `idToken`). **Jede nonce gilt nur einmal:** Nach der Prüfung legt der Server
`SHA-256(nonce)` in der Tabelle `konto_nonce` ab, gültig bis `auth_time + KONTO_FRISCH_S + 120 s`
(danach wäre das Token ohnehin nicht mehr frisch). Ist sie schon da, antwortet er 403
`frische_anmeldung` mit Grund `schon_verwendet`. Abgelaufene Einträge räumt jedes Entsperren
weg. Abgelehnte Versuche (nicht frisch, falsche Person …) verbrauchen die nonce nicht.

- Beim **Öffnen der App** (Hülle vorhanden) geht die App mit nonce und `max_age = KONTO_FRISCH_S − 60`
  zu authentik: Ist die authentik-Sitzung jünger, entsperrt die App nach der Rückkehr direkt; sonst
  fragt authentik vorher nochmals nach.
- **Nach dem automatischen Sperren** führt «Mit Rosenweg-Konto entsperren» mit `prompt=login` und
  `max_age=0` zu authentik (an der Rosenweg-Station zuerst still mit Kerberos, siehe oben). Wartet noch eine Bestätigung (Tresor-Dienst) von eben, reicht
  `max_age`; deren Auftrag und ID-Token reisen dann im Auftrag dieser Anmeldung mit.
- **Anlegen:** nach einem erfolgreichen Entsperren (Wiederherstellungscode, PRF-Passkey, Freigabe),
  wenn der Browser noch keine gültige Hülle hat. Beim ersten Mal fragt die App «Ist das dein
  persönliches Gerät?». «Ja» legt die Hülle an, «Nein» legt nichts an. Die Antwort merkt sich die
  App im selben IndexedDB-Speicher (`persoenlich|<kontoId>` = `ja`/`nein`), also je Browser und
  Person; danach fragt sie nicht mehr. Ohne Antwort fragt sie beim nächsten Entsperren wieder.
  Ändern lässt sich das in den Einstellungen (Schalter «Das ist mein persönliches Gerät»: aus =
  Hülle entfernen). Ein Browser hält eine Hülle (die zuletzt eingerichtete Person).
- **Entfernen** (Einstellungen → Geräte) löscht die Zeile und damit `S`; die App löscht `D`, wenn es
  der eigene Browser ist, und merkt sich dann «nicht persönlich» (sonst legte sie die Hülle beim
  nächsten Entsperren gleich wieder an). Danach lässt sich die Hülle nie mehr öffnen.

## Geteilte Telefone (Etappe 3e)

Auf geteilten Rosenweg-Telefonen entsperrt die persönliche PIN aus Rosenweg Gerät. Je Person und
Telefon eine dreifach eingepackte Hülle des Kontogeheimnisses `G`, `geraet.art = 'geteilt'`:

```
P      = Argon2id(PIN utf8, Salz 16, ops, mem)                       (crypto_pwhash, 32 Byte)
N      = crypto_kdf(P, 1, "rwpwpin1")                                 PIN-Nachweis (an den Server)
T      = crypto_kdf(P, 2, "rwpwpin1")                                 PIN-Teil (verlässt das Telefon nie)
K      = BLAKE2b-256(Schlüssel S, 'rwpw1|geteilt-schluessel|<kontoId>|<geraetId>' ‖ T)
innen  = Umschlag(K, G, AAD 'geteilt-huelle|<kontoId>|<geraetId>')    (XChaCha20-Poly1305, libsodium)
aussen = 1 ‖ IV (12) ‖ AES-256-GCM(D, innen, AAD 'rwpw1|geteilt-geraet|<kontoId>|<geraetId>')   (Android-Keystore)
```

- `S` (Serverhälfte): 32 Byte Zufall, beim Anmelden des Geräts an den Server, dort in
  `geraet.server_haelfte`. Der Server gibt sie nur gegen `N` heraus (`POST /geraete/:id/pin`);
  er speichert `SHA-256(N)` (`pin_nachweis`), dazu Salz und Argon2-Parameter (`pin_salz`,
  `pin_ops`, `pin_mem`; neu ops 3, 64 MiB wie der Wiederherstellungscode). **Mindestwerte (seit
  der achten Prüfung, P1):** Die App rechnet `P` nur mit ops ≥ 3 und mem ≥ 64 MiB (höchstens
  ops 20, 1 GiB) – liefert der Server weniger, bricht sie mit einem Fehler ab, bevor ein Nachweis
  entsteht. Sonst könnte ein böswilliger Server schwache Parameter schicken und die PIN aus dem
  zurückgeschickten `N` offline in Sekunden erraten. Dasselbe gilt für die Parameter des
  Wiederherstellungscodes (App und Tresor-Dienst). Tests senken die Grenze nur im Code
  (`test/flutter_test_config.dart`, `argon2MindestFuerTests`).
- **Wer ist Rosenweg Gerät (seit der achten Prüfung, B-2):** Als geteiltes Telefon gilt das Handy
  nur, wenn die Authority `ch.rosenweg4303.telefon.anlage` zum Paket `ch.rosenweg4303.telefon`
  gehört und dessen aktuelle Signierzertifikate genau die von Rosenweg Passwort sind (Android 9+
  `GET_SIGNING_CERTIFICATES`, darunter `GET_SIGNATURES`, zusätzlich
  `PackageManager.checkSignatures`); geprüft vor jedem Token-Abruf. Vorher genügte, dass irgendeine
  App die Authority anbot.
- `D` (Telefon): AES-256-GCM-Schlüssel im Android-Keystore, Alias
  `rosenweg-passwort-geteilt-<geraetId>`, wenn möglich StrongBox, **ohne** Abfrage der
  Bildschirmsperre (die ist auf dem geteilten Telefon die PIN der gerade angemeldeten Person und
  wechselt mit ihr). Er verlässt das Telefon nie.
- `N` und `T` sind unabhängig (KDF mit verschiedenen IDs): Der Server lernt aus `N` nichts über `T`.
  Öffnen braucht alle drei: PIN, `S` vom Server, `D` vom Telefon.
- Anmelden wie jedes Gerät mit der Kontosignatur über
  `geraet-anmelden|<kontoId>|<geraetId>|geteilt` ‖ `aussen`, dazu `serverHaelfte` und
  `pin {salz, ops, mem, nachweis}`; nur mit dem Token der Anlage. Je Person und Telefon
  (Nebenstelle aus dem Token) gibt es eine Hülle. Eine neue PIN ersetzt sie nur mit einer frischen
  authentik-Anmeldung derselben Person:

```
nonce = base64url(SHA-256('rwpw1|geteilt-<zweck>|<geraetId>|<zufall>'))   (ohne «=»)
zweck = ersetzen  (neue Hülle, geraetId der neuen)   |   freigeben  (gesperrte PIN, geraetId der bestehenden)
```

  Geprüft wie beim Entsperren mit dem Konto (`auth_time`, `KONTO_FRISCH_S`, jede nonce einmal über
  `konto_nonce`), zusätzlich muss `sub` des ID-Tokens die Person des Tokens der Anlage sein.
- **Fehlversuche** zählt der Server (`pin_fehler`); bei `PIN_VERSUCHE` (Standard 5) setzt er
  `pin_gesperrt`. Dann gibt er `S` auch für die richtige PIN nicht mehr heraus (423), bis
  `POST /geraete/:id/pin/freigeben` mit frischer Anmeldung (Zweck `freigeben`). Richtig → Zähler 0.
- **Schreib-Sitzung (N6, seit Migration 009):** Ein richtiger Nachweis liefert neben `S` eine
  Sitzung (32 Byte Zufall, base64url; der Server speichert nur SHA-256 in `geteilt_sitzung`),
  gebunden an Konto, Telefon, `sitzung` des Anlage-Tokens und das Gerät. Schreibende Zugriffe mit
  dem Token der Anlage auf Einträge und Anhänge nimmt der Server nur mit Header `x-pin-sitzung` an
  (sonst 403 `pin_sitzung`). Sie gilt `PIN_SITZUNG_S` (Vorgabe 1800 s) ab der letzten Nutzung,
  höchstens 12 h; eine PIN-Sperre löscht sie. Die App behält den Nachweis, solange der Tresor
  offen ist, und holt bei `pin_sitzung` einmal eine neue.

**Testvektor** (libsodium.js unabhängig geprüft; `server/test/geteilt.test.js`,
`app/test/geteilt_test.dart`): PIN `4711`, Salz `01 02 … 10`, ops 2, mem 8 MiB,
kontoId `11111111-1111-4111-8111-111111111111`, geraetId `22222222-2222-4222-8222-222222222222`,
`S` = 32 × `33`, `G` = 32 × `44`, nonce = 24 × `55`:

```
P      = fe69d91ba2587e27c1f1ea60742fcf5e2175aeffb02b7ff8b20939130108b4a7
N      = c8731e77342a754254cf6b2165a67e504183d6af7c1debd80b039cb8bb7d556c
K      = deda9953d2e4e48d8da8df6521ee198b45fb74fb9a1287fc7d5e709e0a89220b
innen  = 01555555555555555555555555555555555555555555555555ce549a3b5d48c769a469d32a98918b9f17f6caa93d69899a76d02274564dceb64717deee3dbbb12f9bea1d5aea819e7e
```

Die Schicht liegt in der App (`app/lib/dienste/geteilt.dart`, Keystore in
`GeteiltTresor.kt`), nicht in `krypto/`: nur Android braucht sie, und das Paket `passwort_krypto`
ist in der App auf einen Stand gepinnt.

## Freigabe neuer Geräte

Ein neues Gerät bekommt `G` entweder über den Wiederherstellungscode oder von einem offenen Gerät
desselben Kontos. Der Server leitet nur weiter (Tabelle `freigabe`, läuft nach
`FREIGABE_ABLAUF_S`, Standard 600 s, ab; höchstens 5 offene je Konto).

| Schritt | wer | was |
|---|---|---|
| 1 | neues Gerät | kurzlebiges X25519-Paar (`crypto_box_seed_keypair` aus 32 Byte Zufall); schickt nur `kommitment = BLAKE2b-256('rwpw1\|freigabe-kommitment\|<freigabeId>' ‖ pk)` und einen Gerätenamen |
| 2 | offenes Gerät | Person tippt «Prüfen»; schickt `zufall` (32 Byte) und merkt sich das Kommitment |
| 3 | neues Gerät | sobald `zufall` da ist: schickt `pk`; zeigt den Prüfcode |
| 4 | offenes Gerät | prüft `kommitment` gegen `pk` (sonst Ablehnen) und zeigt den Prüfcode |
| 5 | offenes Gerät | Person vergleicht beide Codes und bestätigt: `crypto_box_seal(1 ‖ freigabeId (16) ‖ kontoId (16) ‖ G, pk)` |
| 6 | neues Gerät | öffnet, prüft Freigabe-ID und Konto-ID, leitet die Schlüssel ab und vergleicht sie mit den öffentlichen Schlüsseln des Kontos (wie nach dem Code); löscht die Anfrage |
| 7 | beide Geräte | (seit App 0.9.0, achte Prüfung F1) das offene Gerät zeigt nach dem Freigeben den Prüfcode des eigenen Kontos (Sicherheitsnummer, 30 Ziffern), das neue Gerät den Prüfcode des erhaltenen Kontos. Die Person vergleicht; erst nach «stimmt überein» entsperrt das neue Gerät, legt Geräteschlüssel bzw. Konto-Hülle an und schreibt etwas. «Stimmt nicht» verwirft das Kontogeheimnis |

```
prüfcode = 6 Ziffern «ddd ddd»: (erste 5 Byte von BLAKE2b-128('rwpw1|freigabe-code|<freigabeId>' ‖ pk ‖ zufall)) mod 10⁶
```

Warum Kommitment und Zufall: Ein Code nur aus `pk` liesse sich mit 6 Ziffern von einem Server,
der dazwischen sitzt, in Sekunden nachbauen (eigene Schlüssel erzeugen, bis der Code passt). So
muss er sich auf einen Schlüssel festlegen, bevor er den Zufall des offenen Geräts kennt, und das
neue Gerät zeigt `pk` erst, wenn der Zufall da ist; der Code liegt dann fest. Die Chance, dass die
beiden Codes bei einem untergeschobenen Schlüssel zufällig gleich sind, ist 1 : 1 000 000 je Versuch,
und jeder Versuch braucht eine Bestätigung durch die Person. Beide Geräte nehmen den ersten Wert,
den sie sehen, und ändern den Code danach nicht mehr.

Testvektoren: Abschnitte `kontoHuelle` und `freigabe`.

## Tresore

- Tresorschlüssel `T`: 32 Byte Zufall, mit Version (Schlüsselwechsel beim Entfernen → Version + 1).
- Zugang je Mitglied: `crypto_box_seal(1 ‖ tresorId(16) ‖ version(u32 BE) ‖ kontoId(16) ‖ T, boxPk)`
  plus Ed25519-Signatur des Ausstellers über `tresorzugang|<tresorId>|<version>|<kontoId>` ‖ versiegelt.
  Der Empfänger prüft Signatur, Tresor-ID, Version und eigene Konto-ID. So kann der Server keinen
  selbst erzeugten Schlüssel unterschieben (er könnte sonst später mitlesen).
- **Format 2 (Empfängerbindung, seit App 0.7.1, N1):** Zusätzlich das Feld `bindung` =
  Ed25519 des Ausstellers über `rwpw1|tresorzugang2|<tresorId>|<version>|<kontoId>` ‖ boxPk ‖
  signPk ‖ versiegelt (boxPk/signPk = öffentliche Schlüssel des **Empfängers**). Die v1-Signatur
  deckt den Empfängerschlüssel nicht ab (versiegelt verrät ihn nicht); damit konnte ein Server,
  der den Schlüssel eines Mitglieds tauschte, sich beim nächsten Schlüsselwechsel einen Zugang
  verschaffen. Die v1-Signatur bleibt daneben bestehen, damit ältere Apps und der Server weiter
  prüfen können. Wer einen Zugang mit Bindung öffnet, prüft sie gegen die eigenen Schlüssel.
  Server-Spalte `mitglied.zugang_bindung` (64 Byte oder NULL, Migration 009). Ein Server, der die
  Bindung weglässt, kann nur das Vertrauen senken (dann zählt beim Wechsel nur «geprüft»).
  Testvektoren: `zugang.bindung`, `wechsel.zugangBindung` (Dart und Node).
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
  geprüft **und** gültige Einladung (unten) → ohne Rückfrage; geprüft ohne Einladung, unbekannt
  oder nur gesehen → Prüfcode bestätigen (ohne Einladung mit Warnung); das Konto ersetzt ein
  bekanntes (zurückgesetzt) → Prüfcode mit Warnung; gleiche Konto-ID mit anderem Schlüssel → nie
  (ein Konto behält seine Schlüssel für immer, das kann nur der Server sein); selbst entfernt und
  keine spätere Einladung → nie (unten).
- **Einladung (seit App 0.9.0, achte Prüfung G1, Migration 014).** Wer ein Mitglied hinzufügt
  (Rolle Verwalten), signiert mit seinem Kontoschlüssel

  `rwpw1|einladung|<tresorId>|<kontoId>|<rolle>|<zeit>` ‖ boxPk ‖ signPk

  (Schlüssel der eingeladenen Person, wie der Server sie meldet; `zeit` in Unix-Sekunden). Der
  Server prüft die Signatur gegen das hinzufügende Konto und speichert `{von, rolle, zeit,
  signatur}` in `mitglied.einladung`; `GET /tresore/<id>/mitglieder` liefert sie mit. Gültig ist
  eine Einladung für eine App nur, wenn der Aussteller ihr **in diesem Tresor** vertraut: das eigene
  Konto, der gemerkte Aussteller des Tresors (Marke) oder – schrittweise – ein Mitglied, dessen
  aktueller Zugang eine Empfängerbindung von einem schon vertrauten trägt; zusätzlich muss er
  (ausser dem eigenen Konto) laut Server Verwalter sein. «Geprüft» allein reicht nicht: ein
  geprüfter Schlüssel sagt, wem er gehört, nicht, dass diese Person im Tresor ist. Der signierte
  Text nennt den Tresor, eine Einladung lässt sich also nicht in einen anderen Tresor kopieren.
  Freischalten von Hand (Prüfcode) gilt nur für den Tresor, in dem verglichen wurde, und für
  andere Tresore nur dort, wo dieselbe Person mit gültiger Einladung wartet.
  Testvektor: `einladung` (Dart und Node).
- Der Server prüft die Signatur mit dem Schlüssel des hochladenden Kontos (Plausibilität) und die
  Rolle. Der Empfänger prüft beim Öffnen Signatur, Tresor-ID, Version und eigene Konto-ID.
- Aussteller fremder Zugänge: Die App holt deren öffentliche Schlüssel und prüft die
  Selbstsignatur. Einen Aussteller nimmt sie nur an, wenn sein Prüfcode verglichen ist
  («geprüft») oder wenn er genau derjenige ist, von dem sie diesen Tresor schon einmal geöffnet
  hat (Marke unten). «Gesehen» allein reicht seit 0.7.1 nicht mehr (N2): so gemerkte Schlüssel
  stammten aus Vertrauen beim ersten Mal. Ändert sich der Schlüssel später, bleibt der Tresor zu.
  In verwalteten Tresoren gilt nur der eingebaute Dienstschlüssel (unten).
- Je Tresor merkt sich die App in der Ablage `tresore: {<tresorId>: {von, sign, v}}` (Aussteller,
  dessen Signaturschlüssel hex, höchste geöffnete Version). Eine kleinere Version oder bei gleicher
  Version ein anderer Aussteller/Schlüssel hält den Tresor zu; die Version sinkt nie (auch nicht
  beim Zusammenführen zweier Geräte).
- **Neue Version von einem anderen Aussteller (seit App 0.9.0, achte Prüfung G2).** Eine höhere
  Version nimmt die App ohne Rückfrage nur an, wenn sie vom selben Aussteller (gleicher Schlüssel)
  wie die Marke kommt, oder wenn der neue Aussteller einen Zugang zur gemerkten Version mit
  Empfängerbindung hatte, ausgestellt von einem Aussteller, dem sie in dieser Version vertraute
  (eigenes Konto, Marke, schrittweise über Empfängerbindungen; selbst Entfernte nie). Dafür
  behält der Server beim Schlüsselwechsel den bisherigen Zugang jedes Mitglieds als
  `mitglied.vorher_*` (Version, Aussteller, versiegelt, Signatur, Bindung; Migration 014) und
  liefert ihn als `zugangVorher`. Sonst «wartet auf Prüfung»: Nach dem Prüfcode-Vergleich nimmt
  die App genau diesen Aussteller für genau diesen Tresor und diese Version an. Vorher genügte ein
  geprüfter Aussteller – auch ein entferntes Mitglied, das mit dem Server eine eigene Version
  unterschob.
- **Selbst Entfernte (seit App 0.9.0, G1).** Wer ein Mitglied entfernt, merkt sich in der Ablage
  `entfernt: {<tresorId>: [{k: kontoId, fp: SHA-256(boxPk ‖ signPk) hex, z: Unix-Sekunden}]}`.
  Ein Konto mit dieser ID **oder** diesem Schlüssel nimmt die App in diesem Tresor nie wieder auf
  (kein Freischalten, auch nicht von Hand; kein Zugang beim Schlüsselwechsel; nie als Aussteller),
  ausser mit einer gültigen Einladung, deren `zeit` nach dem Entfernen liegt. Nach einem solchen
  Freischalten vergisst sie den Eintrag. Beim Zusammenführen zweier Geräte: Vereinigung.
- **Persönlicher Tresor (seit App 0.9.1, T1).** Die Ablage führt `persoenlich: <tresorId>`. Nur
  dieser Tresor gilt als persönlich (Passkeys ohne Auswahl, Standardtresor, Standardziel), egal
  welche `art` der Server meldet. Gesetzt bei der Einrichtung, sonst einmalig beim ersten
  Entsperren (Trust on first use: genau ein vom Server als persönlich gemeldeter Tresor mit selbst
  ausgestelltem Zugang). Einmal gesetzt, ändert er sich nicht; beim Zusammenführen gewinnt der
  schon gemerkte. Das Gerät merkt sie zusätzlich im sicheren Speicher (eigener Schlüssel neben
  dem Ablage-Stand); kennt es eine, gilt beim TOFU nur diese. Kandidaten ohne weitere Mitglieder.

### Ablage der bekannten Schlüssel

- JSON `{"v":1,"schluessel":{"<kontoId>":{"box":hex,"sign":hex,"geprueft":bool,"name":…}},"tresore":{…}}`,
  `sodium_pad` auf 1024 Byte, Umschlag mit dem Ablageschlüssel, AAD `ablage|<kontoId>|<version>`.
- Die Version zählt der Server (`konto.ablage_version`); gespeichert wird mit `basisVersion`, bei
  einem Konflikt führt die App beide Stände zusammen (geprüft gewinnt, ein bekannter Schlüssel wird
  nie ersetzt).
- **Lokaler Stand (N3, seit 0.7.1):** Jedes Gerät merkt sich die höchste gesehene Version und
  SHA-256 des Umschlags (`<version>:<hex>`, Schlüssel `ablagestand|<kontoId>`) im sicheren
  Speicher: Android flutter_secure_storage (Keystore), Computer Schlüsselbund/Secret Service,
  Browser IndexedDB (`rosenweg-passwort`/`geraet`). Liefert der Server danach keine Ablage, eine
  kleinere Version, bei gleicher Version einen anderen Umschlag oder einen unlesbaren, setzt die
  App den Ablage-Alarm: Gruppentresore bleiben zu, sie speichert die Ablage nicht und pflegt keine
  Gruppen (kein Freischalten, kein Wechsel). Nur ein ausdrückliches «Stand des Servers annehmen»
  hebt das auf. Geteilte Telefone und Computer ohne Schlüsselbund halten den Stand nur im
  Arbeitsspeicher; ein Gerät ohne Stand (erstes Gerät, neu installiert) erkennt nichts.

### Schlüsselwechsel

- Neuer Zufallsschlüssel `T'` mit Version `v + 1`.
- Jeder Eintrag (auch im Papierkorb) wird umgeschlüsselt: mit `T`, AAD
  `eintrag|<tresorId>|<eintragId>|<v>` entschlüsseln, den aufgefüllten Klartext unverändert mit
  `T'`, AAD `eintrag|<tresorId>|<eintragId>|<v+1>`, neu verschlüsseln (Felder neuerer Versionen
  bleiben so erhalten).
- Neuer Tresorname mit `T'`, neue Zugänge (Format 2) mit Version `v + 1` für die aktiven
  Mitglieder, denen die App in diesem Tresor vertraut: ihr bisheriger Zugang (Version `v`) trägt eine
  Empfängerbindung über genau die Schlüssel, die der Server jetzt meldet, von einem Aussteller, dem
  die App in diesem Tresor vertraut (seit 0.9.0; 0.7.1 bis 0.8.7: vom eigenen oder einem geprüften
  Schlüssel, N1; vorher genügte die v1-Signatur eines auch nur «gesehenen» Mitglieds). Selbst
  Entfernte nie, ausser mit späterer Einladung (G1). Seit 0.9.1 (neunte Prüfung, W1) genügt
  daneben nur noch eine gültige Einladung für genau diesen Tresor von einem dort vertrauten
  Verwalter (sonst nur die Bindung; die Kette der Vertrauten schliesst sich auch rückwärts:
  wer den gebundenen Zugang eines vertrauten Mitglieds zu dieser Version ausgestellt hat und
  geprüft ist, gilt auch); «geprüft» allein zählt nicht mehr (vorher: jedes geprüfte Mitglied, das der Server
  als aktiv meldete). Zugänge im alten Format zählen also nicht; diese Mitglieder
  stehen in `ausgelassen` (Konto-IDs), der Server setzt sie auf «ausstehend» ohne Zugang, und
  beim Freischalten bekommen sie einen Zugang im neuen Format.
- Der Server übernimmt alles in einer Transaktion, nur wenn `basisVersion = v`, Zugänge und
  `ausgelassen` zusammen genau die aktiven Mitglieder abdecken (ohne Doppelte, nie das eigene
  Konto ausgelassen) und jeder Eintrag mit seiner aktuellen Version dabei ist. Danach weist er
  Schreiben mit Version `v` ab.
- **Frühere Fassungen** (seit der dritten Prüfung, V2): werden wie Einträge umgeschlüsselt und im
  Feld `verlauf: [{eintragId, version, umschlag}]` mitgeschickt (`GET /tresore/<id>/verlauf`
  liefert alle). Der Server nimmt den Wechsel nur an, wenn jede Fassung genau einmal dabei ist
  (sonst 409 `verlauf_geaendert`); er löscht keine mehr. Umschlüsseln ändert Autor und Zeit
  weder des Eintrags noch der Fassungen.
- **Unlesbares verwerfen** (vierte Prüfung, P4-4): Was sich mit `T` nicht öffnen lässt, geht als
  `verwerfen: {eintraege: [id], verlauf: [{eintragId, version}], anhaenge: [id]}` mit. Fassungen
  und Anhänge darin schickt der Client nicht umgeschlüsselt (der Server löscht sie); jeder
  Eintrag kommt weiter in `eintraege` – ein unlesbarer mit einem Platzhalter (`{"v":1,"titel":
  "(unlesbar, beim Schlüsselwechsel verworfen)"}` unter `T'`), den der Server danach in den
  Papierkorb legt. Die Prüfung «jede Fassung, jeder Anhang genau einmal» zählt `verwerfen` mit.
  Protokoll `beim_wechsel_verworfen`; die Antwort nennt die Anzahl unter `verworfen`. Ob etwas
  lesbar ist, entscheidet nur das Öffnen, nicht die Schlüsselversion, die der Server nennt.
- **Wer wechseln darf** (V2): Freiwillig (ohne vorheriges Entfernen) nur Rolle *Verwalten*. Nach
  dem Entfernen jedes Mitglied mit Schreibrecht; wer nicht verwaltet, darf in `ausgelassen` nur
  Mitglieder ohne Empfängerbindung und keine Verwalter angeben (sonst 403 `auslassen_verboten`).
- **Entfernte** (E1): Die App nimmt Konten, die sie gerade entfernt hat oder die der Server als
  entfernt meldet, nie auf. Meldet der Server eines davon weiter als aktiv, bricht sie ab. Ein
  Wechsel mit Entfernten schickt `neuVerschluesseln: true` und markiert die Anhang-Köpfe
  (`ersetzen`, siehe Anhänge).
- Der Tresor-Dienst versiegelt beim Wechsel nur an Konten, denen er in diesem Tresor Zugang gab,
  deren gemerkter sub laut authentik in der AD-Gruppe ist, mit genau dem gemerkten Schlüssel (D1,
  vierte Prüfung; unten).
- Die App wechselt nach dem Entfernen immer (vierte Prüfung, E1-Rest), unabhängig von
  `wechselNoetig` und der Mitgliederliste des Servers.
- Verlauf (`eintrag_verlauf`, seit Migration 009, N6): 30 Tage alle Fassungen, dazu immer die
  jüngste je anderem Schreiber (Konto, auf geteilten Telefonen Konto × Telefon in
  `geaendert_ueber`); höchstens 200 je Eintrag, die ältesten zuerst, die jüngste je Schreiber nie.


## Verwaltete AD-Tresore (Tresor-Dienst)

Keine neuen Verfahren. Der Tresor-Dienst ist ein Konto wie eine Person (Kontogeheimnis, X25519 +
Ed25519 über `crypto_kdf`, Selbstsignatur, Wiederherstellungscode), nur `konto.art = 'dienst'`.
Er erzeugt den Tresorschlüssel verwalteter Tresore, stellt Zugänge aus (Format oben, signiert mit
seinem Ed25519-Schlüssel) und macht den Schlüsselwechsel. Diese Tresore kann er lesen.

### Bestätigung durch einen Admin

Ein Admin (technik/Präsident) bestätigt öffentliche Schlüssel mit seinem Kontoschlüssel:

```
signatur = Ed25519(adminSign, 'rwpw1|<zweck>|<bestätigtes Konto>|<Admin-Konto>' ‖ boxPk ‖ signPk)
zweck    = 'dienstschluessel'            Schlüssel des Tresor-Dienstes
         | 'kontoschluessel-bestaetigt'  Schlüssel einer Person (neues Mitglied oder geändert)
```

Die zwei Zwecke sind getrennt, damit eine Bestätigung «neuer Schlüssel von Anna» nie als
Dienstschlüssel gilt. Testvektor: `krypto/test/testvektoren.json`, Abschnitt `dienst`.

**Mit sub (seit App 0.8.4, fünfte Prüfung):** Schlüssel einer Person bestätigt ein Admin nur noch so:

```
signatur = Ed25519(adminSign, 'rwpw1|kontoschluessel-bestaetigt2|<Konto>|<Admin-Konto>|<sub>' ‖ boxPk ‖ signPk)
```

`sub` ist der authentik-sub der Person (UTF-8, nicht leer) – seit 0.8.5 aus der selbst geprüften
Bindung (unten), vorher wie ihn der Server in `GET /bestaetigungen` meldete. Damit kann der Server ein bestätigtes Konto nicht nachträglich einer
anderen Person zuordnen. Konto- und Admin-ID sind UUIDs, box/sign haben feste Länge – der Text ist
auch mit `|` im sub eindeutig. Der Server nimmt für Personen nur diese Form an (alte Form:
`409 app_zu_alt`); der Dienst nimmt die alte nur noch für Konten an, die er selbst schon diesem
sub zugeordnet hat. Die Dienst-Bestätigung (`dienstschluessel`) bleibt ohne sub. Testvektor:
Abschnitt `dienst.kontoSub`.

**Bindung Konto → Person (seit App 0.8.5, sechste Prüfung):** Den `sub`, den der Admin signiert,
nimmt die App nicht mehr vom Server, sondern aus der **Bindung** des Kontos – einem ID-Token von
authentik, das die Person beim Anlegen oder Zurücksetzen ihres Kontos (oder später, «Mit authentik
verbinden») holt und dessen nonce genau dieses Konto und diese Schlüssel nennt:

```
bindung-nonce = base64url(BLAKE2b-512('rwpw1|konto-bindung|<Konto>|' ‖ boxPk ‖ signPk))   (ohne «=», 86 Zeichen)
```

(BLAKE2b ohne Schlüssel, 64 Byte Ausgabe; Node `blake2b512`, libsodium `crypto_generichash` mit
`outLen = 64`.) Die App holt das Token mit einer normalen Anmeldung (`anmelden` mit nonce, ohne
`prompt=login`) und lädt es nur hoch (`POST /konto/bindung` bzw. Feld `bindung` bei `POST /konto`
und `/konto/zuruecksetzen`), wenn dessen nonce zu den **eigenen, entsperrten** Schlüsseln passt.
Der Server prüft es zur Plausibilität (Signatur, Aussteller, Client, `sub` = angemeldete Person,
nonce) und speichert es nur (`konto.bindung_token`, Migration 012). Wer sich darauf verlässt,
prüft selbst:

- Signatur gegen die JWKS von authentik, **selbst geholt** (App: `<issuer>jwks/` mit dem fest
  eingebauten Aussteller; Dienst: über `AUTHENTIK_API_URL` bzw. `OIDC_JWKS_URL`), Algorithmen
  RS256/384/512, ES256/384, EdDSA;
- `iss` = fest eingebauter Aussteller, `aud` enthält den Client `passwort` (bei mehreren `aud`
  auch `azp = passwort`);
- `nonce` = bindung-nonce von genau diesem Konto und diesen Schlüsseln;
- `iat` nicht mehr als 2 Minuten in der Zukunft; **`exp` wird nicht geprüft** – das Token bindet,
  es meldet niemanden an (es bleibt auch nach Jahren der Beleg, wem das Konto gehört);
- `sub` nicht leer, nicht `dienst:…`.

Ein ID-Token ist signiert, nicht geheim (Name, Benutzername, E-Mail, Gruppen, `at_hash`); Access-
und Refresh-Token speichert die App nie beim Server. Als Zugangstoken (Bearer) nimmt der Server ein
ID-Token seit der achten Prüfung (A2) nicht an: Ein Token mit `nonce`, aber ohne `azp` ist ein
ID-Token (authentik setzt `azp` in Access-Tokens), und ein als Bindung gespeichertes Token gilt nie
als Bearer – auch wenn authentik `azp` setzen sollte. Sonst hätte jeder Admin (und der Dienst), der
die Bindung zum Prüfen bekommt, sich bis zu deren `exp` als die Person anmelden können. `GET /bestaetigungen` und `GET /dienst/stand`
liefern die Bindung je Konto mit. Die Admin-App zeigt Name, Benutzername und E-Mail **aus dem
Token** und signiert dessen `sub`; ohne gültige Bindung lässt sich eine Person nicht bestätigen
(der Server antwortet zudem `409 ohne_bindung`). Testvektor (RS256, ES256, abgelehnte Fälle):
`app/test/bindung_vektor.json`.

**Frische Anmeldung:** Bevor die App signiert, meldet sich der Admin bei authentik nochmals an
(`prompt=login`, `max_age=0`). Das ID-Token trägt

```
zufall = 24 Byte Zufall, base64url (ohne «=»), reist im Auftrag der Anmeldung mit
nonce  = base64url(SHA-256('rwpw1|bestaetigen|<Konto>|<boxPk hex>|<signPk hex>|<zufall>'))   (ohne «=»)
```

und `auth_time`; `zufall` geht mit (`POST /bestaetigungen/:konto` mit `signatur`, `idToken`,
`zufall`). Der Server nimmt die Bestätigung nur an, wenn Aussteller, Empfänger (`aud`),
`sub` (= der angemeldete Admin), `nonce` (= genau diese Schlüssel und dieser Zufall) stimmen und
`auth_time` höchstens `BESTAETIGUNG_FRISCH_S` (600 s) alt ist, und nie für das eigene Konto (Admin ≠
Betroffener). **Jede nonce gilt nur einmal** (Tabelle `konto_nonce` wie beim Entsperren, achte
Prüfung A4; bis dahin war die nonce fest – Konto und Schlüssel –, ein Server konnte eine frische
Anmeldung innert der Frist für dieselben Schlüssel nochmals vorlegen). Ohne `zufall` (ältere App):
`409 app_zu_alt`. Die App prüft vor dem Signieren, dass die Schlüssel noch dieselben sind wie beim
Vergleich vor der Anmeldung.

**Widerruf und Rücknahme (seit der achten Prüfung, A1):** Widerrufen (Dienst) bzw. ablehnen
(Person) geht nur noch wie Bestätigen: frische Anmeldung mit

```
nonce = base64url(SHA-256('rwpw1|widerrufen|<Konto>|<boxPk hex>|<signPk hex>|<zufall>'))
      | base64url(SHA-256('rwpw1|widerruf-zuruecknehmen|<Konto>|<boxPk hex>|<signPk hex>|<zufall>'))   (Rücknahme)
```

(jede nur einmal) und Signatur des Admins mit seinem Kontoschlüssel:

```
signatur = Ed25519(adminSign, 'rwpw1|bestaetigung-widerruf|<Konto>|<Admin-Konto>|<zeit>' ‖ boxPk ‖ signPk)
         | Ed25519(adminSign, 'rwpw1|bestaetigung-widerruf-zurueck|<Konto>|<Admin-Konto>|<zeit>' ‖ boxPk ‖ signPk)   (Rücknahme)
zeit     = ISO 8601 in UTC, z. B. 2026-12-22T10:15:30.123Z (die App wählt sie; der Server nimmt nur ±600 s um jetzt)
```

`POST /bestaetigungen/:konto/widerrufen` bzw. `…/widerruf-zuruecknehmen` mit `signatur`, `idToken`,
`zufall`, `zeit`. Zurücknehmen geht nur beim Tresor-Dienst (eine abgelehnte Person fragt der Dienst
ohnehin neu an), nur mit einer Zeit nach der des Widerrufs, und die App signiert sie nur für den
eingebauten Dienstschlüssel. Der Server speichert Admin, Zeit und Signatur (Migration 015) und
liefert sie in `/dienst/stand` (`ich.widerruf`, `ich.zurueck`, `bestaetigungen[].widerruf`). Der
**Dienst prüft sie selbst** gegen seine verankerten Admin-Schlüssel (unten, «Was der Dienst
prüft»). Ohne `zufall` (ältere App): `409 app_zu_alt`. Die Zwecke sind von der Bestätigung getrennt:
Eine Bestätigung gilt nie als Widerruf, ein Widerruf nie als Rücknahme. Testvektor: Abschnitt
`dienst.widerruf` und `dienst.widerrufZurueck`.

### Eingebauter Dienstschlüssel (Apps, seit 0.7.1, N2)

Es gibt genau einen Tresor-Dienst. Die App hat seinen Schlüssel eingebaut
(`app/lib/dienste/dienst_pin.dart`): als Vorgabe den Prüfcode
`39069 24985 76392 83530 74797 40560` (BLAKE2b-240 über boxPk ‖ signPk, rund 100 Bit),
beim Bauen überschreibbar mit `--dart-define=DIENST_SCHLUESSEL=pruefcode:<30 Ziffern>` oder
`=<128 hex: boxPk ‖ signPk>`. Ein Zugang in einem verwalteten Tresor wird nur geöffnet, wenn

1. der Aussteller `art = 'dienst'` ist und seine Selbstsignatur stimmt,
2. seine Schlüssel zum eingebauten passen,
3. das Konto nicht ersetzt und die Bestätigung durch einen Admin (Zweck `dienstschluessel`)
   gemeldet und nicht widerrufen ist. Diese Angaben kommen vom Server; sie sind ein
   Betriebsschritt (der Dienst arbeitet erst nach der Bestätigung), kein Vertrauensanker.

Die frühere Kette «Admin-Schlüssel (beim ersten Mal vom Server übernommen) → Signatur über den
Dienst» gilt nicht mehr: Ein Server, der von Anfang an Admin und Dienst fälschte, kam damit durch,
und der gefälschte Admin galt danach als «gesehen» auch für Gruppentresore. Ein Admin kann in der
App nur einen Dienst bestätigen, dessen Schlüssel zum eingebauten passt. Ein neuer Dienstschlüssel
(`einrichten --ersetzen`) braucht deshalb eine neue App-Version; bis dahin bleiben verwaltete
Tresore in den Apps zu. Mitglieder schalten einen wartenden Dienst nur frei, wenn er der
eingebaute ist.

### Was der Dienst prüft

- **Admin-Schlüssel** (für Bestätigungen geänderter Schlüssel, seit Migration 009/N4): Der Dienst
  verankert je Admin (`sub` in einer Admin-Gruppe laut seinem eigenen authentik-Token) genau einen
  Kontoschlüssel und überschreibt ihn nie. Verankert wird nur (a) bis zur dritten Prüfung: beim
  allerersten Lauf ohne jeden Anker der Admin, der den Dienst bestätigt hat (seither nicht mehr,
  nur noch (c)), (b) ein neuer oder geänderter
  Admin-Schlüssel, den ein **schon verankerter** anderer Admin bestätigt hat (Zweck
  `kontoschluessel-bestaetigt2` mit sub, seit 0.8.4; vorher `kontoschluessel-bestaetigt`, Anfrage mit Grund `admin_neu` bzw. `admin_schluessel_geaendert`),
  (c) am Dienst selbst: `tresor-dienst.js admin-verankern <konto|sub> [--ersetzen]` nach dem
  Vergleich mit dem eigenen Prüfcode des Admins (seine App: Einstellungen → «Mein Prüfcode»).
  **Seit der sechsten Prüfung** gilt (b) nur noch für **neue** Admins; einen schon verankerten
  ersetzt nur noch (c) mit `--ersetzen`. Liefert der Server für einen verankerten Admin ein anderes
  Konto oder andere Schlüssel, ist das ALARM, solange es so bleibt. Auch (c) nimmt den sub nur aus
  der Ablage oder der Bindung und zeigt Name, Benutzername und E-Mail aus dem Token.
  Bis dahin zählen Bestätigungen dieses Admins nicht. Ob sein Schlüssel richtig verankert ist,
  zeigt die App jedem Admin selbst (Admin-Liste, unten).
- **Schlüssel der Mitglieder:** Je `sub` merkt er sich den Kontoschlüssel, dem er Zugang gab.
  Einem Konto, das er noch nicht kennt (neues Mitglied, auch das erste eines neuen Tresors), oder
  einer bekannten Person mit anderem Schlüssel (Konto zurückgesetzt oder neues Konto mit gleichem
  `sub`) gibt er erst Zugang, wenn eine Bestätigung mit Zweck `kontoschluessel-bestaetigt2`
  (mit genau diesem `sub`; die alte Form ohne sub nur für ein Konto, das er selbst schon diesem
  `sub` zugeordnet hat) vorliegt: von einem Admin (laut authentik), der nicht die Person selbst ist, dessen Schlüssel er
  verankert hat, für genau die Schlüssel, um deren Bestätigung **er selbst** gebeten hat
  (`anfragen` in seiner Ablage, nicht der Zeitstempel des Servers), mit gültiger Signatur, die er
  selbst prüft. Ohne Bestätigung fragt er eine an (Grund `neues_mitglied` bzw.
  `schluessel_geaendert`). Ohne Rückfrage nur: derselbe Schlüssel wie bei der letzten Freigabe,
  oder der Admin, dessen Signatur über die Dienstschlüssel stimmt. Ein Konto, das in seiner Ablage
  unter einem anderen `sub` steht, nie.
- **Fremde Zugänge (N7, vierte Prüfung P4-3):** Einen Zugang zu einem verwalteten Tresor, den
  nicht er selbst ausgestellt hat, nimmt er nur an von einem Konto, das **in diesem Tresor**
  gemerkt ist (`tresore[<id>].konten`), dessen gemerkter sub laut authentik in der Gruppe ist und
  dessen Schlüssel dem Pin in `freigegeben` entspricht. Kennt er den Tresor gar nicht (nach einem
  neuen Dienstschlüssel): Konto laut authentik in der Gruppe, mit Schlüssel aus `freigegeben` oder
  von einem verankerten Admin auf seine Anfrage bestätigt (sonst fragt er an). Die Version muss
  höher sein als die gemerkte; gemerkt wird sie erst, wenn der sofortige Wechsel auf einen eigenen
  Schlüssel gelungen ist.
- **sub eines Kontos (sechste Prüfung):** nur aus der eigenen Ablage (`freigegeben`,
  `tresore[].konten`, `admins`) oder aus der Bindung (oben), die der Dienst selbst prüft; der sub,
  den der Server zum Konto meldet, ist nur ein Hinweis. Weicht er von der Bindung ab: ALARM
  (`sub_abweichend`), nichts für dieses Konto. Ein unbekanntes Konto ohne gültige Bindung wartet
  (`ohneBindung`; es wird angefragt, damit Admins es sehen, aber nie freigegeben oder verankert);
  eine ungültige Bindung ist ALARM (`bindung_ungueltig`), JWKS nicht abrufbar ebenfalls (`jwks`).
  Ein neuer Pin für eine Person mit Pin ist ALARM, bis `tresor-dienst.js ersatz-quittieren` lief
  (Ablage `quittieren["pin:<sub>"]`) – seit 0.8.6 nur noch, wenn nicht beides vorliegt: Bindung
  des neuen Kontos mit demselben sub und Bestätigung eines verankerten Admins; seit 0.8.7 muss
  zudem `iat` der neuen Bindung grösser sein als das der Bindung des alten Pins
  (`bindungen[<konto>].iat`, sonst `seit` des alten Pins).
- **Ersetzte Pins (0.8.7, siebte Prüfung):** Beim Ersetzen merkt der Dienst den alten Pin in
  `ersetzt[<sub>] = [{ kontoId, fp, zeit, quelle, quittiert? }]`, `fp` = SHA-256(`rosenweg-pin|` ‖
  box-hex ‖ `|` ‖ sign-hex). Ein Konto mit dieser ID oder diesen Schlüsseln bekommt nie wieder
  Zugang, wird nie angefragt und nie verankert; ALARM `pin_zurueck`, Ablage
  `quittieren["zurueck:<sub>"] = { alt, konto, zeit }` bis `ersatz-quittieren` (dann `quittiert`).
  Ablagen ohne `ersetzt` ergänzt er beim Laden einmal aus Tresor-Konten und Bindungen, deren sub
  heute einen anderen Pin hat (nur `kontoId`).
- **Nachgereichte Bindung (0.8.6):** Für ein gemerktes Konto prüft der Dienst eine Bindung genauso;
  gleicher sub → Ablage `bindungen[<konto>] = { sub, seit, iat }` («bestätigt»; `iat` seit 0.8.7, nur steigend), anderer sub → ALARM
  `sub_abweichend`, Ablage `quittieren["sub:<konto>"] = { gemerkt, laut, … }` bis
  `tresor-dienst.js bindungen --quittieren` (danach `bindungen[<konto>].quittiert = [laut]`). Der
  gemerkte sub ändert sich durch ein Token nie.
- **Invariante (vierte Prüfung):** Austritt, Empfänger eines Wechsels und «Wechsel offen» ergeben
  sich nur aus authentik (über den *gemerkten* sub) und der eigenen Ablage; Listen des Servers
  lösen höchstens zusätzlich einen Wechsel aus. Führt der Server ein Konto unter einem anderen sub
  als gemerkt, gilt es als ausgetreten (ALARM). Fehlt mehr als die Hälfte der gemerkten Personen
  (mindestens drei) in authentik, tut der Dienst nichts (Status `authentik_zweifel`, Healthcheck rot).
- **Je Tresor** (dritte Prüfung, D1/D2): `tresore[<id>] = {version, fp, konten, ersetzen}` –
  höchste Schlüsselversion, `fp` = SHA-256(`rosenweg-tresorschluessel|<id>|<v>|` ‖ T), die Konten
  (Konto-ID → `sub`), denen er Zugang gab, und ob Anhänge noch zu ersetzen sind. Einen eigenen
  Zugang mit kleinerer Version oder bei gleicher Version anderem Schlüssel nimmt er nicht an
  (Alarm im Log, keine Zugänge in diesem Tresor). Ist ein gemerktes Konto laut authentik nicht
  mehr in der AD-Gruppe, entfernt er es und wechselt den Schlüssel – auch wenn der Server es nicht
  mehr als Mitglied führt. Den neuen Schlüssel bekommen nur (AD-Gruppe ∩ gemerkte Konten mit
  genau dem Schlüssel aus `freigegeben`) und er selbst; wen der Server sonst als aktiv meldet,
  steht in `ausgelassen`. Gelingt der Wechsel nicht, gibt er in diesem Tresor niemandem mehr
  Zugang, bis er gelingt. Alte Ablagen ohne `konten` übernimmt er einmal aus `freigegeben`
  (Personen, die laut authentik in der Gruppe sind; seit der vierten Prüfung nicht mehr aus der
  Mitgliederliste des Servers). Die Gruppe (`gruppe`, fünfte Prüfung) übernimmt er bei alten
  Ablagen aus dem verschlüsselten Tresornamen **nur**, wenn der Name und der Server dieselbe Gruppe
  nennen **und** alle gemerkten Konten laut authentik (gemerkter sub) genau in dieser Gruppe sind
  (sechste Prüfung); danach ALARM `gruppe_uebernommen`, bis am Dienst `gruppe-bestaetigen` lief
  (Ablage `quittieren["gruppe:<id>"]`).
- **Widerruf (achte Prüfung, A1):** Meldet der Server den Dienst als widerrufen, gilt das nur mit
  gültiger Signatur (`bestaetigung-widerruf`, oben) eines **verankerten** Admins (Schlüssel aus
  `admins`, nie vom Server). Dann merkt der Dienst ihn (`widerruf = { kontoId, zeit, von, gesehen }`)
  und bleibt widerrufen – auch wenn der Server den Widerruf später nicht mehr meldet (ALARM
  `widerruf_unterdrueckt`) –, bis eine gültige Rücknahme (`bestaetigung-widerruf-zurueck`) mit
  späterer Zeit vorliegt. Ohne gültige Signatur: ALARM `widerruf_ungueltig`, der Dienst tut nichts
  (der Server lässt ihn ohnehin nicht), merkt ihn aber nicht. Ein abgelehnter Schlüssel einer
  Person bleibt abgelehnt (der Dienst fragt neu an); fehlt die gültige Signatur: ALARM
  `widerruf_ungueltig:<konto>` (absenken kann der Server ohnehin).
- **Ohne Anker** (dritte Prüfung, N4): Ist kein Admin verankert, verankert er niemanden selbst
  und gibt keine Zugänge, bis `tresor-dienst.js admin-verankern` lief.
- **Ablage:** Alles liegt in seiner Ablage beim Server (Format wie oben, `v: 1`,
  `{"freigegeben":{sub:{kontoId,box,sign,seit}},"admins":{sub:{kontoId,box,sign,seit,quelle}},"anfragen":{kontoId:{box,sign,zeit,grund}},"tresore":{…},"ausgetreten":{sub:zeit},"quittieren":{"gruppe:<id>"|"pin:<sub>"|"sub:<konto>"|"zurueck:<sub>":{…}},"bindungen":{kontoId:{sub,seit,iat}},"ersetzt":{sub:[…]},"widerruf":{kontoId,zeit,von,gesehen}?,"adminListeVersion":n}`),
  verschlüsselt mit seinem Kontogeheimnis.
- **Lokaler Stand (N5):** Version und SHA-256 des Umschlags der zuletzt gesehenen Ablage liegen
  zusätzlich in `/daten/ablage-stand.json` (Volume). Leere, ältere oder bei gleicher Version
  andere Ablage → Alarm im Log, der Dienst gibt keine Zugänge mehr (Healthcheck schlägt an), bis
  `tresor-dienst.js ablage-annehmen` ausgeführt ist.

### Admin-Liste (seit App 0.7.2, Migration 010)

Nach jedem Lauf veröffentlicht der Dienst die bei ihm verankerten Admin-Schlüssel, signiert mit
seinem Dienstschlüssel – nur wenn sie sich geändert haben oder die Liste beim Server fehlt, nicht
stimmt oder falsch signiert ist (`PUT /dienst/admin-liste`, Version jeweils +1; seit der dritten
Prüfung über der höchsten Version, die er selbst je signiert hat, gemerkt in seiner Ablage – ein
Server, der eine alte Liste einspielt, bringt ihn nicht dazu, eine schon gesehene Version neu zu
vergeben). JSON:

```json
{"dienstKonto": "<uuid>", "version": 3, "zeit": "2026-12-22T10:15:30.123Z",
 "admins": [{"sub": "…", "kontoId": "<uuid>", "box": "<b64>", "sign": "<b64>"}], "signatur": "<b64>"}
```

Signiert wird (Ed25519 mit dem Dienstschlüssel), Admins nach `sub` sortiert:

```
'rwpw1|dienst-admins|<dienstKonto>|<version>|<zeit>|<anzahl>'
‖ je Admin: u32-BE Länge(sub) ‖ sub (UTF-8) ‖ Konto-ID (16 Byte) ‖ boxPk (32) ‖ signPk (32)
```

Die `sub` steht wegen der Längenangabe nicht in den Zusatzdaten (sie darf `|` enthalten).
Testvektor: `server/test/admin-liste-vektor.json` (Node: `server/test/admin-liste.test.js`,
Dart: `app/test/admin_liste_test.dart`). Code: `server/lib/pruefen.js` `adminListeText`,
`app/lib/dienste/admin_liste.dart`.

Die App eines Admins (Seite «Tresor-Dienst», Abschnitt «Dein Admin-Schlüssel») holt die Liste
(`GET /dienst/admin-liste`, nur Admins und der Dienst) und prüft:

1. Der Dienst beim Server (`/dienst/status`) hat eine gültige Selbstsignatur und passt zum
   eingebauten Dienstschlüssel (N2); sonst rot.
2. Die Liste gehört zu diesem Dienst-Konto und die Signatur stimmt; fehlt sie oder stimmt sie
   nicht: rot («nicht vom Tresor-Dienst signiert»). Keine Liste: rot («noch keine Liste»).
3. Grün nur, wenn der Eintrag mit der eigenen Konto-ID genau die Schlüssel hat, die die App aus
   dem eigenen Kontoschlüssel ableitet. Gleiche Konto-ID mit anderen Schlüsseln, oder (laut
   Server) dieselbe Person unter einem anderen Konto: rot «anderer Schlüssel». Sonst rot «nicht
   hinterlegt».

4. (Dritte Prüfung) Die App merkt sich die höchste gesehene Version und SHA-256 der Signatur im
   sicheren Speicher (wie den Ablage-Stand, N3; Schlüssel `adminliste|<dienstKonto>`). Eine
   ältere Liste, oder bei gleicher Version eine andere: rot «Veraltete Liste».

Namen und die Angabe «das bist du» liefert der Server dazu, unsigniert und nur zur Anzeige; Grün
hängt nie davon ab. Der Server prüft die Signatur nur als Plausibilität und nimmt nur höhere
Versionen an.

## Konto zurücksetzen (frische Anmeldung)

Seit 12/2026 ersetzt der Server ein Konto nur mit einem frischen ID-Token (`auth_time` höchstens
`KONTO_FRISCH_S`, `sub` = die angemeldete Person) und

```
nonce = base64url(SHA-256('rwpw1|konto-zuruecksetzen|<zufall>'))   (ohne «=»)
```

`zufall` (22–86 Zeichen base64url) schickt die App mit; die nonce gilt nur einmal (Tabelle
`konto_nonce`).

## Einträge

- JSON (UTF-8) mit `v, titel, benutzer, passwort, urls, notiz, totp, verlauf` und unbekannten
  Feldern neuerer Versionen (bleiben erhalten), `sodium_pad` auf 256 Byte, Umschlag mit `T`,
  AAD `eintrag|<tresorId>|<eintragId>|<version>`.
- Die Eintrags-ID erzeugt der Client (UUID v4), damit sie vor dem Hochladen in der AAD stehen kann.
- Apps (Autofill, Etappe 3b): `urls` enthält `androidapp://<paket>`; das zusätzliche Feld
  `apps` hält je Paket die SHA-256 der Signierzertifikate (Hex, klein), z. B.
  `{"apps": {"ch.bank.app": ["ab12…"]}}`. Es ist ein «unbekanntes Feld» im Sinn von Version 1
  (ältere Clients behalten es); `v` bleibt 1.
- Einmalcodes (Etappe 4a): Das Feld `totp` (seit Format 1 vorhanden) hält den Text, wie er
  eingelesen wurde: eine Adresse `otpauth://totp/<Aussteller>:<Konto>?secret=<Base32>&issuer=…&algorithm=SHA1|SHA256|SHA512&digits=6..8&period=<s>`
  oder nur das Geheimnis in Base32 (RFC 4648; Gross/Klein, Leerzeichen, Striche und `=` egal;
  dann SHA-1, 6 Stellen, 30 s). Leer = keine Einmalcodes. Der Code entsteht nur im Client nach
  RFC 6238 (HMAC aus `package:crypto`, nicht libsodium: dort gibt es kein HMAC-SHA-1; das ist kein
  Teil der Tresor-Verschlüsselung). Testvektoren: RFC 6238 Anhang B (`app/test/totp_test.dart`).
- `passwortSeit` (Etappe 4a): zusätzliches Feld wie `apps`, ISO 8601 in UTC, seit wann das aktuelle
  Passwort gilt. Die App setzt es beim Anlegen und bei jeder Änderung des Passworts; die
  Passwort-Gesundheit nimmt es für «alt». Fehlt es, zählt die letzte Änderung des Eintrags.
  `verlauf[].bis` ist seit App 0.6.0 der Zeitpunkt, an dem das Passwort ersetzt wurde.
- `passkeys` (Etappe 4c): zusätzliches Feld wie `apps`, eine Liste von WebAuthn-Zugängen mit
  Privatschlüssel; Format im Abschnitt [«Passkeys im Eintrag»](#passkeys-im-eintrag-etappe-4c).
- **Frühere Fassungen** (seit 12/2026, Migration 007): Bei jeder Änderung legt der Server den
  bisherigen Umschlag unverändert in `eintrag_verlauf` ab (mit Version, Schlüsselversion, Zeit,
  wer ersetzt hat) und behält die letzten fünf je Eintrag. Die App öffnet sie wie einen Eintrag
  (gleiche AAD mit der damaligen Version des Tresorschlüssels; nur Fassungen der aktuellen
  Schlüsselversion) und speichert eine gewählte als neue Fassung. Ein Schlüsselwechsel löscht den
  Verlauf des Tresors.

## Anhänge (Etappe 4b)

Umsetzung: `app/lib/dienste/anhaenge.dart` (App) und `server/lib/krypto.js` (`anhangErstellen`,
`anhangKopfOeffnen`, `anhangInhaltOeffnen`, `anhangKopfUmschluesseln`, für den Tresor-Dienst).
Das Paket `passwort_krypto` ändert sich nicht; Format 1 bleibt.

- Je Anhang ein neuer Zufallsschlüssel `F` (32 Byte) und eine Anhang-ID (UUID v4, vom Client).
- **Kopf v2** (seit der dritten Prüfung, A1): JSON (UTF-8)
  `{"v":2,"schluessel":"<F, Base64>","name":…,"typ":…,"groesse":<Bytes>,"kv":<Schlüsselversion beim Erstellen>,"inhalt":"<BLAKE2b-256 des Inhalt-Umschlags, Base64>"}`,
  `sodium_pad` auf 256 Byte, Umschlag mit dem Tresorschlüssel `T`,
  AAD `anhang|<tresorId>|<eintragId>|<anhangId>|<schlüsselversion>`. Höchstens 4096 Byte.
  Erst der Inhalt, dann der Kopf. Beim Öffnen muss der Inhalt-Umschlag genau zum Hash passen
  (sonst «Inhalt passt nicht zum Kopf»): Wer `F` kennt (ein entferntes Mitglied), kann so keinen
  eigenen Inhalt unterschieben. **Köpfe v1** (ohne `inhalt`, bis App 0.7.2) öffnen weiter ohne
  diese Prüfung; beim nächsten Neu-Verschlüsseln bekommen sie einen Kopf v2.
- **`ersetzen: true`** im Kopf setzt das wechselnde Gerät bzw. der Dienst bei einem Wechsel mit
  Entfernten. Jedes Gerät mit Schreibrecht verschlüsselt solche Anhänge neu – unabhängig von der
  Markierung des Servers (die kann er verschweigen, den Kopf nicht ändern).
- **Inhalt:** die Datei, `sodium_pad` auf 4096 Byte, Umschlag mit `F`,
  AAD `anhang-datei|<tresorId>|<eintragId>|<anhangId>` (ohne Schlüsselversion, weil der Inhalt
  beim Wechsel bleibt).
- Ein Kopf oder Inhalt lässt sich so nicht zu einem anderen Eintrag, Tresor oder Anhang
  verschieben; ein vertauschter Inhalt scheitert an der AAD, ein Kopf einer alten
  Schlüsselversion an der Version.
- **Hochladen:** Rohdaten `u32 (Big Endian) Länge des Kopfs ‖ Kopf ‖ Inhalt` mit
  `?schluesselVersion=v`; der Server prüft nur Längen, Version, Grenzen und Rechte.
- **Schlüsselwechsel:** Jeder Kopf wird mit `T`, AAD `…|<v>`, geöffnet und der aufgefüllte
  Klartext unverändert mit `T'`, AAD `…|<v+1>`, neu verschlüsselt (Feld `anhaenge: [{id, kopf}]`
  im Schlüsselwechsel). Der Inhalt und `F` bleiben. Der Server nimmt den Wechsel nur an, wenn
  `anhaenge` genau die Anhänge des Tresors abdeckt (sonst 409 `anhaenge_geaendert`).
- **Neu verschlüsseln nach dem Entfernen:** Ein früheres Mitglied kannte `T` und damit jedes `F`.
  Der Server markiert beim Schlüsselwechsel mit Entfernten (oder `neuVerschluesseln: true` vom
  Client) alle Anhänge mit `schluessel_version` < neuer Version (`neu_verschluesseln`); nur
  markierte lassen sich ersetzen (sonst 409 `nicht_markiert`). Das wechselnde Gerät (bzw. bei verwalteten Tresoren der
  Tresor-Dienst) lädt jeden markierten Anhang, öffnet ihn mit dem alten `F`, erzeugt mit `T'` und
  neuem `F'` einen neuen Anhang mit neuer ID (gleiches Format, gleicher Eintrag) und schickt ihn an
  `…/anhaenge/<alt>/ersetzen/<neu>`. Der Server fügt den neuen ein (mit dem Stand im Papierkorb des
  alten) und löscht den alten in einer Transaktion. Danach gibt es beim Server kein Chiffrat mehr,
  das sich mit einem alten `F` öffnen liesse.
- **Testvektor** (App `app/test/anhaenge_test.dart` und Server `server/test/anhaenge.test.js`):
  tresorId `11111111-1111-4111-8111-111111111111`, eintragId `22222222-…`, anhangId
  `33333333-…`, Version 3, `T = 0x44 × 32`, `F = 0x55 × 32`, Nonce Kopf `0x66 × 24`, Nonce Inhalt
  `0x77 × 24`, Name `notiz.txt`, Typ `text/plain`, Datei `Hallo Anhang` →
  BLAKE2b-256(Kopf v2) `dfdf3eaccbfefb298c5a332a349ac4a291754a41bc677f0fc6520f3f5f2ada25`,
  BLAKE2b-256(Inhalt) `7f09d2cce020928d40fe2e618c8b0b39fd4d5f21f7df7a55a4963f71824dbc5e`.

## Passkeys im Eintrag (Etappe 4c)

Nicht zu verwechseln mit den Passkeys aus «Geräte und Passkeys», die den eigenen Tresor im
Browser entsperren: Hier ist Rosenweg Passwort selbst der **Passkey-Anbieter** (Authenticator)
für Webseiten und Apps. Umsetzung: `app/lib/dienste/passkeys_eintrag.dart` (Modell),
`app/android/autofill-logik/src/main/kotlin/…/passkey/` (WebAuthn, rein mit JUnit-Tests) und
`app/android/app/src/main/kotlin/…/passkey/` (Anbieter für Credential Manager, Android 14+).
Das Paket `passwort_krypto` ändert sich nicht; Format 1 bleibt, der Server sieht nichts Neues.

- **Ablage:** im Eintrag unter `passkeys` (unbekanntes Feld im Sinn von Format 1: ältere Apps
  behalten es beim Speichern) eine Liste von Objekten:

  ```json
  {"rpId": "webauthn.io", "credentialId": "<base64url>", "userHandle": "<base64url user.id>",
   "userName": "anna", "displayName": "Anna Muster", "rpName": "WebAuthn.io",
   "schluessel": "<base64url>", "format": "pkcs8", "alg": -7, "signCount": 0,
   "erstellt": "2026-12-22T10:00:00.000Z"}
  ```

  `schluessel` ist der Privatschlüssel als PKCS#8 (DER), `alg` der COSE-Algorithmus: −7 = ES256
  (ECDSA P-256, SHA-256; Standard) oder −8 = EdDSA (Ed25519, nur wenn die Seite ES256 nicht nimmt
  und das Handy Ed25519 kann). Unbekannte Felder eines Passkeys bleiben erhalten. Ein neuer
  Passkey für dieselbe `rpId` und denselben `userHandle` ersetzt im Eintrag den alten.
- Verschlüsselt wird der Eintrag wie immer (Tresorschlüssel, XChaCha20-Poly1305, AAD mit Tresor,
  Eintrag und Version); der Privatschlüssel liegt also nur im Umschlag. Ein Eintrag wird durch
  einen Passkey rund 300 Byte grösser (`sodium_pad` auf 256 Byte).
- **Erzeugt** wird der Schlüssel auf dem Handy mit den Bausteinen des Systems (JCA:
  `KeyPairGenerator` EC `secp256r1` bzw. `Ed25519`, `SecureRandom`), die `credentialId` sind 16
  Zufallsbyte. Bewusst nicht im Android-Keystore: Der Passkey soll wie ein Passwort auf alle
  Geräte und in Gruppentresore synchronisieren (Flags BE und BS gesetzt).
- **authenticatorData:** `SHA-256(rpId) ‖ Flags ‖ signCount (4 Byte, Big Endian)`, beim
  Erstellen dazu `AAGUID ‖ Länge der credentialId (2 Byte) ‖ credentialId ‖ COSE-Schlüssel`.
  Flags beim Anmelden `0x1d` (UP, UV, BE, BS), beim Erstellen `0x5d` (zusätzlich AT). UV, weil
  jedes Mal die Bildschirmsperre bzw. am geteilten Telefon die PIN entsperrt.
- **AAGUID** `b9a1ecd0-49cb-4d92-993c-9ab141d098be` (zufällig gewählt, fest).
- **attestationObject:** CBOR (CTAP2-kanonisch) `{"fmt": "none", "attStmt": {}, "authData": …}` –
  keine Attestierung, wie bei allen synchronisierten Passkeys.
- **COSE-Schlüssel:** ES256 `{1: 2, 3: -7, -1: 1, -2: x, -3: y}` (x, y je 32 Byte), EdDSA
  `{1: 1, 3: -8, -1: 6, -2: x}`.
- **clientDataJSON:** Gibt ein privilegierter Browser (Allowlist mit Paket und Signatur, siehe
  `docs/sicherheit.md`) den Hash mit (`clientDataHash`), wird über diesen signiert – der Browser
  bildet clientDataJSON selbst. Von jeder anderen App wird ein mitgegebener Hash **nicht**
  übernommen (seit der achten Prüfung, B-1: vorher konnte eine App so über ein selbst gebautes
  clientDataJSON mit Web-Origin signieren lassen). Dann bildet die App
  `{"type":"webauthn.get|create","challenge":…,"origin":…,"crossOrigin":false}` (für Apps dazu
  `androidPackageName`) und signiert dessen Hash. Origin eines Browsers: `https://<host>[:port]`
  von Credential Manager; einer App: `android:apk-key-hash:<base64url(SHA-256 des
  Signierzertifikats)>`.
- **App vermerken (seit der achten Prüfung, B-4):** Entsteht ein Passkey aus einer App, trägt
  die App im Eintrag `androidapp://<paket>` in `urls` und das SHA-256 des aktuellen
  Signierzertifikats unter `apps` ein (dasselbe Feld wie beim Autofill:
  `{"apps": {"<paket>": ["<hex>"]}}`; eine schon gemerkte Signatur bleibt). Fragt später eine App
  dieses Pakets, zählen Einträge mit gemerkter Signatur nur, wenn sie passt (Passkeys und
  Autofill); Einträge ohne gemerkte Signatur wie bisher. Vorher stand nur der Paketname im
  Eintrag.
- **Signatur:** über `authenticatorData ‖ SHA-256(clientDataJSON)`; ES256 DER-kodiert, EdDSA 64 Byte.
- **signCount** bleibt 0 und wird nicht hochgezählt (wie bei Google und Apple): Ein Zähler über
  mehrere Geräte liefe ohne Abgleich rückwärts, und eine Seite würde den Passkey dann für geklont
  halten. Das Feld ist für später da (z. B. eingelesene Passkeys mit Zähler).
- **Testvektoren** (`PasskeyTest`-Klassen in `autofill-logik`): authenticatorData für
  `webauthn.io` mit Flags `0x1d` und Zähler 0 =
  `74a6ea9213c99c2f74b22492b320cf40262a94c1a950a0397f29250b60841ef0 1d 00000000`; eine von
  openssl erzeugte ES256-Signatur über diese Daten ‖ SHA-256(`{"type":"webauthn.get"}`) wird mit
  dem COSE-Schlüssel der App geprüft; Ed25519 nach RFC 8032 (Testvektor 2); CBOR nach RFC 8949
  Anhang A.

