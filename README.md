<p align="center"><img src="app/assets/logo/rosenweg-passwort-512.png" width="96" alt="Logo"></p>
<h1 align="center">Rosenweg Passwort</h1>
<p align="center">Passwortmanager des Rosenwegs: Tresore je Person und Gruppe, Zero-Knowledge, Anmeldung nur über authentik.</p>

Adresse: **https://passwort.rosenweg4303.ch** (in Betrieb seit 12.12.2026, CT 152).
Konzept: Claude-Doc «Rosenweg-Passwortmanager – Konzept» (Stand 12.12.2026).

## Inhalt

- [Grundsätze](#grundsätze)
- [Aufbau](#aufbau)
- [Stand: Etappe 1 «Kern»](#stand-etappe-1-kern)
- [Krypto in Kürze](#krypto-in-kürze)
- [API](#api)
- [Datenbank](#datenbank)
- [Entwickeln und prüfen](#entwickeln-und-prüfen)
- [Betrieb](#betrieb)
- [Entscheide und Abweichungen](#entscheide-und-abweichungen)
- [Lizenz](#lizenz)

## Grundsätze

- **Zero-Knowledge:** Ver- und entschlüsselt wird nur in den Clients. Server und Datenbank sehen IDs, Rollen, Zeiten und Grössen – nie Titel, Benutzernamen, Adressen oder Passwörter.
- **Kein Masterpasswort:** angemeldet wird nur über authentik (OIDC). authentik allein öffnet aber nichts: Den Tresor öffnet ein Passkey (Web, WebAuthn-PRF), später der Geräteschlüssel der App oder der Wiederherstellungscode.
- **Nur libsodium**, keine eigenen Verfahren. Eine Krypto-Schicht in Dart für Web, Android und Desktop.
- **Nichts Neues merken:** Den Wiederherstellungscode druckt man aus.

## Aufbau

```
krypto/   Dart-Paket passwort_krypto: alle Krypto-Bausteine, feste Testvektoren
server/   API-Server (Node.js, Express, PostgreSQL), liefert auch die Web-Oberfläche aus
app/      Flutter-App (Etappe 1: Web; Android/Desktop folgen in Etappe 3)
docs/     krypto.md (Format), sicherheit.md (Bedrohungen, Grenzen)
```

```
Browser (Flutter Web + libsodium.js)                passwort.rosenweg4303.ch (ein Container)
  ├─ Anmeldung (PKCE) ──────────────► authentik      ├─ /api/v1   Node.js/Express
  ├─ Passkey (WebAuthn PRF, lokal)                   ├─ /         Web-Oberfläche, strenge CSP
  └─ nur Umschläge ─────────────────────────────────►└─ PostgreSQL (eigener Container)
```

**Warum Node.js für den Server?** Das bestehende Rosenweg-Backend (`website/api`) ist Node.js mit Express und `pg`; Betrieb, Backup und Know-how sind dafür schon da. Der Server rechnet keine Krypto (nur Plausibilitätsprüfung von Ed25519-Signaturen mit `node:crypto`), darum braucht es hier keine Dart- oder Go-Laufzeit.

## Stand: Etappe 1 «Kern»

| Teil | Stand |
|---|---|
| Krypto-Schicht mit Testvektoren | fertig; Vektoren unabhängig mit libsodium.js geprüft |
| API-Server, Schema (7 Tabellen), authentik-Anmeldung | fertig; Tests gegen echte PostgreSQL |
| Persönlicher Tresor: Einrichtung mit Code, Einträge anlegen/ändern/löschen/suchen, Versionen/Konflikte, Papierkorb | fertig |
| Flutter-Web-Oberfläche mit strenger CSP | fertig; End-to-End-Test in Chromium mit virtuellem Passkey |
| Dockerfile, Compose, Betrieb | ausgerollt (CT 152, `betrieb/AUSROLLEN.md`), tägliche Sicherung |

Nicht in Etappe 1: Gruppentresore, AD-Abgleich, Freischalten, Rollenverwaltung, Schlüsselwechsel (Etappe 2); Android mit Autofill, Desktop, Freigabe neuer Geräte mit Prüfcode, geteilte Telefone, FCM/MQTT (Etappe 3); TOTP, Anhänge, Passkeys speichern, Passwort-Gesundheit (Etappe 4). Das Datenmodell ist dafür schon vorbereitet (`mitglied.status`, `geraet.art = 'geteilt'`, `anhang`, `tresor.schluessel_version`).

## Krypto in Kürze

Ausführlich: [docs/krypto.md](docs/krypto.md).

| Schlüssel | Woraus | Wofür |
|---|---|---|
| Kontogeheimnis (32 Byte Zufall) | im Browser erzeugt | daraus per `crypto_kdf` das X25519- und das Ed25519-Schlüsselpaar |
| Wiederherstellungscode (128 Bit, 28 Zeichen Crockford-Base32 mit 2 Prüfzeichen) | Zufall, ausgedruckt | Argon2id → Schlüssel → Kopie des Kontogeheimnisses |
| Passkey (WebAuthn PRF) | Authenticator | `crypto_kdf` → Geräteschlüssel → Kopie des Kontogeheimnisses |
| Tresorschlüssel (256 Bit) | Zufall je Tresor | pro Mitglied `crypto_box_seal` + Ed25519-Signatur des Ausstellers |
| Eintrag | Tresorschlüssel | XChaCha20-Poly1305, AAD = Tresor-ID, Eintrags-ID, Schlüsselversion; auf 256 Byte aufgefüllt |

## API

Alle Pfade unter `/api/v1`, JSON, Bytes als Base64. Ausser `gesundheit` und `konfiguration` braucht alles ein authentik-Access-Token (`Authorization: Bearer`), geprüft per JWKS (Aussteller, Client-ID, Ablauf).

| Methode | Pfad | Zweck |
|---|---|---|
| GET | `/gesundheit`, `/konfiguration` | Betrieb; OIDC-Angaben für den Client |
| GET | `/ich` | Person, Konto (öffentliche Schlüssel, Wiederherstellungs-Umschlag), Geräte |
| POST | `/konto` | Einrichtung: Konto + persönlicher Tresor (+ Gerät) in einem Schritt |
| PUT | `/konto/wiederherstellung` | neuer Code (mit Kontosignatur) |
| GET | `/konten/:id/schluessel` | öffentliche Schlüssel eines Kontos |
| GET/POST/DELETE | `/geraete`, `/geraete/:id` | Geräte und Passkeys (Anmelden nur mit Kontosignatur) |
| GET | `/tresore` | eigene Tresore mit Rolle, Status, versiegeltem Zugang |
| GET | `/tresore/:t/eintraege?seit=N` | Sync ab Änderungszähler, inkl. Gelöschte |
| POST/PUT | `/tresore/:t/eintraege[/:id]` | anlegen / ändern mit `basisVersion` → 409 `konflikt` mit aktuellem Stand |
| DELETE, POST …/wiederherstellen | `/tresore/:t/eintraege/:id` | Papierkorb hinein/heraus (mit `basisVersion`) |
| GET | `/protokoll` | eigenes Protokoll (ohne Inhalte) |

**Konflikte:** Jede Änderung nennt die Version, auf der sie beruht. Passt sie nicht mehr, gewinnt die erste Änderung; die App speichert die zweite als «Konflikt-Kopie» im gleichen Tresor. Frühere Passwörter eines Eintrags stehen verschlüsselt im Eintrag selbst (höchstens 10).

## Datenbank

`server/migrationen/001_kern.sql`, angewendet beim Start (`schema_version`).

| Tabelle | Inhalt | Klartext für den Server |
|---|---|---|
| `konto` | authentik-`sub`, öffentliche Schlüssel + Selbstsignatur, Wiederherstellungs-Umschlag mit Salz und Argon2-Parametern | ID, Name, öffentliche Schlüssel |
| `geraet` | Art (app/passkey/geteilt), Umschlag des Kontogeheimnisses, Credential-ID, Freigabe durch, FCM-Token, zuletzt gesehen | ja (ohne Umschlag) |
| `tresor` | Name (verschlüsselt), Art (persönlich/AD/eigen), AD-Gruppe, Schlüsselversion | Art, AD-Gruppe |
| `mitglied` | Rolle, Status (aktiv/ausstehend), versiegelter Tresorschlüssel + Signatur + Aussteller | Rolle, Status |
| `eintrag` | Umschlag, Version, Änderungszähler, geändert, Papierkorb | Zeiten, Grösse |
| `anhang` | verschlüsselte Datei (ab Etappe 4) | Grösse |
| `protokoll` | wer, wann, was – ohne Inhalte | ja |

## Entwickeln und prüfen

Voraussetzungen: Flutter 3.50 (Dart 3.14), Node.js 24 (läuft ab 22). Ein C-Compiler und `make` für die libsodium-Bauhooks der Dart-Tests.

```sh
# Krypto-Schicht (Dart, baut libsodium beim ersten Mal)
cd krypto && dart test

# Server (startet eine eigene PostgreSQL über embedded-postgres)
cd server && npm ci && npm test        # API-Tests + Testvektoren mit libsodium.js

# Web-Oberfläche bauen und End-to-End prüfen (Chromium, virtueller Passkey)
cd app && flutter build web --release --no-web-resources-cdn
cd server && node test/e2e/lauf.js     # Bilder unter /tmp/pw-e2e
```

Testvektoren neu erzeugen nur bei einer bewussten Formatänderung (dann `formatVersion` erhöhen): `cd krypto && dart run tool/testvektoren_erzeugen.dart`.

## Betrieb

Ein Container (API + Web) und eine PostgreSQL, siehe `docker-compose.yml`:

```sh
cp .env.beispiel .env   # POSTGRES_PASSWORD setzen
docker compose up -d --build
```

Im Rosenweg-Betrieb läuft der Dienst in einem eigenen LXC mit dem fertigen Image aus GHCR (Workflow `Image`). Anleitung, Compose-Datei und authentik-Blueprint: [`betrieb/AUSROLLEN.md`](betrieb/AUSROLLEN.md).

| Variable | Standard | Bedeutung |
|---|---|---|
| `DATABASE_URL` | – | PostgreSQL |
| `OIDC_ISSUER` | `https://authentik.rosenweg4303.ch/application/o/passwort/` | authentik-Anwendung «Passwort» |
| `OIDC_CLIENT_ID` | `passwort` | öffentlicher Client mit PKCE |
| `OIDC_WEITERE_CLIENTS` | leer | weitere Clients, deren Tokens gelten (später Android) |
| `OIDC_SCOPES` | `openid email profile offline_access` | |
| `OIDC_ISSUER_INTERN` | leer | interne Adresse für JWKS, falls die öffentliche nicht erreichbar ist |
| `TRUST_PROXY` | `loopback, uniquelocal` | Adressen der vorgeschalteten Proxys (Express `trust proxy`). Im Rosenweg-Betrieb `100.64.2.40` (edge-traefik; 100.64.0.0/10 ist CGNAT und zählt nicht als `uniquelocal`) |

**authentik:** Anwendung + OAuth2-Provider «Passwort» (Slug `passwort`, Blueprint `betrieb/authentik-passwort.yaml`), Client-Typ *public*, Redirect-URI `https://passwort.rosenweg4303.ch/`, Scopes `openid email profile offline_access`, Signatur RS256. authentik muss CORS für diese Herkunft am Token-Endpunkt erlauben (macht es für registrierte Redirect-URIs).

**Proxy:** `passwort.rosenweg4303.ch` → Container Port 3000. Die Sicherheits-Header (CSP usw.) setzt der Server selbst; der Proxy darf sie nicht überschreiben.

**Backup:** Die Datenbank enthält nur Verschlüsseltes und kann ins normale tägliche Backup.

## Entscheide und Abweichungen

- **Eigene Anmeldung im Web statt Website-Sitzung:** Die anderen Rosenweg-Web-Apps nutzen die Sitzung der Website (`js/authentik-auth.js`, Inline-Skript). Das passt nicht zu einer eigenen Adresse und einer strengen CSP. Darum hier ein eigener PKCE-Ablauf mit dem Client `passwort`; die Tokens liegen nur im Arbeitsspeicher.
- **Web in Etappe 1 ohne Handy:** Die Freigabe einer Web-Sitzung per Handy kommt mit der App (Etappe 3). Bis dahin entsperrt das Web mit Passkey (PRF) oder mit dem Wiederherstellungscode.
- **`material_ui`:** Material kommt aus `package:material_ui` (Flutter ≥ 3.47), passend zu rosenweg-basis v0.18.0. Die indirekten Pakete, die `flutter pub outdated` noch als älter zeigt, hält rosenweg-basis bewusst zurück (siehe dessen CHANGELOG).
- **Neueste Versionen:** Node 24, PostgreSQL 18 (Volume auf `/var/lib/postgresql`, neues Layout ab 18), Express 5, alle Pakete auf aktuellem Stable. `embedded-postgres` (nur für Tests) gibt es ausschliesslich mit «beta»-Kennung; verwendet wird die neueste.
- **Android:** `applicationId` `ch.rosenweg4303.passwort`, `minSdk 26` wie die übrigen Rosenweg-Apps.
- **App-Symbole für Android/Desktop** fehlen noch (Etappe 3, `werkzeug/logo/app-symbole.sh` braucht ImageMagick). Web-Symbole und Logo sind da.

## Lizenz

GPL-3.0-or-later, siehe [LICENSE](LICENSE). libsodium.js (`app/web/sodium.js`, Version 0.8.4 sumo): ISC-Lizenz.
