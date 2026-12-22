<p align="center"><img src="app/assets/logo/rosenweg-passwort-512.png" width="96" alt="Logo"></p>
<h1 align="center">Rosenweg Passwort</h1>
<p align="center">Passwortmanager des Rosenwegs: Tresore je Person und Gruppe, Zero-Knowledge, Anmeldung nur über authentik.</p>

Adresse: **https://passwort.rosenweg4303.ch** (in Betrieb seit 12.12.2026, CT 152).
Konzept: Claude-Doc [«Rosenweg-Passwortmanager – Konzept»](https://claude.ai/artifact/NN3SaSTcb5WutqfhG9jj9Y) (Stand 12.12.2026, Entscheide zu Etappe 2 vom 20.12.2026).

## Inhalt

- [Grundsätze](#grundsätze)
- [Aufbau](#aufbau)
- [Stand: Etappe 4b «Anhänge und Einmalcode beim Ausfüllen»](#stand-etappe-4b-anhänge-und-einmalcode-beim-ausfüllen)
- [Gruppentresore](#gruppentresore)
- [Verwaltete AD-Tresore (Tresor-Dienst)](#verwaltete-ad-tresore-tresor-dienst)
- [Entsperren mit dem Rosenweg-Konto](#entsperren-mit-dem-rosenweg-konto)
- [Android-App](#android-app)
- [Ausfüllen in anderen Apps (Autofill)](#ausfüllen-in-anderen-apps-autofill)
- [Desktop-App (Linux, Windows, macOS)](#desktop-app-linux-windows-macos)
- [Einmalcodes (TOTP)](#einmalcodes-totp)
- [Anhänge](#anhänge)
- [Passwort-Gesundheit und Generator](#passwort-gesundheit-und-generator)
- [Krypto in Kürze](#krypto-in-kürze)
- [API](#api)
- [Datenbank](#datenbank)
- [Entwickeln und prüfen](#entwickeln-und-prüfen)
- [Betrieb](#betrieb)
- [Entscheide und Abweichungen](#entscheide-und-abweichungen)
- [Lizenz](#lizenz)

## Grundsätze

- **Zero-Knowledge:** Ver- und entschlüsselt wird nur in den Clients. Server und Datenbank sehen IDs, Rollen, Zeiten und Grössen – nie Titel, Benutzernamen, Adressen oder Passwörter.
- **Kein Masterpasswort:** angemeldet wird nur über authentik (OIDC). authentik allein öffnet aber nichts: Den Tresor öffnet eine **frische authentik-Anmeldung zusammen mit einem eingerichteten Gerät** (Konto-Hülle), ein Passkey mit PRF (Web), auf dem Handy der Geräteschlüssel hinter der Bildschirmsperre, auf Mac und Windows hinter Touch ID bzw. Windows Hello oder der Wiederherstellungscode.
- **Nur libsodium**, keine eigenen Verfahren. Eine Krypto-Schicht in Dart für Web, Android und Desktop.
- **Nichts Neues merken:** Den Wiederherstellungscode druckt man aus.

## Aufbau

```
krypto/   Dart-Paket passwort_krypto: alle Krypto-Bausteine, feste Testvektoren
server/   API-Server (Node.js, Express, PostgreSQL), liefert auch die Web-Oberfläche aus
app/      Flutter-App (Web, Android, Linux, Windows und macOS aus derselben Codebasis)
          android/autofill-logik: reine Kotlin-Logik des Autofill-Dienstes (JVM-Tests)
docs/     krypto.md (Format), sicherheit.md (Bedrohungen, Grenzen), datenschutz.md (App, Autofill)
betrieb/  Ausrollen, Compose (Server; tresor-dienst/ für den Tresor-Dienst)
```

```
Browser (Flutter Web + libsodium.js)                passwort.rosenweg4303.ch (ein Container)
  ├─ Anmeldung (PKCE) ──────────────► authentik      ├─ /api/v1   Node.js/Express
  ├─ Passkey (WebAuthn PRF, lokal)                   ├─ /         Web-Oberfläche, strenge CSP
  └─ nur Umschläge ─────────────────────────────────►└─ PostgreSQL (eigener Container)

Android-App (Flutter, dieselbe Krypto-Schicht)
  ├─ Anmeldung (PKCE, Custom Tab) ──► authentik
  ├─ Geräteschlüssel im Keystore (Bildschirmsperre)
  ├─ Autofill-Dienst (Kotlin) → Auswahlseite (Flutter, eigener Einstieg)
  └─ nur Umschläge ─────────────────► passwort.rosenweg4303.ch/api/v1

Desktop-App (Linux, Windows, macOS; Flutter, dieselbe Krypto-Schicht)
  ├─ Anmeldung (PKCE, Systembrowser, Rücksprung auf 127.0.0.1:<port>) ──► authentik
  ├─ Geräteschlüssel im Schlüsselbund des Systems (Touch ID/Windows Hello; Linux: Konto-Hülle)
  ├─ Schnellsuche per Tastenkürzel → Zwischenablage (30 s)
  └─ nur Umschläge ─────────────────► passwort.rosenweg4303.ch/api/v1
```

**Warum Node.js für den Server?** Das bestehende Rosenweg-Backend (`website/api`) ist Node.js mit Express und `pg`; Betrieb, Backup und Know-how sind dafür schon da. Der Server rechnet keine Krypto (nur Plausibilitätsprüfung von Ed25519-Signaturen mit `node:crypto`), darum braucht es hier keine Dart- oder Go-Laufzeit.

## Stand: Etappe 4b «Anhänge und Einmalcode beim Ausfüllen»

| Teil | Stand |
|---|---|
| Krypto-Schicht mit Testvektoren | fertig; Vektoren unabhängig mit libsodium.js geprüft; Etappe 2: Ablage, Umschlüsseln |
| API-Server, Schema (8 Tabellen, Migration 002), authentik-Anmeldung | fertig; Tests gegen echte PostgreSQL |
| Persönlicher Tresor: Einrichtung mit Code, Einträge anlegen/ändern/löschen/suchen, Versionen/Konflikte, Papierkorb | fertig, in Betrieb (Etappe 1) |
| Gruppentresore: AD-Gruppe oder eigene Gruppe, Rollen, Freischalten mit Prüfcode, Entfernen mit Schlüsselwechsel, Protokoll | fertig (Etappe 2) |
| AD-Abgleich über die authentik-API | fertig; braucht ein API-Token (siehe [Betrieb](#betrieb)) |
| Konto zurücksetzen (Code und Passkeys verloren) | fertig |
| Flutter-Web-Oberfläche mit strenger CSP | fertig; End-to-End-Test in Chromium mit virtuellem Passkey und Gruppenablauf mit zwei Konten |
| Dockerfile, Compose, Betrieb | ausgerollt (CT 152, `betrieb/AUSROLLEN.md`), tägliche Sicherung |
| Verwaltete AD-Tresore mit Tresor-Dienst (eigener LXC), Bestätigung durch Admins mit frischer Anmeldung | fertig, **noch nicht ausgerollt** (Migration 003, `betrieb/AUSROLLEN.md` Abschnitt 9) |
| Entsperren mit dem Rosenweg-Konto (Konto-Hülle je Browser), Freigabe neuer Geräte mit Prüfcode | fertig, **noch nicht ausgerollt** (Migration 004, `betrieb/AUSROLLEN.md` Abschnitt 10) |
| Android-App: Anmeldung mit Rücksprung in die App, Geräteschlüssel im Keystore (Bildschirmsperre), Sperren im Hintergrund, Zwischenablage, `FLAG_SECURE`, Release nach /apps | fertig (Etappe 3a, v0.1.0), **braucht eine zusätzliche Redirect-URI in authentik** (`betrieb/AUSROLLEN.md` Abschnitt 11) |
| Autofill-Dienst: Vorschläge in Apps und Browsern, Entsperren mit der Bildschirmsperre, Phishing-Schutz (Domain/App muss passen, Browserliste mit Signatur, Digital Asset Links), neue Logins speichern | fertig (Etappe 3b, App 0.2.0); Handy-Test in `betrieb/AUSROLLEN.md` Abschnitt 12 |
| Desktop-App für Linux, Windows und macOS: Anmeldung über den Systembrowser (Loopback), Geräteschlüssel im Schlüsselbund, Schnellsuche per Tastenkürzel, Stationen mit Kerberos-Anmeldung und mitreisender Hülle, Paket für die Stationen, Updater | fertig (Etappe 3c, App 0.3.0), **braucht eine zusätzliche Redirect-URI in authentik** (`betrieb/AUSROLLEN.md` Abschnitt 13) |

| Signale: Änderungen sofort an alle Geräte (Strom für Web und Desktop, FCM und ohne FCM automatisch MQTT für Android), Freigaben ohne Abfrage alle 10 s | fertig (Etappe 3d, App 0.4.0), **noch nicht ausgerollt** (Migration 005, `betrieb/AUSROLLEN.md` Abschnitt 14) |
| Geteilte Rosenweg-Telefone: Anmeldung über Rosenweg Gerät (Token der Anlage), Entsperren mit der persönlichen PIN (Argon2id + Serverhälfte + Keystore), 5 Versuche mit Zähler beim Server, Personenwechsel sperrt sofort | fertig (Etappe 3e, App 0.5.0), **noch nicht ausgerollt**; braucht Rosenweg Gerät 1.4-rosenweg.105 und die PBX-API mit `passwort-token` (Migration 006, `betrieb/AUSROLLEN.md` Abschnitt 15) |

| Einmalcodes (TOTP, RFC 6238): Feld im Eintrag, Code mit Restzeit, QR-Code mit der Kamera (Android) bzw. aus Bild oder eingefügter Adresse (Computer, Web), Code beim Ausfüllen in die Zwischenablage; Passwort-Gesundheit (doppelt, schwach, alt) je Tresor oder für alle; Generator mit Passphrasen | fertig (Etappe 4a, App 0.6.0), Server unverändert |
| Sicherheitsprüfung 12/2026: Schlüsselwechsel nur an vertraute Schlüssel, unbekannte Aussteller mit Prüfcode, Rollback-Schutz je Tresor, Tresor-Dienst nur mit Admin-Bestätigung, Allowlist für das Token der Anlage, frühere Fassungen (5) wiederherstellen, Zurücksetzen nur frisch, geprüfter App-Link, Autofill nur sichtbar und https | fertig (App 0.6.1), **noch nicht ausgerollt** (Migration 007, `betrieb/AUSROLLEN.md` Abschnitt 16; neue Redirect-URI in authentik); siehe `docs/sicherheit.md` |
| Anhänge an Einträgen: Ende-zu-Ende verschlüsselt mit eigenem Dateischlüssel je Datei (Kopf mit dem Tresorschlüssel), höchstens 10 MB je Datei und 100 MB je Tresor, öffnen/speichern/löschen mit den Rechten des Eintrags, Signale wie bei Einträgen, Papierkorb 30 Tage, nach dem Entfernen eines Mitglieds automatisch mit neuen Dateischlüsseln neu verschlüsselt (Tresor-Dienst bei verwalteten Tresoren); Autofill bietet bei einem erkannten Codefeld den Einmalcode als eigenen Vorschlag an; Hinweis «Code und Passwort im selben Tresor» für verwaltete AD-Tresore | fertig (Etappe 4b, App 0.7.0), **noch nicht ausgerollt** (Migration 008, `betrieb/AUSROLLEN.md` Abschnitt 17) |
| Nachprüfung 12/2026: Zugänge mit Empfängerbindung (Format 2), Tresor-Dienst fest in der App (Prüfcode), lokaler Ablage-Stand gegen Rollback (App und Tresor-Dienst), Admin-Anker beim Dienst nie überschrieben, Schreiben am geteilten Telefon nur mit PIN-Sitzung, Verlauf 30 Tage plus jüngste je Schreiber, App-Link fest, Autofill erkennt per CSS versteckte Felder | fertig (App 0.7.1), **noch nicht ausgerollt** (Migration 009, `betrieb/AUSROLLEN.md` Abschnitt 18, `docs/sicherheit.md` «Nachprüfung 12/2026») |
| Admin-Schlüssel beim Tresor-Dienst selbst prüfen: Dienst veröffentlicht die verankerten Admins signiert, die App eines Admins zeigt auf der Seite «Tresor-Dienst» grün/rot (kein Ablesen von Prüfcodes mehr); Prüfcodes überall eindeutig beschriftet (des Tresor-Dienstes vs. «Mein Prüfcode») | fertig (App 0.7.2), **noch nicht ausgerollt** (Migration 010, `betrieb/AUSROLLEN.md` Abschnitt 19) |
| Dritte Prüfung 12/2026: Tresor-Dienst entfernt und wechselt nach eigener Liste (nicht der des Servers), merkt sich höchste Schlüsselversion je Tresor, kein Vertrauen beim ersten Mal; App wechselt nach dem Entfernen nie an den Entfernten; Anhang-Inhalt an den Kopf gebunden (Kopf v2) und Neu-Verschlüsseln vom Client entschieden; Verlauf beim Wechsel umgeschlüsselt, freiwilliger Wechsel nur für Verwalter; Admin-Liste gegen Rollback; Issuer/Client fest in der App | fertig (App 0.7.3), **noch nicht ausgerollt** (Migration 011, `betrieb/AUSROLLEN.md` Abschnitt 20, `docs/sicherheit.md` «Dritte Prüfung 12/2026») |
| Vierte Prüfung 12/2026: Tresor-Dienst mit einer Invariante (Zugang nur aus authentik über den gemerkten sub + eigener Ablage, Server-Listen nur Hinweis), fremde Zugänge nur von gemerkten Konten, unlesbare Stücke beim Wechsel verwerfen; App wechselt nach dem Entfernen immer und prüft Anhang-Köpfe selbst | fertig (App 0.8.3), **noch nicht ausgerollt** (keine Migration, `betrieb/AUSROLLEN.md` Abschnitt 22, `docs/sicherheit.md` «Vierte Prüfung 12/2026») |
| Passkeys für Webseiten und Apps: Rosenweg Passwort als Passkey-Anbieter ab Android 14 (Credential Manager), Passkeys Ende-zu-Ende verschlüsselt im Eintrag und auf allen Geräten, Herkunft per Browserliste mit Signatur bzw. Digital Asset Links; Web und Computer zeigen sie beim Eintrag | fertig (Etappe 4c, App 0.8.0; lokales Passkey-Verzeichnis und Hinweis bei Gruppentresoren App 0.8.2), Server unverändert; Gerätetest in `betrieb/AUSROLLEN.md` Abschnitt 21 |
| Mail-Hinweis bei offenen Bestätigungen: Admins bekommen eine kurze Mail «Im Passwort-Manager wartet eine Bestätigung» (nur Art und Name der Person, Link), Erinnerung nach 24 h, dann alle 3 Tage, höchstens 3; abmelden in den Einstellungen; Versand über die Haupt-API (Dienst-Token) | fertig (App 0.8.8), **noch nicht ausgerollt** (Migration 013, `betrieb/AUSROLLEN.md` Abschnitt 26; braucht die Route der Haupt-API, website `docs/email.md`) |

Noch nicht: Play Store.

## Gruppentresore

- **Anlegen** dürfen nur Admins des Passwortmanagers: wer in der authentik-Gruppe `technik` oder `Präsident` ist (`ADMIN_GRUPPEN`). Ein Gruppentresor ist entweder eine **eigene Gruppe** (Verwalter pflegen die Mitglieder in der App, Zero-Knowledge) oder ein **verwalteter AD-Tresor** (Mitglieder kommen aus authentik, Schlüssel hält der Tresor-Dienst, siehe [unten](#verwaltete-ad-tresore-tresor-dienst)). Die AD-Tresore aus Etappe 2 (Art `ad`, Freischalten mit Prüfcode) laufen weiter; neue gibt es nur noch als verwaltete.
- **Rollen** je Tresor: *Lesen* (nur ansehen), *Bearbeiten* (Einträge schreiben, Wartende freischalten), *Verwalten* (zusätzlich Mitglieder, Rollen, Name). Neue AD-Mitglieder bekommen *Bearbeiten*. Jeder Tresor braucht mindestens einen aktiven Verwalter (Server), die App warnt unter zwei.
- **Freischalten:** Der Server kennt den Tresorschlüssel nicht und kann niemandem Zugriff geben. Neue Mitglieder stehen auf «wartet auf Freischaltung», bis ein Mitglied mit Zugriff die App öffnet: Ist der Schlüssel der Person schon bekannt und geprüft, schaltet die App ohne Rückfrage frei; sonst zeigt sie den **Prüfcode**, der mit der Person verglichen wird (sie findet ihn unter Einstellungen → Mein Prüfcode). Bekannte Schlüssel merkt sich die App verschlüsselt beim Server (gilt auf allen Geräten) und warnt, wenn sich ein Schlüssel ändert.
- **Entfernen** (von Hand, AD-Gruppe verlassen, authentik-Konto deaktiviert): sofort kein Server-Zugriff mehr. Danach wechselt die App den Tresorschlüssel (neue Version, alle Einträge neu verschlüsselt) und zeigt die Liste «diese Passwörter ändern». Nach einem AD-Abgleich passiert das automatisch, sobald ein Mitglied mit Rolle Bearbeiten/Verwalten die App öffnet.
- **Konto zurücksetzen** (Code und alle Passkeys verloren, auf der Entsperren-Seite): neue Schlüssel, neuer leerer persönlicher Tresor; Gruppentresore warten auf erneute Freischaltung (mit Warnung «neuer Schlüssel»).
- **Protokoll** je Tresor: wer wann was angelegt, geändert, freigeschaltet oder entfernt hat – ohne Inhalte.

## Verwaltete AD-Tresore (Tresor-Dienst)

- **Wozu:** Neue Mitglieder einer AD-Gruppe bekommen Zugang, ohne dass jemand einen Prüfcode vergleicht; wer die Gruppe verlässt, ist sofort draussen und der Schlüssel wird gewechselt – auch wenn niemand die App öffnet.
- **Wie:** Ein eigenes Programm (`server/tresor-dienst.js`, gleiches Image, **eigener LXC**) mit eigenem Kontoschlüssel, eigenem Anmeldegeheimnis beim Server (`Authorization: Dienst …`, nicht authentik) und eigenem, nur lesendem authentik-Token. Er erzeugt den Tresorschlüssel, gleicht minütlich mit authentik ab, gibt Mitgliedern Zugang (Rolle *Bearbeiten*), entfernt Ausgetretene, wechselt den Schlüssel und hinterlässt den übrigen Mitgliedern die Liste «diese Passwörter ändern». Jede automatische Freigabe steht im Tresorprotokoll.
- **Der Dienst kann verwaltete AD-Tresore lesen.** Persönliche Tresore und eigene Gruppen bleiben Zero-Knowledge und unverändert. Grenzen und Restrisiken: [`docs/sicherheit.md`](docs/sicherheit.md#verwaltete-ad-tresore-tresor-dienst).
- **Einmal bestätigen:** Nach dem Einrichten (und nach jedem neuen Dienstschlüssel) wartet der Dienst, bis ein Admin in der App den Fingerabdruck mit der Ausgabe des Dienstes vergleicht, sich **frisch bei authentik anmeldet** (`prompt=login`, der Server prüft `auth_time` und `nonce` im ID-Token) und den Dienstschlüssel mit seinem Kontoschlüssel signiert. Die Apps nehmen Zugänge vom Dienst nur mit dieser Kette an (Admin-Schlüssel → Signatur → Dienstschlüssel). Ein Admin kann den Dienst widerrufen.
- **Geänderte Schlüssel:** Der Dienst merkt sich je Person den Schlüssel, dem er Zugang gab. Ändert er sich (Konto zurückgesetzt, neues Konto mit gleichem `sub`), gibt er erst wieder Zugang, wenn ein **anderer** Admin ihn gleich bestätigt hat. Die Person sieht «wartet auf Bestätigung durch einen Admin», Admins sehen die offene Bestätigung. Erstmitglieder gibt er ohne Rückfrage frei.
- **In der App:** «Verwaltet durch Rosenweg (AD-Gruppe X)», keine Knöpfe zum Freischalten, Hinzufügen, Entfernen oder für Rollen; wer anlegt, wird nicht Mitglied. Admins: Menü → *Verwalteten AD-Tresor anlegen* und *Tresor-Dienst* (Stand, Bestätigungen).
- **Betrieb:** [`betrieb/AUSROLLEN.md`, Abschnitt 9](betrieb/AUSROLLEN.md#9-tresor-dienst-verwaltete-ad-tresore), Compose `betrieb/tresor-dienst/compose.yml`. Schlüssel nur auf dem LXC (0600), Sicherung über den Wiederherstellungscode auf Papier.

| Variable (Dienst) | Standard | Bedeutung |
|---|---|---|
| `PASSWORT_API_URL` | `https://passwort.rosenweg4303.ch/api/v1` | Passwort-Server |
| `TRESOR_DIENST_TOKEN` | – | Anmeldegeheimnis; beim Server steht nur der SHA-256 |
| `AUTHENTIK_API_URL`, `AUTHENTIK_API_TOKEN` | – | eigenes authentik-Dienstkonto, nur lesend. Seit 0.8.7 nur `https:` (z. B. `https://authentik.rosenweg4303.ch`), sonst startet der Dienst nicht |
| `AUTHENTIK_UNSICHER` | – | `1` erlaubt `http:` zu authentik nur zur Not – dann dauerhaft ALARM `authentik_http` (Healthcheck rot) |
| `ADMIN_GRUPPEN` | `technik,präsident,praesident` | wer Schlüssel bestätigen darf |
| `DIENST_SEKUNDEN` | `600` | Rückfall: Abstand der Läufe ohne Signal (sonst läuft der Dienst bei jedem Signal des Servers, Etappe 3d; Änderungen der AD-Gruppen in authentik sieht er nur so) |
| `DIENST_DATEN` | `/daten` | Ordner der Schlüsseldatei `dienst-schluessel.json` (0600) |

Befehle: `node tresor-dienst.js einrichten [--ersetzen]`, `wiederherstellen`, `pruefcode`, `admins`, `admin-verankern <konto|sub>`, `ablage-annehmen`, `gruppen` (gemerkte Tresore mit AD-Gruppe), `gruppe-bestaetigen <tresor-id>`, `zweifel-bestaetigen` (in authentik fehlende Personen als ausgetreten bestätigen), `gesund`, ohne Befehl: laufen.

**ALARM-Meldungen:** Was der Dienst nicht glaubt oder nicht tun kann, steht als `ALARM` im Log, und der Healthcheck wird rot – nie still. Die Liste mit Bedeutung und Vorgehen steht in [`betrieb/AUSROLLEN.md`, Abschnitt 9, «ALARM-Meldungen»](betrieb/AUSROLLEN.md#alarm-meldungen-und-healthcheck). Die AD-Gruppe eines Tresors merkt sich der Dienst selbst (fünfte Prüfung); meldet der Server eine andere, tut er nichts.

## Entsperren mit dem Rosenweg-Konto

Für Passkey-Anbieter ohne PRF (z. B. Bitwarden), mit denen bisher nur der Wiederherstellungscode blieb.

- **Alltag:** Entsperrt wird mit einer **frischen Anmeldung bei authentik** (dort z. B. mit dem Bitwarden-Passkey), kein Masterpasswort. Öffnet man die App kurz nach einer authentik-Anmeldung, entsperrt sie direkt; nach dem automatischen Sperren führt *Mit Rosenweg-Konto entsperren* nochmals zu authentik (`prompt=login`). Frisch heisst höchstens `KONTO_FRISCH_S` (600 s) alt; der Server prüft `auth_time` und `nonce` im ID-Token wie bei der Bestätigung des Tresor-Dienstes.
- **Je Browser eine Konto-Hülle:** das Kontogeheimnis doppelt eingepackt – aussen mit einem nicht exportierbaren WebCrypto-Schlüssel des Browsers (IndexedDB), innen mit einer Serverhälfte (32 Byte), die der Server nur bei frischer Anmeldung derselben Person für genau dieses Gerät herausgibt. Weder Server noch Gerät allein können öffnen. Nach dem ersten Entsperren mit Code, PRF-Passkey oder Freigabe fragt die App «Ist das dein persönliches Gerät?»: nur bei «Ja» legt sie die Hülle an. Die Antwort gilt je Browser und Person und lässt sich in den Einstellungen ändern. Jede Anmeldung (nonce) gibt die Serverhälfte nur einmal heraus.
- **Geräteliste** unter Einstellungen → *Geräte und Passkeys*: Name, Art, zuletzt benutzt, Entfernen. Entfernen löscht die Serverhälfte.
- **Neues Gerät:** Wiederherstellungscode **oder** *Von einem anderen Gerät freigeben lassen*: Das neue Gerät erzeugt ein kurzlebiges Schlüsselpaar, ein offenes Gerät sieht die Anfrage, beide zeigen einen 6-stelligen Prüfcode; nach dem Vergleich versiegelt das offene Gerät das Kontogeheimnis an das neue. Der Server leitet nur weiter. Anfragen laufen nach `FREIGABE_ABLAUF_S` (600 s) ab.
- Format: [`docs/krypto.md`](docs/krypto.md#entsperren-mit-dem-rosenweg-konto-konto-hülle); was das für gestohlene Geräte, einen übernommenen Server oder authentik heisst: [`docs/sicherheit.md`](docs/sicherheit.md#entsperren-mit-dem-rosenweg-konto-konto-hülle-freigabe).

## Android-App

Dieselbe Flutter-Codebasis wie das Web (`app/`), Paket `ch.rosenweg4303.passwort`, ab Android 8 (`minSdk 26`).

- **Anmelden:** authentik in einem Browser-Tab der App (Custom Tab), PKCE, derselbe Client `passwort`; zurück in die App über `ch.rosenweg4303.passwort.oidc:/anmeldung`. Das Refresh-Token liegt im sicheren Speicher (flutter_secure_storage), damit die App nach dem Start ohne Browser angemeldet ist – es öffnet allein keinen Tresor.
- **Erstes Entsperren** mit dem Wiederherstellungscode oder per Freigabe von einem anderen Gerät. Danach fragt die App «Ist das dein persönliches Handy?»; bei «Ja» und eingerichteter Bildschirmsperre legt sie einen **Geräteschlüssel im Android-Keystore** an (eine Abfrage der Bildschirmsperre). Ab dann entsperrt **die Bildschirmsperre** (Fingerabdruck, Gesicht, Handy-PIN) – keine eigene App-PIN. Die App fragt beim Öffnen von selbst danach.
- **Gerät entfernen** in der Geräteliste (Art «App (Bildschirmsperre)») löscht den Umschlag beim Server; der Geräteschlüssel auf dem Handy öffnet danach nichts mehr, die App merkt es und vergisst ihn.
- **Sperren:** nach Untätigkeit wie im Web und nach 5 min im Hintergrund (Einstellungen → *Im Hintergrund sperren*: sofort, 1, 5, 15, 30 min). Kopierte Passwörter sind als sensibel markiert und werden nach 30 s aus der Zwischenablage gelöscht. Entsperrt (und beim Einrichten) keine Bildschirmfotos und keine Vorschau in «Zuletzt verwendet» (`FLAG_SECURE`). Keine Sicherung der App-Daten (`allowBackup=false`).
- **Ohne Bildschirmsperre** legt die App keinen Geräteschlüssel an; dann bleiben Code und Freigabe.
- **Bau und Release:** Workflow `App` (rosenweg-basis, nur Android, Ordner `app`); nach einem Merge mit neuer Version in `app/pubspec.yaml` ein GitHub-Release mit signierter APK, danach `/apps` (Workflow `An /apps`, Eintrag `apps-eintrag.json`).
- Format: [`docs/krypto.md`](docs/krypto.md#android-app-geräteschlüssel-im-keystore-art-app); gestohlenes Handy, Root, bekannte Handy-PIN: [`docs/sicherheit.md`](docs/sicherheit.md#android-app-geräteschlüssel-bildschirmsperre).

## Ausfüllen in anderen Apps (Autofill)

Rosenweg Passwort kann der Autofill-Dienst des Handys sein (ab Android 8, Vorschläge in der
Tastaturleiste ab Android 11).

- **Einrichten:** App → *Einstellungen → Ausfüllen in anderen Apps → Als Autofill-Dienst
  einrichten* führt zur Systemeinstellung. In Chrome zusätzlich *Einstellungen → Autofill-Dienste →
  «Autofill mit einem anderen Dienst»*. Voraussetzung: das Handy entsperrt den Tresor mit der
  Bildschirmsperre («Das ist mein persönliches Handy»).
- **Ausfüllen:** Unter dem Feld erscheint «Rosenweg Passwort». Antippen → Bildschirmsperre →
  Liste der passenden Einträge aus allen Tresoren → antippen füllt Benutzer und Passwort. Danach
  ist der Tresor wieder gesperrt.
- **Was passt:** Webseiten nur aus Browsern der festen Liste mit geprüfter Signatur, und nur
  Einträge, deren Adresse die Domain der Seite ist oder deren Unterseite die Seite ist (nie unter
  öffentlichen Endungen wie `co.uk` oder `github.io`, nach der eingebauten Public Suffix List). Apps über
  `androidapp://<paket>` im Eintrag mit gemerkter Signatur, über Digital Asset Links der Webseite
  des Eintrags oder – mit Warnhinweis und Rückfrage – nur über den Paketnamen. Sonst kein
  Vorschlag (Phishing-Schutz). Webinhalt in fremden Apps (WebView) bekommt nichts.
- **Speichern:** Nach einer Anmeldung fragt Android «In Rosenweg Passwort speichern?» → Tresor
  wählen (persönlich oder ein Gruppentresor mit Rolle *Bearbeiten*/*Verwalten*). Gibt es schon einen
  passenden Eintrag mit demselben Benutzer, wird sein Passwort aktualisiert (das alte bleibt im
  Verlauf). Aus Apps wird die Signatur mitgespeichert (Feld `apps` im Eintrag).
- **Aufbau:** `PasswortAutofillService` (Kotlin) erkennt Felder und Herkunft und bietet nur einen
  Vorschlag an, der die `AutofillActivity` öffnet: eigene Flutter-Instanz mit Einstieg
  `autofillMain` (`lib/main.dart`), `FLAG_SECURE`, Schutz vor Overlays. Die Logik liegt in
  `app/android/autofill-logik` (Kotlin, JUnit) und `lib/dienste/autofill_abgleich.dart` (Dart).
- Bedrohungsmodell: [`docs/sicherheit.md`](docs/sicherheit.md#ausfüllen-in-anderen-apps-autofill-etappe-3b);
  Datenschutz (auch für Play): [`docs/datenschutz.md`](docs/datenschutz.md).

## Passkeys für Webseiten und Apps (Etappe 4c)

Ab Android 14 kann Rosenweg Passwort **Passkeys** speichern und damit anmelden – auf Webseiten in
Chrome, Firefox, Samsung Internet & Co. und in Apps, die die Webseite als ihre bestätigt. Nicht zu
verwechseln mit dem Passkey, der den eigenen Tresor im Browser entsperrt.

- **Einschalten:** App → *Einstellungen → Passkeys für Webseiten und Apps → Als Anbieter für
  Passkeys einschalten* öffnet «Passwörter, Passkeys und Konten»; dort Rosenweg Passwort
  einschalten. Voraussetzung wie beim Ausfüllen: das Handy entsperrt den Tresor mit der
  Bildschirmsperre (am geteilten Telefon mit der PIN).
- **Erstellen:** Auf der Seite «Passkey erstellen» → Android fragt, wo → *Rosenweg Passwort* →
  Bildschirmsperre → passenden Eintrag wählen (gleiche Adresse, gleicher Benutzer zuerst) oder
  neuen Eintrag in einem Tresor. Erst wenn der Passkey gespeichert ist, geht die Antwort an die
  Seite.
- **Anmelden:** «Mit Passkey anmelden» → Android zeigt die passenden Passkeys aus Rosenweg
  Passwort mit Kontonamen (lokales Verzeichnis, siehe unten) → wählen → Bildschirmsperre →
  angemeldet. Ohne Verzeichnis (geteiltes Telefon, noch nie entsperrt) wie bisher *Passkey aus dem
  Tresor* → Bildschirmsperre → bei einem passenden Passkey gleich angemeldet, bei mehreren Auswahl.
- **Lokales Passkey-Verzeichnis** (App 0.8.2): Beim Entsperren und Synchronisieren schreibt die
  App eine Liste ihrer Passkeys – nur Seite (rpId), Kennung und Kontoname, **keine Schlüssel** –
  verschlüsselt mit einem Keystore-Schlüssel ohne Abfrage in den App-Speicher. Damit bietet
  Android «Rosenweg Passwort» bei gesperrtem Tresor nur an, wenn ein Passkey zur Seite passt.
  Nicht auf geteilten Telefonen; weg bei Abmelden, Konto zurücksetzen und wenn das Handy aus der
  Geräteliste entfernt ist. Sperren lässt es stehen.
- **Gruppentresore:** Passkeys dürfen in Gruppen- und verwaltete Tresore; beim Speichern dorthin
  weist die Seite darauf hin, dass sich alle Mitglieder des Tresors damit anmelden können.
- **Ansehen und entfernen** auf allen Plattformen beim Eintrag (Abschnitt «Passkeys», ohne
  Privatschlüssel); Entfernen gilt mit *Speichern*. Kein Export.
- **Aufbau:** `PasskeyAnbieter` (Kotlin, `androidx.credentials`) und `PasskeyActivity` mit eigener
  Flutter-Instanz (Einstieg `passkeyMain`); WebAuthn (CBOR, authenticatorData, Signatur, Prüfung
  von Origin und rpId) rein in `app/android/autofill-logik` (Paket `passkey`, JUnit);
  `lib/dienste/passkeys_eintrag.dart` und `lib/dienste/passkey_anbieter.dart` (Dart); Verzeichnis:
  `PasskeyVerzeichnis.kt` (autofill-logik, JUnit), `VerzeichnisDatei.kt` (Keystore) und
  `lib/dienste/passkey_verzeichnis.dart`.
- Format: [`docs/krypto.md`](docs/krypto.md#passkeys-im-eintrag-etappe-4c); Bedrohungen:
  [`docs/sicherheit.md`](docs/sicherheit.md#passkeys-für-webseiten-und-apps-etappe-4c).

## Einmalcodes (TOTP)

Einträge können das Geheimnis für die Zwei-Faktor-Anmeldung halten (Feld `totp`, verschlüsselt wie
alle Felder; Format in [`docs/krypto.md`](docs/krypto.md#einträge)).

- **Einrichten:** Im Eintrag beim Feld «Einmalcodes (TOTP)» auf das QR-Symbol tippen. Android liest
  den QR-Code mit der Kamera (`mobile_scanner` über rosenweg-basis `codeScannen`, Kamera-Erlaubnis
  erst beim ersten Scannen); am Computer und im Browser die `otpauth://`-Adresse oder das Geheimnis
  einfügen oder den QR-Code aus einem Bild (Bildschirmfoto) lesen (zxing2, reines Dart). Ein
  Geheimnis lässt sich auch direkt ins Feld einfügen. Sind Titel oder Benutzer noch leer, übernimmt
  die App Aussteller und Konto aus der Adresse.
- **Unterstützt:** zeitbasierte Codes nach RFC 6238 mit SHA-1, SHA-256 und SHA-512, 6 bis 8 Stellen,
  beliebige Periode (Standard 30 s). Zählerbasierte Codes (HOTP) und Steam-Codes nicht.
- **Anzeige:** Code mit Restzeit unter dem Feld; Kopieren im Eintrag, in der Liste (Uhr-Symbol) und
  in der Schnellsuche (Strg+Enter bzw. ⌘+Enter). Die Zwischenablage wird nach 30 s geleert, wie
  beim Passwort.
- **Autofill (Android):** Erkennt der Dienst ein Feld für einen Einmalcode (HTML
  `autocomplete="one-time-code"`, Android-Hinweise wie `smsOTPCode`/`2faAppOTPCode`, Feldnamen mit
  `otp`, `totp`, `2fa`, `mfa`, `code`, «Bestätigungscode» …; nicht Postleitzahl, Gutschein,
  Ländercode), erscheint dort ein eigener Vorschlag «Einmalcode – Rosenweg Passwort». Antippen →
  Bildschirmsperre → Einträge der Seite bzw. App, die Einmalcodes haben → der aktuelle Code kommt
  ins Feld (bei sechs Kästchen je eine Ziffer). Rückfall, wenn kein Codefeld erkannt wird: Hat der
  beim Passwort gewählte Eintrag Einmalcodes, legt der Dienst nach dem Ausfüllen den aktuellen Code
  in die Zwischenablage (als sensibel markiert, nach 30 s geleert) und zeigt den Hinweis
  «Einmalcode kopiert».
- **Umsetzung:** `app/lib/dienste/totp.dart` (HMAC aus `package:crypto`, Testvektoren aus RFC 6238
  Anhang B in `app/test/totp_test.dart`).

## Anhänge

Dateien wie Ausweis-Scans, Verträge oder Wiederherstellungscodes eines Dienstes lassen sich an einen
Eintrag hängen (Eintrag öffnen → *Datei anhängen*; bei einem neuen Eintrag erst nach dem ersten
Speichern).

- **Verschlüsselt:** Jede Datei bekommt im Gerät einen eigenen zufälligen Dateischlüssel
  (XChaCha20-Poly1305 aus libsodium). Name, Typ, Grösse und Dateischlüssel stehen im *Kopf*, der mit
  dem Tresorschlüssel verschlüsselt ist. Der Server sieht nur IDs, Zeiten und die auf 4 KiB
  aufgerundete Grösse. Format: [`docs/krypto.md`](docs/krypto.md#anhänge-etappe-4b).
- **Grenzen:** höchstens 10 MB je Datei, 100 MB je Tresor (Papierkorb zählt mit), 20 Anhänge je
  Eintrag; einstellbar beim Server (`ANHANG_MAX_MB`, `ANHANG_QUOTE_MB`).
- **Rechte:** wie beim Eintrag. *Lesen* darf öffnen und speichern, *Bearbeiten*/*Verwalten* auch
  anhängen und löschen. Am geteilten Telefon wie Einträge (nur in den Papierkorb).
- **Papierkorb:** Gelöschte Anhänge liegen 30 Tage im Papierkorb des Eintrags (zurückholen oder
  endgültig löschen); danach löscht der Server sie selbst (stündlich, `ANHANG_PAPIERKORB_TAGE`).
  Sie zählen bis dahin zum belegten Platz, aber nicht zu den 20 je Eintrag.
- **Öffnen:** Bilder zeigt die App selbst an (nur im Speicher). Andere Dateien öffnet die passende
  App: Dazu legt die App sie kurz unverschlüsselt in ihren Cache-Ordner `rosenweg-oeffnen/`; beim
  Sperren räumt sie ihn weg. *Speichern* legt eine Kopie dort ab, wo du sie hinlegst (Android:
  Teilen-Menü; Browser: Download) – diese Kopie ist nicht mehr geschützt.
- **Signale:** Ein neuer oder gelöschter Anhang zählt den Eintrag beim Server hoch; die anderen
  Geräte laden nach wie bei jeder Eintragsänderung (Strom, FCM, MQTT).
- **Schlüsselwechsel:** Der Wechsel selbst verschlüsselt nur die Köpfe neu (in derselben
  Transaktion wie die Einträge; ohne vollständige Köpfe 409 `anhaenge_geaendert`).
- **Nach dem Entfernen eines Mitglieds** (Entscheid Stefan, 22.12.2026): Das frühere Mitglied
  kannte die Dateischlüssel. Der Server markiert beim Schlüsselwechsel alle Anhänge, die es vorher
  gab (auch im Papierkorb). Das Gerät, das gewechselt hat, verschlüsselt sie gleich danach
  **automatisch** im Hintergrund neu: herunterladen, entschlüsseln, mit neuem Dateischlüssel
  verschlüsseln, hochladen; der Server ersetzt je Anhang atomar und löscht das alte Chiffrat
  (`POST …/anhaenge/:alt/ersetzen/:neu`). Fortschritt oben in der Tresorliste, bei einem Fehler
  «Erneut versuchen». Wird es unterbrochen, setzt jedes Gerät mit Schreibrecht beim nächsten
  Entsperren fort (`/tresore` meldet `anhaengeNeuVerschluesseln`). In verwalteten AD-Tresoren macht
  das der Tresor-Dienst bei jedem Lauf. Läuft auch über Mobilfunk (höchstens die Quote, 100 MB).
- **Umsetzung:** `app/lib/dienste/anhaenge.dart` (Krypto, in der App wie bei den geteilten
  Telefonen), `app/lib/seiten/anhaenge_abschnitt.dart`, `server/lib/anhaenge.js`; Testvektor in
  `app/test/anhaenge_test.dart` und `server/test/anhaenge.test.js`.

## Passwort-Gesundheit und Generator

- **Passwort-Gesundheit** (Menü → *Passwort-Gesundheit*): für den angezeigten Tresor oder alle
  offenen Tresore. Zeigt **doppelte** Passwörter (gleicher Wert in mehreren Einträgen, auch über
  Tresore hinweg), **schwache** (geschätzt unter 36 Bit) und **alte** (seit über einem Jahr nicht
  geändert). Antippen öffnet den Eintrag (in einem anderen Tresor: wechselt dorthin). Geprüft wird
  nur auf dem Gerät mit den entschlüsselten Einträgen; nichts geht an den Server, keine Abfrage
  externer Dienste wie HIBP.
- **Stärke:** eigene Schätzung nach dem Muster von zxcvbn (`app/lib/dienste/passwort_staerke.dart`):
  bekannte Passwörter, Wörter (deutsche Wortliste und häufige englische Wörter, auch mit `@`→`a`
  usw.), Jahreszahlen und Daten, Folgen, Wiederholungen, Tastaturreihen und Teile aus Titel,
  Benutzer und Adresse zählen wenig, der Rest als Zufall. Stufen: unter 20 Bit sehr schwach, unter
  36 schwach, unter 50 mittel, unter 70 stark, sonst sehr stark. Die Anzeige erscheint auch unter
  dem Passwortfeld.
- **Alter:** Seit 0.6.0 merkt sich jeder Eintrag, seit wann das Passwort gilt (Feld `passwortSeit`).
  Ältere Einträge zählen ab ihrer letzten Änderung (kann jünger sein als das Passwort, nie älter).
- **Hinweis «Code und Passwort im selben Tresor»** (seit 0.7.0): nur für Einträge in verwalteten
  AD-Tresoren, die Passwort **und** Einmalcode haben. Kein Mangel und nicht in der Zählung, nur ein
  Hinweis: Alle Mitglieder der AD-Gruppe sehen dort beide Faktoren. In persönlichen und eigenen
  Gruppentresoren erscheint er nicht.
- **Generator** (Würfel beim Passwort, in der Gesundheit und im Menü → *Passwort erzeugen*):
  Zufallspasswort mit Länge 8–64 und wählbaren Zeichenarten (ohne verwechselbare Zeichen wie `l`,
  `I`, `O`, `0`, `1`; jede gewählte Art kommt vor) oder Passphrase aus 3–10 Wörtern der deutschen
  Wortliste `de-7776` von dys2p (CC0, 12,9 Bit je Wort) mit Trennzeichen, grossen Anfängen und
  einer Ziffer. Zufall aus libsodium (`randombytes_uniform`). Die Wahl gilt, bis die App
  geschlossen wird.

## Desktop-App (Linux, Windows, macOS)

Dieselbe Flutter-Codebasis wie Web und Android, gleiches Aussehen und gleicher Funktionsumfang
(Tresore, Gruppen, Geräteliste, Freigabe, Wiederherstellungscode). Pakete im Release: `.deb`
(Debian 13), Windows-Installer, macOS-DMG; der Rosenweg Updater (rosenweg-basis) meldet neue
Versionen.

- **Anmelden:** authentik im **Systembrowser**, PKCE, derselbe öffentliche Client `passwort`, kein
  Client-Geheimnis. Zurück kommt die Anmeldung nach RFC 8252 über einen kurzlebigen Port auf
  `127.0.0.1`, den das System wählt (`http://127.0.0.1:<port>/anmeldung`); er nimmt nur diese eine
  Antwort an und schliesst danach. Dafür braucht der Provider eine Redirect-URI im Modus Regex
  ([`betrieb/AUSROLLEN.md` Abschnitt 13](betrieb/AUSROLLEN.md#13-desktop-app-etappe-3c-app-030)).
  Das Refresh-Token liegt im Schlüsselbund des Systems.
- **Geräteschlüssel und Entsperren im Alltag** (erstes Entsperren immer mit Code oder Freigabe,
  danach die Frage «Ist das dein persönlicher Computer?»):

  | System | Geräteart beim Server | Wo der Schlüssel liegt | Entsperren |
  |---|---|---|---|
  | macOS | `app` (wie Android) | Schlüsselbund (Anmeldung) | Touch ID oder Mac-Passwort |
  | Windows | `app` (wie Android) | Anmeldeinformationen (DPAPI) | Windows Hello (Gesicht, Finger, PIN) |
  | Linux | `konto` (Konto-Hülle wie im Web) | Secret Service (GNOME Keyring, KDE Wallet, KeePassXC) | frische authentik-Anmeldung + Serverhälfte |
  | macOS/Windows ohne Touch ID/Passwort bzw. Windows Hello | `konto` | wie oben | frische authentik-Anmeldung + Serverhälfte |
  | Rosenweg-Station | `konto`, **eine** Hülle für alle Stationen | Anmelde-Schlüsselbund der Person (gnome-keyring, reist mit dem Home über den Fileserver) | beim Öffnen und nach dem automatischen Sperren still mit dem Kerberos-Ticket der Sitzung (gilt als frische Anmeldung); nur ohne Ticket im Browser |
  | Linux ohne Secret Service (auch Station, deren Schlüsselbund gerade nicht bereit ist) | – | nichts (nur Arbeitsspeicher) | Wiederherstellungscode oder Freigabe |

  Linux hat keine einheitliche Abfrage wie Touch ID oder Windows Hello; darum dort das Muster
  «Rosenweg-Konto» aus dem Web, die äussere Schicht mit einem Schlüssel aus dem Secret Service statt
  WebCrypto. Ein Computer bleibt bei dem Weg, mit dem er eingerichtet wurde.
- **Rosenweg-Stationen** (erkannt an `/etc/rosenweg-station/` wie in rosenweg-basis; Laptops mit
  Stations-Rolle zählen dazu): Jede Person meldet sich mit ihrem AD-Konto an, Home und
  Anmelde-Schlüsselbund reisen über den Fileserver mit (os-stationen, Roaming-Profil). Einmal
  eingerichtet (Code oder Freigabe), liegt die Konto-Hülle in diesem Schlüsselbund und gilt **an allen
  Stationen** – kein Verknüpfen je Station, keine Frage nach dem persönlichen Computer. Beim Öffnen
  meldet die App still mit dem Kerberos-Ticket der Sitzung bei authentik an (wie die übrigen
  Rosenweg-Apps, rosenweg-basis `StilleAnmeldung`) und entsperrt gleich. Ebenso nach dem
  automatischen Sperren und beim Bestätigen (Tresor-Dienst): kein Browser, kein Passwortformular. Das Refresh-Token bleibt nur
  im Arbeitsspeicher; Abmelden von der Station beendet die App, gesperrt ist damit auch.
- **Schnellsuche** statt Ausfüllen in fremden Programmen: Strg+Umschalt+Leertaste (macOS
  ⌘⇧Leertaste) holt die App nach vorne mit einem Suchfeld über alle Tresore (nach dem Entsperren,
  falls gesperrt). Enter kopiert das Passwort, Umschalt+Enter den Benutzernamen; danach geht die App
  wieder weg. Die Zwischenablage wird nach 30 s geleert, wenn sie dann noch das Kopierte enthält. In
  der App öffnet Strg+K/⌘K dieselbe Suche. **Unter Wayland** kann eine App kein Tastenkürzel für das
  ganze System belegen: dort verzichtet die App darauf und zeigt in den Einstellungen einen Hinweis
  (Strg+K bleibt). Ein- und ausschalten unter Einstellungen → *Schnellsuche*.
- **Sperren:** nach Untätigkeit wie im Web und nach 5 min minimiert (Einstellungen → *Minimiert
  sperren*). Auf Windows und macOS ist der Fensterinhalt bei Bildschirmaufnahmen und -freigaben
  schwarz (Content Protection), solange der Tresor offen ist.
- **Bau und Release:** Workflow `App` (rosenweg-basis, Plattformen android linux windows macos,
  Ordner `app`). Nach jedem Release ein PR in os-stationen mit
  `pakete/rosenweg-passwort/paket.conf` (`stationen_seite: rosenweg-passwort`); sichtbar ist die App
  dort für die Gruppen dieser Seite aus der Website-API.
- Format: [`docs/krypto.md`](docs/krypto.md#desktop-app-schlüsselbund-etappe-3c); Grenzen:
  [`docs/sicherheit.md`](docs/sicherheit.md#desktop-app-etappe-3c).

## Signale (Etappe 3d)

Ändert sich etwas, das ein Gerät angeht, bekommt es sofort ein **Signal ohne Inhalt** und holt das Neue selbst (verschlüsselt, wie bisher):

| Signal | wann | an |
|---|---|---|
| `eintraege` (Tresor, Stand) | Eintrag neu, geändert, gelöscht, wiederhergestellt | aktive Mitglieder des Tresors |
| `tresor` (Tresor) | Mitgliedschaft, Rolle, Schlüsselwechsel, Name | alle Mitglieder (auch Wartende) |
| `tresore` | aus einem Tresor entfernt | die entfernte Person |
| `freigabe` (offen) | Freigabe-Anfrage eines neuen Geräts, Antwort, Ende | alle Geräte des Kontos (dringend) |
| `dienst` | neues oder zurückgesetztes Konto, neuer verwalteter Tresor | nur der Tresor-Dienst (er hört wie der Desktop auf den Strom und läuft dann sofort; Abfrage nur noch alle 10 min) |
| `bestaetigung` (offen) | Tresor-Dienst oder geänderter Schlüssel wartet auf Bestätigung | Admins (mit Zähler), das betroffene Konto (ohne) |

Dazu `konto` (Empfänger; die App verwirft fremde) und `version` (Millisekunden, steigt). Quelle sind Trigger in der Datenbank (`NOTIFY passwort_signal`, erst nach dem Commit, gleiche Signale einer Transaktion nur einmal); `server/lib/signale.js` sammelt 150 ms und verteilt:

- **Web und Desktop:** Server-Sent Events, `GET /api/v1/signale?karte=…`. `EventSource` kann keinen `Authorization`-Header; darum holt die App mit dem Token zuerst eine **Karte** (`POST /signale/karte`, 60 s, einmal gültig, beim Server nur als SHA-256). Ping alle 25 s, ein Strom lebt höchstens 30 min, höchstens 10 je Konto (der älteste fliegt) und 1000 insgesamt. Bricht er ab, verbindet die App neu (1 s bis 60 s) und gleicht danach einmal alles ab. Läuft der Strom, fragt die App Freigaben nur noch alle 5 min ab (sonst alle 10 s wie bisher); ein älterer Server ohne Signale (404) wird erst nach 10 min wieder gefragt.
- **Android:** solange die App offen ist derselbe Strom. Im Hintergrund nach der Rosenweg-Regel «FCM, ohne FCM automatisch MQTT» (rosenweg-basis `docs/push.md`): FCM-Token (`firebase_messaging`, gemeinsames Firebase-Projekt `rosenweg-4303`) und MQTT-Thema `zustellung/<uid>/ch.rosenweg4303.passwort` (Zugang von der Website, `POST /api/me/zustellung`, über die Rosenweg-Anmeldung des Handys) kommen an den Geräteeintrag (`PUT /geraete/:id/zustellung`); der Server sendet immer über beide, das Modul `zustellung` von commons-rosenweg hält die eigene Verbindung nur, wenn FCM nicht geht. Im Hintergrund zeigt die App nur «Neues Gerät wartet auf Freigabe» und «Schlüssel wartet auf Bestätigung»; Tresor-Signale holt sie beim Öffnen ohnehin nach.

Push gibt es nur für Handys mit Geräteschlüssel (Art `app`), nicht auf geteilten Telefonen (das Telefon gehört nicht der Person; offen bekommt die App dort den Strom).

### Mail-Hinweis bei offenen Bestätigungen (0.8.8)

Wer nicht in die App schaut, verpasst Signale. Darum bekommen die **Admins** zusätzlich eine kurze Mail, wenn eine Bestätigung wartet (Tresor-Dienst neu angemeldet oder neu eingerichtet, neues Mitglied eines verwalteten Tresors, geänderter Schlüssel) – `server/lib/mailhinweis.js`, jede Minute:

- **Inhalt:** nur die Art und der Name der Person, die bestätigt werden soll, dazu der Link `https://passwort.rosenweg4303.ch`. **Kein** Prüfcode, keine Schlüssel, keine Tresornamen oder Gruppen. Mehrere offene Bestätigungen kommen in einer Mail.
- **Wann:** eine Mail beim Entstehen, Erinnerung nach 24 h, dann alle 3 Tage, höchstens 3 Erinnerungen. Ist die Bestätigung inzwischen erledigt (bestätigt, widerrufen, Konto ersetzt), kommt nichts mehr; eine neue Anfrage danach meldet von vorn (Tabelle `mail_hinweis_stand`, Migration 013).
- **An wen:** Konten mit `admin` (aus dem letzten `/ich`) und `mail_hinweis` (Einstellungen → «Mail bei offenen Bestätigungen», `PUT /konto/mail-hinweis`), die laut **authentik-Abgleich** aktiv sind, eine E-Mail haben und in einer `ADMIN_GRUPPEN` sind. Die Adresse kommt nur aus authentik (`sub` → E-Mail), nie vom Client. Nie über die eigene Bestätigung.
- **Wie:** Der Server hat keine SMTP-Zugangsdaten. Er ruft die interne Route der Haupt-API auf (`POST /api/intern/passwort/mail-hinweis`, `Authorization: Bearer <PASSWORT_MAIL_TOKEN>`, Body `{an, hinweise:[{art, person}], erinnerung}`); die API prüft den Empfänger (aktive Person in einer Admin-Gruppe), begrenzt die Menge, schreibt den festen Text und sendet über ihren Mailweg (website `api/routes/passwort-mail.js`, `docs/email.md`). Antwortet sie mit einem Fehler, versucht es der Server nach 15 min nochmals; 403 (Adresse dort keine Admin-Person) gilt als erledigt.
- **Aus**, wenn `PASSWORT_MAIL_URL` oder `PASSWORT_MAIL_TOKEN` fehlt, die URL nicht `https://` ist oder der AD-Abgleich (authentik-API) fehlt – beim Start einmal geloggt: «Mail-Hinweis: aus (…)».

## Geteilte Telefone (Etappe 3e)

Auf den geteilten Rosenweg-Telefonen (Rosenweg Gerät installiert, erkannt wie in rosenweg_basis: `RosenwegPlattform.geraetDa`) meldet sich die Person **nur in Rosenweg Gerät** an (Karte, QR-Code oder Rosenweg-Konto). Rosenweg Passwort hat dort keinen eigenen Login und kein authentik-Token:

- **Anmeldung:** Die App holt bei Rosenweg Gerät (`AnlageProvider`, `call("passwort_token")`, nur für `ch.rosenweg4303.passwort` mit derselben Signatur) ein kurzes **Token der Anlage**: HS256 mit `PASSWORT_ANLAGE_SECRET`, `iss rosenweg-anlage`, `aud rosenweg-passwort`, E-Mail, Name, Nebenstelle, `sitzung`, 300 s. Ausgestellt von der PBX-API (`POST /api/telefon/passwort-token`, CT 220) für die gerade angemeldete Person. Der Server ordnet die E-Mail über den AD-Abgleich (authentik-API) genau einer aktiven Person zu; sonst 401.
- **Entsperren:** mit der **persönlichen PIN aus Rosenweg Gerät** (nicht mit einer Handy-PIN). Die Hülle ist dreifach: PIN (Argon2id) → Nachweis für den Server und PIN-Teil; Serverhälfte (gibt der Server nur gegen den Nachweis heraus); Keystore-Schlüssel des Telefons (AES-256-GCM, wenn möglich StrongBox). Format und Testvektor: [docs/krypto.md](docs/krypto.md#geteilte-telefone-etappe-3e).
- **Fehlversuche:** Der **Server** zählt: nach 5 falschen PINs (`PIN_VERSUCHE`) ist die PIN gesperrt, bis die Person sich einmal frisch bei authentik anmeldet («Mit Rosenweg-Konto freigeben», Custom Tab; die Tokens vergisst die App gleich wieder). Warum der Server zählt: [docs/sicherheit.md](docs/sicherheit.md#geteilte-telefone-etappe-3e).
- **Erstes Mal** je Person und Telefon: Wiederherstellungscode oder Freigabe von einem anderen Gerät; danach fragt die App «Mit deiner PIN entsperren?». Ohne PIN in Rosenweg Gerät bleibt es bei Code und Freigabe, mit dem Hinweis «PIN in Rosenweg Gerät festlegen».
- **PIN in Rosenweg Gerät geändert:** Hier gilt die alte PIN weiter. Die neue übernimmt man in den Einstellungen («Neue PIN aus Rosenweg Gerät übernehmen»), nach einer frischen authentik-Anmeldung.
- **Abmelden in Rosenweg Gerät** (oder eine andere Person meldet sich an): Rosenweg Gerät blendet die App aus (der Prozess endet, die Schlüssel sind aus dem Speicher). Läuft sie noch, sperrt sie beim Broadcast `ch.rosenweg4303.ABGEMELDET`/`ANGEMELDET` bzw. bei einer neuen `sitzung` sofort und lädt neu. Jede Person sieht nur ihre Tresore; Ausfüllen in anderen Apps gilt nur für die angemeldete Person und fragt deren PIN.
- **Was das Token der Anlage nicht darf:** nie Admin; kein Konto-Zurücksetzen, kein Entsperren mit dem Konto (`/geraete/:id/entsperren`), keine Bestätigungen, kein Tresor-Dienst, kein Abgleich (403 `nicht_am_geteilten_telefon`); Geräte anmelden nur Art `geteilt`, entfernen nur Art `geteilt`; kein Push.
- **Katalog:** Rosenweg Passwort muss auf /smartphones mit `persoenlich: false` stehen. Sonst löscht Rosenweg Gerät beim Abmelden die App-Daten (`clearApplicationUserData`) und damit die Keystore-Schlüssel aller Personen; die PIN wäre jedes Mal weg. Beim Abmelden löscht die App Token und Thema beim Server (Fehler, z. B. ohne Netz, zählen nicht).

## Krypto in Kürze

Ausführlich: [docs/krypto.md](docs/krypto.md).

| Schlüssel | Woraus | Wofür |
|---|---|---|
| Kontogeheimnis (32 Byte Zufall) | im Browser erzeugt | daraus per `crypto_kdf` das X25519- und das Ed25519-Schlüsselpaar |
| Wiederherstellungscode (128 Bit, 28 Zeichen Crockford-Base32 mit 2 Prüfzeichen) | Zufall, ausgedruckt | Argon2id → Schlüssel → Kopie des Kontogeheimnisses |
| Passkey (WebAuthn PRF) | Authenticator | `crypto_kdf` → Geräteschlüssel → Kopie des Kontogeheimnisses |
| Konto-Hülle | Serverhälfte (32 Byte, beim Server) + nicht exportierbarer AES-GCM-Schlüssel (Browser) | doppelt eingepackte Kopie des Kontogeheimnisses; Serverhälfte nur bei frischer authentik-Anmeldung |
| PIN-Hülle (geteiltes Telefon) | PIN (Argon2id) + Serverhälfte (gegen PIN-Nachweis, 5 Versuche) + Keystore-Schlüssel des Telefons | dreifach eingepackte Kopie des Kontogeheimnisses je Person und Telefon |
| Freigabe | kurzlebiges X25519-Paar des neuen Geräts | `crypto_box_seal` des Kontogeheimnisses nach Vergleich des Prüfcodes |
| Tresorschlüssel (256 Bit) | Zufall je Tresor | pro Mitglied `crypto_box_seal` + Ed25519-Signatur des Ausstellers |
| Eintrag | Tresorschlüssel | XChaCha20-Poly1305, AAD = Tresor-ID, Eintrags-ID, Schlüsselversion; auf 256 Byte aufgefüllt |

## API

Alle Pfade unter `/api/v1`, JSON, Bytes als Base64. Ausser `gesundheit` und `konfiguration` braucht alles ein authentik-Access-Token (`Authorization: Bearer`), geprüft per JWKS (Aussteller, Client-ID, Ablauf). Auf geteilten Telefonen stattdessen das Token der Anlage (`aud rosenweg-passwort`, siehe [Geteilte Telefone](#geteilte-telefone-etappe-3e)), mit Einschränkungen.

| Methode | Pfad | Zweck |
|---|---|---|
| GET | `/gesundheit`, `/konfiguration` | Betrieb; OIDC-Angaben für den Client, `signale` (Strom, FCM, MQTT an?) |
| GET | `/ich` | Person, Konto (öffentliche Schlüssel, Wiederherstellungs-Umschlag), Geräte |
| POST | `/konto` | Einrichtung: Konto + persönlicher Tresor (+ Gerät) in einem Schritt |
| PUT | `/konto/wiederherstellung` | neuer Code (mit Kontosignatur) |
| PUT | `/konto/mail-hinweis` | `{an: true/false}` – Mail bei offenen Bestätigungen (nur für Admins von Belang); `/ich` liefert Admins `nutzer.mailHinweis {an, eingerichtet}` |
| GET | `/konten/:id/schluessel` | öffentliche Schlüssel eines Kontos |
| GET/POST/DELETE | `/geraete`, `/geraete/:id` | Geräte und Passkeys (Anmelden nur mit Kontosignatur); Art `konto` und `geteilt` zusätzlich mit `serverHaelfte` (nie in Listen); `geteilt` nur mit dem Token der Anlage, mit `pin` (Salz, Argon2-Parameter, Nachweis); ersetzt eine PIN desselben Telefons nur mit `idToken` + `zufall` einer frischen Anmeldung (Zweck `ersetzen`), sonst 409 `schon_eingerichtet` |
| POST | `/geraete/:id/entsperren` | Serverhälfte der Konto-Hülle: `idToken` einer frischen Anmeldung (`auth_time` ≤ `KONTO_FRISCH_S`, `nonce` = Gerät + `zufall`) ; jede nonce nur einmal → 403 `frische_anmeldung` (Grund `nicht_frisch`, `schon_verwendet` …) |
| POST | `/geraete/:id/pin` | geteiltes Telefon (nur Token der Anlage, nur das Gerät dieses Telefons): `nachweis` → `serverHaelfte`; falsch → 403 `pin_falsch` mit `rest`; nach `PIN_VERSUCHE` (5) → 423 `pin_gesperrt` |
| POST | `/geraete/:id/pin/freigeben` | gesperrte PIN wieder freigeben: `idToken` einer frischen Anmeldung derselben Person (`nonce` = Zweck `freigeben` + Gerät + `zufall`, einmal) |
| POST / GET | `/freigaben`, `/freigaben/:id` | Freigabe neuer Geräte: Anfrage mit Kommitment (höchstens 5 offen → 429) / offene Anfragen bzw. Stand einer Anfrage |
| POST | `/freigaben/:id/zufall`, `…/schluessel`, `…/freigeben` | Zufall des offenen Geräts (einmal), öffentlicher Schlüssel des neuen Geräts (erst danach), versiegeltes Kontogeheimnis → 409 bei falscher Reihenfolge |
| DELETE | `/freigaben/:id` | ablehnen, abbrechen oder nach dem Abholen löschen |
| GET | `/tresore` | eigene Tresore mit Rolle, Status, versiegeltem Zugang |
| GET | `/tresore/:t/eintraege?seit=N` | Sync ab Änderungszähler, inkl. Gelöschte |
| POST/PUT | `/tresore/:t/eintraege[/:id]` | anlegen / ändern mit `basisVersion` → 409 `konflikt` mit aktuellem Stand |
| DELETE, POST …/wiederherstellen | `/tresore/:t/eintraege/:id` | Papierkorb hinein/heraus (mit `basisVersion`) |
| GET | `/tresore/:t/anhaenge[?eintrag=]` | Anhänge des Tresors (verschlüsselte Köpfe, Grösse, `geloescht`, `neuVerschluesseln`) mit `belegt`, `quote`, `max`, `papierkorbTage` (alle Mitglieder, auch der Tresor-Dienst) |
| GET | `/tresore/:t/anhaenge/:id` | verschlüsselter Inhalt (`application/octet-stream`; auch der Tresor-Dienst) |
| POST | `/tresore/:t/eintraege/:e/anhaenge/:id?schluesselVersion=N` | hochladen (Bearbeiten/Verwalten): Rohdaten `u32 Kopflänge ‖ Kopf ‖ Inhalt` → 413 `zu_gross`/`quote`, 409 `schluessel_veraltet`, `zu_viele` (20 je Eintrag), `geloescht`, `id_vergeben` |
| DELETE | `/tresore/:t/anhaenge/:id[?endgueltig=1]` | in den Papierkorb (Bearbeiten/Verwalten); mit `endgueltig=1` aus dem Papierkorb löschen (sonst 409 `nicht_im_papierkorb`, am geteilten Telefon 403) |
| POST | `/tresore/:t/anhaenge/:id/wiederherstellen` | aus dem Papierkorb (409 `geloescht`: Eintrag im Papierkorb, `zu_viele`) |
| POST | `/tresore/:t/anhaenge/:alt/ersetzen/:id?schluesselVersion=N` | neu verschlüsselt ersetzen (nach dem Entfernen; Bearbeiten/Verwalten und Tresor-Dienst): Rohdaten wie beim Hochladen, alter Anhang wird gelöscht |
| GET | `/protokoll` | eigenes Protokoll (ohne Inhalte) |
| POST | `/signale/karte` | Karte für den Strom (60 s, einmal gültig) → 409 ohne Konto; auch für den Tresor-Dienst |
| GET | `/signale?karte=…` | Strom der Signale (Server-Sent Events, ohne `Authorization`, die Karte zählt) |
| PUT | `/geraete/:id/zustellung` | `{fcmToken, thema}` des eigenen Android-Geräts (Art `app`; `null` löscht) → `{ok, fcm, mqtt}` (welche Wege der Server hat) |
| POST | `/konto/zuruecksetzen` | Konto zurücksetzen (wie Einrichtung, plus `bestaetigung: "ZURÜCKSETZEN"`) |
| GET/PUT | `/konto/ablage` | verschlüsselte Ablage (bekannte Schlüssel) mit `basisVersion` → 409 `konflikt` |
| GET | `/konten?suche=` | Personen mit eingerichtetem Konto suchen (Name, ab 2 Zeichen) |
| POST | `/tresore` | Gruppentresor anlegen (Admin): `art` `eigen` (Name, eigener Zugang) oder `verwaltet` (nur `adGruppe`, 409 `gruppe_vergeben`); `ad` → 409 `ad_nur_verwaltet` |
| GET | `/tresore/:t/mitglieder` | Mitglieder mit Rolle, Status, Quelle, öffentlichen Schlüsseln; offene Entfernungen |
| POST/PUT/DELETE | `/tresore/:t/mitglieder[/:konto]` | hinzufügen (wartet) / Rolle ändern / entfernen oder austreten (Verwalten; AD-Mitglieder nur über authentik) |
| POST | `/tresore/:t/freischalten` | Zugänge für Wartende hochladen, signiert vom Freischaltenden (Bearbeiten/Verwalten) |
| POST | `/tresore/:t/schluesselwechsel` | atomar: neue Zugänge für alle Aktiven + alle Einträge neu + alle Anhang-Köpfe neu (`anhaenge`, sonst 409 `anhaenge_geaendert`), mit `basisVersion` (Bearbeiten/Verwalten) |
| PUT | `/tresore/:t/name`, `/tresore/:t/ad-gruppe` | umbenennen (Verwalten); alte AD-Verknüpfung lösen (Admin + Verwalten; Verknüpfen → 409 `ad_nur_verwaltet`). Verwaltete Tresore: Mitglieder, Rollen, Name, Freischalten von Personen und Schlüsselwechsel → 409 `verwaltet` |
| GET | `/tresore/:t/protokoll` | Protokoll des Tresors (alle aktiven Mitglieder) |
| GET / POST | `/ad-gruppen`, `/abgleich` | Gruppen aus authentik / Abgleich sofort (Admin; 503 ohne Token) |
| GET / DELETE | `/hinweise`, `/hinweise/:id` | Hinweise an mich (z. B. «diese Passwörter ändern» nach einem Wechsel durch andere) |
| GET | `/dienst/status` | Stand und öffentliche Schlüssel des Tresor-Dienstes |
| GET | `/verwaltet`, `/bestaetigungen` | verwaltete Tresore; offene und erledigte Bestätigungen (Admin) |
| POST | `/bestaetigungen/:konto` | bestätigen (Admin, nicht für sich selbst): `signatur` + `idToken` einer frischen Anmeldung (`nonce`, `auth_time`) → 403 `frische_anmeldung` / `selbst` |
| POST | `/bestaetigungen/:konto/widerrufen` | Dienst widerrufen bzw. geänderten Schlüssel ablehnen (Admin) |
| * | `/dienst/…` | nur der Tresor-Dienst (`Authorization: Dienst <geheimnis>`): Konto, Stand, Einrichten, Freigeben, Entfernen, Bestätigung anfragen. Sonst darf er nur Tresore/Einträge lesen, Schlüssel wechseln, seine Ablage und öffentliche Schlüssel (403 `nicht_fuer_dienst`) |

**Rechte:** Wer nicht aktives Mitglied ist, bekommt 404 (auch Wartende); fehlt die Rolle, 403. *Lesen* darf keine Einträge schreiben, nicht freischalten, nicht wechseln; *Bearbeiten* keine Mitglieder ändern.

**Konflikte:** Jede Änderung nennt die Version, auf der sie beruht. Passt sie nicht mehr, gewinnt die erste Änderung; die App speichert die zweite als «Konflikt-Kopie» im gleichen Tresor. Frühere Passwörter eines Eintrags stehen verschlüsselt im Eintrag selbst (höchstens 10).

## Datenbank

`server/migrationen/001_kern.sql`, `002_gruppen.sql`, `003_tresor_dienst.sql`, `004_konto_entsperren.sql`, `005_signale.sql` (Trigger für die Signale), `006_geteilt.sql` (PIN geteilter Telefone), `008_anhaenge.sql` (Anhänge) bis `013_mail_hinweis.sql` (Mail-Hinweis), angewendet beim Start (`schema_version`, nur vorwärts).

| Tabelle | Inhalt | Klartext für den Server |
|---|---|---|
| `konto` | authentik-`sub`, Admin (aus dem letzten `/ich`, für die Signale und den Mail-Hinweis), Mail-Hinweis an/aus, öffentliche Schlüssel + Selbstsignatur, Wiederherstellungs-Umschlag mit Salz und Argon2-Parametern, Ablage (bekannte Schlüssel, verschlüsselt) mit Version | ID, Name, öffentliche Schlüssel |
| `geraet` | Art (app/passkey/geteilt/konto), Umschlag des Kontogeheimnisses, Credential-ID, Serverhälfte (`konto`, `geteilt`), Telefon (Nebenstelle) und PIN-Angaben (Salz, Argon2, SHA-256 des Nachweises, Fehlversuche, gesperrt seit; nur `geteilt`), Freigabe durch, FCM-Token und MQTT-Thema (nur `app`, Android), zuletzt gesehen | ja (ohne Umschlag; die Serverhälfte allein öffnet nichts) |
| `tresor` | Name (verschlüsselt), Art (persönlich/AD/eigen), AD-Gruppe, Schlüsselversion | Art, AD-Gruppe |
| `mitglied` | Rolle, Status (aktiv/ausstehend), Quelle (besitzer/ad/manuell), versiegelter Tresorschlüssel + Signatur + Aussteller | Rolle, Status, Quelle |
| `tresor_entfernt` | entfernte Mitglieder bis zum Schlüsselwechsel (Grund, Zeit, Schlüsselversion) | ja |
| `eintrag` | Umschlag, Version, Änderungszähler, geändert, Papierkorb | Zeiten, Grösse |
| `anhang` | Eintrag, Tresor, verschlüsselter Kopf (Name, Typ, Dateischlüssel) mit Schlüsselversion, verschlüsselter Inhalt, erstellt von/am, Papierkorb seit/von, «neu verschlüsseln» | Grösse (auf 4 KiB gerundet), Zeiten, wer |
| `protokoll` | wer (leer = AD-Abgleich), wann, was – ohne Inhalte | ja |
| `bestaetigung` | Bestätigung eines Schlüssels (Dienst oder geänderter Personenschlüssel): angefragt, bestätigt von, Signatur, widerrufen | ja (Signatur prüfen die Clients) |
| `hinweis` | Hinweise an ein Konto (Tresor, Art, Eintrags-IDs, Namen) bis gesehen | ja |
| `freigabe` | Freigabe-Anfragen neuer Geräte: Name, Kommitment, Zufall, öffentlicher Schlüssel, versiegeltes Kontogeheimnis, Ablauf | Name, Zeiten (der Rest ist Zufall, öffentlich oder versiegelt) |
| `konto_nonce` | Hash benutzter nonces der Konto-Anmeldung (Wiederholungsschutz) bis zum Ende der Frische | Zeiten |
| `mail_hinweis_stand` | je offener Bestätigung: erste und letzte Mail, Anzahl Erinnerungen (weg, sobald erledigt) | ja |

`konto.art` ist `person` oder `dienst`, `tresor.art` zusätzlich `verwaltet` (Name erst nach dem Einrichten durch den Dienst), `mitglied.quelle` zusätzlich `dienst`.

## Entwickeln und prüfen

Voraussetzungen: Flutter 3.50 (Dart 3.14), Node.js 24 (läuft ab 22). Ein C-Compiler und `make` für die libsodium-Bauhooks der Dart-Tests.

```sh
# Krypto-Schicht (Dart, baut libsodium beim ersten Mal)
cd krypto && dart test

# Server (startet eine eigene PostgreSQL über embedded-postgres)
cd server && npm ci && npm test        # API-, Gruppen- und Abgleich-Tests + Testvektoren mit libsodium.js

# Dienst-Logik der App (bekannte Schlüssel, Freischalten, Schlüsselwechsel, Geräteschlüssel der
# Android- und Desktop-App, Anmeldung mit Rücksprung bzw. über 127.0.0.1, Schnellsuche –
# gegen einen Server und authentik im Speicher)
cd app && flutter test -j 2

# Desktop-App für Linux (braucht clang, cmake, ninja, libgtk-3-dev, libsecret-1-dev, libxi-dev);
# Windows und macOS baut die CI
cd app && flutter build linux

# Android-App (Debug-APK; braucht Android-SDK mit NDK für die libsodium-Bauhooks)
cd app && flutter build apk --debug

# Kotlin-Logik von Autofill und Passkeys (JUnit, nur JDK 25 und Gradle nötig)
gradle -p app/android/autofill-logik test

# Web-Oberfläche bauen und End-to-End prüfen (Chromium, virtueller Passkey)
cd app && flutter build web --release --no-web-resources-cdn
cd server && node test/e2e/lauf.js     # Bilder unter /tmp/pw-e2e; braucht playwright(-core) mit Chromium
```

**Krypto-Schicht in der App:** `app/pubspec.yaml` holt `passwort_krypto` als Git-Abhängigkeit aus einer festen Revision dieses Repos, weil die App-Pipeline aus rosenweg-basis keine `path`-Einträge in `pubspec.lock` annimmt. Tests, Web-Build und Docker-Image nehmen `../krypto` über `app/pubspec_overrides.yaml` (nicht eingecheckt; `printf 'dependency_overrides:\n  passwort_krypto:\n    path: ../krypto\n' > app/pubspec_overrides.yaml`). `pruefen.yml` prüft, dass `krypto/` in dieser Revision gleich ist wie im Arbeitsstand. Nach einer Änderung an `krypto/`: `ref` in `app/pubspec.yaml` auf den Commit mit der Änderung setzen, die Override-Datei weg, `flutter pub get` und `pubspec.lock` committen.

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
| `OIDC_WEITERE_CLIENTS` | leer | weitere Clients, deren Tokens gelten (die Android-App nutzt denselben Client `passwort`) |
| `OIDC_SCOPES` | `openid email profile offline_access` | |
| `OIDC_ISSUER_INTERN` | leer | interne Adresse für JWKS, falls die öffentliche nicht erreichbar ist |
| `TRUST_PROXY` | `loopback, uniquelocal` | Adressen der vorgeschalteten Proxys (Express `trust proxy`). Im Rosenweg-Betrieb `100.64.2.40` (edge-traefik; 100.64.0.0/10 ist CGNAT und zählt nicht als `uniquelocal`) |
| `ADMIN_GRUPPEN` | `technik,präsident,praesident` | authentik-Gruppen der Admins (Tresore anlegen, AD-Gruppen verknüpfen), ohne Gross/Klein |
| `AUTHENTIK_API_URL` | leer | authentik für den AD-Abgleich, z. B. `http://100.64.2.37:9000` (ohne `/api/v3`) |
| `AUTHENTIK_API_TOKEN` | leer | API-Token, nur lesend (Benutzer, Gruppen). **Ohne URL und Token läuft kein AD-Abgleich** (beim Start geloggt); alles andere geht |
| `ABGLEICH_MINUTEN` | `15` | Abstand des AD-Abgleichs; `0` = aus. Nach Anlegen/Verknüpfen eines AD-Tresors läuft er sofort |
| `TRESOR_DIENST_TOKEN_SHA256` | leer | SHA-256 (hex) des Anmeldegeheimnisses des Tresor-Dienstes; leer = kein Dienst |
| `BESTAETIGUNG_FRISCH_S` | `600` | so alt darf die frische authentik-Anmeldung beim Bestätigen höchstens sein |
| `KONTO_FRISCH_S` | `600` | so alt darf die authentik-Anmeldung beim Entsperren mit dem Rosenweg-Konto höchstens sein (die App verlangt beim Öffnen `max_age` = Wert − 60) |
| `FREIGABE_ABLAUF_S` | `600` | so lange gilt eine Freigabe-Anfrage eines neuen Geräts |
| `FCM_SCHLUESSEL` | leer | Pfad zum Schlüssel des Firebase-Dienstkontos (gemeinsames Projekt `rosenweg-4303`). Leer = kein FCM (beim Start geloggt) |
| `ZUSTELLUNG_MQTT_URL` | leer | Rosenweg-Broker für Android ohne FCM, z. B. `wss://mqtt.rosenweg4303.ch/mqtt`. Leer = kein MQTT |
| `ZUSTELLUNG_MQTT_BENUTZER`, `ZUSTELLUNG_MQTT_PASSWORT` | leer | Broker-Dienstkonto mit Schreibrecht nur auf `zustellung/+/ch.rosenweg4303.passwort` |
| `SIGNALE_JE_KONTO` | `10` | so viele offene Ströme je Konto (der älteste fliegt) |
| `PASSWORT_MAIL_URL` | leer | interne Route der Haupt-API für den Mail-Hinweis, `https://www.rosenweg4303.ch/api/intern/passwort/mail-hinweis` (nur `https://`). Leer = kein Mail-Hinweis |
| `PASSWORT_MAIL_TOKEN` | leer | Dienst-Token dafür (gleicher Wert wie `PASSWORT_MAIL_TOKEN` der Haupt-API). Leer = aus |
| `MAIL_HINWEIS_S` | `60` | so oft (Sekunden) schaut der Server nach offenen Bestätigungen |
| `PASSWORT_MIN_APP_GRUPPEN` | `0.9.1` | Mindestversion der App (Header `x-rosenweg-app`) für Mitglied hinzufügen, Rolle ändern, Freischalten und Schlüsselwechsel in Gruppentresoren; ältere Apps bekommen 426 `app_zu_alt`. Nur eine Bremse gegen alte Apps im selben Tresor, nicht sicherheitstragend; der Tresor-Dienst ist ausgenommen. `0` = aus |

**authentik:** Anwendung + OAuth2-Provider «Passwort» (Slug `passwort`, Blueprint `betrieb/authentik-passwort.yaml`), Client-Typ *public*, Redirect-URIs `https://passwort.rosenweg4303.ch/`, (Android-App) `ch.rosenweg4303.passwort.oidc:/anmeldung` und (Desktop-App, Modus Regex) `^http://127\.0\.0\.1:[0-9]+/anmeldung$`, Scopes `openid email profile offline_access`, Signatur RS256. authentik muss CORS für diese Herkunft am Token-Endpunkt erlauben (macht es für registrierte Redirect-URIs).

**Gruppen (Etappe 2):** Der Server liest die Admin-Gruppen aus dem Claim `groups` im Access-Token. Das Standard-Mapping des Scopes `profile` in authentik liefert ihn; kommt er nicht an (prüfen: `GET /api/v1/ich` → `nutzer.admin`), nimmt der Server die Gruppen aus dem letzten AD-Abgleich (dafür braucht es das API-Token) – oder man ergänzt am Provider ein Scope-Mapping mit `return {"groups": [g.name for g in request.user.ak_groups.all()]}`. Der AD-Abgleich ordnet authentik-Benutzer über `uid` den Konten zu; das passt, solange der Provider `sub_mode: hashed_user_id` hat (nie ändern). Token und Rechte: [`betrieb/AUSROLLEN.md`](betrieb/AUSROLLEN.md#8-gruppentresore-etappe-2).

**Proxy:** `passwort.rosenweg4303.ch` → Container Port 3000. Die Sicherheits-Header (CSP usw.) setzt der Server selbst; der Proxy darf sie nicht überschreiben. Der Strom (`/api/v1/signale`) darf nicht gepuffert werden (der Server sendet `X-Accel-Buffering: no` und alle 25 s einen Ping).

**Backup:** Die Datenbank enthält nur Verschlüsseltes und kann ins normale tägliche Backup.

## Entscheide und Abweichungen

- **Eigene Anmeldung im Web statt Website-Sitzung:** Die anderen Rosenweg-Web-Apps nutzen die Sitzung der Website (`js/authentik-auth.js`, Inline-Skript). Das passt nicht zu einer eigenen Adresse und einer strengen CSP. Darum hier ein eigener PKCE-Ablauf mit dem Client `passwort`; die Tokens liegen nur im Arbeitsspeicher.
- **Web in Etappe 1 ohne Handy:** Die Freigabe einer Web-Sitzung per Handy kommt mit der App (Etappe 3). Bis dahin entsperrt das Web mit Passkey (PRF) oder mit dem Wiederherstellungscode.
- **Entsperren mit dem Rosenweg-Konto (Entscheid Stefan, 20.12.2026):** frische authentik-Anmeldung + Konto-Hülle je Browser statt Masterpasswort, weil Bitwarden-Passkeys kein PRF haben. Selbst gewählt: Frische 600 s (`KONTO_FRISCH_S`), beim Öffnen `max_age` = Frische − 60 s (Spielraum für die Rundreise), danach `prompt=login`; Hülle erst nach der Frage «Ist das dein persönliches Gerät?» (Entscheid Stefan, gemerkt je Browser und Person, Schalter in den Einstellungen; ersetzt den früheren Hinweis mit «Rückgängig»); jede nonce nur einmal (Entscheid Stefan, Tabelle `konto_nonce`); eine Hülle je Browser; die Serverhälfte erzeugt der Browser und vergisst sie sofort.
- **Freigabe neuer Geräte:** Anfragen gelten 600 s (`FREIGABE_ABLAUF_S`), höchstens 5 offene je Konto. Ans neue Gerät geht nur das Kontogeheimnis (daraus folgen alle Schlüssel; Tresorzugänge, Ablage und Hülle holt bzw. legt es selbst an). Prüfcode 6 Ziffern, aber mit Kommitment des neuen Geräts und Zufall des offenen Geräts – ein Code nur aus dem öffentlichen Schlüssel wäre für einen Server, der dazwischen sitzt, in Sekunden nachzubauen.
- **`material_ui`:** Material kommt aus `package:material_ui` (Flutter ≥ 3.47), passend zu rosenweg-basis v0.18.0. Die indirekten Pakete, die `flutter pub outdated` noch als älter zeigt, hält rosenweg-basis bewusst zurück (siehe dessen CHANGELOG).
- **Neueste Versionen:** Node 24, PostgreSQL 18 (Volume auf `/var/lib/postgresql`, neues Layout ab 18), Express 5, alle Pakete auf aktuellem Stable. `embedded-postgres` (nur für Tests) gibt es ausschliesslich mit «beta»-Kennung; verwendet wird die neueste.
- **Android:** `applicationId` `ch.rosenweg4303.passwort`, `minSdk 26` wie die übrigen Rosenweg-Apps.
- **Etappe 2 – Admins:** Admin des Passwortmanagers ist, wer in `technik` oder `Präsident` ist (Entscheid 20.12.2026). Quelle ist der Claim `groups` im Token; fehlt er, die Gruppen aus dem letzten AD-Abgleich (höchstens 30 Minuten alt). Admins dürfen nur Server-Verwaltung (anlegen, verknüpfen) – öffnen können sie fremde Tresore nicht.
- **Etappe 2 – Anlegen nur durch Admins**, auch eigene Gruppen (einfacher und sicherer; das Konzept lässt es offen). Wer anlegt, wird Verwalter (Quelle «manuell»), auch wenn er nicht in der AD-Gruppe ist; er kann austreten, sobald ein zweiter Verwalter da ist.
- **Etappe 2 – Freischalten und Schlüsselwechsel** dürfen Mitglieder mit Rolle *Bearbeiten* und *Verwalten*, nicht *Lesen* («Mitglied mit Zugriff» im Konzept, aber Lesen soll nichts verändern). Den offenen Schlüsselwechsel nach einem AD-Abgleich erledigt die App automatisch beim Öffnen.
- **Etappe 2 – AD-Mitglieder** lassen sich in der App nicht entfernen (sie kämen beim nächsten Abgleich wieder): authentik ist massgebend. Rollen vergibt man in der App. Zusätzliche manuelle Mitglieder in AD-Tresoren sind erlaubt; der Abgleich fasst sie nicht an, ausser das authentik-Konto ist deaktiviert oder gelöscht (dann fallen alle Gruppen-Mitgliedschaften weg). Es zählen nur direkte Gruppenmitglieder (keine Eltern-/Untergruppen).
- **Etappe 2 – Abgleich-Schutz:** Unvollständige Listen aus authentik brechen den Abgleich ab; eine verknüpfte Gruppe, die es in authentik nicht gibt, wird übersprungen; fehlt mehr als die Hälfte der Konten in authentik (z. B. falscher `sub`-Modus), entfernt der Abgleich nichts und meldet es.
- **Etappe 2 – letzter Verwalter:** Der Server erzwingt mindestens einen aktiven Verwalter (nicht herabstufen, nicht austreten); die Warnung unter zwei zeigt die App. Auch der AD-Abgleich entfernt den letzten aktiven Verwalter nicht (Entscheid 20.12.2026): er bleibt drin, das Log warnt bei jedem Lauf und das Protokoll des Tresors hält es fest (`letzter_verwalter_behalten`, höchstens einmal am Tag).
- **Etappe 2 – «Diese Passwörter ändern»:** alle Einträge (auch im Papierkorb), die es vor dem letzten Entfernen gab. Die Liste steht auch im Protokoll (`schluessel_gewechselt`, nur IDs), damit sie nicht verloren geht.
- **Etappe 2 – bekannte Schlüssel** liegen verschlüsselt beim Server (Ablage, Schlüssel aus dem Kontogeheimnis), nicht im Browser: sie gelten auf allen Geräten und überleben das Neuladen (Web hält sonst nichts). Aussteller fremder Zugänge merkt sich die App beim ersten Mal ohne Prüfcode (siehe `docs/sicherheit.md`).
- **Etappe 2 – Konto zurücksetzen:** Der alte persönliche Tresor bleibt in der Datenbank (nicht gelöscht, aber nicht mehr zu öffnen). Aktive Gruppen-Mitgliedschaften des alten Kontos lösen einen Schlüsselwechsel aus, weil verlorene Geräte in fremde Hände geraten sein können.
- **Etappe 2 – Personensuche** über die Namen aller eingerichteten Konten (ab 2 Zeichen, höchstens 20 Treffer); E-Mail-Adressen speichert der Server nicht.
- **Etappe 2 – Protokoll je Tresor** können alle aktiven Mitglieder lesen (Transparenz; es enthält keine Inhalte).
- **Etappe 2 – Testvektoren:** Die Datei ist neu erzeugt; dabei ändert sich der alte Zugangs-Vektor, weil `crypto_box_seal` zufällig ist. Das Format bleibt Version 1.
- **Tresor-Dienst – eigenes authentik-Token** statt Mitgliederliste vom Server: Sonst könnte ein übernommener Passwort-Server dem Dienst beliebige Mitglieder melden, und der Dienst gäbe ihnen Zugang. So bestimmt nur authentik, wer hinein darf; der Server prüft weiterhin Rollen und Signaturen.
- **Tresor-Dienst – technik/Präsident nicht automatisch Mitglied** verwalteter Tresore (Vorschlag, offen für Stefan): Admins brauchen keinen Lesezugriff, um zu verwalten; wer Zugang braucht, gehört in die AD-Gruppe. Das hält die Zahl der Personen, die z. B. den Ausschuss-Tresor lesen, klein.
- **Tresor-Dienst – keine Verwalter** in verwalteten Tresoren: authentik ist massgebend, Rollen in der App würden beim nächsten Lauf überschrieben. Alle AD-Mitglieder haben *Bearbeiten*.
- **«AD-Gruppe verknüpfen» für manuelle Tresore entfernt:** Neue AD-Verknüpfungen gibt es nur noch als verwaltete Tresore (Server: 409 `ad_nur_verwaltet`), damit es nicht zwei Arten AD-Tresore mit verschiedenem Vertrauen gibt. Bestehende `ad`-Tresore laufen weiter und lassen sich lösen (in Betrieb gab es beim Bau keine).
- **Tresor-Dienst – Admin-Schlüssel in den Apps:** eigenes Konto, bekannt aus der Ablage oder beim ersten Mal gemerkt (Vertrauen beim ersten Mal wie bei Ausstellern); ein späterer anderer Schlüssel derselben Konto-ID gilt nie. Die Gruppenzugehörigkeit eines Admins kann die App nicht selbst prüfen (das macht der Server beim Bestätigen und der Dienst mit seinem eigenen authentik-Token).
- **Tresor-Dienst – Benachrichtigung** über offene Bestätigungen nur in der App (Hinweis, Zähler im Menü). Einen Mailweg hat der Passwort-Server nicht; Vorschlag: später über den Mailversand der Website oder ntfy.
- **Tresor-Dienst – Sicherung:** Kontoschlüssel nur im LXC (0600), Kopie beim Server mit dem Wiederherstellungscode verschlüsselt (Papier), gemerkte Schlüssel in seiner verschlüsselten Ablage beim Server. Neuer Dienstschlüssel (`einrichten --ersetzen`): alter Dienst verliert jeden Zugang, Admin bestätigt, Mitglieder-Apps schalten ihn frei, der Dienst wechselt sofort alle Schlüssel (auch wenn ein Mitglied den Zugang ausgestellt hat).
- **App-Symbole:** Android (auch adaptiv und monochrom), macOS und Windows sind mit `werkzeug/logo/app-symbole.sh` (rosenweg-basis) aus `app/assets/logo` erzeugt.
- **Etappe 3a – Android-Gerät als Art `app`** (beim Server seit Etappe 1 vorgesehen): Der Umschlag des Kontogeheimnisses liegt beim Server, der Geräteschlüssel (32 Byte) im Keystore hinter der Bildschirmsperre. So macht «Gerät entfernen» das Handy sofort wertlos, ohne dass der Server etwas Neues können muss. Selbst gewählt: keine Serverhälfte und keine frische authentik-Anmeldung zum Entsperren (die Bildschirmsperre ersetzt beides); Android 11+ nur starke Biometrie oder Handy-PIN, jede Benutzung einzeln bestätigt; ein neu angelernter Finger macht den Schlüssel nicht ungültig.
- **Etappe 3a – eigener Rücksprung `ch.rosenweg4303.passwort.oidc:/anmeldung`:** Das Schema `ch.rosenweg4303.passwort` belegt schon die Rosenweg-Anmeldung aus commons-rosenweg (über rosenweg-basis). Derselbe authentik-Client `passwort` wie im Web, damit der Server nichts Neues braucht; dafür eine zweite Redirect-URI am Provider.
- **Etappe 3a – Sperren im Hintergrund** nach 5 min (einstellbar, auch sofort). Während die Abfrage der Bildschirmsperre läuft (die App ist dann kurz im Hintergrund), sperrt sie nicht.
- **Etappe 3b – Autofill: eigene Auswahlseite statt Vorschläge aller Einträge im System-Menü.** Der Dienst entschlüsselt nichts (er hat weder Geräteschlüssel noch Abfrage der Bildschirmsperre); er bietet einen Vorschlag «Rosenweg Passwort», die Auswahlseite (eigene Flutter-Instanz, Dart-Krypto wie in der App) entsperrt, sucht und füllt. So bleibt alles Entschlüsselte in einer Seite mit `FLAG_SECURE` und nur so lange wie nötig im Speicher.
- **Etappe 3b – nur mit der Bildschirmsperre:** Ausfüllen entsperrt nur mit dem Geräteschlüssel (persönliches Handy), nicht mit Code oder Freigabe – kurz und ohne Tippen; wer das nicht will, nutzt die Zwischenablage.
- **Etappe 3b – Domainregel:** genaue Adresse oder Unterseite davon (`login.bank.ch` bekommt Einträge von `bank.ch`, nicht umgekehrt), nie unter öffentlichen Endungen. Seit 0.2.1 gilt dafür die vollständige Public Suffix List, fest eingebaut (`app/lib/dienste/psl_daten.dart`, Quelle und Stand im Kopf), ohne Netzabfrage zur Laufzeit. Aktualisieren: Der Workflow `psl.yml` holt die Liste monatlich (oder von Hand gestartet) und öffnet bei Änderungen einen PR, ohne die App-Version zu erhöhen; lokal geht es mit `python3 tool/psl_aktualisieren.py` im Ordner `app/`. Adressen mit Umlauten in Einträgen (`zürich.ch`) werden seit 0.2.2 für den Abgleich nach Punycode gewandelt (`xn--zrich-kva.ch`, so liefert Android die Domain; eigene Umsetzung nach RFC 3492 in `app/lib/dienste/punycode.dart`).
- **Etappe 3b – App-Zuordnung:** `androidapp://<paket>` wie bei anderen Passwortmanagern, die Signatur im unbekannten Feld `apps` des Eintrags (das Krypto-Format bleibt unverändert, ältere Apps behalten das Feld). Digital Asset Links nur für Webseiten, deren Name rückwärts zum Paketnamen passt (höchstens 5 Abrufe), Ergebnis 10 min im Speicher.
- **Etappe 3b – Browserliste:** fest im Code (`Browserliste.kt`), Signaturen aus Googles Liste privilegierter Browser; kein Kompatibilitätsmodus (Chrome, Firefox und Co. unterstützen Autofill-Dienste direkt).
- **Etappe 3b – Webinhalt in Apps (WebView):** bekommt nichts vorgeschlagen und nichts gespeichert, auch wenn die App selbst passend wäre (die App könnte die Seite beliebig verändern).
- **Etappe 3b – Speichern:** in den persönlichen Tresor (vorgewählt) oder einen Gruppentresor mit Schreibrecht; gleicher Benutzer auf passender Adresse = Passwort aktualisieren statt neuer Eintrag.
- **Etappe 3b – Anmeldung neben der App:** Die Auswahlseite meldet sich nur mit dem gespeicherten Refresh-Token an; erneuert ein Teil das Token, nimmt der andere das gespeicherte (authentik gibt bei jedem Erneuern ein neues aus).
- **Etappe 3c – Desktop als Art `app` auf macOS/Windows:** wie Android, damit «Gerät entfernen» sofort wirkt und der Server nichts Neues braucht. Selbst gewählt: Der Schlüssel liegt im Schlüsselbund des Systems (rosenweg-basis `Schluesselbund`, ein Eintrag je App), die App gibt ihn erst nach Touch ID/Mac-Passwort bzw. Windows Hello heraus (LocalAuthentication bzw. `UserConsentVerifier` über `local_auth`). Die Abfrage ist ein Tor der App, keine Bindung des Schlüssels an die Hardware (siehe `docs/sicherheit.md`).
- **Etappe 3c – Linux mit Konto-Hülle:** keine Systemabfrage, die überall geht (polkit fragt nach dem Admin-Passwort, nicht nach der Person). Darum das Muster «Rosenweg-Konto» aus dem Web; die äussere Schicht im Umschlag-Format 1 (XChaCha20-Poly1305 mit libsodium) statt AES-GCM aus WebCrypto – der Server sieht nur Bytes, das Format bestimmt allein das Gerät.
- **Etappe 3c – Loopback statt eigenem URL-Schema:** RFC 8252 empfiehlt für Desktop-Apps den Rücksprung über `127.0.0.1` (nicht `localhost`); ein eigenes Schema müsste je System registriert werden und lässt sich von anderen Programmen belegen. Der Port ist zufällig, darum die Regex-URI in authentik. Derselbe Client `passwort`, der Server braucht nichts Neues.
- **Etappe 3c – Schnellsuche:** Strg+Umschalt+Leertaste bzw. ⌘⇧Leertaste (hotkey_manager); Enter kopiert das Passwort, danach minimiert die App sich wieder. Unter Wayland kein Kürzel (kein verlässlicher Weg über alle Arbeitsumgebungen), Hinweis in den Einstellungen.
- **Etappe 3c – Stationen (Entscheid Stefan, 21.12.2026: nicht jedes Mal neu verknüpfen):** Konto-Hülle im mitreisenden Anmelde-Schlüsselbund der Person statt einer Hülle je Station oder einer neuen PIN – das passt zu os-stationen (AD-Sitzung je Person, Roaming-Home, gnome-keyring mit dem AD-Passwort entsperrt) und braucht am Server nichts Neues. Selbst gewählt: still per Kerberos nur beim Öffnen (nonce + `max_age`), **nie** nach dem automatischen Sperren (dort `prompt=login` im Browser, sonst wäre das Sperren an einer offenen Sitzung wirkungslos); Refresh-Token nur im Arbeitsspeicher; Gerätename «Rosenweg-Stationen».
- **Etappe 3c – Content Protection** auf Windows/macOS statt `FLAG_SECURE`, nur solange der Tresor offen ist (window_manager). Linux kennt das nicht.
- **Etappe 3d – Quelle der Signale in der Datenbank:** Trigger mit `NOTIFY` statt Aufrufen in jeder Route: so kann keine Änderung (auch nicht durch den AD-Abgleich oder den Tresor-Dienst) das Signal vergessen, und es geht erst nach dem Commit hinaus. Die Nutzlast enthält nur IDs, Zähler und Zeitstempel.
- **Etappe 3d – Server-Sent Events statt WebSocket oder MQTT über WebSocket:** nur eine Richtung nötig, geht durch Traefik ohne Extras, die strenge CSP braucht nur `connect-src 'self'`, und der Passwort-Server bleibt unabhängig vom Broker. Kurzlebige Karte statt Token in der Adresse (Adressen landen in Logs).
- **Etappe 3d – Android: eigener Weg statt RosenwegPush der Basis:** RosenwegPush meldet sich bei der Website an (`/api/me/push-geraete`, Client `rosenweg-apps`), und die Website kann für den Passwort-Server nicht senden. Darum sendet der Passwort-Server selbst: FCM mit eigenem Dienstkonto-Schlüssel (gleiches Projekt) und MQTT mit eigenem Broker-Dienstkonto; Token und Thema stehen am Geräteeintrag. Die eigene Verbindung (Kotlin) ist dasselbe Modul `zustellung` von commons-rosenweg wie in der Basis, nur mit eigener Anbindung (`PasswortZustellung.kt`).
- **Etappe 3d – MQTT braucht die Rosenweg-Anmeldung des Handys:** Den Lesezugang zum Broker gibt nur die Website (`POST /api/me/zustellung`), und die nimmt nur Tokens von `rosenweg-apps`. Ohne Rosenweg-Anmeldung (Begleit-App «Rosenweg Anmeldung» bzw. commons-rosenweg) bleibt auf Handys ohne Google-Dienste nur der Strom bei offener App.
- **Etappe 3d – Tresor-Dienst auf Signalen:** Er holt wie der Desktop eine Karte (`POST /signale/karte`, zusätzlich erlaubt für den Dienst) und hört auf den Strom (`server/lib/dienstsignale.js`). Ein Lauf startet bei `dienst`, `tresor`, `tresore` und `bestaetigung` (nach 2 s Sammeln), nicht bei `eintraege`; nach einem Abbruch verbindet er neu und läuft einmal. Die Abfrage bleibt als Rückfall alle 10 min (`DIENST_SEKUNDEN=600`). Änderungen der AD-Gruppen in authentik (neues oder entferntes Gruppenmitglied) sieht er damit erst beim Rückfall, also nach höchstens 10 min; neue Konten, Tresore und Bestätigungen sofort.
- **Etappe 3d – Admins für Bestätigungs-Signale:** Der Server merkt sich bei jedem `/ich`, ob das Konto Admin ist (`konto.admin`); wer seit dem Entzug der Gruppe die App nicht geöffnet hat, bekommt noch Zähler (ohne Inhalt).
- **Etappe 3a – Zwischenablage:** Das Leeren nach 30 s macht WorkManager, damit es auch passiert, wenn Android die App inzwischen beendet hat.
- **Etappe 4a – TOTP selbst umgesetzt** (gut 100 Zeilen, `package:crypto` war schon da) statt eines Pakets wie `otp`: weniger Abhängigkeiten, die RFC-Vektoren prüfen es. HMAC-SHA-1 kommt nicht aus libsodium (gibt es dort nicht); mit der Verschlüsselung der Tresore hat TOTP nichts zu tun.
- **Etappe 4a – Feld `totp` hält den Text, wie er kam** (otpauth-Adresse oder Base32), damit Aussteller, Verfahren, Stellen und Periode erhalten bleiben und andere Apps ihn verstehen. Das Feld gibt es seit Format 1; das Krypto-Paket ändert sich nicht.
- **Etappe 4a – QR-Code über rosenweg-basis** (`codeScannen`: Kamera mit `mobile_scanner` 7.5 auf Android und macOS, sonst Eingabefeld und Bild mit zxing2). Im Browser keine Kamera (rosenweg-basis bietet dort nur Eingabe und Bild); die Kamera im Web lädt bei `mobile_scanner` eine Bibliothek nach, was zur strengen CSP nicht passt.
- **Etappe 4a – Autofill legt den Code in die Zwischenablage** statt ihn in ein Feld zu füllen: Die meisten Anmeldungen fragen den Code erst auf einer zweiten Seite, und der Dienst bietet beim zweiten Formular sonst nochmals die ganze Auswahl. Ein Code, der gleich abläuft, wird trotzdem genommen (Server nehmen üblicherweise auch den vorherigen Zeitschritt).
- **Etappe 4a – Stärke-Schätzung selbst** statt des Pakets `zxcvbn` (Dart-Port von 2021, ohne Null-Safety): kleiner, mit deutscher Wortliste. Grenze «schwach» bei 36 Bit (≈ 7·10¹⁰ Versuche): gegen Online-Raten genug, für ein Passwort im Manager aber zu wenig, weil der Generator mühelos 100 Bit liefert.
- **Etappe 4a – «alt» ab 365 Tagen**, ohne Einstellung. `passwortSeit` ist ein zusätzliches Feld im Sinn von Format 1 wie `apps`; ältere App-Versionen behalten es beim Speichern. Der Verlauf früherer Passwörter hält jetzt «gültig bis» = Zeitpunkt der Änderung (vorher fälschlich die letzte Änderung davor).
- **Etappe 4a – Gesundheit für «alle offenen Tresore»** lädt die Einträge aller Tresore frisch (wie Schnellsuche und Autofill) und hält sie nur, solange die Seite offen ist.
- **Etappe 4b – Anhänge: eigener Dateischlüssel im verschlüsselten Kopf.** Der Kopf (Name, Typ, Grösse, Dateischlüssel) ist mit dem Tresorschlüssel versiegelt, der Inhalt mit dem Dateischlüssel. Beim Schlüsselwechsel werden nur die Köpfe neu verschlüsselt (gleiche Transaktion wie die Einträge, der Server prüft die Vollständigkeit), die Dateien bleiben. Format in [docs/krypto.md](docs/krypto.md#anhänge-etappe-4b).
- **Etappe 4b – Anhang-Krypto in der App** (`app/lib/dienste/anhaenge.dart`) statt in `passwort_krypto`, wie schon die Schicht der geteilten Telefone: das Paket ist per Git-Stand festgelegt. Den Zwilling für den Tresor-Dienst hat `server/lib/krypto.js`; ein gemeinsamer Testvektor hält beide gleich.
- **Etappe 4b – Grenzen selbst gewählt:** 10 MiB je Datei (`ANHANG_MAX_MB`), 100 MiB je Tresor (`ANHANG_QUOTE_MB`, gezählt wird die verschlüsselte Grösse), höchstens 20 Anhänge je Eintrag. Inhalt auf 4 KiB, Kopf auf 256 B aufgefüllt, damit der Server die genaue Grösse und die Länge des Namens nicht sieht.
- **Etappe 4b – Papierkorb für Anhänge** (Entscheid 22.12.2026): 30 Tage, dann löscht der Server endgültig (stündlich, Protokoll `anhang_endgueltig_geloescht` ohne Person). Der Papierkorb zählt zur Quote, nicht zu den 20 je Eintrag. Liegt der Eintrag im Papierkorb, nimmt der Server keine neuen Anhänge an und holt keine zurück.
- **Etappe 4b – Neu verschlüsseln nach dem Entfernen automatisch** (Entscheid Stefan, 22.12.2026): Markierung je Anhang beim Server (`neu_verschluesseln`, gesetzt beim Schlüsselwechsel für alle Anhänge, die es bis zum Entfernen gab); die Zahl je Tresor steht in `/tresore`, damit jedes Gerät fortsetzen kann. Selbst gewählt: Anhänge im Papierkorb werden **mit** neu verschlüsselt statt beim Entfernen gelöscht (gleicher Aufwand, nichts geht ungefragt verloren); ersetzt wird mit neuer ID, damit der Server alt und neu in einer Transaktion tauschen kann; zwei Geräte gleichzeitig stören sich nicht (das zweite bekommt 404 und überspringt); geteilte Telefone machen nicht mit (dort geht nur, was Einträgen erlaubt ist).
- **Etappe 4b – Signale über den Eintrag:** Hochladen und Löschen erhöhen den Änderungszähler des Eintrags, damit der bestehende Trigger das Signal schickt und andere Geräte die Liste neu laden – ohne neuen Signaltyp.
- **Etappe 4b – Öffnen über eine Kopie im Cache:** Bilder zeigt die App selbst an; andere Dateien öffnet das System aus `rosenweg-oeffnen/` im temporären Verzeichnis. Das Sperren räumt diesen Ordner auf. «Speichern unter» legt eine ungeschützte Kopie ab – das ist gewollt und steht im Dialog.
- **Etappe 4b – Einmalcode als eigener Autofill-Vorschlag** (Entscheid 22.12.2026): Erkennt der Dienst ein Code-Feld (`autocomplete="one-time-code"`, Android-Hinweise, Feldnamen wie otp/totp/2fa/code), bietet er «Einmalcode» an und füllt den aktuellen Code ein (bei einzelnen Ziffernfeldern je eine Ziffer). Die Zwischenablage nach dem Passwort bleibt der Rückfall für Seiten, die ihr Code-Feld nicht erkennen lassen. Felder wie Postleitzahl, Gutschein oder Captcha schliesst die Erkennung aus.
- **Etappe 4b – Hinweis «Code und Passwort im selben Tresor»** (Entscheid 22.12.2026) nur bei verwalteten AD-Tresoren, als Hinweis und nicht als Mangel.

## Lizenz

GPL-3.0-or-later, siehe [LICENSE](LICENSE). libsodium.js (`app/web/sodium.js`, Version 0.8.4 sumo): ISC-Lizenz.
