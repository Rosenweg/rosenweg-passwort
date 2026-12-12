# Sicherheit: was geschützt ist und was nicht

| Angreifer | Was er erreicht | Schutz |
|---|---|---|
| Liest Datenbank/Backup | nur Umschläge, IDs, Zeiten, ungefähre Grössen (256-Byte-Blöcke) | Zero-Knowledge |
| Übernimmt authentik-Konto | kann sich anmelden, aber nichts öffnen und keine Geräte anmelden (Signatur nötig); kann Geräte entfernen (wird protokolliert) | Passkey/Gerät/Code nötig |
| Server tauscht Umschläge oder Schlüssel | wird erkannt: AAD bindet IDs/Version, Tresorzugänge sind signiert, eigene Schlüssel werden gegen die Selbstsignatur und das entschlüsselte Geheimnis geprüft | Client prüft |
| Server spielt alten Stand ein (Rollback) | Client sieht ältere Fassung eines Eintrags | **nicht verhindert** (bewusst; spätere Etappe: signierter Tresorstand) |
| Server liefert manipulierten Web-Code | könnte Schlüssel abgreifen | strenge CSP, keine fremden Skripte; Apps (Etappe 3) sind davon nicht betroffen. Web bleibt zweite Wahl |
| Schadsoftware im Browser/auf dem Gerät | sieht entsperrte Daten | ausserhalb des Modells; automatisches Sperren, Zwischenablage nach 30 s leer |
| Verliert Wiederherstellungscode und alle Passkeys | persönlicher Tresor verloren | Erinnerung beim Einrichten, neuer Code in den Einstellungen |

## Web-Oberfläche

- CSP: `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline';
  connect-src 'self' <authentik>; frame-ancestors 'none'; base-uri 'self'; form-action 'none'` …
  (`server/lib/app.js`, `cspFuer`). Keine Inline-Skripte, kein `eval`, alles vom eigenen Server
  (Flutter mit `--no-web-resources-cdn`, libsodium.js eingecheckt).
  `'unsafe-inline'` nur für Styles (Flutter setzt Inline-Styles).
- Schlüssel und Tokens nur im Arbeitsspeicher; Neuladen sperrt.
- Der End-to-End-Test prüft, dass keine CSP-Verstösse und keine Anfragen an fremde Adressen vorkommen.

## Offene Punkte vor dem breiten Einsatz

- Externe Prüfung der Krypto-Schicht (Konzept: «externe Prüfung vor dem breiten Einsatz»).
- Rate-Limit am Proxy für `/api/v1` (der Server selbst hat keins).
- Schutz vor Rollback (signierter Stand je Tresor).
