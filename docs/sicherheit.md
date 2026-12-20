# Sicherheit: was geschützt ist und was nicht

| Angreifer | Was er erreicht | Schutz |
|---|---|---|
| Liest Datenbank/Backup | nur Umschläge, IDs, Zeiten, ungefähre Grössen (256-Byte-Blöcke) | Zero-Knowledge |
| Übernimmt authentik-Konto | kann sich anmelden, aber nichts öffnen und keine Geräte anmelden (Signatur nötig); kann Geräte entfernen (wird protokolliert) | Passkey/Gerät/Code nötig |
| Server tauscht Umschläge oder Schlüssel | wird erkannt: AAD bindet IDs/Version, Tresorzugänge sind signiert, eigene Schlüssel werden gegen die Selbstsignatur und das entschlüsselte Geheimnis geprüft | Client prüft |
| Server spielt alten Stand ein (Rollback) | Client sieht ältere Fassung eines Eintrags | **nicht verhindert** (bewusst; spätere Etappe: signierter Tresorstand) |
| Server liefert manipulierten Web-Code | könnte Schlüssel abgreifen | strenge CSP, keine fremden Skripte; Apps (Etappe 3) sind davon nicht betroffen. Web bleibt zweite Wahl |
| Schadsoftware im Browser/auf dem Gerät | sieht entsperrte Daten | ausserhalb des Modells; automatisches Sperren, Zwischenablage nach 30 s leer |
| Verliert Wiederherstellungscode und alle Passkeys | persönlicher Tresor verloren; Gruppentresore nach «Konto zurücksetzen» wieder über Freischalten | Erinnerung beim Einrichten, neuer Code in den Einstellungen |

## Gruppentresore (Etappe 2)

| Angreifer / Fall | Was er erreicht | Schutz |
|---|---|---|
| Server trägt ein eigenes Konto als «ausstehend» ein oder tauscht den Schlüssel einer wartenden Person | würde mitlesen, wenn ein Mitglied blind freischaltet | Freischalten nur nach Vergleich des Prüfcodes (beim ersten Mal); bekannte Schlüssel verschlüsselt in der Ablage; gleiche Konto-ID mit anderem Schlüssel wird nie freigeschaltet |
| Server schiebt einen selbst erzeugten Tresorschlüssel unter (Zugang mit eigenem Signaturschlüssel) | würde neue Einträge mitlesen | Zugänge sind signiert; fremde Aussteller merkt sich die App beim ersten Mal («gesehen»), ein späterer anderer Schlüssel derselben Konto-ID sperrt den Tresor. **Grenze:** den allerersten Aussteller-Schlüssel prüft die App nicht per Prüfcode (Vertrauen beim ersten Mal); ein untergeschobener Schlüssel fiele aber auf, weil die bestehenden Einträge sich damit nicht öffnen lassen |
| Entferntes Mitglied (oder AD-Austritt) | hat den alten Tresorschlüssel und kennt, was es gesehen hat | sofort kein Server-Zugriff; danach Schlüsselwechsel (alle Einträge neu, Version + 1) und Liste «diese Passwörter ändern». **Grenze:** Passwörter, die die Person gesehen hat, schützt nur das Ändern beim Dienst selbst |
| Entferntes Mitglied mit Kopie der Datenbank | könnte Einträge lesen, die bis zum Schlüsselwechsel mit dem alten Schlüssel entstanden | der Wechsel läuft automatisch, sobald ein Mitglied mit Rolle Bearbeiten/Verwalten die App öffnet; bis dahin zeigt der Tresor «Schlüsselwechsel ausstehend» |
| Übernimmt das authentik-Konto eines Mitglieds | kann sich anmelden, aber ohne Passkey/Code nichts öffnen; kann «Konto zurücksetzen» – dann wartet ein **neuer** Schlüssel auf Freischaltung | wer freischaltet, sieht die Warnung «neuer Schlüssel (Konto zurückgesetzt)» und muss den Prüfcode mit der Person vergleichen; der alte persönliche Tresor bleibt in der Datenbank (nicht gelöscht) |
| Übernimmt ein Admin-Konto (technik/Präsident) | kann Gruppentresore anlegen und AD-Gruppen verknüpfen, aber keinen bestehenden Tresor öffnen | Admin-Rechte sind reine Server-Verwaltung; Verknüpfen braucht zusätzlich die Rolle Verwalten im Tresor |
| authentik-API liefert falsche oder unvollständige Daten | Abgleich könnte Mitglieder entfernen oder als «ausstehend» eintragen | unvollständige Listen brechen ab; fehlende Gruppe → Tresor übersprungen; fehlen die meisten Konten (falscher `sub`-Modus) → nichts entfernt; neu Eingetragene brauchen Freischalten mit Prüfcode |
| Alle Verwalter weg | Tresor ohne jemanden, der Mitglieder pflegen kann | Server lässt den letzten aktiven Verwalter weder herabstufen noch austreten; App warnt unter zwei Verwaltern. auch der AD-Abgleich lässt den letzten aktiven Verwalter drin (Warnung im Log, Protokolleintrag). **Grenze:** dieser Verwalter behält so Zugriff, auch wenn er in authentik nicht mehr in der Gruppe oder deaktiviert ist – bis ein weiterer Verwalter bestimmt ist und ihn entfernt |
| Rollback durch den Server | alte Mitgliederliste, alte Ablage oder alte Schlüsselversion | **nicht verhindert** (wie in Etappe 1). Eine zurückgespielte Ablage führt höchstens zu erneuten Prüfcode-Fragen, nicht zu stillem Vertrauen |
| Server sieht Metadaten | wer in welchem Tresor ist, Rollen, wer wann freigeschaltet hat, Anzahl und Grösse der Einträge | bewusst (Protokoll, Rechteprüfung); Tresornamen und Inhalte bleiben verschlüsselt |

Rollen setzt der Server durch: Lesen = nur lesen; Bearbeiten = Einträge schreiben, Wartende
freischalten, Schlüssel wechseln; Verwalten = zusätzlich Mitglieder, Rollen, Name. Die Krypto
schützt nur «Zugriff ja/nein» – eine Person mit Rolle Lesen hat den Tresorschlüssel und könnte mit
einem eigenen Programm Einträge verschlüsseln; der Server nimmt sie aber nicht an.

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
- Schutz vor Rollback (signierter Stand je Tresor, auch Mitgliederliste und Schlüsselversion).
- Prüfcode auch für den ersten Aussteller eines Zugangs (heute Vertrauen beim ersten Mal).
- Anhänge (Etappe 4) müssen beim Schlüsselwechsel mit umgeschlüsselt werden.
