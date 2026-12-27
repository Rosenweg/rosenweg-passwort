# Datenschutzerklärung Rosenweg Passwort

Stand: 21.12.2026 · gilt für die App Rosenweg Passwort (Android, Paket `ch.rosenweg4303.passwort`)
und die Web-Fassung unter https://passwort.rosenweg4303.ch.

## Verantwortlich

Ausschuss der STWEG-Kooperation Rosenweg, Rosenweg 1–18, 4303 Kaiseraugst, Schweiz,
E-Mail: ausschuss@rosenweg4303.ch. Massgebend ist das Schweizer Datenschutzgesetz (DSG).
Ergänzend gilt die allgemeine Datenschutzerklärung der Rosenweg-Apps
(https://www.rosenweg4303.ch/datenschutz.html).

Rosenweg Passwort ist nur für Bewohnerinnen und Bewohner der Überbauung Rosenweg sowie für
Verwaltung, Hauswart und technischen Dienst bestimmt; angemeldet wird mit dem Rosenweg-Konto.

## Grundsatz: Ende-zu-Ende verschlüsselt

Passwörter, Benutzernamen, Adressen, Notizen und Namen von Tresoren werden **nur auf Ihrem Gerät**
ver- und entschlüsselt. Der Server speichert sie ausschliesslich verschlüsselt und kann sie nicht
lesen (Zero-Knowledge). Ausnahme: verwaltete Tresore einer AD-Gruppe, die der Tresor-Dienst des
Rosenwegs lesen kann (in der App als «Verwaltet durch Rosenweg» gekennzeichnet).

## Welche Daten wir bearbeiten

- **Konto:** Name und E-Mail-Adresse aus dem Rosenweg-Konto (authentik), eine zufällige Konto-ID,
  öffentliche Schlüssel, Gruppenzugehörigkeit und Rollen in Gruppentresoren.
- **Tresore und Einträge:** nur verschlüsselt; dazu Zeitpunkte, Version und ungefähre Grösse.
- **Anhänge:** nur verschlüsselt (Inhalt, Dateiname und Typ); dazu Eintrag, wer und wann
  hochgeladen hat und die auf 4 KiB gerundete Grösse. Öffnen Sie eine Datei in einer anderen App,
  liegt eine entschlüsselte Kopie im Cache der App, bis Sie sperren.
  Gelöschte Anhänge bleiben 30 Tage im Papierkorb, dann löscht der Server sie.
- **Geräte:** Gerätename (z. B. «Google Pixel 8»), Art, zuletzt benutzt; auf dem Handy ein
  Geräteschlüssel im Android-Keystore, der nur nach der Bildschirmsperre benutzt werden kann.
- **Protokoll:** wer wann was getan hat (z. B. Eintrag angelegt, Gerät hinzugefügt) – ohne Inhalte.
- **Technisch:** Server-Protokolle (Zeitpunkt, IP-Adresse, aufgerufene Adresse) zur Sicherheit und
  Fehlersuche.

Keine Werbung, keine Analyse- oder Tracking-Dienste, kein Verkauf und keine Weitergabe an Dritte
(ausser den Benachrichtigungen über Google, siehe unten).

## Benachrichtigungen (Android)

Damit Änderungen sofort auf allen Geräten ankommen, schickt der Server den Geräten ein kurzes
**Signal ohne Inhalt** («Tresor X hat einen neuen Stand», «Neues Gerät wartet auf Freigabe»). Es
enthält nur zufällige IDs (Konto, Tresor), eine Zahl und einen Zeitpunkt – keine Namen,
Passwörter, Titel oder Adressen.

- **Google Firebase Cloud Messaging (FCM):** Auf Handys mit Google-Diensten läuft das Signal über
  FCM (Google Ireland Ltd. / Google LLC, USA). Dafür speichert der Server das FCM-Token Ihres
  Handys am Geräteeintrag. Google sieht Token, Zeitpunkt und den Inhalt des Signals (siehe oben).
- **Rosenweg-Server:** Ohne Google-Dienste hält die App eine eigene Verbindung zum Rosenweg-Server
  (MQTT, eine dauerhafte Benachrichtigung zeigt das an). Dafür speichert der Server das Thema
  (enthält Ihre Benutzernummer der Rosenweg-Website) am Geräteeintrag.
- Beim Abmelden löscht die App Token und Thema beim Server (ohne Netz spätestens mit dem
  Entfernen des Geräts) und beendet die eigene Verbindung; danach zeigt sie keine Meldungen mehr. Die Benachrichtigungen
  können Sie in den Android-Einstellungen der App ausschalten; die App holt Änderungen dann beim
  Öffnen.

## Mail an Admins bei offenen Bestätigungen

Wartet eine Bestätigung (z. B. Ihr Schlüssel als neues Mitglied eines verwalteten Tresors oder nach
dem Zurücksetzen Ihres Kontos), bekommen die Admins des Passwort-Managers eine kurze Mail. Sie
enthält nur die Art der Bestätigung und **Ihren Namen** (wie in authentik), dazu einen Link auf
die App – keine Prüfcodes, Schlüssel, Tresornamen oder Gruppen. Die Mail sendet die Rosenweg-Website
(Haupt-API, gleicher Mailweg wie ihre übrigen Systemmails, Eintrag im Mailprotokoll der Website);
der Passwort-Server gibt ihr dafür Empfänger-Adresse, Art und Namen. Als Adresse der Admins gilt
die aus authentik; Admins können die Mails in den Einstellungen der App abschalten.

## Ausfüllen in anderen Apps (Autofill)

Wenn Sie Rosenweg Passwort in den Einstellungen des Handys als **Autofill-Dienst** wählen, gilt
zusätzlich:

- **Was der Dienst liest:** Android zeigt dem Dienst den Aufbau des Bildschirms, auf dem Sie ein
  Feld antippen (Art der Felder, deren Namen und Hinweise, bei Webseiten die Adresse der Seite),
  den Paketnamen und die Signatur der App. Damit erkennt er Anmeldefelder und wählt passende
  Einträge aus. Diese Angaben bleiben auf dem Handy, werden nicht gespeichert und nicht an den
  Server geschickt.
- **Ausfüllen:** Erst wenn Sie «Rosenweg Passwort» antippen und den Tresor mit der Bildschirmsperre
  entsperren, holt die App Ihre verschlüsselten Einträge vom Server, entschlüsselt sie im
  Arbeitsspeicher und zeigt die passenden. Den gewählten Benutzernamen und das Passwort gibt
  Android an die Felder der App bzw. Webseite weiter, die Sie gerade ausfüllen. Danach sperrt die
  App den Tresor wieder; es bleibt nichts Entschlüsseltes auf dem Handy, auch kein Zwischenspeicher.
- **Speichern:** Nach einer Anmeldung fragt Android, ob Sie den Login in Rosenweg Passwort speichern
  wollen. Nur wenn Sie zustimmen, verschlüsselt die App Benutzername, Passwort und Adresse (bei Apps:
  Paketname und Signatur der App) und speichert sie in dem Tresor, den Sie wählen – wie einen
  Eintrag, den Sie in der App anlegen. Sagen Sie nein, wird nichts gespeichert.
- **Digital Asset Links:** Um zu prüfen, ob eine App zu einer Webseite aus Ihren Einträgen gehört,
  ruft die App bei Bedarf die öffentliche Datei `https://<webseite>/.well-known/assetlinks.json`
  dieser Webseite ab (höchstens fünf je Anfrage). Die Webseite sieht dabei wie bei jedem Aufruf
  Ihre IP-Adresse, aber nicht, welche Einträge Sie haben oder welche App Sie ausfüllen.
- **Liste der Apps:** Um Name und Signatur der App zu lesen, die ausgefüllt werden soll, darf die
  App die installierten Apps mit Startsymbol sehen. Diese Liste wird weder gespeichert noch
  übertragen.

Den Dienst schalten Sie in der App unter *Einstellungen → Ausfüllen in anderen Apps* oder in den
Einstellungen des Handys wieder aus.

## Wo die Daten liegen und wie lange

Die Daten liegen auf den eigenen Servern des Rosenwegs in der Schweiz. Einträge bleiben
gespeichert, bis Sie sie löschen (Papierkorb) bzw. bis der Tresor aufgelöst wird; das Protokoll so
lange wie das Konto. Auf dem Handy liegen nur das Anmelde-Token (verschlüsselt im sicheren Speicher)
und der eingeschlossene Geräteschlüssel; beides löscht das Abmelden bzw. das Entfernen des Geräts.
Die App ist von Sicherungen (Google-Backup, Gerätewechsel) ausgeschlossen.

## Ihre Rechte

Sie können Auskunft über Ihre Daten verlangen, sie berichtigen oder löschen lassen. Schreiben Sie an
ausschuss@rosenweg4303.ch. Einträge in Ihrem persönlichen Tresor können Sie jederzeit selbst
löschen; lesen kann sie ausser Ihnen niemand.
