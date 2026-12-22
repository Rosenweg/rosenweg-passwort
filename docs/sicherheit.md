# Sicherheit: was geschützt ist und was nicht

| Angreifer | Was er erreicht | Schutz |
|---|---|---|
| Liest Datenbank/Backup | nur Umschläge, IDs, Zeiten, ungefähre Grössen (256-Byte-Blöcke) | Zero-Knowledge |
| Übernimmt authentik-Konto | kann sich anmelden, aber ohne eines der Geräte nichts öffnen und keine Geräte anmelden (Signatur nötig); kann Geräte entfernen und Freigaben anfragen (wird protokolliert) | Passkey/Gerät/Code nötig; zusammen mit einem Gerät mit Konto-Hülle reicht es (siehe unten) |
| Server tauscht Umschläge oder Schlüssel | wird erkannt: AAD bindet IDs/Version, Tresorzugänge sind signiert, eigene Schlüssel werden gegen die Selbstsignatur und das entschlüsselte Geheimnis geprüft | Client prüft |
| Server spielt alten Stand ein (Rollback) | Client sieht ältere Fassung eines Eintrags | **nicht verhindert** (bewusst; spätere Etappe: signierter Tresorstand) |
| Server liefert manipulierten Web-Code | könnte Schlüssel abgreifen | strenge CSP, keine fremden Skripte; die Apps sind davon nicht betroffen (Code aus dem signierten Paket). Web bleibt zweite Wahl |
| Schadsoftware im Browser/auf dem Gerät | sieht entsperrte Daten | ausserhalb des Modells; automatisches Sperren, Zwischenablage nach 30 s leer |
| Verliert Wiederherstellungscode und alle Passkeys | persönlicher Tresor verloren; Gruppentresore nach «Konto zurücksetzen» wieder über Freischalten | Erinnerung beim Einrichten, neuer Code in den Einstellungen |

## Entsperren mit dem Rosenweg-Konto (Konto-Hülle, Freigabe)

Im Alltag entsperrt eine frische authentik-Anmeldung (höchstens `KONTO_FRISCH_S`, Standard 600 s
alt) zusammen mit dem nicht exportierbaren Geräteschlüssel des Browsers. Damit hängt der Schutz
des Tresors an **authentik und dem Gerät zusammen** – nicht mehr an einem Geheimnis, das nur die
Person kennt (Passkey mit PRF oder Code). Das ist der bewusste Tausch für Passkey-Anbieter ohne
PRF (Bitwarden). PRF-Passkeys und der Wiederherstellungscode gehen weiterhin.

| Angreifer / Fall | Was er erreicht | Schutz |
|---|---|---|
| Gerät gestohlen, gesperrt (authentik-Sitzung alt oder abgemeldet) | nichts: ohne Serverhälfte lässt sich die Hülle nicht öffnen, und die gibt der Server nur nach einer frischen authentik-Anmeldung derselben Person heraus | authentik-Anmeldung (Passwort, Passkey, ggf. 2FA). Gerät in den Einstellungen eines anderen Geräts **entfernen**: Serverhälfte gelöscht, die Hülle ist danach wertlos |
| Gerät gestohlen, kurz nach einer authentik-Anmeldung (Sitzung jünger als `KONTO_FRISCH_S`) bzw. Gerät offen | öffnet den Tresor | wie jedes entsperrte Gerät; automatisches Sperren, danach braucht es wieder eine frische Anmeldung (`prompt=login`). Gerät entfernen, betroffene Passwörter ändern |
| Jemand kopiert den Browser-Speicher (IndexedDB, Festplatte) | den Geräteschlüssel nicht als Bytes (`extractable: false`); wer aber den Browser selbst bedient oder Schadsoftware darin hat, kann ihn benutzen | Schadsoftware im Browser ist ausserhalb des Modells (wie bisher) |
| Übernimmt nur das authentik-Konto (ohne Gerät) | kann frisch anmelden, hat aber keinen Geräteschlüssel; kann eine **Freigabe anfragen** | die Freigabe braucht ein offenes Gerät, auf dem die Person den Prüfcode vergleicht und bestätigt. Wer blind bestätigt, gibt den Tresor frei (Hinweis im Dialog). Anfragen laufen nach `FREIGABE_ABLAUF_S` ab, höchstens 5 offene, alles im Protokoll |
| Übernimmt authentik-Konto **und** Gerät mit Konto-Hülle | öffnet den Tresor | nicht verhindert – das ist die Grenze dieses Verfahrens. Wer das ausschliessen will, entfernt die Geräte und entsperrt nur mit PRF-Passkey oder Code |
| authentik selbst kompromittiert (Admin, Schlüssel, Datenbank) | kann ID-Tokens für jede Person ausstellen und damit Serverhälften abholen – nützt aber nur zusammen mit dem Gerät (Geräteschlüssel) | Geräteschlüssel bleibt im Browser. Ohne Gerät: nichts. Persönliche Tresore ohne Konto-Hülle sind davon nicht betroffen |
| Server (oder Datenbank) kompromittiert | hat Serverhälften und äussere Hüllen, aber keine Geräteschlüssel: kann nichts öffnen. Kann Serverhälften verweigern (dann Code/Passkey) | Doppelte Hülle; der Server sieht nie das Kontogeheimnis |
| Server **und** authentik kompromittiert | wie «authentik kompromittiert» – braucht weiterhin das Gerät | Geräteschlüssel |
| Server will sich bei der Freigabe dazwischenschalten | würde das Kontogeheimnis an einen eigenen Schlüssel versiegeln lassen | Prüfcode auf beiden Geräten; Kommitment vor dem Zufall verhindert, dass der Server einen passenden Code sucht (1 : 1 000 000 je Versuch, jeder Versuch braucht eine Bestätigung). Das offene Gerät prüft das Kommitment, das neue Gerät die Freigabe- und Konto-ID und die Schlüssel |
| Gestohlenes oder abgefangenes ID-Token (z. B. aus einem anderen Client, Protokoll, Proxy) | nonce bindet es an Gerät und Zufall; ohne Geräteschlüssel nutzlos. Schon benutzt: abgelehnt | Gerätebindung, kurze Frische, **jede nonce nur einmal** (Tabelle `konto_nonce`, gemerkt bis zum Ende der Frische) |
| Geteiltes oder fremdes Gerät (Familien-PC, Gerät im Büro) | eine Konto-Hülle dort hiesse: wer danach am Gerät sitzt und die authentik-Sitzung dieser Person übernimmt oder ihr Passwort kennt, öffnet den Tresor | Die App fragt vor dem Anlegen «Ist das dein persönliches Gerät?». Bei «Nein» legt sie nichts ab und fragt diese Person in diesem Browser nicht mehr; umstellbar in den Einstellungen. Wer versehentlich «Ja» sagt, schaltet es dort aus oder entfernt das Gerät von einem anderen Gerät aus |

Die Konto-Hülle gibt es nur im Browser (WebCrypto + IndexedDB, sicherer Kontext). Private
Fenster, die IndexedDB beim Schliessen löschen, verlieren sie; dann wieder Code, Passkey oder
Freigabe, und die App fragt wieder nach dem persönlichen Gerät. Ein Browser hält eine Hülle (die
der zuletzt eingerichteten Person).

## Android-App (Geräteschlüssel, Bildschirmsperre)

Auf dem Handy entsperrt die Bildschirmsperre (Fingerabdruck, Gesicht, Handy-PIN/Muster) den
Geräteschlüssel im Android-Keystore; der passende Umschlag des Kontogeheimnisses liegt beim Server
(Format in [krypto.md](krypto.md#android-app-geräteschlüssel-im-keystore-art-app)). Eine eigene
App-PIN gibt es nicht. Der Schutz hängt damit an **Handy und Bildschirmsperre zusammen** –
zusätzlich an der authentik-Anmeldung, ohne die der Server den Umschlag nicht herausgibt.

| Angreifer / Fall | Was er erreicht | Schutz |
|---|---|---|
| Handy gestohlen, gesperrt | nichts: der Keystore gibt den Geräteschlüssel nur nach der Bildschirmsperre frei; ohne ihn ist der Umschlag beim Server wertlos | Bildschirmsperre (Fehlversuche begrenzt der Keystore bzw. das Handy). Gerät in den Einstellungen eines anderen Geräts **entfernen**: der Server löscht den Umschlag, der Geräteschlüssel öffnet danach nichts mehr. Die App sieht das beim nächsten Start und vergisst ihn |
| Handy gestohlen, entsperrt, App offen | sieht, was offen ist | App sperrt nach Untätigkeit (`Automatisch sperren`) und nach 5 min im Hintergrund (einstellbar, auch «sofort»); dann braucht es wieder die Bildschirmsperre. Gerät entfernen, betroffene Passwörter ändern |
| Jemand kennt die Handy-PIN (zugeschaut) und hat das Handy | öffnet den Tresor | nicht verhindert – das ist die Grenze («die Handy-PIN ist der Schlüssel»). Wer das ausschliessen will, sagt bei «Ist das dein persönliches Handy?» Nein und entsperrt mit dem Code oder per Freigabe |
| Schwache Gesichtserkennung (nur Kamera) | Android 11+: wird nicht angeboten, nur «starke» Biometrie (Klasse 3) oder die Handy-PIN. Android 9/10: androidx erlaubt dort mit der Handy-PIN nur die Kombination mit «schwacher» Biometrie | auf Android 9/10 je nach Handy die Gesichtserkennung ausschalten oder Nein bei «persönliches Handy» |
| Handy gerootet oder Schadsoftware mit Root | kann die entsperrte App beobachten und den Keystore-Schlüssel benutzen, solange die Person entsperrt; den Schlüssel als Bytes nur, wenn der Keystore nicht in Hardware (TEE) liegt | ausserhalb des Modells (wie Schadsoftware im Browser). Kein Root-Test in der App (umgehbar, sperrt nur ehrliche Nutzer aus) |
| Backup oder Gerätewechsel (Google-Backup, Kabel) | nichts: `allowBackup=false`, alle Bereiche von Cloud-Backup und Gerätewechsel ausgeschlossen; Keystore-Schlüssel lassen sich ohnehin nicht mitnehmen | Auf dem neuen Handy: Code oder Freigabe, dann neuer Geräteschlüssel |
| Bildschirmfoto, Bildschirmaufnahme, «Zuletzt verwendet» | nichts, solange entsperrt oder beim Einrichten (Code sichtbar): `FLAG_SECURE` | – |
| Zwischenablage (andere Apps, Tastatur-Verlauf) | kopierte Passwörter | als sensibel markiert (Android 13+ zeigt keine Vorschau), nach 30 s geleert (WorkManager, auch wenn die App inzwischen beendet ist) |
| Refresh-Token auf dem Handy (flutter_secure_storage, ohne Bildschirmsperre) | nur die authentik-Anmeldung der App bis zum Ablauf (30 Tage) – damit sieht man die Liste der Umschläge, öffnet aber nichts | Geräteschlüssel bzw. Code nötig; Abmelden löscht es |
| Bildschirmsperre entfernt oder zurückgesetzt | Android löscht den Keystore-Schlüssel | Die App merkt es beim Entsperren, meldet das Gerät beim Server ab und richtet nach Code oder Freigabe ein neues ein |
| Geteiltes Handy (Familie) | wer die Bildschirmsperre kennt, öffnet den Tresor | Frage «Ist das dein persönliches Handy?» vor dem Anlegen; Nein = kein Geräteschlüssel. Geteilte Rosenweg-Telefone: siehe [unten](#geteilte-telefone-etappe-3e) |

Die authentik-Anmeldung läuft in einem Browser-Tab der App (Custom Tab) mit PKCE; der Rücksprung
`ch.rosenweg4303.passwort.oidc:/anmeldung` kann von einer anderen App abgefangen werden, die
dasselbe Schema anmeldet – sie erhielte nur einen Code, den sie ohne den PKCE-Verifier der App
nicht einlösen kann.

## Ausfüllen in anderen Apps (Autofill, Etappe 3b)

Rosenweg Passwort kann der Autofill-Dienst des Handys sein. Aufbau: ein eigener `AutofillService`
in Kotlin (`app/android/app/src/main/kotlin/…/autofill/`), die reine Logik (Felder, Browserliste,
Herkunft, Digital Asset Links) in `app/android/autofill-logik` mit JVM-Tests, die Auswahl der
Einträge in Dart (`lib/dienste/autofill_abgleich.dart`). Der Dienst selbst sieht kein Passwort
aus dem Tresor: Er bietet nur «Rosenweg Passwort» an. Erst wer das antippt, kommt auf eine eigene
Seite der App (`AutofillActivity`), die mit der **Bildschirmsperre** entsperrt (derselbe
Keystore-Schlüssel wie in der App, jede Benutzung einzeln bestätigt), die Einträge aller Tresore
vom Server holt, entschlüsselt, die passenden zeigt und den gewählten füllt. Danach sperrt sie
sofort.

**Woher die Anfrage kommt (Herkunft):**

- **Webseite:** zählt nur in einem Browser der festen Liste (`Browserliste.kt`: Chrome, Firefox,
  Samsung Internet, Edge, Brave, Vivaldi, DuckDuckGo, Opera, Vanadium …), und nur wenn die
  installierte App mit dem Schlüssel des Herstellers signiert ist (SHA-256 aus der Liste
  privilegierter Browser von Google). Die Domain kommt aus `webDomain` der Felder; Felder aus
  einem anderen Rahmen (fremdes iframe) als das Passwortfeld bleiben leer.
- **App:** zählt der Paketname, belegt durch die Signierzertifikate der installierten App.
- **Abgelehnt** (kein Vorschlag, kein Speichern): die Passwort-App selbst, Webinhalt in Apps,
  die nicht auf der Liste stehen (auch WebViews in Apps und unbekannte Browser), ein Browser mit
  fremder Signatur, eine unlesbare Domain.

**Welche Einträge passen** (alles andere wird nicht vorgeschlagen):

| Zuordnung | Regel |
|---|---|
| Adresse | Domain der Seite = Adresse des Eintrags (mit oder ohne `www.`) |
| Unterseite | Seite ist eine Unterseite der Adresse (`login.bank.ch` ↔ `bank.ch`), nie umgekehrt. Nicht bei öffentlichen Endungen (`ch`, `co.uk`, `github.io` … nach der vollständigen Public Suffix List) und IP-Adressen |
| App mit Signatur | `androidapp://<paket>` im Eintrag und eine beim Speichern gemerkte Signatur (`apps` im Eintrag), die zur installierten App passt. Passt sie nicht (gleicher Name, anderer Schlüssel): kein Vorschlag |
| App, von der Webseite bestätigt | Die Webseite des Eintrags nennt die App samt Signatur in `/.well-known/assetlinks.json` (Digital Asset Links, Beziehung `get_login_creds` oder `handle_all_urls`). Gefragt werden nur Seiten, deren Name rückwärts zum Paketnamen passt (`bank.ch` ↔ `ch.bank.…`), höchstens 5, nur HTTPS ohne Weiterleitung |
| Nur Paketname | `androidapp://<paket>` ohne gemerkte Signatur (z. B. von Hand eingetragen): Vorschlag **mit Warnhinweis** und Rückfrage vor dem Ausfüllen |

| Angreifer / Fall | Was er erreicht | Schutz |
|---|---|---|
| Phishing-Seite (`bank.ch.boese.example`, `boesebank.ch`) | nichts vorgeschlagen | nur Adresse oder Unterseite zählt; ähnlich aussehende Namen passen nie. Keine Suche über alle Einträge auf der Auswahlseite |
| Webseite auf einer fremden Unterseite einer öffentlichen Endung (`boese.github.io`) | nichts von `github.io`-Einträgen | vollständige Public Suffix List (ICANN- und private Endungen, mit Platzhaltern und Ausnahmen), fest eingebaut in `app/lib/dienste/psl_daten.dart`, ohne Netzabfrage zur Laufzeit. Neue Endungen kommen erst mit einer neuen App-Version (`app/tool/psl_aktualisieren.py`) |
| Seite mit fremdem iframe | Benutzerfeld des fremden Rahmens bleibt leer | Domain des Passwortfelds zählt, Felder anderer Domains fallen weg |
| Fremde App gibt eine `webDomain` vor (WebView oder gefälschte Ansicht) | nichts | Webseiten nur aus Browsern der Liste mit Hersteller-Signatur |
| Nachgebauter Browser mit gleichem Paketnamen (ausserhalb des Stores) | nichts | Signatur muss zur Liste passen |
| Nachgebaute App mit gleichem Paketnamen | nichts, wenn die Signatur beim Speichern gemerkt wurde; bei «nur Paketname» Warnung und Rückfrage | Signatur im Eintrag; Digital Asset Links; Warnhinweis |
| Unbekannter neuer Browser | bekommt nichts für Webseiten | gewollt; Browser in `Browserliste.kt` nachtragen |
| Overlay/Tapjacking (fremdes Fenster über der Auswahl) | Berührungen kommen nicht an | Auswahlseite filtert verdeckte Berührungen (`filterTouchesWhenObscured`); ab Android 12 blenden App und Auswahl fremde Overlays aus (`setHideOverlayWindows`). Die Abfrage der Bildschirmsperre ist ein Systemdialog |
| Bildschirmfoto, «Zuletzt verwendet» | nichts | Auswahlseite immer mit `FLAG_SECURE`, nicht in «Zuletzt verwendet» |
| Andere App startet die Auswahlseite | geht nicht | Seite nicht exportiert; Anfragen nur über den eigenen Dienst (Schlüssel im Speicher des Prozesses) |
| Gefüllte Felder | die ausgefüllte App bzw. Webseite hat das Passwort | gewollt – deshalb die Regeln oben. Android gibt die Werte nur an die Felder der Anfrage weiter |
| Speicher / Platte | entschlüsselte Einträge nur im Arbeitsspeicher der Auswahlseite, bis gefüllt, gespeichert oder abgebrochen (danach gesperrt, Schlüssel vernichtet); kein Cache. Zum Speichern übergibt der Dienst Benutzer und Passwort nur im Speicher (verfällt nach 10 min). Dart-Zeichenketten lassen sich nicht überschreiben; sie werden nur nicht mehr gehalten | – |
| Seite verlassen oder 3 min unbedient | Auswahlseite schliesst und sperrt | – |
| Handy-PIN bekannt | wie in der App: öffnet auch das Ausfüllen | siehe oben |

Gespeichert werden neue Logins nach dem Absenden eines Formulars (Android fragt «In Rosenweg
Passwort speichern?»): persönlicher Tresor oder ein wählbarer Gruppentresor mit Rolle
*Bearbeiten*/*Verwalten*, verschlüsselt wie in der App. Gibt es schon einen passenden Eintrag mit
demselben Benutzernamen, wird sein Passwort aktualisiert (das alte bleibt im Verlauf). Aus Apps
wird die Signatur mitgespeichert.

Grenzen: Die Erkennung der Felder ist eine Heuristik (Hinweise, Eingabetyp, Namen); sie kann
Felder übersehen oder ein Suchfeld für ein Benutzerfeld halten (dann einfach nicht antippen).
Ausfüllen braucht die Entsperrung mit der Bildschirmsperre (persönliches Handy); mit Code oder
Freigabe geht es nicht. Auf Android 8–11 schützt vor Overlays nur das Filtern verdeckter
Berührungen; Bildschirmfilter-Apps können dort das Antippen verhindern.

## Desktop-App (Etappe 3c)

Auf dem Computer liegt der Geräteschlüssel im Schlüsselbund des Systems (Format und Wege je System
in [krypto.md](krypto.md#desktop-app-schlüsselbund-etappe-3c)). Wichtigster Unterschied zum
Android-Keystore: **Kein Desktop-Schlüsselbund bindet einen Schlüssel so an die Abfrage, dass ihn
ein anderes Programm desselben Benutzers nicht lesen könnte.** macOS fragt bei fremden Programmen
zwar nach (Zugriffsliste des Eintrags), Windows (DPAPI) und Linux (Secret Service, entsperrt mit
der Sitzung) nicht. Touch ID bzw. Windows Hello sind darum ein Tor **der App** gegen Menschen am
Gerät, nicht gegen Schadsoftware unter demselben Benutzer.

| Angreifer / Fall | Was er erreicht | Schutz |
|---|---|---|
| Computer gestohlen, ausgeschaltet oder abgemeldet | nichts: der Schlüsselbund ist mit dem Benutzerpasswort verschlüsselt (macOS, Windows DPAPI, GNOME Keyring); Festplattenverschlüsselung (FileVault, BitLocker, LUKS) zusätzlich empfohlen | Gerät von einem anderen Gerät aus **entfernen**: Umschlag (macOS/Windows) bzw. Serverhälfte (Linux) gelöscht, der Schlüssel öffnet danach nichts |
| Jemand sitzt am angemeldeten Computer, App gesperrt | macOS/Windows: braucht Touch ID, Mac-Passwort bzw. Windows-Hello-PIN. Linux: braucht eine frische authentik-Anmeldung (Passwort, Passkey) | Wer das Benutzerpasswort bzw. die PIN kennt, öffnet den Tresor – wie die Handy-PIN auf Android. Wer das ausschliessen will, sagt bei «persönlicher Computer?» Nein |
| Computer offen, App entsperrt | sieht, was offen ist | sperrt nach Untätigkeit und 5 min minimiert (einstellbar, auch sofort) |
| Schadsoftware unter demselben Benutzer | kann den Schlüsselbund-Eintrag lesen (Windows, Linux; macOS nach Rückfrage) und die entsperrte App beobachten. Auf macOS/Windows hat sie damit `D`, braucht aber noch die authentik-Anmeldung der App (Refresh-Token liegt im selben Eintrag) | ausserhalb des Modells, wie Schadsoftware im Browser. Auf Linux hilft die Konto-Hülle etwas: ohne frische authentik-Anmeldung keine Serverhälfte |
| Anderes Programm fängt die Rückkehr von authentik ab (Port auf 127.0.0.1) | höchstens den Autorisierungscode – ohne den PKCE-Verifier der App wertlos; der Port ist zufällig, lauscht nur auf 127.0.0.1 und nur für eine Anmeldung | PKCE (S256), `state` |
| Zwischenablage (Verlauf, Clipboard-Manager, andere Programme) | kopierte Passwörter, solange sie drin sind | nach 30 s geleert, wenn noch das Kopierte drin ist; Verlaufsprogramme (z. B. Windows Win+V, KDE Klipper) können es trotzdem behalten – dort den Verlauf ausschalten |
| Bildschirmaufnahme, Bildschirmfreigabe | Windows (ab 10 Version 2004) und macOS: Fenster schwarz, solange der Tresor offen ist (Content Protection). macOS 15 und neuer: manche Aufnahmeprogramme halten sich nicht mehr daran. Linux: keine Möglichkeit | Nicht während einer Freigabe entsperren |
| Rosenweg-Station, jemand anderes setzt sich an eine offene Sitzung | sieht, was offen ist, und kann die gesperrte App wieder entsperren und Bestätigungen (Tresor-Dienst) abschliessen: An der Station genügt die stille Kerberos-Anmeldung als frische Anmeldung, auch nach dem automatischen Sperren (Entscheid 21.12.2026, Stefan: «SSO-Login soll auch gehen und auch vom Passwortmanager genutzt werden»). Die Station-Sitzung ist mit dem AD-Passwort angemeldet, und ihr Bildschirm sperrt mit der Sitzung; wer an die offene Sitzung kommt, hat damit ohnehin den mitreisenden Schlüsselbund | Bildschirmsperre und Zwangsabmeldung der Station (os-stationen) sind hier die eigentliche Sperre; die App sperrt nach Untätigkeit (schützt vor einem Blick, nicht vor jemandem in der Sitzung). Geht Kerberos nicht, frische Anmeldung im Browser (`prompt=login`) |
| Rosenweg-Station: AD-Passwort einer Person bekannt | Das AD-Passwort öffnet authentik (LDAP) **und** den mitreisenden Schlüsselbund auf dem Fileserver – wer beides hat, also an eine Station oder an die Freigabe im internen Netz kommt, öffnet den Tresor. Von aussen (nur authentik) nicht: ohne den Schlüsselbund keine Gerätehälfte | Grenze dieses Wegs (Entscheid 21.12.2026, bequemer als eine Stations-PIN). Wer das nicht will, schaltet in den Einstellungen «persönlich» aus oder entfernt «Rosenweg-Stationen» in der Geräteliste. Passwortwechsel legt den Schlüsselbund beiseite (os-stationen): danach einmal Code oder Freigabe |
| Tastenkürzel der Schnellsuche | holt nur die App nach vorne; gesperrt verlangt sie zuerst das Entsperren | – |

## Gruppentresore (Etappe 2)

| Angreifer / Fall | Was er erreicht | Schutz |
|---|---|---|
| Server trägt ein eigenes Konto als «ausstehend» ein oder tauscht den Schlüssel einer wartenden Person | würde mitlesen, wenn ein Mitglied blind freischaltet | Freischalten nur nach Vergleich des Prüfcodes (beim ersten Mal); bekannte Schlüssel verschlüsselt in der Ablage; gleiche Konto-ID mit anderem Schlüssel wird nie freigeschaltet |
| Server schiebt einen selbst erzeugten Tresorschlüssel unter (Zugang mit eigenem Signaturschlüssel) | würde neue Einträge mitlesen | Zugänge sind signiert; fremde Aussteller merkt sich die App beim ersten Mal («gesehen»), ein späterer anderer Schlüssel derselben Konto-ID sperrt den Tresor. **Grenze:** den allerersten Aussteller-Schlüssel prüft die App nicht per Prüfcode (Vertrauen beim ersten Mal); ein untergeschobener Schlüssel fiele aber auf, weil die bestehenden Einträge sich damit nicht öffnen lassen |
| Entferntes Mitglied (oder AD-Austritt) | hat den alten Tresorschlüssel und kennt, was es gesehen hat | sofort kein Server-Zugriff; danach Schlüsselwechsel (alle Einträge neu, Version + 1) und Liste «diese Passwörter ändern». **Grenze:** Passwörter, die die Person gesehen hat, schützt nur das Ändern beim Dienst selbst |
| Entferntes Mitglied mit Kopie der Datenbank | könnte Einträge lesen, die bis zum Schlüsselwechsel mit dem alten Schlüssel entstanden | der Wechsel läuft automatisch, sobald ein Mitglied mit Rolle Bearbeiten/Verwalten die App öffnet; bis dahin zeigt der Tresor «Schlüsselwechsel ausstehend» |
| Übernimmt das authentik-Konto eines Mitglieds | kann sich anmelden, aber ohne Passkey/Code nichts öffnen; kann «Konto zurücksetzen» – dann wartet ein **neuer** Schlüssel auf Freischaltung | wer freischaltet, sieht die Warnung «neuer Schlüssel (Konto zurückgesetzt)» und muss den Prüfcode mit der Person vergleichen; der alte persönliche Tresor bleibt in der Datenbank (nicht gelöscht) |
| Übernimmt ein Admin-Konto (technik/Präsident) | kann Gruppentresore und verwaltete AD-Tresore anlegen, aber keinen bestehenden Tresor öffnen; Bestätigungen für den Tresor-Dienst nur zusätzlich mit seinem Kontoschlüssel (siehe unten) | Admin-Rechte sind Server-Verwaltung; neue AD-Verknüpfungen gibt es nur noch als verwaltete Tresore |
| authentik-API liefert falsche oder unvollständige Daten | Abgleich könnte Mitglieder entfernen oder als «ausstehend» eintragen | unvollständige Listen brechen ab; fehlende Gruppe → Tresor übersprungen; fehlen die meisten Konten (falscher `sub`-Modus) → nichts entfernt; neu Eingetragene brauchen Freischalten mit Prüfcode |
| Alle Verwalter weg | Tresor ohne jemanden, der Mitglieder pflegen kann | Server lässt den letzten aktiven Verwalter weder herabstufen noch austreten; App warnt unter zwei Verwaltern. auch der AD-Abgleich lässt den letzten aktiven Verwalter drin (Warnung im Log, Protokolleintrag). **Grenze:** dieser Verwalter behält so Zugriff, auch wenn er in authentik nicht mehr in der Gruppe oder deaktiviert ist – bis ein weiterer Verwalter bestimmt ist und ihn entfernt |
| Rollback durch den Server | alte Mitgliederliste, alte Ablage oder alte Schlüsselversion | **nicht verhindert** (wie in Etappe 1). Eine zurückgespielte Ablage führt höchstens zu erneuten Prüfcode-Fragen, nicht zu stillem Vertrauen |
| Server sieht Metadaten | wer in welchem Tresor ist, Rollen, wer wann freigeschaltet hat, Anzahl und Grösse der Einträge | bewusst (Protokoll, Rechteprüfung); Tresornamen und Inhalte bleiben verschlüsselt |

Rollen setzt der Server durch: Lesen = nur lesen; Bearbeiten = Einträge schreiben, Wartende
freischalten, Schlüssel wechseln; Verwalten = zusätzlich Mitglieder, Rollen, Name. Die Krypto
schützt nur «Zugriff ja/nein» – eine Person mit Rolle Lesen hat den Tresorschlüssel und könnte mit
einem eigenen Programm Einträge verschlüsseln; der Server nimmt sie aber nicht an.

## Verwaltete AD-Tresore (Tresor-Dienst)

> **Verwaltete AD-Tresore kann der Tresor-Dienst lesen.** Er hält ihren Schlüssel, damit neue
> Mitglieder der AD-Gruppe ohne Prüfcode Zugang bekommen und Austritte sofort einen
> Schlüsselwechsel auslösen. Für diese Tresore gilt also nicht mehr «nur die Mitglieder können
> lesen», sondern «die Mitglieder und der Tresor-Dienst». **Persönliche Tresore und
> Gruppentresore mit eigener Mitgliederliste bleiben Zero-Knowledge** – der Dienst ist dort nie
> Mitglied und der Server lässt ihn nicht hinein. Passwörter, die nur bestimmte Personen sehen
> dürfen, gehören darum in einen Gruppentresor mit eigener Mitgliederliste.

Der Dienst läuft in einem eigenen LXC (nicht auf dem Passwort-Server), mit eigenem Kontoschlüssel
(Datei `0600`), eigenem Anmeldegeheimnis beim Server und eigenem, nur lesendem authentik-Token.
Wer den Dienst-LXC übernimmt, kann alle verwalteten Tresore lesen und dort Zugänge ausstellen –
er ist darum so zu schützen wie die Datenbank-Sicherung *zusammen mit* dem Schlüssel.

| Angreifer / Fall | Was er erreicht | Schutz |
|---|---|---|
| Liest den Passwort-Server oder die Datenbank | nichts Neues: auch die Tresore des Dienstes sind nur Umschläge | Kontoschlüssel des Dienstes liegt nur auf seinem LXC; die Kopie beim Server ist mit dem Wiederherstellungscode (Papier) verschlüsselt |
| Server schiebt einen eigenen «Dienst» unter | würde neue Mitglieder mit einem Schlüssel versorgen, den er kennt | Apps nehmen Zugänge vom Dienst nur an, wenn ein Admin dessen Schlüssel mit seinem Kontoschlüssel signiert hat (Kette Admin → Dienst, `docs/krypto.md`); der Admin vergleicht dabei den Fingerabdruck mit der Ausgabe auf dem Dienst-LXC und meldet sich frisch bei authentik an |
| Server tauscht den Schlüssel einer Person aus, die der Dienst schon kennt | der Dienst würde dem falschen Schlüssel Zugang geben | Der Dienst merkt sich je Person den Schlüssel, dem er Zugang gab; ein anderer braucht die Bestätigung eines Admins (frische Anmeldung, Fingerabdruck, Signatur). Die Person sieht in der App «wartet auf Bestätigung durch einen Admin» |
| Server tauscht den Schlüssel eines Admins aus | würde eigene Bestätigungen ausstellen | Dienst und Apps merken sich Admin-Schlüssel beim ersten Sehen; ein anderer Schlüssel derselben Konto-ID gilt nie. Der Dienst nimmt Bestätigungen nur von Admin-Schlüsseln, die er schon **vor** der Anfrage kannte |
| authentik-Admin setzt das Passwort einer Person zurück, meldet sich als sie an und macht «Konto zurücksetzen» | neuer Schlüssel für eine bekannte Person | kein automatischer Zugang: der Dienst bittet um Bestätigung; diese kann nur ein Admin geben, der nicht die Person selbst ist, mit frischer Anmeldung und Fingerabdruck-Vergleich (persönlich/Telefon). Die Person selbst sieht den Hinweis, sobald sie die App öffnet |
| Admin-Konto übernommen (authentik und Passkey/Code des Admins) | kann einen falschen Dienst oder falsche Schlüssel bestätigen | nur mit Kontoschlüssel des Admins **und** frischer authentik-Anmeldung; alles steht im Protokoll (`schluessel_bestaetigt`) und jeder Admin kann widerrufen |
| Dienst-LXC übernommen oder Dienstschlüssel gestohlen | liest alle verwalteten Tresore | Widerruf in der App (Admin): die Apps nehmen danach nichts mehr vom Dienst an; neu einrichten (`einrichten --ersetzen`), neuer Schlüssel wird bestätigt, Mitglieder schalten ihn frei, der Dienst wechselt sofort alle Tresorschlüssel. Passwörter, die bis dahin gesehen werden konnten, ändern |
| Dienst steht still | neue AD-Mitglieder warten, Austritte werden nicht umgeschlüsselt (Server-Zugriff ist trotzdem sofort weg) | Healthcheck im Compose; die App zeigt «wartet auf den Tresor-Dienst» |

### Was ein authentik-Admin weiterhin kann

«authentik ist massgebend» heisst: Wer in authentik Gruppen und Konten verwaltet, bestimmt die
Mitglieder verwalteter Tresore. Ohne Hilfe eines Passwort-Admins kann er

- **eine Person in die AD-Gruppe aufnehmen** (auch sich selbst oder ein Konto, das er
  kontrolliert): sie bekommt beim nächsten Lauf automatisch Zugang;
- **für eine Person, die noch nie Zugang bekam, ein Konto vortäuschen** (Passwort zurücksetzen,
  als sie anmelden, Rosenweg Passwort einrichten): Erstmitglieder gibt der Dienst ohne Rückfrage
  frei – es gibt keinen früheren Schlüssel, mit dem er vergleichen könnte;
- **ein neues authentik-Konto anlegen und in die Gruppe nehmen** (gleiche Wirkung);
- **jemanden aus der Gruppe nehmen**: Zugang weg, Schlüsselwechsel (das ist gewollt).

Nicht mehr möglich ist es, still den Schlüssel einer Person zu ersetzen, der der Dienst schon
Zugang gab: das braucht einen zweiten Admin mit eigenem Kontoschlüssel. Jede automatische
Freigabe steht im Tresorprotokoll (`automatisch_freigegeben`, für alle Mitglieder sichtbar).

### Restrisiken

- **Erster Kontakt:** Kennt eine App noch keinen Admin-Schlüssel, nimmt sie den vom Server
  gelieferten an (Vertrauen beim ersten Mal). Ein Server, der *von Anfang an* einen falschen Admin
  und einen falschen Dienst liefert, fiele dieser App nicht auf – wohl aber allen anderen
  Mitgliedern, deren Zugänge sich dann nicht mehr öffnen lassen. Besser wird es mit geprüften
  Admin-Schlüsseln (Prüfcode des Admins vergleichen, z. B. in einem gemeinsamen Tresor unter Mitglieder).
- **Widerruf und Zeitpunkte liefert der Server:** Ein böswilliger Server könnte einen Widerruf
  verschweigen oder den Zeitpunkt einer Bestätigungsanfrage verändern. Er bräuchte dafür aber
  weiterhin einen gültig signierten Dienstschlüssel bzw. einen Admin-Schlüssel, den der Dienst
  schon kennt.
- **Rollback der Ablage des Dienstes** (gemerkte Schlüssel): Ein Server, der eine alte Ablage
  einspielt, kann den Dienst Personen «vergessen» lassen; deren neue Schlüssel gelten dann als
  Erstmitglied. Grenze wie beim Rollback oben.
- **Der Dienst kann lesen** (siehe oben) – das ist der Preis für «ohne Prüfcode».

## Geteilte Telefone (Etappe 3e)

Auf den geteilten Rosenweg-Telefonen meldet sich die Person nur in Rosenweg Gerät an; die App
bekommt dort ein **Token der Anlage** (300 s) statt eines authentik-Tokens und entsperrt mit der
**persönlichen PIN aus Rosenweg Gerät** (Format: [krypto.md](krypto.md#geteilte-telefone-etappe-3e)).
Die Handy-Bildschirmsperre ist auf diesen Telefonen dieselbe PIN der gerade angemeldeten Person
(Rosenweg Gerät setzt sie beim Anmelden und nimmt sie beim Abmelden weg); die App benutzt sie nicht
als Tor, sondern fragt die PIN selbst.

**Wem vertraut wird:** Die **Anlage** (PBX-API, CT 220, `PASSWORT_ANLAGE_SECRET`) bestimmt, wer
angemeldet ist – wie für das Portal und SIP. Wer das Geheimnis hat, kann sich beim Passwort-Server
als jede Person ausgeben. Das öffnet aber **keinen Tresor**: Dazu braucht es zusätzlich die PIN der
Person **und** den Keystore-Schlüssel eines Telefons, auf dem sie ihre PIN eingerichtet hat. Ein
neues Telefon einrichten geht mit dem Token allein nicht (Code oder Freigabe nötig). Die Anlage kennt
die PIN (Rosenweg Gerät speichert sie dort verschlüsselt): Ein Angriff braucht damit **Anlage +
Passwort-Server + das Telefon** zugleich.

**Warum der Server die Fehlversuche zählt:**

- Android hat keinen manipulationssicheren Fehlerzähler für eigene Keystore-Schlüssel (der Zähler
  der Bildschirmsperre gilt nur für sie, und die gehört hier Rosenweg Gerät). Ein Zähler in der App
  (SharedPreferences, auch verschlüsselt) lässt sich mit Root oder einem Backup zurücksetzen.
- Ohne die Serverhälfte `S` ist die PIN offline nicht prüfbar: Die Hülle hängt an `S`, und `S` gibt
  der Server nur gegen den PIN-Nachweis heraus. Wer das Telefon hat (auch mit Root und benutzbarem
  Keystore), hat also **5 Versuche** und danach eine Sperre, die nur eine frische
  authentik-Anmeldung derselben Person löst. Der Zähler gilt je Gerät (Person × Telefon); er wird
  in derselben Transaktion erhöht, bevor die Antwort kommt.
- Bei 4 bis 6 Ziffern (10⁴–10⁶ PINs) wären 5 Versuche eine Chance von 1 : 2000 bzw. 1 : 200 000.
- Der Preis: Wer den **Passwort-Server** übernimmt (Datenbank: `S` und SHA-256 des Nachweises), kann
  die PIN offline erraten (Argon2id, 64 MiB, ops 3 bremst nur). Er bräuchte dann immer noch den
  Keystore-Schlüssel des Telefons (verlässt es nie; mit StrongBox auch nicht mit Root).

| Angreifer / Fall | Was er erreicht | Schutz |
|---|---|---|
| Andere Person am selben Telefon (eigene Anmeldung in Rosenweg Gerät) | nichts: Token und Server zeigen nur ihre eigenen Tresore; die Hülle der ersten Person hängt an deren Konto und PIN | Server prüft Konto und Telefon; Personenwechsel sperrt sofort |
| Jemand am Telefon, während die Person angemeldet ist (sie hat sich nicht abgemeldet) | mit der PIN: öffnet den Tresor; ohne: 5 Versuche, dann gesperrt | Automatisch sperren wie sonst; abmelden in Rosenweg Gerät sperrt sofort und blendet die App aus |
| Telefon gestohlen, gerootet | ohne PIN nichts (5 Versuche über den Server); die Serverhälfte braucht ausserdem ein gültiges Token der Anlage (Telefon muss dort als geteiltes Telefon bekannt sein) | Telefon an der Anlage sperren; Gerät in den Einstellungen entfernen |
| Wer die PIN kennt (zugeschaut) und ein Telefon mit eingerichteter PIN in der Hand hat, auf dem die Person angemeldet ist | öffnet den Tresor | nicht verhindert – wie beim persönlichen Handy die Grenze. Abmelden in Rosenweg Gerät beendet die Möglichkeit |
| Token der Anlage abgegriffen (300 s) | Liste der Umschläge, Geräteliste, PIN-Versuche (zählen mit), Freigabe-Anfragen | nie Admin, kein Zurücksetzen, kein Entsperren mit dem Konto, keine Bestätigungen, kein Tresor-Dienst, kein Abgleich; Geräte nur Art `geteilt`; Ersetzen einer PIN nur mit frischer authentik-Anmeldung |
| Andere App auf dem Telefon will ein Token | nichts: Rosenweg Gerät gibt `passwort_token` nur an `ch.rosenweg4303.passwort` mit derselben Signatur | Signatur-Berechtigung `ch.rosenweg4303.permission.ANLAGE` und Paketprüfung im `AnlageProvider` |
| PIN in Rosenweg Gerät geändert | die alte PIN öffnet hier weiter, bis die Person die neue übernimmt | Übernehmen nur mit frischer authentik-Anmeldung; wer die alte PIN missbraucht sieht, muss die neue übernehmen oder das Gerät entfernen |
| App-Daten gelöscht (oder Katalog mit `persoenlich: true`) | Keystore-Schlüssel weg, PIN öffnet nichts mehr | App merkt es, meldet das Gerät ab; danach Code oder Freigabe und neue PIN. Darum steht die App im Katalog mit `persoenlich: false` |

Was die App beim Abmelden tut: Rosenweg Gerät blendet sie aus (`setApplicationHidden`, der Prozess
endet, alle Schlüssel sind aus dem Speicher). Läuft sie noch (Broadcast kommt zuerst), sperrt sie
sofort, vergisst Token und Kontodaten und lädt neu. Wechselt die `sitzung` im Token (jemand anderes
angemeldet), ebenso. Push gibt es auf geteilten Telefonen nicht.

## Signale (Etappe 3d)

Signale sagen nur, **dass** sich etwas geändert hat, nie **was**: `{art, tresor, stand}` (Tresor-ID,
Änderungszähler), `{art: freigabe|bestaetigung, offen}` (Zahl), dazu Empfänger-Konto-ID, App-Kennung
und Zeitstempel. Keine Namen, keine Titel, keine Adressen, keine Schlüssel. Das Gerät holt das Neue
über die normale, angemeldete API und prüft es wie immer.

| Wer | sieht | kann |
|---|---|---|
| **Google (FCM)** | FCM-Token des Handys, Zeitpunkt und Grösse der Signale, Tresor-IDs (Zufalls-UUIDs), Zähler, Konto-ID (Zufalls-UUID) | Signale verzögern, verwerfen oder (mit dem Dienstkonto-Schlüssel) fälschen – dann lädt die App höchstens unnötig nach bzw. zeigt «Neues Gerät wartet» ohne Grund. Öffnen kann es nichts |
| **Rosenweg-Broker (MQTT)** und wer das Broker-Dienstkonto hat | dasselbe, dazu die Website-Benutzer-ID im Thema (`zustellung/<uid>/…`) | dasselbe. Lesen kann ein Handy nur sein eigenes Thema (`rwzu-…`, von der Website ausgegeben) |
| **Strom (SSE)** | läuft über den Passwort-Server selbst (TLS), keine Dritten | – |
| **Passwort-Server** | wie bisher; zusätzlich FCM-Token und MQTT-Thema je Android-Gerät | Signale fälschen oder unterdrücken (konnte er immer: er liefert die Daten). Ein Thema darf nur `zustellung/<Zahl>/ch.rosenweg4303.passwort` sein, sonst 400 |

Schutz und Grenzen:

- **Fremde Signale:** Die App verwirft Signale, deren `konto` nicht das angemeldete ist (falls jemand
  ein fremdes Token oder Thema an sein Gerät meldet). Das FCM-Token kommt beim Melden von allen
  anderen Geräten weg; tote Tokens löscht der Server.
- **Retained auf dem Broker:** Die letzte Meldung je Thema bleibt liegen (die App erkennt Altes an der
  `version`). Sie enthält nur die Zahl offener Freigaben.
- **Strom-Karte:** 60 s gültig, einmal einlösbar, beim Server nur als SHA-256. Die Adresse mit der
  Karte kann in Proxy-Logs stehen, ist danach aber wertlos. Der Strom endet nach höchstens 30 min
  (danach neue Karte, also neue Prüfung des Tokens) und sofort, wenn der Server neu startet.
- **Meldungen auf dem Sperrbildschirm:** nur «Neues Gerät wartet auf Freigabe» bzw. «Schlüssel wartet
  auf Bestätigung», ohne Gerätename. Wer eine Freigabe-Anfrage stellen kann (authentik-Konto), kann
  damit Meldungen auslösen – wie bisher höchstens 5 offene Anfragen.
- **Verfügbarkeit:** Fehlen alle Wege, fragt die App wie bisher ab (Freigaben alle 10 s, sonst beim
  Öffnen); mit Strom seltener (alle 5 min). Ein Server ohne FCM- oder MQTT-Zugang läuft weiter.

## Einmalcodes und Passwort-Gesundheit (Etappe 4a)

**Einmalcodes (TOTP) im selben Tresor wie das Passwort.** Wer den Tresor öffnet, hat beide
Faktoren. Gegen Phishing und gestohlene Passwörter (Datenlecks bei Diensten) hilft der zweite
Faktor weiterhin, gegen jemanden mit Zugang zum offenen Tresor nicht. Das ist der bewusste Tausch
für Bequemlichkeit (wie bei anderen Passwortmanagern); wer das nicht will, lässt das Feld leer und
nutzt eine eigene Authenticator-App.

| Fall | Was geschieht | Schutz |
|---|---|---|
| Datenbank, Backup, Server | sehen das Geheimnis nicht | Feld `totp` liegt im verschlüsselten Eintrag wie das Passwort |
| QR-Code scannen | Bild bzw. Kamerabild bleibt auf dem Gerät | Lesen lokal (ML Kit gebündelt bzw. zxing2), keine Übertragung; Kamera-Erlaubnis erst beim ersten Scannen (Android) |
| Code in der Zwischenablage | andere Apps könnten ihn lesen, solange er gilt (≤ Periode) | als sensibel markiert, nach 30 s geleert (wie Passwörter); Android 10+ lässt nur die App im Vordergrund und die Tastatur lesen |
| Autofill legt den Code ab | nur nach dem Ausfüllen eines gewählten Eintrags, der zur Seite bzw. App passt (Regeln oben) | Hinweis auf dem Bildschirm; der Code allein öffnet nichts ohne das Passwort |
| Bildschirm | Code sichtbar unter dem Eintrag | Geheimnis im Feld verdeckt; App mit `FLAG_SECURE` (Android) bzw. Content Protection (Windows/macOS) |

**Passwort-Gesundheit:** läuft nur im Client über die entschlüsselten Einträge. Kein Wert, kein
Hash und kein Teil eines Passworts geht an den Server oder an Dritte (keine Abfrage bei «Have I
Been Pwned» oder ähnlichen Diensten, auch nicht mit k-Anonymität). Die Stärke ist eine Schätzung:
Ein Passwort, das die App als stark einschätzt, kann trotzdem in einem Datenleck stehen. Für «alle
offenen Tresore» lädt die App die Einträge aller Tresore frisch und hält sie nur, solange die
Ansicht offen ist; der Server sieht dabei dieselben Abrufe wie bei der Schnellsuche.

**Generator:** Zufall aus libsodium (`randombytes_uniform`, ohne Verzerrung durch Modulo). Wortliste
fest in der App (7776 Wörter, 12,9 Bit je Wort); die Anzeige der Bits geht vom Zufall aus, nicht
von der Schätzung.

## Web-Oberfläche

- CSP: `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline';
  connect-src 'self' <authentik>; frame-ancestors 'none'; base-uri 'self'; form-action 'none'` …
  (`server/lib/app.js`, `cspFuer`). Keine Inline-Skripte, kein `eval`, alles vom eigenen Server
  (Flutter mit `--no-web-resources-cdn`, libsodium.js eingecheckt).
  `'unsafe-inline'` nur für Styles (Flutter setzt Inline-Styles).
- Schlüssel und Tokens nur im Arbeitsspeicher; Neuladen sperrt. Ausnahme: der nicht exportierbare
  Geräteschlüssel der Konto-Hülle in IndexedDB (öffnet nur mit der Serverhälfte nach frischer
  Anmeldung) und während der Weiterleitung zu authentik der Auftrag im sessionStorage (Zufall der
  nonce, bei einer offenen Bestätigung auch deren ID-Token).
- Der End-to-End-Test prüft, dass keine CSP-Verstösse und keine Anfragen an fremde Adressen vorkommen.

## Offene Punkte vor dem breiten Einsatz

- Externe Prüfung der Krypto-Schicht (Konzept: «externe Prüfung vor dem breiten Einsatz»).
- Rate-Limit am Proxy für `/api/v1` (der Server selbst hat keins); wichtig auch für
  `/geraete/:id/entsperren` und `/freigaben`.
- Desktop: Geräteschlüssel an die Hardware binden (Secure Enclave auf dem Mac, Windows Hello `KeyCredentialManager`/TPM) statt Schlüsselbund mit Abfrage als Tor der App.
- Schutz vor Rollback (signierter Stand je Tresor, auch Mitgliederliste und Schlüsselversion).
- Prüfcode auch für den ersten Aussteller eines Zugangs und für Admin-Schlüssel (heute Vertrauen beim ersten Mal).
- Benachrichtigung per Mail, wenn ein Schlüssel auf Bestätigung wartet (heute in der App und als
  Signal an Android-Handys der Admins).
- Geteilte Telefone: Die App kann die eingegebene PIN nicht gegen Rosenweg Gerät prüfen; tippt die
  Person beim Einrichten eine andere als die aus Rosenweg Gerät, gilt hier eben diese.
- Anhänge (Etappe 4) müssen beim Schlüsselwechsel mit umgeschlüsselt werden.
- Einmalcodes: Ein Code, der in der Zwischenablage liegt, gilt bis zum Ende seiner Periode; ein
  Lesen durch andere Apps ist auf Android 8–9 und am Computer möglich.
- Autofill: Browserliste vor Veröffentlichungen nachführen; die Public Suffix List führt der Workflow
  `psl.yml` monatlich per PR nach (Merge und neue App-Version von Hand).
