# Sicherheit: was geschützt ist und was nicht

| Angreifer | Was er erreicht | Schutz |
|---|---|---|
| Liest Datenbank/Backup | nur Umschläge, IDs, Zeiten, ungefähre Grössen (256-Byte-Blöcke) | Zero-Knowledge |
| Übernimmt authentik-Konto | kann sich anmelden, aber ohne eines der Geräte nichts öffnen und keine Geräte anmelden (Signatur nötig); kann Geräte entfernen und Freigaben anfragen (wird protokolliert) | Passkey/Gerät/Code nötig; zusammen mit einem Gerät mit Konto-Hülle reicht es (siehe unten) |
| Server tauscht Umschläge oder Schlüssel | wird erkannt: AAD bindet IDs/Version, Tresorzugänge sind signiert, eigene Schlüssel werden gegen die Selbstsignatur und das entschlüsselte Geheimnis geprüft | Client prüft |
| Server spielt alten Stand ein (Rollback) | Client sieht ältere Fassung eines Eintrags | **teilweise:** eine ältere Schlüsselversion eines Tresors oder ein anderer Aussteller bei gleicher Version hält den Tresor zu (die App merkt sich je Tresor Aussteller und höchste Version in der verschlüsselten Ablage). Einzelne Einträge auf eine ältere Fassung zurücksetzen kann der Server weiterhin (signierter Tresorstand: spätere Etappe) |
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
| Server schiebt dem neuen Gerät ein eigenes Konto unter (und «gibt es selbst frei») | das neue Gerät hätte das Konto des Servers geöffnet und neue Passwörter darin gespeichert (achte Prüfung, F1) | seit 0.9.0 zeigen nach der Freigabe beide Geräte den Prüfcode des Kontos (30 Ziffern); das neue Gerät bleibt gesperrt und schreibt nichts (kein Geräteschlüssel, keine Einträge), bis die Person «stimmt überein» bestätigt |
| Gestohlenes oder abgefangenes ID-Token (z. B. aus einem anderen Client, Protokoll, Proxy) | nonce bindet es an Gerät und Zufall; ohne Geräteschlüssel nutzlos. Schon benutzt: abgelehnt | Gerätebindung, kurze Frische, **jede nonce nur einmal** (Tabelle `konto_nonce`, gemerkt bis zum Ende der Frische) |
| Geteiltes oder fremdes Gerät (Familien-PC, Gerät im Büro) | eine Konto-Hülle dort hiesse: wer danach am Gerät sitzt und die authentik-Sitzung dieser Person übernimmt oder ihr Passwort kennt, öffnet den Tresor | Die App fragt vor dem Anlegen «Ist das Ihr persönliches Gerät?». Bei «Nein» legt sie nichts ab und fragt diese Person in diesem Browser nicht mehr; umstellbar in den Einstellungen. Wer versehentlich «Ja» sagt, schaltet es dort aus oder entfernt das Gerät von einem anderen Gerät aus |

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
| Jemand kennt die Handy-PIN (zugeschaut) und hat das Handy | öffnet den Tresor | nicht verhindert – das ist die Grenze («die Handy-PIN ist der Schlüssel»). Wer das ausschliessen will, sagt bei «Ist das Ihr persönliches Handy?» Nein und entsperrt mit dem Code oder per Freigabe |
| Schwache Gesichtserkennung (nur Kamera) | Android 11+: wird nicht angeboten, nur «starke» Biometrie (Klasse 3) oder die Handy-PIN. Android 9/10: androidx erlaubt dort mit der Handy-PIN nur die Kombination mit «schwacher» Biometrie | auf Android 9/10 je nach Handy die Gesichtserkennung ausschalten oder Nein bei «persönliches Handy» |
| Handy gerootet oder Schadsoftware mit Root | kann die entsperrte App beobachten und den Keystore-Schlüssel benutzen, solange die Person entsperrt; den Schlüssel als Bytes nur, wenn der Keystore nicht in Hardware (TEE) liegt | ausserhalb des Modells (wie Schadsoftware im Browser). Kein Root-Test in der App (umgehbar, sperrt nur ehrliche Nutzer aus) |
| Backup oder Gerätewechsel (Google-Backup, Kabel) | nichts: `allowBackup=false`, alle Bereiche von Cloud-Backup und Gerätewechsel ausgeschlossen; Keystore-Schlüssel lassen sich ohnehin nicht mitnehmen | Auf dem neuen Handy: Code oder Freigabe, dann neuer Geräteschlüssel |
| Bildschirmfoto, Bildschirmaufnahme, «Zuletzt verwendet» | nichts, solange entsperrt oder beim Einrichten (Code sichtbar): `FLAG_SECURE` | – |
| Fremde App legt ein Fenster über die App (Tapjacking: «Löschen», «Freigeben», «Bestätigen» unbemerkt antippen lassen) | nichts: Berührungen, während ein fremdes Fenster darüber liegt, verwirft die App | `filterTouchesWhenObscured` für die ganze App (seit der achten Prüfung, vorher nur Ausfüllen und Passkeys); ab Android 12 blendet sie fremde Overlays aus. Grenze: Bildschirmfilter- oder Chat-Bubble-Apps können das Antippen dann verhindern (ausschalten) |
| Zwischenablage (andere Apps, Tastatur-Verlauf) | kopierte Passwörter | als sensibel markiert (Android 13+ zeigt keine Vorschau), nach 30 s geleert (WorkManager, auch wenn die App inzwischen beendet ist) |
| Refresh-Token auf dem Handy (flutter_secure_storage, ohne Bildschirmsperre) | nur die authentik-Anmeldung der App bis zum Ablauf (30 Tage) – damit sieht man die Liste der Umschläge, öffnet aber nichts | Geräteschlüssel bzw. Code nötig; Abmelden löscht es |
| Bildschirmsperre entfernt oder zurückgesetzt | Android löscht den Keystore-Schlüssel | Die App merkt es beim Entsperren, meldet das Gerät beim Server ab und richtet nach Code oder Freigabe ein neues ein |
| Geteiltes Handy (Familie) | wer die Bildschirmsperre kennt, öffnet den Tresor | Frage «Ist das Ihr persönliches Handy?» vor dem Anlegen; Nein = kein Geräteschlüssel. Geteilte Rosenweg-Telefone: siehe [unten](#geteilte-telefone-etappe-3e) |

Die authentik-Anmeldung läuft in einem Browser-Tab der App (Custom Tab) mit PKCE; der Rücksprung
`ch.rosenweg4303.passwort.oidc:/anmeldung` kann von einer anderen App abgefangen werden, die
dasselbe Schema anmeldet – sie erhielte nur einen Code, den sie ohne den PKCE-Verifier der App
nicht einlösen kann. Seit App 0.6.1 nimmt die App stattdessen den geprüften App-Link
`https://passwort.rosenweg4303.ch/app-anmeldung`, sobald der Server ihn meldet
(`OIDC_APP_RUECKSPRUNG`): Android gibt diese Adresse nur an die App, deren Zertifikat in
`/.well-known/assetlinks.json` steht (Rosenweg-Zertifikat, öffentlich). Öffnet Android den Link
nicht direkt, leitet der Server auf das eigene Schema weiter (Rückfall, Schutz wie bisher durch
PKCE). Die Rückkehr nimmt die App nur mit dem `state` ihrer laufenden Anmeldung an.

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
  einem anderen Rahmen (fremdes iframe) als das Passwortfeld bleiben leer. Gefüllt werden nur
  **sichtbare** Felder (samt sichtbaren Vorfahren). Nur eine Seite über **https** (`webScheme`,
  Android 9+) bekommt die Regeln unten; über http oder mit unbekanntem Schema (Android 8) passen
  nur Einträge, die genau diese `http://`-Adresse gespeichert haben, und Speichern merkt dann
  `http://` (T4, Prüfung 12/2026).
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
| Seite mit versteckten Feldern (liest Benutzer/Passwort unbemerkt mit) | nichts | nur sichtbare Felder werden gefüllt |
| Angreifer im Netz verändert eine http-Seite (oder lenkt von https auf http um) | nichts aus https-Einträgen | ohne https nur genau gespeicherte `http://`-Adressen |
| Fremde App gibt eine `webDomain` vor (WebView oder gefälschte Ansicht) | nichts | Webseiten nur aus Browsern der Liste mit Hersteller-Signatur |
| Nachgebauter Browser mit gleichem Paketnamen (ausserhalb des Stores) | nichts | Signatur muss zur Liste passen |
| Nachgebaute App mit gleichem Paketnamen | nichts, wenn die Signatur beim Speichern gemerkt wurde; bei «nur Paketname» Warnung und Rückfrage | Signatur im Eintrag; Digital Asset Links; Warnhinweis |
| Unbekannter neuer Browser | bekommt nichts für Webseiten | gewollt; Browser in `Browserliste.kt` nachtragen |
| Overlay/Tapjacking (fremdes Fenster über der Auswahl) | Berührungen kommen nicht an | Auswahlseite, Passkey-Seite und seit der achten Prüfung auch die App selbst (`MainActivity`) filtern verdeckte Berührungen (`filterTouchesWhenObscured` am decorView, gilt für die ganze Flutter-Oberfläche samt Dialogen); ab Android 12 blenden sie fremde Overlays aus (`setHideOverlayWindows`). Die Abfrage der Bildschirmsperre ist ein Systemdialog |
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
| Anderes Programm oder eine Webseite schickt dem Port eine eigene Antwort | nichts: die App nimmt nur eine Anfrage mit dem `state` dieser Anmeldung an; andere bekommen 400, der Port bleibt für die echte Rückkehr offen (auch ein fremdes `error` bricht die Anmeldung nicht ab, T3) | `state` |
| Zwischenablage (Verlauf, Clipboard-Manager, andere Programme) | kopierte Passwörter, solange sie drin sind | nach 30 s geleert, wenn noch das Kopierte drin ist; Verlaufsprogramme (z. B. Windows Win+V, KDE Klipper) können es trotzdem behalten – dort den Verlauf ausschalten |
| Bildschirmaufnahme, Bildschirmfreigabe | Windows (ab 10 Version 2004) und macOS: Fenster schwarz, solange der Tresor offen ist (Content Protection). macOS 15 und neuer: manche Aufnahmeprogramme halten sich nicht mehr daran. Linux: keine Möglichkeit | Nicht während einer Freigabe entsperren |
| Rosenweg-Station, jemand anderes setzt sich an eine offene Sitzung | sieht, was offen ist, und kann die gesperrte App wieder entsperren und Bestätigungen (Tresor-Dienst) abschliessen: An der Station genügt die stille Kerberos-Anmeldung als frische Anmeldung, auch nach dem automatischen Sperren (Entscheid 21.12.2026, Stefan: «SSO-Login soll auch gehen und auch vom Passwortmanager genutzt werden»). Die Station-Sitzung ist mit dem AD-Passwort angemeldet, und ihr Bildschirm sperrt mit der Sitzung; wer an die offene Sitzung kommt, hat damit ohnehin den mitreisenden Schlüsselbund | Bildschirmsperre und Zwangsabmeldung der Station (os-stationen) sind hier die eigentliche Sperre; die App sperrt nach Untätigkeit (schützt vor einem Blick, nicht vor jemandem in der Sitzung). Geht Kerberos nicht, frische Anmeldung im Browser (`prompt=login`) |
| Rosenweg-Station: AD-Passwort einer Person bekannt | Das AD-Passwort öffnet authentik (LDAP) **und** den mitreisenden Schlüsselbund auf dem Fileserver – wer beides hat, also an eine Station oder an die Freigabe im internen Netz kommt, öffnet den Tresor. Von aussen (nur authentik) nicht: ohne den Schlüsselbund keine Gerätehälfte | Grenze dieses Wegs (Entscheid 21.12.2026, bequemer als eine Stations-PIN). Wer das nicht will, schaltet in den Einstellungen «persönlich» aus oder entfernt «Rosenweg-Stationen» in der Geräteliste. Passwortwechsel legt den Schlüsselbund beiseite (os-stationen): danach einmal Code oder Freigabe |
| Tastenkürzel der Schnellsuche | holt nur die App nach vorne; gesperrt verlangt sie zuerst das Entsperren | – |

## Gruppentresore (Etappe 2)

| Angreifer / Fall | Was er erreicht | Schutz |
|---|---|---|
| Server trägt ein eigenes Konto als «ausstehend» ein oder tauscht den Schlüssel einer wartenden Person | würde mitlesen, wenn ein Mitglied blind freischaltet | Freischalten nur nach Vergleich des Prüfcodes (beim ersten Mal); bekannte Schlüssel verschlüsselt in der Ablage; gleiche Konto-ID mit anderem Schlüssel wird nie freigeschaltet |
| Server meldet eine Person als «wartend», die niemand eingeladen hat (entferntes Mitglied, Person aus einem anderen Tresor mit schon geprüftem Schlüssel) | bis 0.8.7 schaltete die App jede wartende Person mit geprüftem Schlüssel still frei (achte Prüfung, G1) | seit 0.9.0 automatisch nur mit signierter **Einladung** eines Verwalters, dem die App in genau diesem Tresor vertraut; sonst Prüfcode-Frage mit Warnung «niemand hat eingeladen». Wen man selbst entfernt hat, nimmt die App nie wieder auf (auch nicht von Hand, auch nicht beim Schlüsselwechsel), ausser mit einer späteren Einladung |
| Server schiebt einen selbst erzeugten Tresorschlüssel unter (Zugang mit eigenem Signaturschlüssel) | würde neue Einträge mitlesen | Zugänge sind signiert. Einen Zugang von einem Aussteller, dessen Schlüssel die App noch nicht kennt, öffnet sie erst nach dem Vergleich des Prüfcodes («wartet auf Prüfung», seit der Prüfung 12/2026). Je Tresor merkt sie sich Aussteller und höchste Schlüsselversion: ein anderer Aussteller bei gleicher Version oder eine ältere Version hält den Tresor zu; ein später anderer Schlüssel derselben Konto-ID ebenso. (Früher stand hier, ein untergeschobener Schlüssel fiele auf, weil sich die Einträge nicht öffnen liessen. Das stimmte nicht: Der Server kann die alten Einträge einfach zurückhalten, und neue Einträge entstehen dann unter seinem Schlüssel.) Seit 0.7.1 (N2) zählt «gesehen» nicht mehr als Vertrauen in einen Aussteller; angenommen werden nur geprüfte Aussteller oder derselbe, von dem die App diesen Tresor schon geöffnet hat |
| Entferntes Mitglied schiebt mit dem Server eine neue Schlüsselversion unter (eigener Zugang für die anderen) | bis 0.8.7 nahm die App eine höhere Version von jedem geprüften Aussteller an – das Mitglied hätte alles Neue gelesen (G2) | seit 0.9.0 nur vom selben Aussteller wie bisher oder von jemandem, der nachweislich (Empfängerbindung eines vertrauten Ausstellers) zur Vorversion gehörte; sonst «wartet auf Prüfung». Selbst Entfernte nie |
| Entferntes Mitglied (oder AD-Austritt) | hat den alten Tresorschlüssel und kennt, was es gesehen hat | sofort kein Server-Zugriff; danach Schlüsselwechsel (alle Einträge neu, Version + 1) und Liste «diese Passwörter ändern». **Grenze:** Passwörter, die die Person gesehen hat, schützt nur das Ändern beim Dienst selbst |
| Entferntes Mitglied mit Kopie der Datenbank | könnte Einträge lesen, die bis zum Schlüsselwechsel mit dem alten Schlüssel entstanden | der Wechsel läuft automatisch, sobald ein Mitglied mit Rolle Bearbeiten/Verwalten die App öffnet; bis dahin zeigt der Tresor «Schlüsselwechsel ausstehend» |
| Übernimmt das authentik-Konto eines Mitglieds | kann sich anmelden, aber ohne Passkey/Code nichts öffnen; kann «Konto zurücksetzen» (nur mit frischer authentik-Anmeldung, deren nonce zu genau diesem Vorgang gehört – ein abgegriffenes Zugriffstoken allein genügt nicht) – dann wartet ein **neuer** Schlüssel auf Freischaltung | wer freischaltet, sieht die Warnung «neuer Schlüssel (Konto zurückgesetzt)» und muss den Prüfcode mit der Person vergleichen; der alte persönliche Tresor bleibt in der Datenbank (nicht gelöscht) |
| Übernimmt ein Admin-Konto (technik/Präsident) | kann Gruppentresore und verwaltete AD-Tresore anlegen, aber keinen bestehenden Tresor öffnen; Bestätigungen für den Tresor-Dienst nur zusätzlich mit seinem Kontoschlüssel (siehe unten) | Admin-Rechte sind Server-Verwaltung; neue AD-Verknüpfungen gibt es nur noch als verwaltete Tresore |
| authentik-API liefert falsche oder unvollständige Daten | Abgleich könnte Mitglieder entfernen oder als «ausstehend» eintragen | unvollständige Listen brechen ab; fehlende Gruppe → Tresor übersprungen; fehlen die meisten Konten (falscher `sub`-Modus) → nichts entfernt; neu Eingetragene brauchen Freischalten mit Prüfcode |
| Alle Verwalter weg | Tresor ohne jemanden, der Mitglieder pflegen kann | Server lässt den letzten aktiven Verwalter weder herabstufen noch austreten; App warnt unter zwei Verwaltern. auch der AD-Abgleich lässt den letzten aktiven Verwalter drin (Warnung im Log, Protokolleintrag). **Grenze:** dieser Verwalter behält so Zugriff, auch wenn er in authentik nicht mehr in der Gruppe oder deaktiviert ist – bis ein weiterer Verwalter bestimmt ist und ihn entfernt |
| Server meldet ein eigenes Konto als «aktiv» (oder tauscht den Schlüssel eines aktiven Mitglieds) und verlangt einen Schlüsselwechsel | würde beim Wechsel den neuen Tresorschlüssel bekommen | Beim Wechsel versiegelt die App nur an Mitglieder, deren bisheriger Zugang eine **Empfängerbindung** (Format 2) über genau die gemeldeten Schlüssel trägt, signiert von einem Aussteller, dem die App in genau diesem Tresor vertraut (eigenes Konto, Marke, Kette; K1, seit 0.7.1 N1, seit 0.9.0 G2), oder die eine gültige signierte Einladung für genau diesen Tresor haben. «Geprüft» allein genügt seit 0.9.1 nicht mehr (neunte Prüfung, W1: sonst nahm ein vom Server ausgelöster Wechsel jede geprüfte Person aus einem anderen Tresor mit). Alle anderen lässt sie aus; sie warten danach auf Freischaltung mit Prüfcode, und die App nennt sie in der Meldung zum Wechsel. Bis alle Zugänge im neuen Format sind, werden beim ersten Wechsel mehr Mitglieder ausgelassen als früher (alle mit altem Zugang und nicht geprüftem Schlüssel) |
| Rollback durch den Server | alte Schlüsselversion, alte Mitgliederliste oder alte Ablage | ältere Schlüsselversion: Tresor bleibt zu (siehe oben). Leere, ältere oder veränderte Ablage: seit 0.7.1 (N3) erkennt das jedes Gerät, das schon eine neuere Fassung gesehen hat (lokaler Stand im sicheren Speicher) – Gruppentresore bleiben zu, Warnung, nichts wird still neu angelegt. **Grenze:** ein Gerät ohne lokalen Stand (erstes Gerät, neu installiert, Browserdaten gelöscht, geteiltes Telefon nach Neustart der App) erkennt es nicht; früher führte eine leere Ablage dort zu Prüfcode-Fragen, über die ein Rollback der Schlüsselversion durchging. Seit 0.9.0/0.9.1 liegen in der Ablage auch die Liste der selbst Entfernten (G1) und die ID des persönlichen Tresors (T1): Ein Gerät ohne lokalen Stand, dem der Server eine alte Ablage zurückspielt, vergisst auch diese (siehe «Neunte Prüfung»). Alte Mitgliederliste: **nicht verhindert** |
| Server macht Einträge kaputt oder spielt eine alte Fassung ein | Eintrag lässt sich nicht öffnen bzw. zeigt einen alten Stand | Der Server behält 30 Tage alle Fassungen je Eintrag und dazu immer die jüngste je anderem Schreiber (Konto bzw. Konto am geteilten Telefon), höchstens 200 (seit Migration 009, N6; vorher nur fünf – ein Angreifer mit Schreibrecht konnte die gute Fassung mit fünf Schreibvorgängen verdrängen); die App zeigt sie unter «Frühere Fassungen» und stellt eine davon wieder her, auch bei einem Eintrag, der sich nicht öffnen lässt. Nach einem Schlüsselwechsel ist der Verlauf leer (alte Fassungen gehören zum alten Schlüssel). Ein unlesbarer Tresorname zeigt «Unbekannter Name» statt die App anzuhalten; den Namen des persönlichen Tresors ändert der Server nicht (M1) |
| Server sieht Metadaten | wer in welchem Tresor ist, Rollen, wer wann freigeschaltet hat, Anzahl und Grösse der Einträge | bewusst (Protokoll, Rechteprüfung); Tresornamen und Inhalte bleiben verschlüsselt |

Rollen setzt der Server durch: Lesen = nur lesen; Bearbeiten = Einträge schreiben, Wartende
freischalten, Schlüssel wechseln; Verwalten = zusätzlich Mitglieder, Rollen, Name. Die Krypto
schützt nur «Zugriff ja/nein» – eine Person mit Rolle Lesen hat den Tresorschlüssel und könnte mit
einem eigenen Programm Einträge verschlüsseln; der Server nimmt sie aber nicht an.

## Verwaltete AD-Tresore (Tresor-Dienst)

> **Verwaltete AD-Tresore kann der Tresor-Dienst lesen.** Er hält ihren Schlüssel, damit neue
> Mitglieder der AD-Gruppe ohne Prüfcode unter Mitgliedern Zugang bekommen (nach der Bestätigung
> ihres Schlüssels durch einen Admin) und Austritte sofort einen Schlüsselwechsel auslösen. Für diese Tresore gilt also nicht mehr «nur die Mitglieder können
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
| Server schiebt einen eigenen «Dienst» unter | würde neue Mitglieder mit einem Schlüssel versorgen, den er kennt | Seit 0.7.1 (N2) ist der Schlüssel des einen Tresor-Dienstes in die App eingebaut (Prüfcode `39069 24985 76392 83530 74797 40560`); Zugänge in verwalteten Tresoren gelten nur von ihm, Admins können in der App keinen anderen bestätigen. Vorher galt eine Kette Admin → Dienst, deren Admin-Schlüssel die App beim ersten Mal vom Server übernahm: Ein Server, der Admin und Dienst von Anfang an fälschte, kam durch (und sein Admin galt danach als «gesehen» auch für Gruppentresore) |
| Server legt ein Konto für ein AD-Mitglied an (das noch keins hat) oder schiebt einem neuen Mitglied einen eigenen Schlüssel unter | der Dienst würde dem falschen Schlüssel Zugang geben | **Kein Zugang ohne Bestätigung (H2, behoben 12/2026):** Der Dienst gibt jedem Konto – auch dem ersten Mitglied eines neuen Tresors – erst Zugang, wenn ein Admin dessen Schlüssel bestätigt hat (Fingerabdruck mit der Person verglichen, frische Anmeldung, Signatur mit dem Kontoschlüssel des Admins). Die Signatur prüft der Dienst selbst (Kette Admin → Kontoschlüssel), nicht die Angabe des Servers; eine gefälschte oder auf ein anderes Konto umgehängte Bestätigung zählt nicht. Ausnahme: der Admin, der den Dienst selbst bestätigt hat (seine Signatur über die Dienstschlüssel zeigt, dass sein Schlüssel echt ist). Ein Konto, das der Dienst schon einer anderen Person (`sub`) zugeordnet hat, bekommt nie Zugang. Admins sehen offene Bestätigungen sofort (Signal, Hinweis in der App). **Seit 0.8.5 (sechste Prüfung):** Wem ein neues Konto gehört, sagt nur noch authentik – über die Bindung (ID-Token mit nonce über Konto und Schlüssel), die Dienst und Admin-App selbst prüfen; ein Konto ohne Bindung bekommt nie Zugang |
| Server tauscht den Schlüssel einer Person aus, die der Dienst schon kennt | der Dienst würde dem falschen Schlüssel Zugang geben | Der Dienst merkt sich je Person den Schlüssel, dem er Zugang gab; ein anderer braucht die Bestätigung eines Admins (frische Anmeldung, Fingerabdruck, Signatur). Beim Schlüsselwechsel versiegelt er nur an gemerkte Schlüssel (K1). Die Person sieht in der App «wartet auf Bestätigung durch einen Admin» |
| Server tauscht den Schlüssel eines Admins aus oder liefert einen neuen Admin | würde eigene Bestätigungen ausstellen | Der Dienst verankert Admin-Schlüssel und überschreibt sie nie (seit Migration 009, N4; vorher überschrieb er sie mit dem, was der Server lieferte). Ein neuer Admin-Schlüssel gilt erst, wenn ein schon verankerter anderer Admin ihn bestätigt (Person laut Bindung durch authentik) oder jemand am Dienst `admin-verankern` ausführt (Prüfcode vergleichen); einen **geänderten** ersetzt seit der sechsten Prüfung nur `admin-verankern --ersetzen` am Dienst – bis dahin ALARM. Bestätigungen zählen nur für Schlüssel, um die der Dienst selbst gebeten hat (er merkt sich die Anfrage, nicht der Server). Die Apps brauchen seit N2 keine Admin-Schlüssel mehr |
| Person setzt ihr Konto zurück, weil Code, Passkey oder ein Gerät in fremde Hände geraten sein könnten | wer den **alten** Schlüssel hat, liest verwaltete Tresore weiter, bis ein Admin den neuen bestätigt: Der Dienst entfernt den alten Schlüssel erst mit dieser Bestätigung (sonst könnte jeder, der das Zurücksetzen auslösen kann, einer Person den Zugang nehmen) | Die App sagt das seit der achten Prüfung beim Zurücksetzen und beim Neu-Einrichten («bleiben für Ihren alten Schlüssel offen … melden Sie sich deshalb gleich bei einem Admin»). Admins sehen die offene Bestätigung sofort; bei Verdacht auf Diebstahl zusätzlich die Passwörter der betroffenen verwalteten Tresore ändern |
| authentik-Admin setzt das Passwort einer Person zurück, meldet sich als sie an und macht «Konto zurücksetzen» | neuer Schlüssel für eine bekannte Person | kein automatischer Zugang: der Dienst bittet um Bestätigung; diese kann nur ein Admin geben, der nicht die Person selbst ist, mit frischer Anmeldung und Fingerabdruck-Vergleich (persönlich/Telefon). Die Person selbst sieht den Hinweis, sobald sie die App öffnet. Seit der sechsten Prüfung ist jeder ersetzte Schlüssel einer Person zudem ein ALARM am Dienst, bis `ersatz-quittieren` lief |
| Admin-Konto übernommen (authentik und Passkey/Code des Admins) | kann einen falschen Dienst oder falsche Schlüssel bestätigen | nur mit Kontoschlüssel des Admins **und** frischer authentik-Anmeldung; alles steht im Protokoll (`schluessel_bestaetigt`) und jeder Admin kann widerrufen (seit der achten Prüfung ebenfalls nur mit frischer Anmeldung und Signatur) |
| Dienst-LXC übernommen oder Dienstschlüssel gestohlen | liest alle verwalteten Tresore | Widerruf in der App (Admin, frische Anmeldung und Signatur über Zeit und Dienstschlüssel, seit der achten Prüfung): die Apps nehmen danach nichts mehr vom Dienst an (ein böser Server kann den Widerruf vor den Apps verschweigen; der Dienst selbst merkt sich einen gültigen Widerruf und meldet das Verschweigen als ALARM). Ein Widerruf allein mit dem Zugangstoken eines Admins (z. B. gestohlenes Token) geht seit der achten Prüfung nicht mehr; ein versehentlicher lässt sich – ebenfalls signiert – zurücknehmen. Neu einrichten (`einrichten --ersetzen`) **und eine neue App-Version mit dem neuen Dienstschlüssel ausrollen** (N2); erst damit schalten Mitglieder ihn frei, und der Dienst wechselt alle Tresorschlüssel. Bis dahin bleiben verwaltete Tresore zu. Passwörter, die bis dahin gesehen werden konnten, ändern |
| Server spielt dem Dienst eine leere oder ältere Ablage ein | Dienst «vergisst» verankerte Admins und freigegebene Schlüssel | Seit Migration 009 (N5) hält der Dienst Version und Hash seiner Ablage zusätzlich im Volume (`/daten/ablage-stand.json`). Leer, älter oder verändert → Alarm im Log, keine Zugänge mehr, Healthcheck rot, bis jemand am Dienst `ablage-annehmen` ausführt. **Grenze:** geht das Volume verloren, fehlt der Vergleich |
| Dienst steht still | neue AD-Mitglieder warten, Austritte werden nicht umgeschlüsselt (Server-Zugriff ist trotzdem sofort weg) | Healthcheck im Compose; die App zeigt «wartet auf den Tresor-Dienst» |

### Was ein authentik-Admin weiterhin kann

«authentik ist massgebend» heisst: Wer in authentik Gruppen und Konten verwaltet, bestimmt die
Mitglieder verwalteter Tresore. Ohne Hilfe eines Passwort-Admins kann er

- **eine Person in die AD-Gruppe aufnehmen** (auch sich selbst oder ein Konto, das er
  kontrolliert): sie bekommt Zugang, **sobald ein Admin ihren Schlüssel bestätigt** – der Admin
  vergleicht dabei den Fingerabdruck mit der Person selbst;
- **jemanden aus der Gruppe nehmen**: Zugang weg, Schlüsselwechsel (das ist gewollt).

Nicht mehr möglich (seit 12/2026) ist es, für eine Person, die noch nie Zugang bekam, ein Konto
vorzutäuschen (Passwort zurücksetzen, als sie anmelden, Rosenweg Passwort einrichten) und damit
still Zugang zu bekommen, oder still den Schlüssel einer Person zu ersetzen, der der Dienst schon
Zugang gab: beides braucht die Bestätigung eines Admins mit eigenem Kontoschlüssel, der nicht
die betroffene Person ist. **Grenze:** Ein Admin, der blind bestätigt (ohne Vergleich mit der
Person), gibt den Zugang frei; der Dialog sagt das. Jede automatische
Freigabe steht im Tresorprotokoll (`automatisch_freigegeben`, für alle Mitglieder sichtbar).

### Restrisiken

- **Eingebauter Dienstschlüssel als Prüfcode:** Die App vergleicht den Dienst mit dem
  eingebauten Prüfcode (rund 100 Bit), nicht mit dem vollen Schlüssel. Einen passenden
  Schlüssel nachzubauen bräuchte etwa 2¹⁰⁰ Versuche; der volle Schlüssel lässt sich mit
  `--dart-define=DIENST_SCHLUESSEL=<hex>` einbauen (`tresor-dienst.js pruefcode` gibt ihn aus).
- **Erste Verankerung beim Dienst:** Beim allerersten Lauf ohne Anker übernimmt der Dienst den
  Admin, der ihn bestätigt hat (Prüfcode steht im Log und ist mit dessen App zu vergleichen).
  Admin-Schlüssel, die eine ältere Dienst-Version schon gemerkt hatte, gelten als verankert – auch
  wenn sie damals vom Server stammten (vor N4 überschrieb der Dienst sie). Seit App 0.7.2 prüft
  das jede Admin-App selbst: Der Dienst veröffentlicht die verankerten Admin-Schlüssel signiert
  (Admin-Liste, `docs/krypto.md`), die App vergleicht sie mit dem eigenen Schlüssel und zeigt auf
  der Seite «Tresor-Dienst» ein grünes Häkchen oder eine rote Meldung.
- **Widerruf und Zeitpunkte liefert der Server:** Ein böswilliger Server könnte einen Widerruf
  verschweigen (Unterdrückung eines Widerrufs, siebte Prüfung: weiterhin offen – ein Admin, der
  ablehnt, sieht nicht, ob der Dienst davon erfährt). Seit der achten Prüfung ist ein Widerruf
  signiert (frische Anmeldung, Signatur des Admins über Konto, Zeit und Schlüssel); der Dienst
  prüft ihn gegen seine verankerten Admins, merkt sich einen gültigen Widerruf seiner selbst und
  bleibt widerrufen, auch wenn der Server ihn danach nicht mehr meldet (ALARM
  `widerruf_unterdrueckt`), bis eine gültige Rücknahme mit späterer Zeit vorliegt. Einen Widerruf,
  den der Dienst nie zu sehen bekam, verschweigt der Server weiterhin – und die Apps sehen nur,
  was der Server meldet. Ein unsignierter Widerruf gilt beim Dienst nicht (ALARM
  `widerruf_ungueltig`); die Apps nehmen dann trotzdem nichts vom Dienst an (nur absenken). Den Zeitpunkt einer Anfrage merkt sich der
  Dienst seit N4 selbst.
- **Alte Bestätigungen wiederverwenden (siebte Prüfung):** Der Bestätigungstext eines Admins nennt
  Konto, Schlüssel und sub, aber keine Nonce des Dienstes; ein Server, der eine alte Bestätigung
  aufbewahrt, kann sie später wieder vorlegen. Seit 0.8.7 nützt ihm das für ersetzte Konten und
  Schlüssel nichts mehr (nie wieder angenommen, ALARM `pin_zurueck`), und still ersetzt wird ein Pin
  nur mit einer neueren Bindung. Eine Dienst-Nonce im Bestätigungstext würde auch den Rest schliessen
  (Formatwechsel, nicht in 0.8.7).
- **Rollback der Ablage des Dienstes:** seit N5 erkannt, solange das Volume mit dem lokalen
  Stand erhalten bleibt.
- **Neuer Dienstschlüssel** (`einrichten --ersetzen`): braucht eine neue App-Version (N2).
  Der neue Dienst kennt die früheren Admins nicht als verankert; Mitglieder, die ein anderer Admin
  bestätigt hatte, muss der Admin des neuen Dienstes nochmals bestätigen.
- **Zuordnung Konto ↔ Person (Grenze Erstzuordnung):** Bis 0.8.4 band die Bestätigung zwar den
  `sub` (`kontoschluessel-bestaetigt2`), aber diesen sub zeigte dem Admin **der Server** – ein
  Server, der beim Bestätigen log, bekam so das Konto einer Person (Mallory) einer anderen (Victor)
  zugeordnet, obwohl der Admin den Prüfcode ehrlich mit Mallory verglich (sechste Prüfung, S1).
  Seit 0.8.5 kommt der sub **nur noch von authentik**: Beim Anlegen oder Zurücksetzen holt die App
  ein ID-Token, dessen nonce Konto-ID und Schlüssel nennt (Bindung, `docs/krypto.md`). Dienst und
  Admin-App prüfen es selbst gegen die Schlüssel von authentik (fest eingebauter Aussteller); die
  Admin-App zeigt Name, Benutzername und E-Mail **aus dem Token** gross an und signiert dessen
  sub, der Dienst nimmt den sub nur aus Ablage oder Token. **Was bleibt:**
  - Wer die authentik-Anmeldung einer Person hat (Passwort, Sitzung, authentik-Admin), kann für sie
    ein Konto mit gültiger Bindung anlegen. Zugang gibt es trotzdem erst nach der Bestätigung durch
    einen Admin, der den Prüfcode mit **genau der Person, die die App anzeigt,** vergleicht. Bei
    einer Person mit Pin ersetzt der Dienst den Pin seit 0.8.6 ohne ALARM nur, wenn Bindung (gleicher
    sub) und Bestätigung vorliegen – die Schwelle ist also der Admin mit dem Prüfcode-Vergleich.
    Seit 0.8.7 muss die Bindung zudem nach der des alten Pins ausgestellt sein, und ein einmal
    ersetztes Konto kommt nie mehr zurück (siebte Prüfung).
  - **Zuordnungen von vor 0.8.5** (gemerkte Konten, Pins, Admin-Anker) entstanden mit dem sub des
    Servers. Seit 0.8.6 fordert die App die Bindung für diese Konten nach, und der Dienst prüft sie:
    gleicher sub → nachträglich bestätigt, anderer sub → ALARM `sub_abweichend`. Bis eine Person
    ihre Bindung nachgereicht hat, bleibt ihre alte Zuordnung ungeprüft; `tresor-dienst.js
    bindungen` zeigt, welche das noch sind. Eine Person, deren alte Zuordnung falsch war, reicht nie
    eine passende Bindung nach – das fällt in `bindungen` als dauerhaft «ohne Bindung» auf.
  - Die Web-Oberfläche liefert der Server aus (siehe «Web-Oberfläche»); ein böswilliger Server
    könnte einem Admin im Browser eine falsche Anzeige unterschieben. Bestätigen mit der
    installierten App (Android, Computer) ist darum sicherer.
  - Rotiert authentik seinen Signierschlüssel und entfernt den alten, lassen sich ältere
    Bindungen nicht mehr prüfen: schon zugeordnete Konten betrifft das nicht; ein noch nicht
    zugeordnetes Konto muss die Bindung neu holen (Einstellungen → «Mit authentik verbinden»).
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
- Schwächere Argon2-Parameter kann er der App nicht unterschieben: Sie rechnet nur mit
  mindestens ops 3 und 64 MiB (sonst Fehler, kein Nachweis), ebenso beim Wiederherstellungscode
  (seit der achten Prüfung; vorher nahm die App jede Zahl vom Server, und ein Nachweis mit ops 1
  und 8 KiB hätte die PIN in Sekunden verraten).

| Angreifer / Fall | Was er erreicht | Schutz |
|---|---|---|
| Andere Person am selben Telefon (eigene Anmeldung in Rosenweg Gerät) | nichts: Token und Server zeigen nur ihre eigenen Tresore; die Hülle der ersten Person hängt an deren Konto und PIN | Server prüft Konto und Telefon; Personenwechsel sperrt sofort |
| Jemand am Telefon, während die Person angemeldet ist (sie hat sich nicht abgemeldet) | mit der PIN: öffnet den Tresor; ohne: 5 Versuche, dann gesperrt | Automatisch sperren wie sonst; abmelden in Rosenweg Gerät sperrt sofort und blendet die App aus |
| Telefon gestohlen, gerootet | ohne PIN nichts (5 Versuche über den Server); die Serverhälfte braucht ausserdem ein gültiges Token der Anlage (Telefon muss dort als geteiltes Telefon bekannt sein) | Telefon an der Anlage sperren; Gerät in den Einstellungen entfernen |
| Wer die PIN kennt (zugeschaut) und ein Telefon mit eingerichteter PIN in der Hand hat, auf dem die Person angemeldet ist | öffnet den Tresor | nicht verhindert – wie beim persönlichen Handy die Grenze. Abmelden in Rosenweg Gerät beendet die Möglichkeit |
| Token der Anlage abgegriffen (300 s) oder Anlage (PBX) böswillig | Liste der Umschläge, Geräteliste, PIN-Versuche (zählen mit), Freigabe-Anfragen. **Schreiben** (Einträge, Anhänge, Papierkorb) seit Migration 009 (N6) und **Gerät entfernen** seit der achten Prüfung (A3; vorher auch das Gerät der Person auf einem anderen Telefon, ohne PIN) nur noch in einer Sitzung, die aus einem richtigen PIN-Nachweis entstand (30 min ab letzter Nutzung, höchstens 12 h, an Konto, Telefon und Anmeldung gebunden); vorher konnte die Anlage mit einem selbst ausgestellten Token Einträge überschreiben oder in den Papierkorb legen | Der Server lässt mit diesem Token nur eine feste Liste von Endpunkten zu (Allowlist, H3, seit 12/2026) – alles andere, auch künftig neue Endpunkte, ist gesperrt: nie Admin, kein Zurücksetzen, kein Entsperren mit dem Konto, keine Bestätigungen, keine Tresor- oder Mitgliederverwaltung, kein Schlüsselwechsel, kein Tresor-Dienst, kein Abgleich; Geräte nur Art `geteilt`, entfernen nur das Gerät dieses Telefons; Ersetzen einer PIN nur mit frischer authentik-Anmeldung |
| Andere App auf dem Telefon will ein Token | nichts: Rosenweg Gerät gibt `passwort_token` nur an `ch.rosenweg4303.passwort` mit derselben Signatur | Signatur-Berechtigung `ch.rosenweg4303.permission.ANLAGE` und Paketprüfung im `AnlageProvider` |
| Fremde App belegt auf einem **persönlichen** Handy die Authority `ch.rosenweg4303.telefon.anlage` (gibt sich als Rosenweg Gerät aus) | nichts: die App bleibt im normalen Modus (Bildschirmsperre) und ruft den falschen Provider nie auf | Seit der achten Prüfung (B-2) gilt der Provider nur, wenn er zum Paket `ch.rosenweg4303.telefon` gehört und genau mit dem Schlüssel von Rosenweg Passwort signiert ist (`AnlagePruefung.kt`, auch vor jedem Token-Abruf). **Vorher** genügte, dass es die Authority gab: Die fremde App schaltete die Passwort-App auf «geteiltes Telefon» (PIN statt Bildschirmsperre, Token und Personenwechsel von ihr) |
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
  ein fremdes Token oder Thema an sein Gerät meldet). Das FCM-Token kommt beim Melden von den
  anderen Geräten **desselben Kontos** weg (seit der achten Prüfung, A5: vorher von allen Konten –
  wer ein fremdes Token kannte, nahm es so dem anderen Konto weg und schaltete dessen Signale ab);
  tote Tokens löscht der Server.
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

### Mail-Hinweis bei offenen Bestätigungen (0.8.8)

Zusätzlich zu den Signalen bekommen Admins eine Mail, wenn eine Bestätigung wartet
(`server/lib/mailhinweis.js`). Inhalt nur Art (feste Liste) und Name der betroffenen Person plus
Link – **nie** Prüfcode, Schlüssel, Tresornamen oder Gruppen: Wer die Mail liest (Postfach, Mailserver
unterwegs), erfährt, dass eine Person einen Schlüssel bestätigt haben möchte, mehr nicht. Bestätigt
wird weiter nur in der App mit Prüfcode-Vergleich und frischer Anmeldung.

- **Empfänger** aus dem authentik-Abgleich (sub → E-Mail, aktiv, Admin-Gruppe), nie aus Client-Angaben
  oder dem Access-Token. Abmelden je Konto (`konto.mail_hinweis`).
- **Versand** über die Haupt-API (`POST /api/intern/passwort/mail-hinweis`, nur `https://`, eigenes
  Dienst-Token `PASSWORT_MAIL_TOKEN`). Die Haupt-API schreibt den Text selbst, lässt im Namen nur
  Buchstaben/Leerzeichen/`-`/`'` stehen und sendet nur an aktive Personen ihrer Admin-Gruppen, mit
  Grenzen je Empfänger und insgesamt. Wer das Token hat, kann damit höchstens diese feste Mail an
  Admins auslösen (Belästigung, Phishing-Versuch mit einem Namen ohne Link) – nicht an Dritte, nicht
  mit eigenem Text.
- **Menge:** eine Mail beim Entstehen, höchstens 3 Erinnerungen (24 h, dann alle 3 Tage). Ein
  böswilliger Tresor-Dienst oder jemand, der viele Bestätigungen anfragen lässt, löst höchstens so
  viele Mails aus, wie es offene Bestätigungen gibt (gebündelt je Lauf), begrenzt von der Haupt-API.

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

## Sicherheitsprüfung 12/2026

Eine Prüfung im Dezember 2026 hat folgende Funde ergeben; behoben in App 0.6.1, Server mit
Migration 007. Die Nachprüfung (unten) fand bei K1, H1 und T6 Wege um diese Fixes herum. Jeder Fund hat einen Regressionstest, der vor dem Fix fehlschlug
(`server/test/sicherheit.test.js`, `server/test/dienst.test.js`, `app/test/sicherheit_test.dart`,
`app/test/autofill_test.dart`, `app/test/desktop_test.dart`, Kotlin-Tests in
`app/android/autofill-logik`).

| Fund | Was ging | Jetzt |
|---|---|---|
| K1 | Beim Schlüsselwechsel versiegelte die App (und der Dienst) an jedes Konto, das der Server als aktives Mitglied meldete | nur an geprüfte bzw. nachweislich vertraut freigeschaltete Schlüssel (App) bzw. an gemerkte (Dienst); die anderen werden ausgelassen und warten auf Freischaltung. Der Server nimmt ausgelassene Mitglieder nur mit dieser Liste an (`ausgelassen`). Umgehung N1 (Signatur band den Empfängerschlüssel nicht) siehe unten |
| H1 | Zugänge von unbekannten Ausstellern öffnete die App still («gesehen»); ältere Schlüsselversionen auch | unbekannter Aussteller: «wartet auf Prüfung» mit Prüfcode; verwaltete Tresore immer mit der Kette Admin → Dienst (seit 0.7.1: eingebauter Dienstschlüssel); je Tresor Aussteller und höchste Version in der Ablage (Rollback und Ausstellerwechsel halten den Tresor zu). Umgehungen N2 (TOFU-Admin) und N3 (leere Ablage) siehe unten |
| H2 | Der Tresor-Dienst gab einem Konto mit dem `sub` eines AD-Mitglieds beim ersten Mal ohne Rückfrage Zugang | nur nach Bestätigung durch einen Admin, deren Signatur der Dienst selbst prüft (siehe Tresor-Dienst) |
| H3 | Das Token der Anlage (geteilte Telefone) war über eine Sperrliste begrenzt | Allowlist: nur ausdrücklich erlaubte Endpunkte |
| M1 | Name des persönlichen Tresors änderbar, kaputter Name hielt die App an, kein Weg zurück bei kaputten Einträgen, «Konto zurücksetzen» mit jedem Zugriffstoken | persönlicher Name fest; «Unbekannter Name»; Verlauf der letzten fünf Fassungen mit Wiederherstellen; Zurücksetzen nur mit frischer Anmeldung (nonce je Vorgang, einmal verwendbar) |
| M2 | Der grosse JSON-Parser (Schlüsselwechsel, bis 50 MB) lief für jede Anfrage, auch ohne Anmeldung | nur auf der Route des Schlüsselwechsels, nach der Anmeldung; sonst 256 kB |
| T1 | Beliebig viele Signal-Karten je Konto | höchstens 20 je Konto (die älteste fällt weg) |
| T2 | Zustellungs-Token: erst bei anderen Geräten gelöscht, dann der Besitz geprüft | erst Besitz prüfen, dann ändern |
| T3 | Der Rücksprung auf dem Computer (127.0.0.1) nahm die erste passende Anfrage, auch mit fremdem `state` | nur mit dem `state` dieser Anmeldung; fremde Anfragen bekommen 400, der Port bleibt offen |
| T4 | Autofill füllte auch versteckte Felder und Seiten ohne https | nur sichtbare Felder; ohne https (oder unbekanntem Schema, Android vor 9) nur Einträge mit genau dieser gespeicherten `http://`-Adresse. Seit 0.7.1 zusätzlich eine Heuristik gegen per CSS versteckte Felder (siehe Nachprüfung) |
| T6 | Der Rücksprung der Android-Anmeldung lief über ein eigenes Schema, das jede App anmelden kann (PKCE schützt den Code, nicht die Rückkehr) | geprüfter App-Link `https://passwort.rosenweg4303.ch/app-anmeldung` (`assetlinks.json` mit dem Rosenweg-Zertifikat, `autoVerify`). Bis 0.7.0 nur, wenn der Server `OIDC_APP_RUECKSPRUNG` meldete (ein böser Server konnte auf das Schema zurückstufen); seit 0.7.1 fest in der App. Das Schema bleibt im Manifest registriert (siehe Nachprüfung) |
| Betrieb | Port 3000 auf allen Adressen von CT 152 | nur auf der Adresse, über die edge-traefik ihn erreicht (`PASSWORT_BIND`, Vorgabe 100.64.2.65) |

## Nachprüfung 12/2026 (App 0.7.1, Server mit Migration 009)

Am 22.12.2026 wurden die Fixes der Prüfung nachgeprüft, mit dem Bedrohungsmodell «Server, Anlage
(PBX) und Netz können böswillig sein; vertraut wird den Apps, dem Krypto-Paket und dem von einem
Admin bestätigten Tresor-Dienst». Die Angriffe sind als Regressionstests im Repo
(`app/test/nachpruefung_test.dart` N1–N3, `server/test/nachpruefung-dienst.test.js` N4, N5, N7,
`server/test/nachpruefung-telefon.test.js` N6); sie gelangen vor den Fixes und scheitern jetzt.

| Fund | Schwere | Was ging | Stand | Was bleibt |
|---|---|---|---|---|
| N1 | hoch | K1-Umgehung: Die Zugangssignatur band den Empfängerschlüssel nicht. Tauschte der Server den Schlüssel eines Mitglieds, bevor der Wechselnde ihn je gesehen hatte, galt der alte, echte Zugang als «vertraut signiert» und der Server bekam den neuen Tresorschlüssel | **behoben**: Zugang Format 2 mit Empfängerbindung (`docs/krypto.md`), App und Dienst; beim Wechsel zählen nur geprüfte Schlüssel oder eine gültige Bindung von einem geprüften oder dem eigenen Schlüssel | Zugänge im alten Format: Diese Mitglieder werden beim ersten Wechsel ausgelassen (Prüfcode nötig), bis sie neu freigeschaltet sind. Ein Server kann die Bindung weglassen und so nur Auslassungen erzwingen |
| N2 | hoch | H1-Umgehung: Den Admin der Kette Admin → Dienst übernahm die App beim ersten Mal vom Server (TOFU). Ein Server mit gefälschtem Admin und Dienst öffnete einen verwalteten Tresor still und las neue Einträge; der Admin galt danach als «gesehen» und öffnete auch Gruppentresore | **behoben**: Dienstschlüssel fest in der App (Prüfcode, per `--dart-define` überschreibbar), kein TOFU mehr; «gesehen» zählt nie als Aussteller-Vertrauen | Pin über den Prüfcode (~100 Bit) statt den vollen Schlüssel. Neuer Dienstschlüssel = neue App-Version. Widerruf meldet der Server (kann ihn verschweigen) |
| N3 | hoch | H1-Rollback über die Ablage: Server liefert eine leere Ablage; danach fragte die App nach dem Prüfcode eines echten Ausstellers, und mit der Bestätigung ging auch ein zurückgespielter, älterer Tresorschlüssel durch | **behoben** für Geräte mit lokalem Stand: Version und Hash der Ablage im sicheren Speicher; leer/älter/verändert/unlesbar → Gruppentresore zu, Warnung, keine stille Neuanlage, Annehmen nur ausdrücklich | **Restrisiko:** Erstes Gerät, neu installierte App, gelöschte Browserdaten, geteilte Telefone (Stand nur im Arbeitsspeicher) und Computer ohne Schlüsselbund erkennen es nicht |
| N4 | kritisch | Der Tresor-Dienst überschrieb gemerkte Admin-Schlüssel mit dem, was der Server lieferte, und nahm den Zeitpunkt «angefragt» vom Server. Ein Server konnte so einen eigenen Admin-Schlüssel unterschieben und damit beliebige Konten bestätigen | **behoben**: Admin-Anker werden nie überschrieben; neue/geänderte nur mit Bestätigung eines verankerten anderen Admins oder `admin-verankern` am Dienst; der Dienst merkt sich seine Anfragen selbst | Erste Verankerung (ohne jeden Anker) übernimmt den Admin, der den Dienst bestätigt hat. Anker aus älteren Dienst-Ablagen werden übernommen, auch wenn sie damals vom Server stammten – seit App 0.7.2 prüft das jede Admin-App selbst (signierte Admin-Liste, grünes Häkchen auf der Seite «Tresor-Dienst») |
| N5 | hoch | Leere oder alte Ablage des Dienstes: er vergass Anker und Freigaben und fragte neu an | **behoben**: lokaler Stand im Volume, Alarm und Stopp der Zugangsvergabe | Ohne Volume (neu aufgesetzt) kein Vergleich |
| N6 | mittel | (a) Verlauf nur fünf Fassungen: wer schreiben darf (auch die Anlage mit einem Token), verdrängte die gute Fassung. (b) Mit einem Token der Anlage ging Schreiben ohne PIN | **behoben**: (a) 30 Tage alles plus jüngste je Schreiber, höchstens 200; (b) Schreiben mit Anlage-Token nur in einer PIN-Sitzung, auch für Anhänge und Papierkorb | (a) Ein Schreiber mit Recht kann weiterhin überschreiben; nach 30 Tagen bleibt von ihm nur die jüngste Fassung je Schreiber. Nach einem Schlüsselwechsel ist der Verlauf leer. (b) **Präzisiert in der dritten Prüfung:** Die PIN-Sitzung schützt gegen ein Token der Anlage *ohne* PIN. Die Anlage selbst kennt aber die PIN (Rosenweg Gerät legt sie dort ab) und hält das Token: Eine böswillige Anlage kann damit eine Sitzung holen und schreiben – ohne dass jemand am Telefon etwas tut. Gegen eine böswillige Anlage schützt (b) nicht |
| N7 | mittel | Der Dienst nahm fremde Zugänge zu verwalteten Tresoren von jedem Mitglied an | **behoben**: nur von Konten, denen er mit genau diesem Schlüssel Zugang gab, oder deren Schlüssel ein verankerter Admin auf seine Anfrage bestätigt hat (nach einem neuen Dienstschlüssel) | – |
| T4 | Hinweis | Per CSS versteckte Felder (1 px, ausserhalb, durchsichtig) füllte Autofill trotz `sichtbar` | **teilweise**: Heuristik über ViewStructure: Grösse ≤ 1 px, ganz links ausserhalb, Deckkraft 0 (auch geerbt), HTML `hidden`, `aria-hidden="true"`, `style` mit `display:none`/`visibility:hidden`/`opacity:0` | CSS aus Stylesheets (Klassen) und Überdecken durch andere Elemente sieht der Autofill-Dienst nicht; Chrome reicht nicht alle Attribute weiter. Gegen eine gezielt gebaute Seite ist das keine Garantie |
| T5 | Hinweis | Token der Anlage wurden über die E-Mail einer Person zugeordnet (`anlage.js`), und Nutzer können die E-Mail in authentik selbst ändern | **teilweise**: Schickt die Anlage den Claim `sub`, muss die Person zu `sub` **und** E-Mail passen | Ohne `sub`-Claim (heutige Anlage) gilt weiter die E-Mail. Empfehlung: Anlage um `sub` ergänzen und in authentik das Ändern der E-Mail durch Nutzer abschalten (betrieb/AUSROLLEN.md) |
| T6 | Hinweis | Der App-Link hing an der Server-Konfiguration (`appRuecksprung`) | **behoben**: fest in der App | Das eigene Schema bleibt im Manifest registriert (ältere Anmeldungen, die noch darauf zurückkehren). **Nächster Schritt:** in einer späteren Version entfernen |

**Nachtrag App 0.7.2 (Migration 010):** Den Rest von N4 («Anker aus älteren Ablagen prüfen») musste
ein Admin bisher von Hand prüfen: `tresor-dienst.js admins` zeigt die eigenen Prüfcodes der
verankerten Admins, die mit «Mein Prüfcode» in deren App zu vergleichen waren – leicht zu
verwechseln mit dem Prüfcode des Tresor-Dienstes (ist passiert). Jetzt veröffentlicht der Dienst
die Anker signiert (Admin-Liste, `docs/krypto.md`), und die App jedes Admins prüft Signatur
(gegen den eingebauten Dienstschlüssel) und eigenen Schlüssel selbst: grün «richtig hinterlegt»,
rot bei anderem Schlüssel, fehlendem Anker, fehlender oder falscher Signatur. Tests:
`app/test/admin_liste_test.dart`, `server/test/admin-liste.test.js` (gemeinsamer Testvektor).

Zusätzlich: Ein Anhang mit unlesbarem Kopf zählt beim Neu-Verschlüsseln nicht mehr als offen,
sondern erscheint als «unlesbar» mit Löschknopf (er wird nicht automatisch gelöscht).

## Dritte Prüfung 12/2026 (App 0.7.3, Server mit Migration 011)

Eine dritte Prüfung von `main` (97f843d) hat mit demselben Bedrohungsmodell (Server, Anlage und
Netz können böswillig sein; vertraut wird den Apps, dem Krypto-Paket und dem Tresor-Dienst, dessen
Prüfcode fest in der App steht) neue Umgehungen gezeigt. Die PoCs sind als Regressionstests im Repo
(`server/test/pruefung3.test.js` D1–D2, A1, V1, V2, Admin-Liste; `app/test/pruefung3_test.dart` E1,
A1, V2; `app/test/admin_liste_test.dart` veraltete Liste); vor den Fixes gelangen sie, jetzt
scheitern sie.

| Fund | Schwere | Was ging | Stand | Was bleibt |
|---|---|---|---|---|
| D1 | hoch | Der Tresor-Dienst entfernte und wechselte nur anhand der Mitgliederliste des Servers. (a) Verschwieg der Server ein Mitglied, das die AD-Gruppe verlassen hatte, wechselte der Dienst nie. (b) Ignorierte der Server das Entfernen, bekam der Ausgetretene den **neuen** Schlüssel | **behoben**: Der Dienst merkt sich je Tresor in seiner Ablage, wem er Zugang gab; wer davon nicht mehr in der AD-Gruppe ist, löst Entfernen und Wechsel aus, egal was der Server meldet. Den neuen Schlüssel bekommen nur (AD-Gruppe ∩ gemerkte Konten mit gemerktem Schlüssel) und der Dienst; meldet der Server einen Ausgetretenen als aktiv: Alarm im Log, ausgelassen. Gelingt der Wechsel nicht (Server spielt nicht mit), gibt der Dienst in diesem Tresor niemandem mehr Zugang | Ein Server, der den Wechsel verweigert, hält den alten Schlüssel am Leben (Verfügbarkeit, nicht Vertraulichkeit neuer Zugänge): Was bisherige Mitglieder danach schreiben, ist mit dem alten Schlüssel verschlüsselt. Der Alarm steht im Log des Dienstes. Beim ersten Lauf nach dem Update übernimmt der Dienst die gemerkten Konten einmal aus der Mitgliederliste des Servers |
| E1 | mittel | Die App nahm beim Wechsel nach dem Entfernen alle aktiven Mitglieder aus der Liste des Servers; meldete er den Entfernten weiter als aktiv, bekam dieser den neuen Schlüssel | **behoben**: Die App nimmt den gerade Entfernten und alle, die der Server als entfernt meldet, nie auf; meldet der Server einen davon als aktiv, bricht sie mit Meldung ab. Ob gewechselt wird, entscheidet die App selbst (war das Mitglied aktiv?), nicht `wechselNoetig` des Servers | Verweigert der Server den Wechsel, bleibt der alte Schlüssel (wie D1) |
| D2 | mittel/hoch | Der Dienst merkte sich keine höchste Schlüsselversion: Der Server spielte ihm seinen alten Zugang (Version 1) vor, und ein neues Mitglied bekam den alten Schlüssel, den ein Ausgetretener kennt | **behoben**: Je Tresor höchste Version und Fingerabdruck des Schlüssels in der Ablage; ältere oder abweichende Zugänge: Alarm, nicht angenommen. Einen gemerkten Tresor «neu einrichten» lehnt er ab | Die Ablage selbst ist gegen Rollback über den lokalen Stand geschützt (N5); ein neu aufgesetzter Dienst ohne Volume hat keinen Vergleich |
| A1 | mittel | Der Inhalt eines Anhangs war nicht an den Kopf gebunden: Ein Ex-Mitglied kannte den Dateischlüssel und konnte den Inhalt austauschen, wenn der Server nicht neu verschlüsseln liess | **behoben**: Kopf v2 enthält BLAKE2b-256 des Inhalt-Umschlags und die Schlüsselversion beim Erstellen; geprüft beim Öffnen. Ein Wechsel mit Entfernten setzt im Kopf `ersetzen`; App und Dienst verschlüsseln dann neu, unabhängig von der Markierung des Servers. Ersetzen nur für markierte Anhänge | Köpfe v1 (vor 0.7.3) haben keinen Hash: bis zum nächsten Neu-Verschlüsseln kein Schutz gegen ausgetauschten Inhalt – und tauscht ein Ex-Mitglied mit dem Server den Inhalt aus, bevor neu verschlüsselt ist, übernimmt das Neu-Verschlüsseln den falschen Inhalt. Ein Server kann Anhänge weiter verschwinden lassen oder gelöschte zurückbringen (kein Rollback-Schutz) |
| V1 | mittel | Papierkorb hin und zurück erhöhte die Version und machte den Löschenden zum Autor, ohne Verlaufsfassung: Die gute Fassung zählte danach als seine und fiel aus «jüngste je Schreiber» | **behoben**: Papierkorb und Schlüsselwechsel ändern den Inhalts-Autor (`geaendert_von`, `geaendert_ueber`) nicht mehr; die jüngste Fassung je echtem Autor bleibt | Wer schreiben darf, kann weiter überschreiben; nach 30 Tagen bleibt je Autor nur die jüngste Fassung |
| V2 | mittel (Insider) | Ein Mitglied mit «bearbeiten» konnte freiwillig wechseln, alle anderen (auch Verwalter) auslassen und so aussperren; der Verlauf wurde gelöscht | **behoben**: Freiwilliger Wechsel nur mit *Verwalten*; nach dem Entfernen darf jedes schreibende Mitglied den offenen Wechsel machen, aber keine Verwalter und keine Mitglieder mit Empfängerbindung auslassen. Frühere Fassungen werden umgeschlüsselt statt gelöscht | Ein Verwalter kann weiterhin jeden auslassen (er kann ohnehin entfernen). Apps vor 0.7.3 können keinen Wechsel mehr machen, sobald es frühere Fassungen gibt (409 `verlauf_geaendert`) |
| Niedrig | – | Ersetzen ging für jeden Anhang; Markierung nach `erstellt ≤ Entfernen`; Quote zählte nur den Inhalt | **behoben**: Ersetzen nur markierter Anhänge; markiert wird alles mit älterer Schlüsselversion; «Passwörter ändern» nennt alle Einträge des alten Schlüssels; Quote zählt den Kopf mit | – |
| T6-Nachtrag | Hinweis | Issuer und Client der Anmeldung kamen aus `/konfiguration` des Servers | **behoben** in den Apps (Android, Computer): fest eingebaut, per `--dart-define` (OIDC_ISSUER, OIDC_CLIENT_ID, OIDC_SCOPES) überschreibbar | Die Web-Oberfläche kommt vom Server und nimmt weiter dessen Angaben (sie vertraut ihm ohnehin) |
| N4-Präzisierung | Hinweis | Ohne jeden Anker verankerte der Dienst den Admin, der ihn bestätigt hatte (Vertrauen beim ersten Mal) | **behoben**: Ohne Anker verankert er niemanden und gibt keine Zugänge, bis `admin-verankern` am Dienst lief. Der Dienst auf CT 153 hat schon Anker; für ihn ändert sich nichts | Ein neu aufgesetzter Dienst braucht nach dem Bestätigen einmal `admin-verankern` |
| Admin-Liste | Hinweis | Ein Server konnte eine ältere, echt signierte Admin-Liste ausliefern | **behoben**: Die App merkt sich die höchste Version im sicheren Speicher (wie N3) und zeigt eine ältere rot als «Veraltete Liste»; der Dienst signiert immer über der höchsten selbst vergebenen Version | Erstes Gerät / neu installiert: kein Vergleich (wie N3) |
| N6b | Hinweis | Doku zu optimistisch (siehe N6 oben, präzisiert) | Doku korrigiert | `GET /geraete` mit Anlage-Token liefert weiterhin Angaben aller Geräte des Kontos (nicht umgesetzt) |

## Vierte Prüfung 12/2026 (App 0.8.3, Server ohne neue Migration)

Eine vierte Prüfung von `main` (4a9f631) hat mit PoCs gezeigt, dass die Fixes D1/D2 im
Tresor-Dienst wieder umgehbar waren – jedes Mal an einer Stelle, an der der Dienst eine Angabe des
Servers als Entscheidungsgrundlage nahm. Statt einer weiteren Einzelkorrektur hat die
Entscheidungslogik jetzt **eine Invariante** (oben in `server/lib/tresordienst.js`):

> Wer den Schlüssel eines verwalteten Tresors bekommt oder behält, entscheidet der Dienst nur aus
> **authentik** (aktiv und in der AD-Gruppe, geprüft über den sub, den *er selbst* zum Konto
> gemerkt hat) und **seiner eigenen Ablage** (gemerkte Konten je Tresor, Schlüssel-Pin je Person,
> höchste Version mit Fingerabdruck). Alles vom Server ist Transport: Schlüssel und Zugänge prüft
> er kryptografisch, Listen (Mitglieder, Konten, `wechselNoetig`, Markierungen) sind nur ein
> Hinweis, dass es etwas Neues gibt – sie können einen Wechsel zusätzlich auslösen, aber nie einen
> verhindern oder jemanden aufnehmen.

Daraus folgt: **Austritt** = gemerktes Konto, dessen gemerkter sub laut authentik nicht mehr in der
Gruppe ist, oder das der Server unter einem anderen sub führt (ALARM) → Wechsel mit Entfernten;
den neuen Schlüssel bekommen nur gemerkte Konten in der Gruppe mit gemerktem Schlüssel und der
Dienst. **Fremde Zugänge** nur von in diesem Tresor gemerkten Konten in der Gruppe; Version und
Fingerabdruck erst nach gelungenem Wechsel merken. **Im Zweifel** (authentik liefert die gemerkten
Personen grossteils nicht) tut er nichts, statt mit weniger Prüfung weiterzumachen.

Die PoCs sind als Regressionstests im Repo (`server/test/pruefung4.test.js` P4-1 bis P4-4,
`app/test/pruefung4_test.dart` E1-Rest, P4-4, Ersetzen nach Neustart); vor den Fixes gelangen sie,
jetzt scheitern sie.

| Fund | Schwere | Was ging | Stand | Was bleibt |
|---|---|---|---|---|
| P4-1 | hoch | Ob der Dienst überhaupt prüfte (`vertrauen`), hing an der Kontoliste des Servers: Mit 40 Schein-Konten ohne authentik-Person schaltete der Server die Prüfung ab, der Wechsel lief ohne AD-Abgleich, und eine Ausgetretene bekam den **neuen** Schlüssel | **behoben**: Der Zweifel zählt nur gemerkte Personen (eigene Ablage), die in authentik fehlen. Im Zweifel nichts (kein Wechsel, keine Freigabe), ALARM, Healthcheck rot. Einen Wechsel ohne AD-Abgleich (`sollIds = null`) gibt es nicht mehr | Fehlt wirklich mehr als die Hälfte der gemerkten Personen in authentik (Massenlöschung), bleibt der Dienst stehen, bis das geklärt ist |
| P4-2 | hoch | Austritt und «Wechsel offen» prüfte der Dienst über die Zuordnung Konto → sub des Servers: Ordnete der Server das Konto einer Ausgetretenen einer anderen AD-Person zu (und verschwieg sie in der Mitgliederliste), wechselte er nie, und neue Mitglieder bekamen den alten Schlüssel | **behoben**: Austritt über den gemerkten sub; ein Konto, das der Server unter einem anderen sub führt als gemerkt, gilt als ausgetreten (ALARM) und bekommt nichts | Die **erste** Zuordnung eines neuen Kontos (vor der ersten Freigabe) kommt weiter vom Server, abgesichert durch die Bestätigung des Schlüssels durch einen Admin (siehe Restrisiken oben) |
| P4-3 | mittel/hoch | Fremde Zugänge nahm der Dienst von jedem Konto aus seiner globalen Freigabeliste an – auch von einer Ausgetretenen – und merkte sich die höhere Version sofort. Mit dem Server: Dienst schlüsselte mit ihrem Schlüssel um (ihre Einträge wären gelandet), scheiterte der Wechsel, hielt er danach den echten Schlüssel für einen Rollback und sperrte sich aus | **behoben**: fremde Zugänge nur von Konten, die in diesem Tresor gemerkt und laut authentik in der Gruppe sind (unbekannter Tresor nach neuem Dienstschlüssel: Konto in der Gruppe mit gemerktem oder bestätigtem Schlüssel); Version und Fingerabdruck erst nach gelungenem Wechsel. Bei Austritten wechselt er mit Entfernten | Ein Mitglied in der Gruppe kann (mit dem Server) dem Dienst einen eigenen Schlüssel mit eigenen Einträgen unterschieben; der Dienst wechselt sofort weg. Schreiben kann das Mitglied ohnehin |
| P4-4 | mittel (DoS) | Eine unlesbare frühere Fassung (oder ein unlesbarer Eintrag, Anhang-Kopf), von einem Insider angelegt, liess jeden Wechsel scheitern – im Dienst wie in der App. Nach dem Austritt blieb der alte Schlüssel in Gebrauch, und es gab keine neuen Zugänge | **behoben**: Unlesbares geht als `verwerfen` mit: Fassungen und Anhänge löscht der Server, ein unlesbarer aktueller Eintrag bekommt einen Platzhalter mit dem neuen Schlüssel und liegt danach im Papierkorb (seine lesbaren Fassungen bleiben). Protokoll `beim_wechsel_verworfen`; App und Dienst nennen jedes verworfene Stück | Wer den Wechsel macht, kann so auch Lesbares als «unlesbar» verwerfen (nach dem Entfernen jedes Mitglied mit Schreibrecht); das steht im Protokoll. Ein böser Server kann ohnehin löschen |
| E1-Rest | mittel | Die App entschied «war aktiv» nach der Mitgliederliste des Servers; log er dort und bei `wechselNoetig`, wechselte sie still nicht | **behoben**: Nach dem Entfernen wechselt die App immer (auch wenn nur noch die entfernende Person übrig ist); meldet der Server «kein Wechsel nötig», zeigt sie das als Warnung im Ergebnis | Verweigert der Server den Wechsel, bleibt der alte Schlüssel (sichtbarer Fehler) |
| Niedrig | – | (a) Die App merkte sich «Anhänge ersetzen» nur im Speicher: nach einem Neustart oder auf einem anderen Gerät zählte nur noch die Markierung des Servers. (b) Der Dienst hielt das Ersetzen für erledigt, wenn der Server auf «ersetzen» 404 antwortete | **behoben**: (a) Die App prüft die Köpfe jedes Gruppentresors einmal je Start und Schlüsselversion selbst (`ersetzen` im Kopf). (b) 404 zählt nicht als erledigt; der nächste Lauf holt die Liste neu und prüft die Köpfe | Ein Server, der Anhänge verschwinden lässt, bleibt möglich (kein Rollback-Schutz für Anhänge) |

**Ablage:** Format unverändert. Die gemerkten subs je Konto stehen seit 0.7.3 in der Ablage
(`tresore[<id>].konten`); eine Ablage von vor 0.7.3 (`konten` fehlt) übernimmt der Dienst jetzt
aus der eigenen Freigabeliste, soweit die Person laut authentik in der Gruppe ist – nicht mehr aus
der Mitgliederliste des Servers.

## Fünfte Prüfung 12/2026 (App 0.8.4, Server ohne Migration)

Eine fünfte Prüfung von `main` (79188fb) hat gezeigt, dass die Invariante der vierten Prüfung an
vier Stellen nicht galt: Der Dienst nahm die **AD-Gruppe** eines Tresors vom Server, glaubte nach
einem gescheiterten Speichern noch dem alten Schlüssel, nahm bei bekannten Tresoren fremde
Schlüssel an, und mehrere Zustände, in denen er nichts tun konnte, blieben **still**. Die
Invariante (oben in `server/lib/tresordienst.js`) ist ergänzt:

> Die AD-Gruppe gehört zur Ablage des Dienstes (`tresore[<id>].gruppe`), wie Version,
> Fingerabdruck und Konten. Freigaben nur mit genau dem gemerkten Schlüssel. Bekannte Tresore
> wechselt nur der Dienst selbst. Was ihn am Arbeiten hindert, ist ein ALARM mit rotem
> Healthcheck – nie still.

Die PoCs sind als Regressionstests im Repo (`server/test/pruefung5.test.js` A–F plus Übergang,
Erstzuordnung, `zweifel-bestaetigen`; `app/test/pruefung5_test.dart` für die Grenze in der App);
vor den Fixes gelangen sie, jetzt scheitern sie.

| Fund | Schwere | Was ging | Stand | Was bleibt |
|---|---|---|---|---|
| A | hoch | `adGruppe` kam vom Server und bestimmte, wer in die Gruppe gehört, wer ausgetreten ist, von wem ein fremder Zugang zählt und welche Personen beim Übergang übernommen werden. Ein Server, der den Tresor «r1» als «alle» meldete, gab allen aus «alle» mit gemerktem Schlüssel den echten Schlüssel von «r1»; mit einer Gruppe, in der eine Ausgetretene noch ist, gab es keinen Wechsel und kein Log | **behoben**: Die Gruppe ist je Tresor gemerkt (beim Einrichten; bestehende Tresore einmalig aus dem verschlüsselten Tresornamen, den nur Schlüsselhalter schreiben können). Meldet der Server eine andere: ALARM, nichts tun. Nicht eindeutig (Name unlesbar oder anders als beim Server): ALARM, bis am Dienst `gruppe-bestaetigen` lief. Gemerkte Gruppe fehlt in authentik: ALARM statt «übersprungen» | Den Namen eines Tresors, den der Dienst noch ohne Gruppe kennt, könnte ein Mitglied mit Schlüssel zusammen mit dem Server einmalig auf eine andere Gruppe setzen (nur bis zum ersten Lauf nach dem Update). Danach: Gruppe umbenennen in authentik = ALARM, nicht automatisch nachgeführt |
| C | mittel/hoch | Scheiterte nach gelungenem Wechsel das Speichern der Ablage, hielt der Dienst den alten Schlüssel für aktuell und gab neuen Mitgliedern im selben Lauf den Schlüssel, den die Ausgetretene kannte. Im Log stand «Schlüsselwechsel gescheitert» | **behoben**: Nach dem gelungenen Wechsel gilt sofort der neue Schlüssel; scheitert das Speichern, in diesem Tresor in diesem Lauf keine Freigaben, ALARM (der Lauf speichert am Ende nochmals). Allgemein gibt der Dienst nur frei, wenn Version und Fingerabdruck dem gemerkten Schlüssel entsprechen. Log-Text korrekt | – |
| D | mittel | Ein Mitglied in der Gruppe stellte (mit dem Server) dem Dienst einen eigenen Schlüssel höherer Version aus. Der Dienst nahm ihn als fremden Zugang an, hielt alles Echte für «unlesbar» und verwarf beim Wechsel sämtliche Einträge, Fassungen und Anhänge | **behoben**: Fremde Zugänge nur noch für Tresore, die der Dienst nicht kennt (nach einem neuen Dienstschlüssel); bei bekannten ALARM, abgelehnt. Mit einem fremden Schlüssel verwirft er nie etwas. Plausibilitätsgrenze in Dienst **und App**: mehr als 3 Stücke und mehr als 10 % unlesbar, oder eine Sorte mit mindestens 2 Stücken ganz unlesbar → Wechsel abgebrochen, nichts verworfen, ALARM bzw. Meldung | Ein einzelnes unlesbares Stück (P4-4) wird weiter verworfen; wer Schreibrecht hat, kann so weiter einzelne Stücke loswerden (steht im Protokoll) |
| E | mittel (DoS still) | Meldete der Server den Dienst als «nicht bestätigt» oder «widerrufen», tat der Dienst nichts – mit einer Warnzeile, Healthcheck grün. Austritte blieben liegen | **behoben**: Hat der Dienst schon Tresore, ist das ein ALARM je Lauf, Healthcheck rot | Ein Admin, der den Dienst wirklich widerruft, sieht den roten Healthcheck – gewollt |
| F | mittel (DoS still) | Enthielt der Server dem Dienst seinen Zugang vor (oder den Tresor ganz), stand der Tresor nur in `ohneZugang`, ohne Log; Austritte wurden nicht einmal geprüft | **behoben**: Jeder gemerkte Tresor ohne Zugang oder ohne Eintrag beim Server ist ein ALARM mit den offenen Austritten, Healthcheck rot | Ohne Schlüssel kann der Dienst nicht wechseln; die Austritte stehen im Log |
| Erstzuordnung | mittel | Die Bestätigung band Konto-ID und Schlüssel, nicht den sub; der Server konnte ein bestätigtes Konto vor der ersten Freigabe einer anderen Person zuordnen | **behoben**: neue Form `kontoschluessel-bestaetigt2` mit sub (Krypto, `docs/krypto.md`). Der Server nimmt für Personen nur noch diese an (alte App: `app_zu_alt`); der Dienst die alte nur noch für Konten, die er selbst schon diesem sub zugeordnet hat. Ein neues Konto für eine Person mit Pin ohne sub-gebundene Bestätigung: ALARM, Pin bleibt | siehe Restrisiken («Zuordnung Konto ↔ Person») |
| Zweifel | – | Fehlte wirklich mehr als die Hälfte der gemerkten Personen in authentik (Massenaustritt), stand der Dienst dauerhaft still | **neu**: `tresor-dienst.js zweifel-bestaetigen` zeigt die fehlenden Personen; nach Bestätigung gelten sie als ausgetreten (Wechsel im nächsten Lauf). Wer wieder in authentik auftaucht, verliert die Markierung | Wer blind bestätigt, obwohl nur authentik falsch liefert, löst Wechsel aus (die Personen bekommen nach Rückkehr und Bestätigung wieder Zugang) |
| Niedrig | – | (a) Meldete der Server beim Wechsel eine andere Version, brach der Dienst still ab, auch nach einem Austritt. (b) Nach `ablage-annehmen` war nicht beschrieben, was zu prüfen ist | **behoben**: (a) immer im Log, nach einem Austritt als ALARM. (b) AUSROLLEN «Ablage-Alarm»: danach `gruppen` und `admins` prüfen | – |

**Ablage:** neue Felder `tresore[<id>].gruppe` und `ausgetreten` (sub → Zeit). Ein älterer Dienst
ignoriert sie (und verliert sie beim nächsten Speichern; der neue übernimmt die Gruppen dann
nochmals aus den Namen). Keine Migration beim Server.

**Healthcheck:** rot bei jedem ALARM-Zustand eines Laufs (Liste mit Bedeutung und Vorgehen:
`betrieb/AUSROLLEN.md`, Abschnitt 9, «ALARM-Meldungen»).

## Sechste Prüfung 12/2026 (App 0.8.5, Server mit Migration 012)

Eine sechste Prüfung von `main` (852d4e3) fand zwei Verstösse gegen die Invariante: Den `sub`,
den ein Admin bei der Bestätigung mitsignierte, lieferte der Server (S1/S1b), und die
AD-Gruppe alter Tresore übernahm der Dienst aus einem Namen, den jedes Mitglied mit Schlüssel
schreiben kann (S2). Dazu blieben einige Zustände still. Die Invariante (oben in
`server/lib/tresordienst.js`) ist ergänzt:

> Den sub eines Kontos nimmt der Dienst **ausschliesslich** aus seiner eigenen Ablage oder aus
> einem von authentik signierten ID-Token, dessen nonce genau dieses Konto und diese Schlüssel
> nennt (Bindung); die Schlüssel von authentik holt er selbst. Der sub des Servers ist nur ein
> Hinweis. Ein verankerter Admin-Anker ändert sich nur am Dienst.

Die PoCs sind als Regressionstests im Repo (`server/test/pruefung6.test.js`,
`app/test/pruefung6_test.dart`); vor den Fixes gelangen sie, jetzt scheitern sie.

| Fund | Schwere | Was ging | Stand | Was bleibt |
|---|---|---|---|---|
| S1 | hoch | Der Server ordnete Mallorys Konto Victors sub zu. Der Admin verglich ehrlich Mallorys Prüfcode und signierte (App) den sub, den ihm der Server nannte. Der Dienst übernahm Mallorys Schlüssel als Victors Pin und gab ihr Victors Tresore | **behoben**: Bindung durch authentik (`docs/krypto.md`). Die App holt beim Anlegen/Zurücksetzen ein ID-Token mit nonce über Konto und Schlüssel, der Server speichert es nur (Migration 012). Die Admin-App prüft es selbst (JWKS direkt von authentik), zeigt Name/Benutzername/E-Mail daraus und signiert dessen sub; ohne gültige Bindung nicht bestätigbar. Der Dienst prüft es ebenfalls selbst und nimmt den sub nur daraus; weicht der Server ab: ALARM `sub_abweichend`, nichts für das Konto | Grenze Erstzuordnung (Restrisiken oben): Zuordnungen von vor 0.8.5 bleiben ungeprüft, bis die Bindung nachgereicht ist (0.8.6); wer die authentik-Anmeldung einer Person hat, braucht trotzdem einen Admin |
| S1b | hoch | Dasselbe mit dem sub eines Admins: die Bestätigung ersetzte dessen Admin-Anker durch Mallorys Schlüssel, Mallory konnte danach selbst bestätigen | **behoben**: wie S1, und einen verankerten Admin-Anker ersetzt nie mehr eine Bestätigung, nur `admin-verankern --ersetzen` am Dienst (sub auch dort nur aus Ablage oder Bindung). Abweichendes Konto/Schlüssel für einen verankerten Admin: ALARM, solange es besteht | Ein Admin, der sein Konto zurücksetzt, braucht jemanden am Dienst |
| S2 | mittel | Alte Ablage ohne gemerkte Gruppe: Ein Mitglied mit Schlüssel schrieb (mit dem Server) den Tresornamen «r4»; der Dienst übernahm r4, warf die echten r3-Mitglieder hinaus und gab r4-Leuten mit Pin den Schlüssel | **behoben**: Übernahme nur, wenn Name und Server dieselbe Gruppe nennen **und** alle gemerkten Konten des Tresors laut authentik genau in dieser Gruppe sind; sonst `gruppe_unklar` (ALARM). Jede Übernahme ist zusätzlich ALARM `gruppe_uebernommen`, bis am Dienst `gruppe-bestaetigen` lief (zeigt die gemerkten Personen mit ihren authentik-Gruppen) | Zurückrollen auf ein Dienst-Image vor 0.8.4 verliert die gemerkten Gruppen – dann gilt der Übergang erneut (AUSROLLEN, Abschnitt 24) |
| Still | niedrig | Abweichender Schlüssel eines verankerten Admins, `pin_ohne_sub` und «kein Admin verankert» meldete der Dienst nur einmal bzw. mit grünem Healthcheck; Anhänge, die der Server dauerhaft als «nicht gefunden» meldete, blieben unbemerkt offen | **behoben**: ALARM in jedem Lauf, solange der Zustand besteht; `ohneAnker` macht den Healthcheck rot; Anhänge mit 404 nach 5 Läufen nacheinander ALARM `anhaenge_404`. Ein ersetzter Pin (Konto zurückgesetzt) ist ALARM `pin_ersetzt` bis `ersatz-quittieren` | – |

**Bestehende Konten ohne Bindung:** Der Dienst behält seine gemerkten Pins und Anker (auch das
Konto des ersten Admins). Neue Zuordnungen gibt es nur mit Bindung: Konten ohne warten («warten auf
neue App/Anmeldung» im Log, Admins sehen «nicht mit authentik verbunden»). Die App holt die
Bindung nach dem Einrichten gleich (Android, Computer), an der Rosenweg-Station still beim
Entsperren, sonst über Einstellungen → «Mit authentik verbinden» (im Browser verlässt das kurz die
Seite, danach nochmals entsperren).

### Nachtrag 0.8.6: Bindung nachfordern, Zurücksetzen ohne Dienst-Aufwand

**Bindung für bestehende Konten.** Konten von vor 0.8.5 (Pins, Admin-Anker) holen die Bindung bei
der nächsten Gelegenheit nach: in der App gleich nach jeder ohnehin stattfindenden
authentik-Anmeldung ohne Eingabe, an der Rosenweg-Station still, sonst über den Hinweis oben in
der Tresorliste («Bitte einmal mit authentik verbinden»). Der Dienst prüft eine nachgereichte
Bindung eines **gemerkten** Kontos selbst (wie bei neuen Konten). Nennt sie den gemerkten sub,
merkt er «Bindung bestätigt» (`ablage.bindungen`) – damit ist die Erstzuordnung von vor 0.8.5
für dieses Konto nachträglich durch authentik bestätigt. Nennt sie einen anderen sub: ALARM
`sub_abweichend`, dauerhaft in der Ablage, bis am Dienst `bindungen --quittieren` lief. Der
gemerkte sub ändert sich durch ein Token **nie** (sonst könnte jeder, der die öffentlichen
Schlüssel eines Kontos kennt – die nonce braucht nur sie –, mit seiner eigenen Anmeldung eine
fremde Zuordnung kippen). Bis zur Klärung bekommt das Konto keine neuen Zugänge und wird nicht
als Admin verankert; bestehende Zugänge bleiben (kein automatischer Austritt, sonst wäre das ein
Hebel zum Hinauswerfen). Einmal je Lauf meldet der Dienst die Anzahl gemerkter Konten ohne
Bindung (kein ALARM); `bindungen` listet sie.

**Zurücksetzen.** Ein neuer Pin für eine Person mit Pin ist kein ALARM mehr, wenn beides vorliegt:
eine gültige Bindung des **neuen** Kontos (nonce über neue Konto-ID und neue Schlüssel) mit
**demselben sub** wie der gemerkte Pin, und die Bestätigung genau dieser Schlüssel durch einen
verankerten Admin (Prüfcode verglichen, sub aus der Bindung signiert). Dann ersetzt der Dienst den
Pin mit einer Info-Zeile. Fehlt eins davon, bleibt es ALARM `pin_ersetzt` bis
`ersatz-quittieren`. Begründung: Wer die authentik-Anmeldung einer Person übernimmt, braucht für
den Ersatz trotzdem einen Admin, der mit der Person den Prüfcode vergleicht – dieselbe Schwelle wie
für ein neues Mitglied. Einen **Admin-Anker** ersetzt weiterhin nur `admin-verankern --ersetzen`
am Dienst (ein Admin kann bestätigen; ein falscher Anker wöge schwerer).

Tests: `server/test/bindung-nachfordern.test.js`, `app/test/pruefung6_test.dart` (Gruppe 0.8.6).

## Siebte Prüfung 12/2026 (App 0.8.7, Server ohne Migration)

Eine siebte Prüfung von `main` (81c249c) fand eine Lücke im stillen Pin-Ersatz von 0.8.6 (P7-1)
und dass der Tresor-Dienst authentik über HTTP ansprach (P7-2). Die Invariante (oben in
`server/lib/tresordienst.js`) ist ergänzt:

> Ein ersetzter Pin (Konto-ID oder Schlüssel) bekommt nie wieder Zugang und wird nie wieder
> angefragt. Still ersetzt wird ein Pin nur mit einer Bindung, die nach der des alten ausgestellt
> ist. authentik spricht der Dienst nur über https an.

Der PoC ist als Regressionstest im Repo (`server/test/pruefung7.test.js`, Erwartung umgedreht);
vor dem Fix gelang er, jetzt scheitert er.

| Fund | Schwere | Was ging | Stand | Was bleibt |
|---|---|---|---|---|
| P7-1 | mittel | Seit 0.8.6 ersetzt der Dienst einen Pin still, wenn eine gültige Bindung (gleicher sub) und die Bestätigung eines Admins für genau diese Schlüssel vorliegen. Ein böswilliger Server, der die alten privaten Schlüssel K1 hat (etwa weil die Person wegen eines verlorenen/kompromittierten Geräts zurückgesetzt hat), listet nach dem Zurücksetzen (K1 → K2) wieder K1 mit dessen altem Bindungs-Token und der alten Admin-Bestätigung. Der Dienst fragte für K1 selbst neu an, nahm die alte Bestätigung an und setzte den Pin still zurück auf K1 – kein ALARM | **behoben**: (a) Die Ablage führt je sub die ersetzten Pins (Konto-ID + Fingerabdruck der Schlüssel, `ablage.ersetzt`). Ein ersetztes Konto oder ein ersetzter Schlüssel bekommt nie wieder Zugang, wird nie angefragt und nie als Admin verankert; taucht es auf: ALARM `pin_zurueck` bis `ersatz-quittieren` (danach still gesperrt). Für Ablagen von vor 0.8.7 trägt der Dienst frühere Konten einer Person einmalig nach (nur Konto-ID). (b) Still ersetzen nur, wenn `iat` der neuen Bindung grösser ist als das der Bindung des alten Pins (`ablage.bindungen[].iat`, nur steigend); ohne gemerktes iat zählt, wann der Dienst den alten Pin gemerkt hat (`seit`, für bestehende Pins beim ersten Lauf von 0.8.7 gesetzt). Sonst ALARM `pin_ersetzt` | Alte Bestätigungen für andere, nie ersetzte Konten kann ein Server weiterhin wieder vorlegen (keine Dienst-Nonce im Bestätigungstext; Formatwechsel, nicht in dieser Runde). Einen Widerruf kann er verschweigen (Restrisiken oben). Ersetzte Konten aus der Zeit vor 0.8.7 kennt der Dienst nur, wenn er sie gemerkt hatte (Tresor-Konten, Bindungen) – dann nur mit Konto-ID |
| P7-2 | mittel–hoch | Der Dienst holte Benutzer und Gruppen (Invariante a) und die JWKS (Bindung) über `http://100.64.2.37:9000`, mit dem API-Token im Klartext. Wer im Netz dazwischen sitzt, hätte Gruppen-Mitgliedschaften und JWKS fälschen und das Token mitlesen können | **behoben**: `AUTHENTIK_API_URL` und JWKS-URL nur `https:` mit der normalen TLS-Prüfung von Node; bei `http:` startet der Dienst nicht (klare Meldung), ausser `AUTHENTIK_UNSICHER=1` – dann dauerhaft ALARM `authentik_http`, Healthcheck rot. `NODE_TLS_REJECT_UNAUTHORIZED=0` verweigert er. Vorlage `env.beispiel`: `https://authentik.rosenweg4303.ch` | Der Passwort-Server selbst sprach für den AD-Abgleich weiter über `AUTHENTIK_API_URL` (dort bisher http) – seit der achten Prüfung (P8-H2) ebenfalls nur https:. Kein JWKS-Pin (siehe unten) |
| Klein | niedrig | Admin-App: Titel und Anleitung des Bestätigungsdialogs nannten die Person mit dem Namen vom Server (gross stand der aus dem Token). App lud eine Bindung hoch, auch wenn sich bei authentik eine andere Person anmeldete. Dart: riesiges oder negatives `iat` warf einen `RangeError` statt `BindungFehler`. Dienst: `ERR_JOSE_GENERIC` und fremde Fehler beim Prüfen eines Tokens galten als «JWKS nicht abrufbar» (`jwks`) statt als ungültige Bindung | **behoben**: Dialog nur mit dem Namen aus dem geprüften Token (vor der Prüfung neutral). Vor dem Hochladen vergleicht die App den sub des Tokens mit dem ihrer Anmeldung; weicht er ab: nicht hochladen, Hinweis. `iat` negativ/riesig → `BindungFehler` (App und Dienst). `jwks` meldet der Dienst nur noch, wenn das Holen der JWKS selbst scheitert (Verbindung, Zeit, kein 200, kein JWKS-JSON); alles andere ist `bindung_ungueltig` | – |

**Kein JWKS-Pin.** Die Prüfung schlug optional vor, die Schlüssel von authentik (kid/Fingerabdruck)
in der Ablage zu merken und Wechsel ins Log zu schreiben. Weggelassen: Ohne ALARM schützt das
nicht (authentik rotiert seine Schlüssel regulär), und gegen einen untergeschobenen JWKS schützt
jetzt TLS mit fester Adresse. Ein Info-Log brächte nur Rauschen.

**Was jetzt am Dienst anfällt:** nichts Neues beim normalen Zurücksetzen. `pin_zurueck` heisst immer:
Der Server liefert ein Konto, das die Person schon ersetzt hat – Rücksicherung oder Angriff klären.

## Achte Prüfung 12/2026 (App 0.9.0, Server mit Migration 014)

Eine achte, breite Prüfung von `main` (c16492b) fand vor allem, dass in Gruppentresoren ohne
Tresor-Dienst **der Server bestimmte, wer automatisch Zugang bekommt** (G1, G2): Die App schaltete
jede Person frei, die der Server als wartend meldete, sobald ihr Schlüssel irgendwo geprüft war,
und nahm eine neue Schlüsselversion von jedem geprüften Aussteller an – auch von einem entfernten
Mitglied. Neu gilt:

> Wer einen Gruppentresor ohne Dienst öffnen darf, sagen nur signierte Daten von Personen, denen
> die App **in genau diesem Tresor** vertraut (eigenes Konto, gemerkter Aussteller, Kette über
> Empfängerbindungen). Ein geprüfter Schlüssel sagt nur, wem er gehört. Wen man selbst entfernt
> hat, kommt ohne neue Einladung nie zurück.

Die PoCs sind als Regressionstests im Repo (`app/test/pruefung8_test.dart`,
`server/test/pruefung8-gruppen.test.js`, F1 in `app/test/konto_test.dart`), Erwartung umgedreht.

| Fund | Schwere | Was ging | Stand | Was bleibt |
|---|---|---|---|---|
| G1 | hoch | `wartendePruefen` schaltete jede vom Server als wartend gemeldete Person mit geprüftem Schlüssel automatisch frei. Der Server trug so ein entferntes Mitglied wieder ein (G1a) oder setzte eine Person aus «Allgemein» in «Vorstand» (G1b); ein Prüfcode-Vergleich in einem Tresor schaltete dieselbe Person zudem in allen anderen frei, in denen sie (angeblich) wartete | **behoben**: signierte Einladung beim Hinzufügen (`docs/krypto.md`, Migration 014). Automatisch nur mit geprüftem Schlüssel **und** gültiger Einladung eines Verwalters, dem die App im Tresor vertraut; sonst Prüfcode-Frage mit Warnung «niemand hat eingeladen». Ein Vergleich schaltet in anderen Tresoren nur dort frei, wo eine gültige Einladung liegt. Selbst entfernte Konten (Konto-ID oder Schlüssel, in der Ablage) nie wieder – nicht automatisch, nicht von Hand, nicht beim Schlüsselwechsel –, ausser mit einer Einladung, die nach dem Entfernen ausgestellt wurde | Wer von Hand freischaltet, ohne zu fragen, ob die Person in den Tresor gehört, gibt Zugang (Dialog warnt). Die Rolle des Einladenden («Verwalten») meldet der Server; ein Mitglied, dem die App im Tresor vertraut, kann mit dem Server als Verwalter auftreten – es kennt den Tresorschlüssel aber ohnehin. Von **anderen** entfernte Mitglieder mit bei mir geprüftem Schlüssel kann der Server beim Schlüsselwechsel weiter als aktiv melden (die App kennt nur die eigenen Entfernten) |
| G2 | hoch | `_ausstellerPruefen` nahm eine höhere Schlüsselversion von jedem geprüften Aussteller an. Ein entferntes, geprüftes Mitglied stellte mit dem Server eine eigene Version aus und las danach alles Neue | **behoben**: höhere Version nur vom selben Aussteller wie die Marke oder von jemandem, dessen Zugang zur gemerkten Version eine Empfängerbindung eines dort vertrauten Ausstellers trägt (Server behält den Zugang zur Vorversion, `zugangVorher`). Selbst Entfernte nie. Sonst «wartet auf Prüfung»; der Vergleich gilt dann nur für diesen Tresor und diese Version. Beim Schlüsselwechsel zählen Empfängerbindungen nur noch von im Tresor vertrauten Ausstellern (vorher: jeder geprüfte) | Wer mehrere Wechsel verpasst hat (Marke älter als die Vorversion), wird einmal gefragt. Wechsel, die vor dem Update liefen, haben keinen gespeicherten Zugang zur Vorversion (einmal Prüfcode) |
| F1 | mittel | Nach einer Geräte-Freigabe entsperrte das neue Gerät sofort. Ein Server, der dem neuen Gerät ein eigenes Konto unterschob und selbst «freigab», fiel nur über den 6-stelligen Code auf, den man mit einem Gerät vergleichen sollte, auf dem gar keine Anfrage erschien | **behoben**: Beide Geräte zeigen danach den Prüfcode des Kontos (30 Ziffern); das neue Gerät bleibt gesperrt und schreibt nichts (kein Geräteschlüssel, keine Einträge), bis «stimmt überein» bestätigt ist | Wer blind bestätigt, übernimmt das falsche Konto (Hinweis im Dialog) |

Teil B (Server, Tresor-Dienst, Android, Argon2; Regressionstests `server/test/pruefung8.test.js`,
`server/test/pruefung8-argon2.test.js`, `app/test/pruefung8_server_test.dart`,
`app/test/pruefung8_android_test.dart`, `app/test/pruefung8_passkey_gruppe_test.dart`, Kotlin
`WebAuthnTest`/`AnlageHerkunftTest`):

| Fund | Schwere | Was ging | Stand | Was bleibt |
|---|---|---|---|---|
| A1 | hoch | Der Server konnte den Tresor-Dienst per SQL «widerrufen» oder einen echten Widerruf still entfernen; ein Widerruf brauchte weder frische Anmeldung noch Signatur | **behoben**: Widerruf und Rücknahme (neue Route `/widerruf-zuruecknehmen`, nur für den Dienst) nur mit frischer Anmeldung und Admin-Signatur über Konto, Admin-Konto, Zeit und Schlüssel (`docs/krypto.md`, Migration 015). Der Dienst prüft gegen seine verankerten Admins, merkt sich einen gültigen Widerruf in der Ablage; ALARM `widerruf_unterdrueckt` bzw. `widerruf_ungueltig` | Personen-Ablehnungen bleiben unsigniert wirksam (senken nur ab), mit ALARM. Die Apps nehmen «widerrufen» weiter vom Server (senkt nur ab) |
| A2 | hoch | Ein ID-Token – besonders eine gespeicherte Bindung, die Admins und der Dienst zu sehen bekommen – galt bis `exp` als Bearer | **behoben**: Token mit nonce ohne `azp` gelten als ID-Token und werden als Bearer abgelehnt; gespeicherte Bindungstokens nie | Hängt daran, dass authentik in Access-Tokens `azp` setzt (heute so) |
| A3 | mittel | Mit einem Anlage-Token ohne PIN-Sitzung liessen sich Geräte entfernen, auch App-Geräte und Geräte anderer Telefone | **behoben**: `DELETE /geraete/:id` mit Anlage-Token nur mit PIN-Sitzung, nur `art='geteilt'`, nur dieselbe `telefon_kennung` | Stilles Aufräumen eines wertlosen geteilten Geräts ohne Sitzung entfällt; neu einrichten ersetzt das Gerät |
| A4 | mittel | Die Bestätigungs-nonce war fest (Konto und Schlüssel); der Server konnte eine frische Anmeldung innerhalb der Frist nochmals vorlegen | **behoben**: nonce mit Zufall, nur einmal gültig (`konto_nonce`) | Ältere Admin-Apps: 409 `app_zu_alt` |
| A5 | niedrig–mittel | Ein fremdes Konto konnte das FCM-Token einer Person melden und es ihr so löschen | **behoben**: umhängen/löschen nur im eigenen Konto | Zwei Konten können dasselbe Token haben; Signale an fremde Konto-IDs verwirft die App |
| B-1 | hoch | Eine Nicht-Browser-App mit Asset Links liess über einen selbst gewählten clientDataHash eine Assertion mit Web-Origin signieren (Phishing-Weiterleitung) | **behoben**: Hash nur von Browsern der Allowlist (Paket und Signatur), sonst eigenes clientDataJSON mit `android:apk-key-hash`-Origin | – |
| B-2 | hoch | Eine fremde App belegte auf einem persönlichen Handy die Authority `ch.rosenweg4303.telefon.anlage` und schaltete die App auf «geteiltes Telefon» | **behoben**: Provider zählt nur, wenn Paket `ch.rosenweg4303.telefon` und Signierzertifikat gleich dem der eigenen App; geprüft beim Start und vor jedem Token-Abruf | rosenweg_basis und commons prüfen weiterhin nur die Authority (für andere Apps offen, eigenes Thema) |
| B-3 | niedrig (Doku) | Doku sagte «die App erfährt nichts»; über die Antwort von Credential Manager erkennt eine App, ob es für eine rpId einen Passkey gibt | **dokumentiert** | Eigenschaft von Credential Manager |
| B-4 | mittel | Passkey-Einträge aus Apps vermerkten nur den Paketnamen; Autofill bot sie jeder App dieses Namens an | **behoben**: Paket und Signatur im Eintrag, Zuordnung nur bei passender Signatur | Alte Einträge ohne Signatur bleiben «nur Paketname» mit Warnung; wechselt eine App den Schlüssel, bekommt sie alte Passkeys nicht mehr |
| B-5 | mittel | Ein Mitglied eines Gruppen- oder verwalteten Tresors schob einen Passkey für eine rpId unter, der als einziger Treffer still benutzt wurde | **behoben**: aus gemeinsamen Tresoren immer Auswahl mit Tresorname und Warnung; Doku: Existenz je rpId ist für Mitglieder erkennbar | Wer blind wählt, landet im falschen Konto |
| B-6 | niedrig | MainActivity ohne `filterTouchesWhenObscured` (Tapjacking auf Android 8–11) | **behoben**: Fensterschutz für alle Activities, ab API 31 zusätzlich `setHideOverlayWindows` | Android 8–11: nur der Filter |
| P1 | mittel | Der Server konnte schwache Argon2-Parameter schicken; der PIN-Nachweis wäre offline in Sekunden zu knacken gewesen | **behoben**: mindestens ops 3 / 64 MiB (höchstens 20 / 1 GiB) in App und Tresor-Dienst | – |
| P8-H1 | niedrig | Nach «Konto zurücksetzen» blieben verwaltete Tresore für den alten Schlüssel offen, ohne Hinweis | **Hinweis** im Dialog und beim Neu-Einrichten | Schlüssel geht erst mit der Admin-Bestätigung weg (gewollt) |
| P8-H2 | mittel | Der Passwort-Server sprach authentik (JWKS, API-Token) auch über http oder ohne TLS-Prüfung an | **behoben**: https-Pflicht für `OIDC_ISSUER`, `OIDC_ISSUER_INTERN`, `AUTHENTIK_API_URL`; sonst Start verweigert, ausser `AUTHENTIK_UNSICHER=1` (stündliche WARNUNG); `NODE_TLS_REJECT_UNAUTHORIZED=0` verweigert | Solange UNSICHER gesetzt ist, bleibt http möglich |

## Neunte Prüfung 12/2026 (App 0.9.1, Server ohne Migration)

Eine Nachprüfung der achten Runde fand zwei Lücken, über die weiterhin der Server entschied, wer
oder was in einem Tresor zählt. Regressionstests: `app/test/pruefung9_test.dart`,
`server/test/pruefung9.test.js`.

| Fund | Schwere | Was ging | Stand | Was bleibt |
|---|---|---|---|---|
| W1 | hoch | Beim Schlüsselwechsel (vom Server über `wechselNoetig` ausgelöst, ohne Zutun der Person) nahm `_wechselVertraut` jedes Mitglied mit, das der Server als **aktiv** meldete und dessen Prüfcode irgendwo – auch in einem anderen Tresor – verglichen war. G1b ging so weiter: Mallory, in «Allgemein» geprüft, bekam den neuen Schlüssel von «Vorstand» | **behoben**: «geprüft» zählt beim Wechsel nicht mehr. Mit bekommt den neuen Schlüssel nur, wer (a) einen Zugang zur bisherigen Version mit Empfängerbindung eines im Tresor vertrauten Ausstellers hat (oder selbst die Marke ist), oder (b) eine gültige Einladung für genau diesen Tresor. Alle anderen lässt die App aus und nennt sie in der Meldung zum Wechsel; sie warten dann auf Freischaltung mit Prüfcode-Frage (Warnung «niemand hat eingeladen»). Die Wechselnde selbst bekommt immer einen Zugang. Die Kette der Vertrauten schliesst sich auch rückwärts: Wer den gebundenen Zugang eines schon vertrauten Mitglieds zu derselben Version ausgestellt hat, gilt ebenfalls – aber nur mit **geprüftem** Schlüssel (eine Signatur beweist nicht, dass der versiegelte Inhalt echt ist; ein vom Server erzeugtes Konto könnte sonst eine Bindung über den Zugang der Marke ausstellen, deren eigenen Zugang nur der Server meldet). Wer nicht verwaltet und dafür Verwalter oder Mitglieder mit Bindung auslassen müsste (das lehnt der Server ab), wechselt gar nicht erst (keine Vorarbeit) und überlässt es einem Verwalter (ein gesammelter Hinweis für alle betroffenen Tresore). Andere Stellen, an denen «geprüft» für die Aufnahme in einen Gruppentresor genügte, gibt es nicht mehr (Freischalten seit 0.9.0 nur mit Einladung) | Mitglieder mit alten Zugängen ohne Bindung (v1) oder mit einem Zugang von einem hier nicht vertrauten Aussteller (z. B. Ersteller, der nicht die eigene Marke ist und dessen Prüfcode man nicht verglichen hat, in einem Tresor ohne bisherigen Wechsel – samt den von ihm Freigeschalteten) werden beim ersten Wechsel ausgelassen und brauchen einmal den Prüfcode – lieber Rückfrage als stille Aufnahme. Eine ältere Einladung eines Mitglieds, das ein **anderer** Verwalter entfernt hat, kann der Server zusammen mit «aktiv» wieder vorlegen (die App kennt nur die eigenen Entfernten); diese Person kennt den alten Schlüssel ohnehin, braucht aber einen bösen Server |
| T1 | mittel | «Persönlich» war, was der Server als `art` meldete; geprüft wurde nur, dass der eigene Zugang selbst ausgestellt war – das trifft auch auf selbst angelegte Gruppentresore zu. Der Server konnte so einen Gruppentresor als persönlich melden: Passkeys daraus ohne Auswahl (B-5 umgangen), Standardtresor und Standardziel beim Speichern, Anzeige «Persönlich» | **behoben**: Die App merkt die ID des eigenen persönlichen Tresors in der Ablage (verschlüsselt mit dem Kontogeheimnis) – bei der Einrichtung, für ältere Konten beim ersten Entsperren mit 0.9.1 (**Trust on first use**: genau ein Tresor, den der Server als persönlich meldet und dessen Zugang man selbst ausgestellt hat; bei mehreren gilt keiner). Nur dieser gilt als persönlich. Zusätzlich merkt sich das Gerät die ID im sicheren Speicher: Kennt es eine, gilt beim TOFU nur diese; ein Kandidat darf keine weiteren Mitglieder haben. Meldet der Server einen anderen als persönlich, behandelt die App ihn wie einen Gruppentresor und warnt; fehlt der gemerkte oder lässt er sich nicht öffnen (z. B. Zugang angeblich von jemand anderem), bleibt nur er zu, mit Warnung – Entsperren und die übrigen Tresore laufen weiter | Ein Server, der schon beim ersten Kontakt nach dem Update lügt (z. B. den echten persönlichen Tresor verschweigt und einen selbst angelegten Gruppentresor als persönlich meldet), setzt die falsche ID fest. Ein Ablage-Rollback auf einem Gerät ohne lokalen Stand (N3) setzt sie zurück, danach wieder TOFU |

### Restrisiken dieser Runde

- **Ablage-Rollback auf neuem Gerät (N3) trifft mehr:** Ein Gerät ohne lokalen Stand (erstes
  Gerät, neu installiert, Browserdaten gelöscht, geteiltes Telefon) erkennt eine zurückgespielte
  oder leere Ablage nicht. Seit 0.9.0 steht darin auch die Liste der **selbst Entfernten** (G1):
  Fehlt sie, gilt ein früher entferntes Konto dort wieder als nicht entfernt: Legt der Server
  dessen alte, echte Einladung wieder vor, schaltet die App es (bei geprüftem Schlüssel) still frei
  bzw. nimmt es beim Wechsel mit – wie vor 0.9.0 (G1a). Geräte mit lokalem Stand merken den
  Rollback und halten die Gruppentresore zu. Ebenso fehlt die ID des persönlichen Tresors (T1,
  dann wieder TOFU, ausser das Gerät kennt sie selbst).
- **Ältere Apps im selben Tresor:** Die Prüfungen wirken nur in der App, die gerade freischaltet
  oder wechselt. Eine App vor 0.9.0 schaltet weiter jede wartende Person mit geprüftem Schlüssel
  frei und nimmt beim Wechsel jedes geprüfte, aktive Mitglied mit; 0.9.0 tut Letzteres noch (W1).
  Ein böser Server muss dazu nur warten, bis ein Mitglied mit alter App den Tresor öffnet. **Alle
  Mitglieder eines Gruppentresors brauchen mindestens 0.9.1.** Als zusätzliche Bremse nimmt der
  Server Schreibaktionen in Gruppentresoren (Mitglied hinzufügen, Rolle, Freischalten,
  Schlüsselwechsel) erst ab der App-Version in `PASSWORT_MIN_APP_GRUPPEN` an (Vorgabe `0.9.1`,
  Header `x-rosenweg-app`, sonst 426 `app_zu_alt`; der Tresor-Dienst ist ausgenommen). Das ist
  **nicht sicherheitstragend** – ein böser Server lässt es einfach weg –, hält aber im Normalbetrieb
  alte Apps von diesen Aktionen ab.
- **Erstes Öffnen eines Tresors:** Ohne Marke nimmt die App einen Zugang von einem Aussteller an,
  dessen Prüfcode (irgendwo) verglichen ist. Das betrifft nur, welchen Tresor man selbst öffnet
  (die geprüfte Person hat ihn einem wirklich freigegeben), nicht, wen die App in einen
  bestehenden Tresor aufnimmt.

## Anhänge und Einmalcode beim Ausfüllen (Etappe 4b)

**Anhänge** sind Ende-zu-Ende verschlüsselt wie die Einträge (Format in
[krypto.md](krypto.md#anhänge-etappe-4b)). Rechte wie beim Eintrag: alle aktiven Mitglieder lesen,
*Bearbeiten* und *Verwalten* laden hoch und löschen.

| Fall | Was geschieht | Schutz |
|---|---|---|
| Datenbank, Backup, Server | sehen Inhalt, Name und Typ nicht | Kopf mit dem Tresorschlüssel, Inhalt mit eigenem Dateischlüssel verschlüsselt |
| Grösse und Zeit | der Server sieht die Grösse (auf 4 KiB gerundet), Anzahl je Eintrag, wer wann hochlädt | Auffüllen; Name höchstens auf 256 Byte genau (Kopf aufgefüllt) |
| Server löscht oder spielt alte Stände ein | ein Anhang kann verschwinden oder ein früher gelöschter wieder auftauchen | kein Schutz vor Rollback (wie bei Einträgen, siehe offene Punkte); vertauschen zwischen Einträgen/Tresoren verhindert die AAD |
| Mitglied entfernt | das frühere Mitglied kannte alle Dateischlüssel | nach dem Schlüsselwechsel verschlüsselt das wechselnde Gerät (verwaltete Tresore: der Tresor-Dienst) alle Anhänge mit neuen Dateischlüsseln neu, auch im Papierkorb; der Server löscht die alten Chiffrate je Anhang beim Ersetzen. Unterbrochen: jedes Gerät mit Schreibrecht setzt beim nächsten Entsperren fort |
| Öffnen in einer anderen App | entschlüsselte Kopie in `rosenweg-oeffnen/` im temporären Verzeichnis der App | Bilder zeigt die App selbst (keine Kopie); Sperren löscht den Ordner; die andere App kann die Datei behalten oder weitergeben |
| «Speichern unter» | ungeschützte Kopie am gewählten Ort | bewusst; steht im Dialog |
| Grosse Dateien | Speicher und Bandbreite des Servers | 10 MiB je Datei, 100 MiB je Tresor, 20 je Eintrag (einstellbar); Grenze vor dem Lesen des Körpers, erst nach der Anmeldung |

**Restrisiko beim Neu-Verschlüsseln:** Bis es abgeschlossen ist, liegen beim Server noch alte
Chiffrate. Ein Ex-Mitglied, das Dateischlüssel behalten hat, könnte diese lesen, wenn es an sie
herankommt (Zugriff auf Server oder Backup; über die API sieht es nichts mehr). Nach dem Ersetzen
sind die alten Chiffrate in der Datenbank gelöscht; in Backups von vorher bleiben sie, bis diese
ablaufen (30 Tage). Eine Kopie, die das Ex-Mitglied früher geöffnet oder gespeichert hat, schützt
nichts mehr. Das Neu-Verschlüsseln läuft auch über Mobilfunk (höchstens die Quote, 100 MB je Tresor).

**Papierkorb:** Gelöschte Anhänge bleiben 30 Tage beim Server (für alle Mitglieder sichtbar und
zurückholbar), dann löscht der Server sie selbst. Wer eine Datei sofort loswerden will, löscht sie
im Papierkorb endgültig (am geteilten Telefon nicht möglich).

**Einmalcode als eigener Vorschlag.** Erkennt der Autofill-Dienst ein Feld für den Einmalcode,
bietet er «Einmalcode» an. Es gelten dieselben Regeln wie beim Ausfüllen (passende Seite bzw. App,
Auswahl in der entsperrten App, Browserliste). Der Code geht direkt ins Feld, nicht in die
Zwischenablage; die Zwischenablage nach dem Passwort bleibt der Rückfall, wenn die Seite das Feld
nicht erkennen lässt. Ein falsch erkanntes Feld bekäme höchstens einen Code, der 30 s gilt und ohne
Passwort nichts öffnet; Postleitzahl, Gutschein, Captcha und Suchfelder schliesst die Erkennung aus.

**Hinweis bei verwalteten AD-Tresoren.** Dort sehen alle Mitglieder der AD-Gruppe Passwort und
Einmalcode – beide Faktoren in einer Hand. Die Passwort-Gesundheit zeigt dafür den Hinweis «Code
und Passwort im selben Tresor» (kein Mangel). In persönlichen und eigenen Gruppentresoren entscheidet
man selbst und sieht ihn nicht.

## Passkeys für Webseiten und Apps (Etappe 4c)

Ab Android 14 ist Rosenweg Passwort ein **Passkey-Anbieter** für Credential Manager: Passkeys
(WebAuthn) werden auf dem Handy erzeugt, liegen mit dem Privatschlüssel im verschlüsselten Eintrag
(Feld `passkeys`, `docs/krypto.md`) und synchronisieren wie Passwörter auf alle Geräte und in
Gruppentresore. Aufbau wie beim Autofill: Der Dienst (`PasskeyAnbieter`) sieht nichts aus dem
Tresor – nur das lokale Passkey-Verzeichnis (Metadaten, unten) – und bietet «Rosenweg Passwort»
bzw. die passenden Passkeys mit Kontonamen an. Erst wer wählt, kommt in die `PasskeyActivity`
(eigene Flutter-Instanz, `FLAG_SECURE`, Schutz vor Overlays, nicht exportiert). Dort prüft der
Kotlin-Teil, wer fragt und ob die rpId zu ihm passt; danach entsperrt die Bildschirmsperre (bzw.
die PIN am geteilten Telefon) den Tresor, die Person wählt, und erst dann wird signiert bzw.
gespeichert. Danach sperrt die Seite sofort. Web und Computer zeigen Passkeys beim Eintrag nur an
(ohne Privatschlüssel) und können sie entfernen.

**Wer fragt (Origin) und für welche Seite (rpId):**

- **Browser:** Nur Browser der festen Liste mit Hersteller-Signatur (`Browserliste.kt`, dieselbe
  wie beim Autofill) dürfen einen Webseiten-Origin mitgeben. Die App gibt Credential Manager die
  Liste als Allowlist im Format von Google; Android liefert den Origin nur, wenn Paket und
  Signatur passen, und die App prüft beides nochmals. Nur `https://`. Nur diese Browser dürfen
  auch den Hash von clientDataJSON vorgeben (`clientDataHash`); für jede andere App bildet
  Rosenweg Passwort clientDataJSON selbst mit ihrem `android:apk-key-hash`-Origin (seit der
  achten Prüfung; vorher übernahm es den Hash von jeder App, siehe Tabelle). Die rpId muss der
  Rechnername der Seite sein oder eine Endung davon an einer Punktgrenze (`login.example.ch` →
  `example.ch`), nie eine blosse Endung und nie eine öffentliche Endung der Public Suffix List
  (`co.uk`, `github.io`).
- **Apps:** Origin `android:apk-key-hash:<SHA-256 des Signierzertifikats>`. Eine App darf eine
  rpId nur verwenden, wenn die Webseite der rpId sie in `/.well-known/assetlinks.json` samt
  Signatur nennt (Digital Asset Links, Beziehung `get_login_creds` oder `handle_all_urls`; nur
  HTTPS ohne Weiterleitung, höchstens 128 KiB). Apps mit mehreren Signierern: abgelehnt. Ein
  Passkey aus einer App vermerkt im Eintrag Paket **und** Signatur (`androidapp://<paket>`,
  `apps`); Einträge mit gemerkter Signatur gelten danach nur für eine App mit dieser Signatur –
  beim Anmelden mit Passkey wie beim Ausfüllen (seit der achten Prüfung; vorher nur der
  Paketname, dann bot Autofill den Eintrag jeder App dieses Namens mit Warnhinweis an).
- **Welche Passkeys passen:** genau dieselbe rpId (keine Unterseiten), bei `allowCredentials`
  nur die genannten; der Kotlin-Teil signiert nur eine erlaubte `credentialId`.

| Angreifer / Fall | Was er erreicht | Schutz |
|---|---|---|
| Server, Datenbank, Sicherung | nichts: Passkeys liegen nur im verschlüsselten Eintrag, der Server sieht nicht einmal, ob ein Eintrag Passkeys hat (nur Grösse in 256-Byte-Schritten) | Ende-zu-Ende wie Passwörter |
| App gibt eine fremde rpId vor (rpId-Spoofing: «ich bin bank.ch») | nichts | rpId nur mit Digital Asset Links der Webseite für Paket und Signatur |
| Nachgebaute App mit gleichem Paketnamen | nichts | anderer Origin (Signatur) und die Webseite nennt deren Signatur nicht |
| Fremde App gibt einen Webseiten-Origin vor | nichts | Origin nur für Browser der Allowlist mit Hersteller-Signatur, doppelt geprüft |
| Fremde App gibt einen eigenen `clientDataHash` vor (Hash eines clientDataJSON mit `https://bank.ch` als Origin) | nichts mehr: die Signatur gilt nur für das clientDataJSON, das Rosenweg Passwort selbst mit dem `android:apk-key-hash`-Origin der App bildet; eine Webseite nimmt das nicht an | Hash nur von Browsern der Allowlist (achte Prüfung, B-1). **Vorher:** eine App, die die Webseite per Asset Links als ihre nennt (auch nur `handle_all_urls`), bekam eine Assertion, die die Webseite als Browser-Anmeldung annahm (Phishing-Weiterleitung) |
| Phishing-Seite (`bank.ch.boese.example`) | nichts: Browser lassen nur eine rpId des eigenen Rechnernamens zu; die App prüft es nochmals | rpId-Regel oben; anders als bei Passwörtern kann die Person nicht «aus Versehen» falsch füllen |
| Webseite unter einer öffentlichen Endung (`boese.github.io` will rpId `github.io`) | nichts | Public Suffix List in der App |
| Seite will einen zweiten Passkey für dasselbe Konto (`excludeCredentials`) | Rosenweg Passwort lehnt mit `InvalidStateError` ab | wie WebAuthn verlangt |
| Mitglied eines Gruppentresors | kann sich mit dem Passkey anmelden – wie mit einem geteilten Passwort. Es sieht auch, **für welche Seiten (rpId) und Konten** es im Tresor Passkeys gibt: die Existenz eines Passkeys je rpId ist für alle Mitglieder erkennbar, nicht geheim | gewollt; persönliche Passkeys in den persönlichen Tresor. Beim Entfernen eines Mitglieds: Passkey bei der Seite löschen und neu anlegen (wie Passwort ändern) |
| Mitglied eines Gruppen- oder verwalteten Tresors schiebt einen Passkey für eine fremde rpId unter (eigenes Konto bei `bank.ch`, gleicher Kontoname) | nichts Stilles mehr: die Passkey-Seite wählt Passkeys aus gemeinsamen Tresoren **nie von selbst**, sondern zeigt immer die Auswahl mit Kontoname und Tresorname und einen Warnhinweis | seit der achten Prüfung (B-5). **Vorher:** war es der einzige Treffer (oder im Auswahlblatt von Android gewählt, das nur Kontonamen zeigt), meldete die Seite gleich an – die Person landete im Konto des Mitglieds und gab dort womöglich Daten ein. Ohne Auswahl nur, wenn genau ein Passkey passt und er im persönlichen Tresor liegt |
| Geklonter Passkey (jemand mit Tresorzugang kopiert ihn) | Seiten merken es nicht über den Zähler | signCount bleibt 0 (synchronisiert; Seiten werten 0 nicht aus). Schutz ist der Tresor selbst |
| Übernommenes Handy mit bekannter Handy-PIN | wie beim Autofill: kann Passkeys verwenden | Bildschirmsperre; Gerät in der Geräteliste entfernen |
| Andere App startet die Passkey-Seite | geht nicht | nicht exportiert; Android startet sie über die PendingIntents des eigenen Dienstes |
| Overlay, Bildschirmfoto | wie beim Autofill | `filterTouchesWhenObscured`, `setHideOverlayWindows`, `FLAG_SECURE` (`Fensterschutz.kt`) |
| Speicher | Privatschlüssel nur im Arbeitsspeicher der Passkey-Seite, bis signiert bzw. gespeichert ist; danach gesperrt. Die Bytes im Kotlin-Teil werden überschrieben, Dart-Zeichenketten lassen sich nicht überschreiben | – |
| Mitglied eines Gruppentresors (neuer Passkey) | – | beim Speichern in einen Gruppen- oder verwalteten Tresor zeigt die Seite «Alle Mitglieder dieses Tresors können sich damit anmelden»; erlaubt bleibt es |
| Wer das entsperrte Handy kurz in der Hand hat (Tresor gesperrt) | sieht im Auswahlblatt von Android, für welche Seiten es Passkeys gibt und mit welchem Kontonamen – wie bei Google und Samsung | lokales Verzeichnis, siehe unten; anmelden geht erst nach der Bildschirmsperre |
| Andere App fragt mit einer fremden rpId («bank.ch») | Android zeigt der **Person** im Auswahlblatt den passenden Kontonamen; Kontoname, Schlüssel und Signatur bekommt die App nicht – wählt die Person und entsperrt, lehnt die Passkey-Seite ab (Asset Links). **Ob** es für «bank.ch» einen Passkey gibt, kann die App aber erkennen: Bietet kein Anbieter etwas an, antwortet Credential Manager ohne Auswahlblatt mit «keine Zugangsdaten» (sofort, z. B. mit `preferImmediatelyAvailableCredentials`), sonst erscheint das Blatt | Verzeichnis entscheidet nur die Anzeige; Herkunft und rpId prüft weiterhin die Passkey-Seite. Das Erkennen ist eine Eigenschaft von Credential Manager und gilt für jeden Anbieter mit Verzeichnis (Google, Samsung); ohne Verzeichnis (vor 0.8.2, geteilte Telefone) sieht die App das nicht, weil dann immer «Rosenweg Passwort» angeboten wird |
| Entfernter Passkey | bleibt in den letzten Fassungen des Eintrags beim Server (verschlüsselt, Verlauf 30 Tage) und in Sicherungen | Passkey auch bei der Seite löschen |

**Lokales Passkey-Verzeichnis (App 0.8.2).** Damit Android «Rosenweg Passwort» bei gesperrtem
Tresor nur anbietet, wenn ein passender Passkey existiert, liegen auf dem Handy **Metadaten** aller
Passkeys der offenen Tresore: rpId (welche Seiten), credentialId, Benutzer- und Anzeigename (welche
Kontonamen) – **keine Privatschlüssel, kein userHandle, keine Tresor- oder Eintragsnamen**.

- **Schutz:** Datei `files/passkey-verzeichnis.bin` im App-Speicher (App-Sandbox, keine Sicherung:
  `allowBackup=false`, `keine_sicherung.xml`), AES-256-GCM mit einem nicht exportierbaren
  Android-Keystore-Schlüssel **ohne Benutzerbestätigung** (der Dienst muss es bei gesperrtem
  Tresor lesen; die Bindung an das Gerät verhindert nur das Lesen einer kopierten Datei
  anderswo). Wer Code als die App ausführen kann (Root, Debug-Build), kann es lesen – ebenso wie
  die Liste der Geräte und Tresore, die die App ohnehin zeigt.
- **Wann:** geschrieben nach jedem Entsperren und wenn sich Passkeys oder Tresore ändern (App),
  sowie auf der Passkey-Seite nach dem Laden und nach dem Speichern eines neuen Passkeys.
  **Nicht** auf geteilten Rosenweg-Telefonen (dort bleibt der allgemeine Eintrag; ein altes
  Verzeichnis wird gelöscht) und nur, wenn das Handy den Tresor mit der Bildschirmsperre
  entsperrt. **Gelöscht** (Datei und Keystore-Schlüssel) bei Abmelden, Konto zurücksetzen
  (Einrichten), wenn dieses Handy aus der Geräteliste entfernt ist bzw. «kein persönliches
  Handy», und wenn sich die Datei nicht öffnen lässt. Sperren lässt es stehen.
- **Was es entscheidet:** nur, was Android anzeigt. Passt kein Eintrag (gleiche rpId, bei
  `allowCredentials` nur genannte), bietet der Dienst nichts an; fehlt das Verzeichnis oder hat
  die Anfrage keine rpId, wie bisher den allgemeinen Eintrag. Die im Auswahlblatt gewählte
  credentialId geht als Vorauswahl an die Passkey-Seite; gesucht, geprüft (Origin, rpId,
  `allowCredentials`) und signiert wird nur aus dem entsperrten Tresor. Liegt der gewählte
  Passkey in einem Gruppen- oder verwalteten Tresor, fragt die Seite trotzdem nach (Konto und
  Tresor, achte Prüfung B-5). Gibt es den gewählten
  Passkey dort nicht mehr, zeigt die Seite die normale Auswahl.
- **Veraltet:** Ein anderswo entfernter Passkey steht bis zum nächsten Entsperren (App oder
  Passkey-Seite) im Verzeichnis; wählt man ihn, findet die Seite ihn nicht («Kein Passkey»).

Grenzen: Ohne Verzeichnis (geteiltes Telefon, vor dem ersten Entsperren mit 0.8.2) weiss der
Dienst bei gesperrtem Tresor nicht, ob es für eine Seite einen Passkey gibt, und zeigt «Rosenweg
Passwort» bei jeder Passkey-Anfrage. Auf Android
unter 14 und am Computer gibt es keine Passkeys aus Rosenweg Passwort (gespeicherte sind
trotzdem sichtbar). Kein Export der Privatschlüssel. Einen eigenen Hybrid-Weg (QR-Code am
Computer) gibt es nicht; den macht Android selbst.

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
- Schutz vor Rollback einzelner Einträge und der Mitgliederliste (signierter Stand je Tresor);
  Schlüsselversion und Aussteller je Tresor sind seit 12/2026 geschützt.
- Admin-Schlüssel beim Tresor-Dienst: Alte Anker aus der Zeit vor N4 (und bis 0.7.2 die erste
  Verankerung) beruhen auf Vertrauen beim ersten Mal; seit der dritten Prüfung verankert nur noch
  `admin-verankern` den ersten Admin. Seit App 0.7.2 prüft jede Admin-App selbst, ob ihr
  Schlüssel verankert ist (signierte Admin-Liste); jeder Admin muss die Seite «Tresor-Dienst»
  dafür einmal öffnen. Eine ältere, echt signierte Liste erkennt die App seit 0.7.3 («Veraltete
  Liste»), ausser auf einem Gerät ohne lokalen Stand. Da Anker nie überschrieben
  werden, ändert das nur etwas für Admins, die seither neu verankert oder mit `--ersetzen` ersetzt
  wurden. Die Apps brauchen seit 0.7.1 keine Admin-Schlüssel mehr
  (eingebauter Dienstschlüssel).
- Ablage-Rollback auf Geräten ohne lokalen Stand (erstes Gerät, neu installiert, geteilte
  Telefone): denkbar wäre ein vom Konto signierter Stand, den auch ein neues Gerät prüfen kann.
- Android-App-Link (T6): ob Chrome Custom Tabs die Weiterleitung von authentik direkt an die App
  geben, ist auf den Handys zu prüfen. Das eigene Schema bleibt registriert; in einer späteren
  Version entfernen (dann gibt es keinen Rückweg über ein Schema mehr, das jede App anmelden kann).
- Anlage (T5): `sub`-Claim im Token der Anlage ergänzen; bis dahin ordnet der Server über die
  E-Mail zu.
- Benachrichtigung per Mail, wenn ein Schlüssel auf Bestätigung wartet (heute in der App und als
  Signal an Android-Handys der Admins).
- Geteilte Telefone: Die App kann die eingegebene PIN nicht gegen Rosenweg Gerät prüfen; tippt die
  Person beim Einrichten eine andere als die aus Rosenweg Gerät, gilt hier eben diese.
- Anhänge: Nach dem Entfernen eines Mitglieds bleiben alte Chiffrate bis zum Ende des Neu-Verschlüsselns beim Server und in Backups bis zu deren Ablauf (siehe oben).
- Einmalcodes: Ein Code, der in der Zwischenablage liegt, gilt bis zum Ende seiner Periode; ein
  Lesen durch andere Apps ist auf Android 8–9 und am Computer möglich.
- Passkeys: Allowlist der Browser = `Browserliste.kt`; neue Browser bekommen erst mit einer neuen
  App-Version Passkeys. Gerätetest auf echten Handys (Android 14+, Chrome, Firefox, Samsung
  Internet, eine App mit Asset Links) vor dem breiten Einsatz.
- Autofill: Browserliste vor Veröffentlichungen nachführen; die Public Suffix List führt der Workflow
  `psl.yml` monatlich per PR nach (Merge und neue App-Version von Hand).
