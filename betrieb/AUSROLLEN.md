# Ausrollen: passwort.rosenweg4303.ch

Freigegeben von Stefan am 12.12.2026 (alle vier Schritte: mergen, authentik,
DNS/Proxy, ausrollen). Muster wie die übrigen Rosenweg-Dienste: eigener LXC mit
Docker Compose, TLS am edge-traefik (CT 245), Cloudflare-DNS, internes
Split-DNS auf der UDM. Referenz: `Rosenweg/Website` → `docs/deswarm-plan.md`
(Pro-Service-Template), `docs/routing.md`, `docs/infrastruktur.md`.

Alle Befehle als root auf einem Rosenweg-Knoten (`100.64.2.20`–`.22`).

## 0. Image

Der Workflow `Image` baut bei jedem Push auf `main`
`ghcr.io/rosenweg/rosenweg-passwort:latest` (und `:<sha>`). Das Repo ist
öffentlich; das Paket in GHCR einmal auf **public** stellen (Package settings →
Change visibility), dann braucht der LXC kein `docker login`.

```bash
docker manifest inspect ghcr.io/rosenweg/rosenweg-passwort:latest >/dev/null && echo da
```

## 1. LXC anlegen

Freie CT-Nummer und freie Adresse in `100.64.2.x` wählen und **vorher prüfen**
(`pvesh get /cluster/resources --type vm`, `docs/infrastruktur.md`,
`ping`). Ausgerollt am 12.12.2026: **CT 152 «passwort», `100.64.2.65`, pve1, HA** (CT 147 war belegt).

```bash
CT=152; IP=100.64.2.65
pveam update && pveam available --section system | grep debian-13
pct create $CT local:vztmpl/debian-13-standard_*_amd64.tar.zst \
  --hostname passwort --unprivileged 1 --features nesting=1,keyctl=1 \
  --cores 2 --memory 1024 --swap 512 --rootfs lxcs:8 \
  --net0 name=eth0,bridge=vmbr2,ip=$IP/24,gw=<gw wie CT 128> \
  --nameserver <wie CT 128> --onboot 1
echo 'lxc.apparmor.profile: unconfined' >> /etc/pve/lxc/$CT.conf
pct start $CT
ha-manager add ct:$CT --state started     # HA-float wie die übrigen
```

Netz (Gateway, DNS, IPv6) aus `pct config 128` übernehmen. IPv6 statisch nach
dem Muster `2a02:16a:1400:9::<n>`, falls die übrigen Dienste das haben.

Docker im LXC (Debian 13 braucht das Paket `iptables`):

```bash
pct exec $CT -- sh -c 'apt-get update && apt-get install -y ca-certificates curl iptables \
  && install -m 0755 -d /etc/apt/keyrings \
  && curl -fsSL https://download.docker.com/linux/debian/gpg -o /etc/apt/keyrings/docker.asc \
  && echo "deb [signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/debian trixie stable" > /etc/apt/sources.list.d/docker.list \
  && apt-get update && apt-get install -y docker-ce docker-ce-cli containerd.io docker-compose-plugin'
```

## 2. Dienst starten

```bash
pct exec $CT -- mkdir -p /opt/rosenweg-passwort
pct push $CT betrieb/compose.yml /opt/rosenweg-passwort/compose.yml
pct exec $CT -- sh -c 'cd /opt/rosenweg-passwort && umask 077 \
  && printf "POSTGRES_PASSWORD=%s\n" "$(openssl rand -base64 33 | tr -d /+=)" > .env \
  && docker compose pull && docker compose up -d && sleep 5 && docker compose ps'
curl -fsS http://$IP:3000/api/v1/gesundheit     # {"ok":true,...}
```

`POSTGRES_PASSWORD` zusätzlich im Passwortmanager ablegen (nicht in diesem
Tresor – Henne und Ei).

## 3. authentik (CT 114)

`betrieb/authentik-passwort.yaml` einspielen (Befehle im Kopf der Datei).
Danach prüfen:

```bash
curl -fsS https://authentik.rosenweg4303.ch/application/o/passwort/.well-known/openid-configuration | head -c 300
```

- `sub_mode` (hashed_user_id) später **nie ändern**: die Konten hängen am `sub`.
- Zugang: ohne Richtlinie dürfen alle Rosenweg-Konten. Falls nur bestimmte
  Gruppen: Policy-Binding an der Anwendung.
- CORS: authentik erlaubt den Token-Endpunkt für die registrierte
  Redirect-Herkunft; im Browser testen (Schritt 6).

## 4. Proxy (edge-traefik, CT 245)

Neue Route in `Rosenweg/Website` → `edge-traefik/extra-routes.yml` (eintragen,
committen, mit `edge-traefik/deploy.sh` ausrollen) oder über
`isp_reverse_proxy_routes` (isp-admin). Inhalt:

```yaml
http:
  routers:
    passwort-rw4303:
      entryPoints: [websecure]
      rule: Host(`passwort.rosenweg4303.ch`)
      service: passwort-svc
      tls: { certResolver: cf }
  services:
    passwort-svc:
      loadBalancer:
        servers: [{ url: "http://100.64.2.65:3000" }]
```

Keine Header-Middleware, die CSP oder andere Sicherheits-Header setzt oder
überschreibt – die setzt der Server selbst. **Rate-Limit** (offener Punkt aus
`docs/sicherheit.md`): eine `rateLimit`-Middleware, z. B. `average: 20`,
`burst: 60` je Client-IP, ist sinnvoll.

## 5. DNS

- **Cloudflare** (`rosenweg4303.ch`, Token in CT 128 `/opt/rosenweg-core/.env`
  `CLOUDFLARE_API_TOKEN`): `passwort` als CNAME wie die übrigen Frontends
  (`kooperation` bzw. `public.rosenweg4303.ch`, siehe `docs/routing.md`),
  proxied wie www (SSL-Modus Full ist gesetzt).
- **UDM Split-Horizon** (UniFi `static-dns`): `passwort.rosenweg4303.ch` →
  A `100.64.2.40`, AAAA `2a02:16a:1400:9::40` (edge), wie alle Frontends.

## 6. Prüfen

```bash
curl -sI https://passwort.rosenweg4303.ch/ | grep -iE 'content-security|strict-transport|x-frame'
curl -fsS https://passwort.rosenweg4303.ch/api/v1/konfiguration
```

Im Browser: anmelden (authentik), Tresor einrichten, Eintrag speichern, sperren,
mit Passkey bzw. Code entsperren. In der Entwicklerkonsole keine CSP-Fehler.

## 7. Sicherung

Eingerichtet 20.12.2026: `betrieb/passwort-sicherung` als `/usr/local/sbin/passwort-sicherung`, Cron `/etc/cron.d/passwort-sicherung` um 00:23 (vor dem PBS-Backup aller Gäste um 01:00), 30 Tage im CT.

Die Datenbank enthält nur Verschlüsseltes. Täglicher Dump in
`/opt/rosenweg-passwort/sicherung` und ins normale Rosenweg-Backup
(`rosenweg-sicherungen`) aufnehmen:

```bash
docker compose exec -T db pg_dump -U passwort -Fc passwort > sicherung/passwort-$(date +%F).dump
```

## 8. Gruppentresore (Etappe 2)

Neu mit Etappe 2: Migration `002_gruppen.sql` (läuft beim Start, nur vorwärts –
**vorher einen Dump ziehen**, siehe Abschnitt 7) und vier Variablen.

### authentik: Token für den AD-Abgleich (nur lesend)

Der Abgleich liest Benutzer (`uid`, aktiv, Gruppen) und Gruppen über die
authentik-API. Kein Admin-Token und nicht das Token der Website verwenden
(das darf schreiben):

1. authentik → Verzeichnis → Benutzer → *Dienstkonto erstellen*:
   `passwort-abgleich`, Token **nicht ablaufend**.
2. Rolle `passwort-abgleich-lesen` mit den Berechtigungen *Can view User*
   (`authentik_core.view_user`) und *Can view Group*
   (`authentik_core.view_group`); die Rolle einer Gruppe geben, in der nur das
   Dienstkonto ist.
3. Token-Schlüssel kopieren und im LXC in `/opt/rosenweg-passwort/.env` eintragen:

```bash
AUTHENTIK_API_URL=http://100.64.2.37:9000      # intern, wie OIDC_ISSUER_INTERN
AUTHENTIK_API_TOKEN=<token>
# ABGLEICH_MINUTEN=15                          # Standard
# ADMIN_GRUPPEN=technik,präsident,praesident    # Standard
```

Danach `docker compose up -d`. Im Log steht nach ~10 s
`AD-Abgleich: N Tresore, …`; ohne Token steht dort `AD-Abgleich aus`.
Prüfen, ohne etwas zu ändern:

```bash
curl -fsS -H "Authorization: Bearer $AUTHENTIK_API_TOKEN" \
  "$AUTHENTIK_API_URL/api/v3/core/groups/?page_size=1" | head -c 200
```

### Admin-Gruppen im Token

Admins (Tresore anlegen, AD-Gruppen verknüpfen) erkennt der Server am Claim
`groups` (Standard-Mapping des Scopes `profile`). Nach dem Ausrollen als
Mitglied von `technik` anmelden und in der Entwicklerkonsole
`/api/v1/ich` ansehen: `nutzer.admin` muss `true` sein. Falls nicht, reicht
das API-Token oben (Gruppen aus dem Abgleich) – oder am Provider «Passwort» ein
Scope-Mapping ergänzen, das `groups` liefert (Ausdruck im README, Abschnitt
Betrieb). authentik nur nach Freigabe ändern.

### Erste AD-Tresore anlegen

Als Admin (Gruppe `technik` oder `Präsident`) in der App:

1. Menü links (☰) → *Gruppentresor anlegen* → Name z. B. «Technik», *AD-Gruppe*,
   Gruppe `technik` wählen → *Anlegen*.
2. Gleich für die Verwaltung: Gruppe `verwaltung` (bzw. je STWEG
   `stwegN-verwaltung`) und die Ausschüsse (`stweg1-ausschuss` …
   `stweg7-ausschuss`, `meg-ausschuss`) – je Gruppe ein Tresor.
3. Der Abgleich trägt alle Gruppenmitglieder mit eingerichtetem Konto als
   «wartet auf Freischaltung» ein (Rolle Bearbeiten). Wer Rosenweg Passwort
   erst später einrichtet, kommt beim nächsten Abgleich dazu.
4. *Mitglieder* (Symbol oben rechts): Jede wartende Person mit Prüfcode
   freischalten (Code mit ihr vergleichen – sie findet ihn unter Einstellungen
   → Mein Prüfcode). Danach **mindestens eine zweite Person auf Verwalten**
   setzen, sonst warnt die App.
5. Wer den Tresor nur angelegt hat und keinen Zugriff braucht, tritt danach
   aus (Mitglieder → *Aus diesem Tresor austreten*).

Wer die AD-Gruppe verlässt oder deaktiviert wird, verliert den Zugriff beim
nächsten Abgleich; der Tresorschlüssel wird gewechselt, sobald ein Mitglied
mit Rolle Bearbeiten/Verwalten die App öffnet, und die App zeigt die Liste der
Passwörter, die geändert werden sollten. Ausnahme: den **letzten aktiven
Verwalter** entfernt der Abgleich nie – er bleibt drin, das Log warnt bei jedem
Lauf und das Tresorprotokoll zeigt «Letzter Verwalter bleibt». Dann einen
weiteren Verwalter bestimmen und ihn danach in der App entfernen.

## 9. Tresor-Dienst (verwaltete AD-Tresore)

Neu: Migration `003_tresor_dienst.sql` (beim Start, nur vorwärts – **vorher
einen Dump ziehen**, Abschnitt 7) und ein eigener LXC für den Tresor-Dienst.
Er hält die Schlüssel der verwalteten AD-Tresore, gibt neuen Mitgliedern der
AD-Gruppe ohne Prüfcode Zugang und wechselt den Schlüssel bei Austritten.
**Er kann diese Tresore lesen** (`docs/sicherheit.md`); darum ein eigener LXC,
nicht CT 152. Persönliche und manuelle Gruppentresore sieht er nie.

### LXC (Vorschlag, noch nicht angelegt)

Wie Abschnitt 1, aber klein: Debian 13, unprivilegiert, `nesting=1,keyctl=1`,
**1 Kern, 512 MB RAM, 256 MB Swap, 4 GB Disk**, Docker wie oben, HA wie die
übrigen. Kein Port nach aussen, kein Eintrag am edge-traefik; er braucht nur
ausgehend `https://passwort.rosenweg4303.ch` (oder intern `http://100.64.2.65:3000`)
und die authentik-API (`http://100.64.2.37:9000`). Freie CT-Nummer und
Adresse vorher prüfen (Abschnitt 1), z. B. Hostname `tresor-dienst`.

### Geheimnisse

1. **Anmeldegeheimnis** (Dienst → Passwort-Server), im Dienst-LXC:
   ```bash
   mkdir -p /opt/tresor-dienst/daten && cd /opt/tresor-dienst
   chown 1000:1000 daten && chmod 700 daten        # Image läuft als uid 1000 (node)
   umask 077; printf 'TRESOR_DIENST_TOKEN=%s\n' "$(openssl rand -hex 32)" > .env
   . ./.env; printf %s "$TRESOR_DIENST_TOKEN" | sha256sum | cut -d' ' -f1
   ```
   Den **Hash** (nicht das Geheimnis) beim Passwort-Server (CT 152) in
   `/opt/rosenweg-passwort/.env` als `TRESOR_DIENST_TOKEN_SHA256=<hash>` eintragen,
   dort `docker compose up -d`. Das Geheimnis zusätzlich in der Geheimnis-Ablage
   (CT 128) notieren.
2. **authentik-Token, nur lesend** – ein **eigenes** Dienstkonto, nicht das des
   Servers (so kann ein übernommener Passwort-Server dem Dienst keine
   Mitglieder unterschieben): wie in Abschnitt 8 ein Dienstkonto
   `tresor-dienst`, Token nicht ablaufend, Rolle mit *Can view User* und
   *Can view Group*. In `/opt/tresor-dienst/.env`:
   ```bash
   AUTHENTIK_API_URL=https://authentik.rosenweg4303.ch   # seit 0.8.7 nur https: (Abschnitt 25)
   AUTHENTIK_API_TOKEN=<token>
   ```
3. `betrieb/tresor-dienst/compose.yml` nach `/opt/tresor-dienst/compose.yml`
   (Vorlage der `.env`: `betrieb/tresor-dienst/env.beispiel`).

### Einrichten und Schlüssel sichern

```bash
cd /opt/tresor-dienst && docker compose pull
docker compose run --rm tresor-dienst node tresor-dienst.js einrichten
```

Das erzeugt den Kontoschlüssel des Dienstes in `daten/dienst-schluessel.json`
(Modus 0600, verlässt den LXC nie) und zeigt **einmal** den
Wiederherstellungscode und den Prüfcode. Den Code **auf Papier** notieren und
zu den übrigen Wiederherstellungscodes legen (nicht digital speichern). Beim
Server liegt nur eine mit diesem Code verschlüsselte Kopie (Teil der normalen
Datenbank-Sicherung); die vom Dienst gemerkten Schlüssel stehen verschlüsselt
in seiner Ablage beim Server. Eine Sicherung des LXC ist darum nicht nötig.

Dann starten: `docker compose up -d`. Im Log steht
`Tresor-Dienst läuft … Prüfcode: …` und bis zur Bestätigung
`Tresor-Dienst: wartet auf die Bestätigung eines Admins`.

### Bestätigen (einmal, durch einen Admin)

Als Admin (technik/Präsident) in der App: Menü → *Tresor-Dienst* →
*Bestätigen*. Den angezeigten Fingerabdruck mit der Ausgabe von

```bash
docker compose run --rm tresor-dienst node tresor-dienst.js pruefcode
```

vergleichen. Stimmt er, *Stimmt überein* → authentik fragt nochmals nach dem
Passwort → App entsperren → «Der Tresor-Dienst ist bestätigt». Ab jetzt gibt
der Dienst Zugang. Ein Admin kann den Dienst dort auch **widerrufen**; die Apps
nehmen danach nichts mehr von ihm an.

### Verwaltete AD-Tresore anlegen

Menü → *Verwalteten AD-Tresor anlegen* → AD-Gruppe (z. B. `technik`,
`verwaltung`, `stweg1-ausschuss` …). Der Dienst richtet den Tresor beim
nächsten Lauf ein (sofort über das Signal des Servers, sonst nach höchstens `DIENST_SEKUNDEN`, Standard 600 s) und gibt allen
Gruppenmitgliedern mit eingerichtetem Konto Zugang (Rolle Bearbeiten). Wer
anlegt, wird dadurch **nicht** Mitglied. Mitglieder pflegt man nur in
authentik; in der App gibt es dafür keine Knöpfe. Hat jemand, dem der Dienst
schon Zugang gab, plötzlich einen neuen Schlüssel (Konto zurückgesetzt),
erscheint das unter *Tresor-Dienst → Bestätigungen*: Fingerabdruck **mit der
Person** vergleichen (persönlich/Telefon), dann bestätigen – oder ablehnen.
Die eigene Bestätigung ist nicht möglich.

Die alten AD-Tresore aus Etappe 2 (Art `ad`) bleiben wie sie sind; neue
AD-Verknüpfungen gibt es nur noch als verwaltete Tresore. Eine alte
Verknüpfung lässt sich in der App lösen (Mitglieder → ⋮ → *AD-Verknüpfung
lösen*).

### Schlüssel verloren oder Dienst-LXC neu

- **LXC weg, Code vorhanden:** neuen LXC wie oben, `.env` aus der
  Geheimnis-Ablage, dann
  `docker compose run --rm -it tresor-dienst node tresor-dienst.js wiederherstellen`
  (Code eingeben). Keine neue Bestätigung nötig.
- **Code verloren oder Dienst kompromittiert:** in der App widerrufen, dann
  `… tresor-dienst.js einrichten --ersetzen` (Schlüsseldatei vorher
  wegräumen). Der alte Dienst verliert jeden Zugang, ein Admin bestätigt den
  neuen; sobald ein Mitglied jedes Tresors die App öffnet, schaltet sie den
  neuen Dienst frei, und der Dienst wechselt sofort alle Tresorschlüssel.

### Prüfen

```bash
docker compose ps                         # healthy
docker compose logs --tail 20 tresor-dienst
docker compose run --rm tresor-dienst node tresor-dienst.js gruppen   # gemerkte Tresore, Gruppen, Konten
```

### ALARM-Meldungen und Healthcheck

Seit 0.8.4 (fünfte Prüfung) ist **jeder** Zustand, in dem der Dienst nicht arbeiten kann oder
eine Angabe des Servers nicht glaubt, ein `ALARM` im Log, und der Healthcheck wird rot (der Dienst
schreibt seine «lebt»-Datei nicht). Nach jedem Lauf mit ALARM steht eine Sammelzeile
«n ALARM-Zustände in diesem Lauf: …» mit den Kürzeln unten. Suchen:
`docker compose logs tresor-dienst | grep ALARM`.

| Kürzel / Log | Bedeutung | Vorgehen |
|---|---|---|
| Status `ablage_alarm` – «der Server liefert eine leere/ältere/veränderte Ablage» | Server oder DB-Rücksicherung spielt eine andere Ablage ein | Klären (Rücksicherung? Angriff?). Nur wenn erklärt: `ablage-annehmen`, danach `gruppen` und `admins` prüfen (Abschnitt 18) |
| Status `authentik_zweifel` – «n von m gemerkten Personen fehlen in authentik» | authentik liefert die gemerkten Personen grossteils nicht | authentik-Token, sub-Modus prüfen. Sind die Personen **wirklich** weg (Massenaustritt): `zweifel-bestaetigen` |
| `dienst_wartet` / `dienst_widerrufen` – «der Server meldet den Dienst als nicht bestätigt/widerrufen» | Der Dienst hat Tresore, darf laut Server aber nichts tun; Austritte bleiben liegen | In der App (Admin, Seite Tresor-Dienst) nachsehen. Bewusst widerrufen: Dienst ersetzen (Abschnitt 9, «Schlüssel verloren»). Sonst: Server/DB prüfen (`bestaetigung` des Dienstkontos) |
| `widerruf_ungueltig` – «der Server meldet einen Widerruf ohne gültige Admin-Signatur» | (0.9.0) Widerruf in der DB, aber nicht von einem verankerten Admin signiert (SQL, Angriff oder Altlast vor 0.9.0). Der Dienst tut dann nichts | DB `bestaetigung` prüfen. Altlast: in der Admin-App neu widerrufen (signiert) oder den Eintrag zurücksetzen und den Dienst neu bestätigen |
| `widerruf_unterdrueckt` – «ein gültiger Widerruf ist beim Server verschwunden» | (0.9.0) Der Dienst kennt einen signierten Widerruf, der Server meldet ihn nicht mehr und keine signierte Rücknahme | Angriff oder Rücksicherung. Klären; zurücknehmen nur über «Widerruf zurücknehmen» in der Admin-App |
| `gruppe_abweichend` – «der Server meldet Tresor … mit AD-Gruppe …, gemerkt ist …» | Server meldet eine andere AD-Gruppe als die gemerkte | DB `tresor.ad_gruppe` prüfen und zurückstellen. Wurde die Gruppe in authentik **bewusst** umbenannt: `gruppe-bestaetigen <tresor-id>` mit dem neuen Namen |
| `gruppe_unklar` – «AD-Gruppe von Tresor … nicht eindeutig» | Beim Übergang (Ablage ohne Gruppe) passt der verschlüsselte Name nicht zur Gruppe beim Server, ist unlesbar, oder (seit 0.8.5) nicht alle gemerkten Personen des Tresors sind laut authentik in genau dieser Gruppe | Mit den Mitgliedern abklären, welche Gruppe es ist: `gruppe-bestaetigen <tresor-id>` |
| `gruppe_fehlt` – «die gemerkte AD-Gruppe … gibt es in authentik nicht» | Gruppe in authentik gelöscht/umbenannt, oder authentik liefert falsch | authentik prüfen. Umbenannt: `gruppe-bestaetigen <tresor-id>` |
| `ohne_zugang` – «kein gültiger Zugang zu …» (mit «offene Austritte: …») | Der Server liefert dem Dienst seinen Zugang nicht (oder einen ungültigen) | DB `mitglied` des Dienstkontos in diesem Tresor prüfen. Offene Austritte: Tresor gilt als kompromittiert, bis gewechselt ist |
| `tresor_fehlt` – «meldet den gemerkten Tresor … nicht mehr» | Tresor fehlt in `/dienst/stand` | DB `tresor` prüfen (verwaltete Tresore löscht niemand) |
| `nicht_eingerichtet` | Server meldet einen gemerkten Tresor als neu | DB prüfen (`tresor.name_umschlag` leer?) |
| `fremder_schluessel` – «Zugang zu … mit einem anderen Schlüssel … als gemerkt» | Jemand hat dem Dienst einen eigenen Schlüssel für einen bekannten Tresor ausgestellt | Versuch, Einträge verwerfen zu lassen oder einen Schlüssel unterzuschieben. Konto (`vonKonto`) und Server prüfen, Zugang in der DB entfernen |
| `fremder_zugang` – «Zugang … von …, das in diesem Tresor nicht (mehr) gemerkt …» | Fremder Zugang von einem Konto ohne Berechtigung | wie oben |
| `rollback` – «Zugang … mit älterer Version / anderem Schlüssel» | Server spielt einen alten Zugang ein | DB/Rücksicherung prüfen |
| `wechsel_abgebrochen` – «n von m Stücken … nicht lesbar – Wechsel abgebrochen, nichts verworfen» | Zu viel Unlesbares (Plausibilitätsgrenze) | Deutet auf einen untergeschobenen Schlüssel oder eine kaputte DB. Nicht «wegklicken»: Einträge im Tresor prüfen (wer hat sie angelegt?) |
| `wechsel_offen` – «Schlüsselwechsel nach Austritt offen – keine neuen Zugänge» | Austritt, aber der Wechsel ging nicht | Vorherige Zeile (Grund) lesen; der nächste Lauf versucht es wieder |
| `wechsel_version` – «Schlüsselwechsel … nicht möglich: der Server meldet Version …» | Server meldet eine andere Schlüsselversion als gemerkt | DB `tresor.schluessel_version` prüfen |
| `ablage_nicht_gespeichert` – «gewechselt …, aber die Ablage ist nicht gespeichert» | Wechsel gelungen, Speichern nicht; in diesem Lauf keine Freigaben | Server-Log (PUT `/konto/ablage`). Geht der nächste Lauf durch, ist es erledigt |
| `schluessel_ungemerkt` | Freigabe mit einem anderen als dem gemerkten Schlüssel verhindert | Sollte nicht vorkommen – melden |
| `umgehaengt` – «der Server führt Konto … unter sub …, gemerkt ist …» | Server ordnet ein Konto einer anderen Person zu | DB `konto.authentik_sub` gegen authentik prüfen; das Konto bekommt nichts mehr |
| `austritt_verschwiegen`, `aktiv_ohne_gruppe` | Server verschweigt einen Austritt bzw. führt Ausgetretene als aktiv | Der Dienst wechselt trotzdem; DB prüfen |
| `pin_ohne_sub` – «das bestätigte Konto … gehört laut Bindung der Person …, für die schon Konto … gemerkt ist» | Neues Konto für eine Person mit Pin, die Bestätigung bindet den sub nicht. Seit 0.8.5 ALARM in jedem Lauf, solange es so ist | Mit der Person klären; ein Admin bestätigt mit App 0.8.5 neu |
| `gruppe_uebernommen:<tresor>` – «AD-Gruppe … aus dem verschlüsselten Tresornamen übernommen» / «noch nicht quittiert» | (0.8.5) Übergang: Gruppe aus dem Namen übernommen; bleibt ALARM, bis quittiert | `gruppe-bestaetigen <tresor-id>`: zeigt die gemerkten Personen mit ihren authentik-Gruppen; stimmt es, mit derselben Gruppe bestätigen |
| `pin_ersetzt:<sub>` – «Schlüssel von … ersetzt: Konto … → … (ohne Bindung mit demselben sub und Bestätigung eines Admins)» bzw. «(Bindung nicht neuer als die des alten Kontos)» | (0.8.5) Eine Person mit Pin hat ein neues Konto/einen neuen Schlüssel bekommen. **Seit 0.8.6 nur noch**, wenn dabei keine gültige Bindung mit demselben sub **und** keine Bestätigung eines verankerten Admins vorlag – das normale Zurücksetzen (App 0.8.5+, Admin bestätigt) ist still (Info-Zeile «Schlüssel von … ersetzt … Bindung durch authentik mit demselben sub, neuer als die alte»). **Seit 0.8.7** auch, wenn die Bindung des neuen Kontos nicht **nach** der des alten ausgestellt ist (iat) | Mit der Person klären, ob **sie** zurückgesetzt hat. Ja: `ersatz-quittieren`. Nein: Konto in der App widerrufen, authentik-Zugang der Person prüfen. «nicht neuer»: deutet auf ein wieder eingespieltes älteres Konto hin – Server/DB prüfen |
| `pin_zurueck:<sub>` – «der Server liefert für … wieder ein ersetztes Konto bzw. einen ersetzten Schlüssel» | (0.8.7) Ein Konto oder Schlüssel, den der Dienst bei dieser Person schon durch einen neueren ersetzt hat, taucht wieder auf (z. B. nach einer DB-Rücksicherung, oder ein Server mit den alten privaten Schlüsseln spielt das alte Konto samt alter Bestätigung wieder ein). Der Dienst gibt ihm **nie** wieder Zugang und fragt nicht an; ALARM bleibt, bis quittiert | Klären, warum der Server das alte Konto liefert (Rücksicherung? Angriff?). `ersatz-quittieren` (zeigt «Wieder aufgetauchte ERSETZTE Konten») nimmt nur den ALARM weg – das alte Konto bleibt gesperrt |
| `authentik_http:<variable>` – «authentik wird über http: angesprochen (AUTHENTIK_UNSICHER=1)» | (0.8.7) `AUTHENTIK_API_URL` bzw. die JWKS-URL ist `http:` und `AUTHENTIK_UNSICHER=1` erlaubt das ausdrücklich. Benutzer, Gruppen, JWKS und das API-Token laufen im Klartext. Ohne `AUTHENTIK_UNSICHER=1` startet der Dienst gar nicht («… ist http: – der Tresor-Dienst spricht mit authentik nur über https:») | Auf `https://authentik.rosenweg4303.ch` umstellen (Abschnitt 25), `AUTHENTIK_UNSICHER` entfernen |
| `sub_abweichend:<konto>` – «der Server führt Konto … unter sub …, laut authentik gehört es …» | (0.8.5) Server-sub ≠ sub aus dem authentik-Token (Bindung) eines dem Dienst unbekannten Kontos | Angriff des Servers oder DB-Fehler: DB `konto.authentik_sub` prüfen. Das Konto bekommt nichts |
| `sub_abweichend:<konto>` – «die nachgereichte Bindung von Konto … nennt sub …, gemerkt ist …» / «noch nicht quittiert» | (0.8.6) Ein **gemerktes** Konto (von vor 0.8.5) hat eine Bindung nachgereicht, die einen anderen sub nennt als der Dienst gemerkt hat. Bleibt ALARM (auch wenn das Token wieder verschwindet), bis quittiert. Das Konto behält seine Zugänge (kein Austritt, kein Wechsel), bekommt aber keine neuen und wird nicht als Admin verankert | `bindungen` zeigt gemerkten und abweichenden sub mit Name/Benutzername aus dem Token. Mit der gemerkten Person den Prüfcode vergleichen. Ist es ihr Konto (jemand hat sich mit den öffentlichen Schlüsseln als andere Person angemeldet): `bindungen --quittieren`. Ist es **nicht** ihr Konto (Zuordnung von vor 0.8.5 war falsch): nicht quittieren, Person aus der AD-Gruppe nehmen bzw. Konto widerrufen, Server/DB prüfen |
| `bindung_ungueltig:<konto>` – «die (nachgereichte) Bindung von Konto … ist ungültig» | (0.8.5) Token falsch signiert, falscher Client/Aussteller, nonce passt nicht zu Konto/Schlüssel, unsinniges `iat` (seit 0.8.7 auch Tokens, an denen die Prüfung sonst scheitert – vorher teils als `jwks` gemeldet) | Server liefert ein fremdes Token oder es wurde verändert: melden. Die Person holt in der App die Bindung neu (Einstellungen → «Mit authentik verbinden») |
| `jwks` – «Schlüssel von authentik (JWKS) nicht abrufbar» | (0.8.5) Der Dienst erreicht `…/application/o/passwort/jwks/` nicht (seit 0.8.7 nur noch, wenn das Holen selbst scheitert: Verbindung, TLS, Zeit, kein 200, kein JWKS) | Netz zu authentik, `AUTHENTIK_API_URL` bzw. `OIDC_JWKS_URL` prüfen. Bis dahin keine neuen Zuordnungen |
| `admin_schluessel_abweichend:<sub>` – «der Server liefert für Admin … ein anderes Konto/einen anderen Schlüssel» | (0.8.5) Für einen verankerten Admin kommt ein anderer Schlüssel; wird nie über eine Bestätigung ersetzt | Hat der Admin wirklich zurückgesetzt: am Dienst `admin-verankern <konto-id> --ersetzen` (Prüfcode mit dem Admin vergleichen). Sonst: Angriff, Server prüfen |
| `anhaenge_404:<tresor>` – «… Anhänge seit n Läufen nicht neu verschlüsseln» | (0.8.5) Nach einem Wechsel meldet der Server Anhänge 5 Läufe nacheinander als «nicht gefunden» | DB `anhang`/Speicher prüfen; der Inhalt ist mit dem alten Schlüssel lesbar für Ausgetretene |
| `fehler` – «Tresor «…»: …» | unerwarteter Fehler in einem Tresor | Meldung lesen, melden |
| «Kein Admin-Schlüssel verankert» (Status ohne Anker) | noch kein `admin-verankern`; seit 0.8.5 macht das den Healthcheck rot | Abschnitt 9, «Bestätigen» |

## 10. Entsperren mit dem Rosenweg-Konto

Neu: Migration `004_konto_entsperren.sql` (Geräteart `konto` mit Serverhälfte,
Tabellen `freigabe` und `konto_nonce` für den Wiederholungsschutz) und zwei
Umgebungsvariablen. `konto_nonce` räumt der Server selbst auf (bei jedem
Entsperren); ein Cronjob braucht es nicht. Kein neuer LXC, keine neue
authentik-Anwendung. **Ausgerollt am 20.12.2026** (Dump `sicherung/vor-004-2026-12-20.dump`, altes Image als Tag `vor-004`).

1. **authentik prüfen** (CT 114): Der Provider «Passwort» muss `max_age`
   beachten und `auth_time` ins ID-Token schreiben (macht er für die
   Bestätigung des Tresor-Dienstes schon). Test im Browser nach dem Ausrollen:
   App öffnen, wenn die authentik-Sitzung älter als 10 Minuten ist → authentik
   muss nachfragen. Der Passkey (z. B. Bitwarden) muss im Anmelde-Flow von
   authentik als Anmeldung zählen (Flow `default-authentication-flow` mit
   WebAuthn-Stufe); PRF braucht es dort nicht.
2. **Dump ziehen** (Abschnitt 7), die Migration läuft beim Start nur vorwärts:
   ```bash
   pct exec 152 -- sh -c 'cd /opt/rosenweg-passwort && docker compose exec -T db pg_dump -U passwort -Fc passwort > sicherung/vor-004-$(date +%F).dump'
   ```
3. **Compose nachführen:** `betrieb/compose.yml` neu nach
   `/opt/rosenweg-passwort/compose.yml` kopieren (reicht `KONTO_FRISCH_S` und
   `FREIGABE_ABLAUF_S` durch). In `.env` nur eintragen, wenn vom Standard
   abweichend:
   ```bash
   # KONTO_FRISCH_S=600       # so alt darf die authentik-Anmeldung beim Entsperren sein
   #                          # (nur erhöhen, wenn nötig: benutzte nonces bleiben so lange + 120 s gemerkt)
   # FREIGABE_ABLAUF_S=600    # so lange gilt eine Freigabe-Anfrage
   ```
4. **Ausrollen** wie unter *Update* unten (`docker compose pull && docker compose up -d`),
   dann prüfen:
   ```bash
   curl -fsS https://passwort.rosenweg4303.ch/api/v1/konfiguration   # "konto":{"frischSekunden":600,"freigabeSekunden":600}
   pct exec 152 -- sh -c 'cd /opt/rosenweg-passwort && docker compose exec -T db psql -U passwort passwort -c "SELECT max(nummer) FROM schema_version"'   # 4
   ```
5. **Im Browser:** mit Code oder PRF-Passkey entsperren → Frage «Ist das dein
   persönliches Gerät?» → *Ja, einrichten*; Einstellungen → *Geräte und
   Passkeys* zeigt «(dieses Gerät)» und den Schalter «Das ist mein persönliches
   Gerät». In einem zweiten Profil *Nein* wählen → keine Hülle, beim nächsten
   Entsperren keine Frage mehr.
   Sperren → *Mit Rosenweg-Konto entsperren* → authentik fragt nach → Tresor
   offen. Neu laden → *Mit Rosenweg-Konto anmelden* → öffnet direkt (Sitzung
   frisch). Zweiter Browser → *Von einem anderen Gerät freigeben lassen* →
   im ersten Browser erscheint die Anfrage → Prüfcode vergleichen → freigeben.
   In der Entwicklerkonsole keine CSP-Fehler.
6. **Rate-Limit** am edge-traefik (Abschnitt 4) gilt auch für die neuen
   Endpunkte `/api/v1/geraete/:id/entsperren` und `/api/v1/freigaben`.

Zurück: `PASSWORT_TAG=<sha vorher>`; die Migration bleibt (die alte Version
kennt die Geräteart `konto` nicht, zeigt solche Geräte aber nur in der Liste an).
Wer ganz zurück will, spielt den Dump von Schritt 2 ein.

## 11. Android-App (Etappe 3a)

Die App spricht mit demselben Server und demselben authentik-Client `passwort`
wie das Web. Am Server ändert sich nichts (die Geräteart `app` kennt er seit
Etappe 1).

1. **authentik: zusätzliche Redirect-URI** am Provider «Passwort» (CT 114),
   sonst lehnt authentik die Anmeldung der App mit «Redirect URI Error» ab:

   | Matching | URL |
   |---|---|
   | strict | `ch.rosenweg4303.passwort.oidc:/anmeldung` |

   Entweder in der Oberfläche (*Anwendungen → Provider → Passwort →
   Bearbeiten → Redirect-URIs*, die bestehende `https://passwort.rosenweg4303.ch/`
   bleibt) oder den Blueprint `betrieb/authentik-passwort.yaml` neu einspielen
   (Befehle im Kopf; er enthält beide URIs). Prüfen: in der App *Anmelden* →
   authentik → zurück in der App, angemeldet.
   Warum ein eigenes Schema: `ch.rosenweg4303.passwort:` belegt die
   Rosenweg-Anmeldung aus commons-rosenweg (über rosenweg-basis).
2. **Org-Secrets für das Repo freigeben** (GitHub → Organisation → Settings →
   Secrets → Actions, je Secret *Repository access*): `ANDROID_KEYSTORE_BASE64`,
   `ANDROID_KEYSTORE_PASSWORD`, `ANDROID_KEY_ALIAS`, `ANDROID_KEY_PASSWORD`
   (Release-Signatur wie die übrigen Apps) sowie `PAKETE_APP_ID`/`PAKETE_APP_KEY`
   (Runner-Wahl im Workflow `App`), falls die nicht schon für alle Repos gelten.
   Ohne die Android-Secrets baut der Release-Lauf nur mit Debug-Signatur.
3. **App-Register:** den Eintrag aus `apps-eintrag.json` in
   `Rosenweg/Website` → `apps-register.json` (Abschnitt `apps`) übernehmen und
   das Logo `app/assets/logo/rosenweg-passwort-192.png` als
   `img/apps/rosenweg-passwort.png` ablegen. Erst dann nimmt `/apps` die
   Releases an (Workflow `An /apps`).
4. **Release:** Nach dem Merge baut `App` die signierte APK; ist die Version in
   `app/pubspec.yaml` neu (Tag `vx.y.z` gibt es noch nicht), entsteht ein
   GitHub-Release und `An /apps` schickt es an www.rosenweg4303.ch/apps
   (Updater). Für spätere Fassungen die Version in `app/pubspec.yaml` erhöhen.
   Nachträglich von Hand: `gh workflow run apps.yml --ref v0.1.0`.
5. **Play Console** (nicht Teil von 3a, nur notiert): App
   `ch.rosenweg4303.passwort` anlegen, Datenschutzerklärung (keine Daten an
   Dritte; Tresor Ende-zu-Ende verschlüsselt), Datensicherheits-Formular
   (Konto-Name/E-Mail aus authentik; Passwörter nur verschlüsselt), App-Signatur
   durch Google mit dem bestehenden Upload-Schlüssel. Seit 3b mit
   `AutofillService`: siehe Abschnitt 12.
6. **PBX-API / Stationen:** nichts nötig (keine Telefonie, keine Station).

Prüfen auf einem Handy mit Bildschirmsperre: APK installieren → anmelden →
mit dem Wiederherstellungscode entsperren → «Ist das dein persönliches Handy?»
*Ja* → Fingerabdruck/PIN → App wegwischen, neu öffnen → fragt sofort nach der
Bildschirmsperre → offen. Im Browser *Einstellungen → Geräte und Passkeys* das
Handy entfernen → in der App sperren und wieder öffnen → «Dieses Handy wurde
aus deiner Geräteliste entfernt». Bildschirmfoto bei offenem Tresor: schwarz.

## 12. Autofill (Etappe 3b, App 0.2.0)

Am Server und an authentik ändert sich nichts. Die App 0.2.0 bringt einen
Autofill-Dienst mit; das Release entsteht nach dem Merge wie in Abschnitt 11
(Version in `app/pubspec.yaml` ist neu).

1. **Einrichten auf dem Handy:** App öffnen und entsperren (Ausfüllen geht nur,
   wenn das Handy mit der Bildschirmsperre entsperrt, «Das ist mein persönliches
   Handy» an) → *Einstellungen → Ausfüllen in anderen Apps → Als
   Autofill-Dienst einrichten* → in der Systemeinstellung «Rosenweg Passwort»
   wählen und bestätigen. **Chrome** zusätzlich: Chrome → Einstellungen →
   *Autofill-Dienste* → «Autofill mit einem anderen Dienst» (ab Chrome 135;
   danach startet Chrome neu). Firefox, Samsung Internet und die übrigen
   Browser der Liste brauchen nichts.
2. **Play Console** (wenn die App dorthin kommt): Datenschutzerklärung
   [`docs/datenschutz.md`](../docs/datenschutz.md) unter einer öffentlichen
   Adresse verlinken; im Datensicherheits-Formular «Anmeldedaten (Passwörter)
   werden verarbeitet, nur Ende-zu-Ende verschlüsselt übertragen, nicht
   geteilt»; Erklärung zur Autofill-Nutzung (Passwortmanager, Kernfunktion).
   `QUERY_ALL_PACKAGES` wird nicht verwendet (nur `<queries>` für Apps mit
   Startsymbol, um Name und Signatur der auszufüllenden App zu lesen).

**Handy-Test** (Android 8 und ein aktuelles Android, je mit Bildschirmsperre):

1. Eintrag *Test* mit Adresse `https://passwort.rosenweg4303.ch` anlegen,
   Eintrag *Bank* mit Adresse einer echten Anmeldeseite.
2. Chrome → Anmeldeseite öffnen → ins Benutzerfeld tippen → Vorschlag
   «Rosenweg Passwort» (Android 11+ auch in der Tastaturleiste) → antippen →
   Fingerabdruck/PIN → Liste zeigt *Bank* → antippen → Benutzer und Passwort
   stehen in den Feldern. Dasselbe in Firefox.
3. Phishing-Probe: eine andere Seite (z. B. `https://example.com`) mit
   Passwortfeld → Vorschlag antippen → «Kein passender Eintrag».
4. WebView-Probe: eine App mit eingebetteter Anmeldeseite (z. B. ein
   «In-App-Browser») → kein Vorschlag «Rosenweg Passwort».
5. App: in einer App mit Anmeldung (z. B. einer Bank-App) anmelden → Android
   fragt «In Rosenweg Passwort speichern?» → *Speichern* → entsperren →
   Tresor wählen (persönlich oder Gruppentresor) → *Speichern*. In der App ist
   der Eintrag da (Adresse `androidapp://…`). Abmelden, wieder anmelden →
   Vorschlag → der neue Eintrag ohne Warnhinweis.
6. Von Hand einen Eintrag mit `androidapp://<paket einer App>` anlegen →
   in der App erscheint er mit Warnhinweis «Nur über den Paketnamen
   zugeordnet», vor dem Ausfüllen kommt eine Rückfrage.
7. Speichern mit gleichem Benutzer auf einer bekannten Seite → «Passwort von
   … aktualisieren»; danach im Eintrag unter *Verlauf* das alte Passwort.
8. Auswahl offen lassen und 3 min warten bzw. zur Startseite wechseln →
   schliesst sich. Bildschirmfoto der Auswahl: schwarz.
9. *Einstellungen → Ausfüllen in anderen Apps → Ausschalten* → keine
   Vorschläge mehr.

## 13. Desktop-App (Etappe 3c, App 0.3.0)

Linux, Windows und macOS aus derselben Codebasis (`app/`). Am Server ändert
sich nichts (Gerätearten `app` und `konto` gibt es schon).

1. **authentik: zusätzliche Redirect-URI** am Provider «Passwort» (CT 114),
   sonst lehnt authentik die Anmeldung der Desktop-App mit «Redirect URI
   Error» ab. Die App kehrt nach RFC 8252 über einen Port auf 127.0.0.1
   zurück, den das System bei jeder Anmeldung neu wählt – darum Modus
   **Regex**:

   | Matching | URL |
   |---|---|
   | regex | `^http://127\.0\.0\.1:[0-9]+/anmeldung$` |

   **Erledigt am 21.12.2026** (eingetragen, Modus regex).

   In der Oberfläche (*Anwendungen → Provider → Passwort → Bearbeiten →
   Redirect-URIs → Hinzufügen*, Matching «Regex»; die bestehenden URIs
   bleiben) oder den Blueprint `betrieb/authentik-passwort.yaml` neu
   einspielen (Befehle im Kopf; er enthält alle drei URIs). Genau so
   übernehmen: nur `127.0.0.1` (nicht `localhost`), nur `http`, nur der Pfad
   `/anmeldung`. Gleiches Muster wie der Client `rosenweg-apps` aus
   rosenweg-basis (dort mit `localhost`). Prüfen: Desktop-App →
   *Anmelden* → Browser öffnet authentik → «Angemeldet – du kannst dieses
   Fenster schliessen» → App angemeldet.
2. **Org-Secrets** wie Abschnitt 11, dazu optional `MACOS_ZERTIFIKAT_P12`,
   `MACOS_ZERTIFIKAT_PASSWORT`, `NOTAR_KEY_P8`, `NOTAR_KEY_ID`,
   `NOTAR_ISSUER` (Developer ID und Notarisierung; ohne: ad hoc signiert,
   Gatekeeper fragt beim ersten Start) und `WINDOWS_ZERTIFIKAT_PFX`,
   `WINDOWS_ZERTIFIKAT_PASSWORT` (ohne: SmartScreen-Warnung) für das Repo
   freigeben.
3. **App-Register:** Text aus `apps-eintrag.json` in `Rosenweg/Website` →
   `apps-register.json` nachführen (nennt jetzt auch Mac, Windows, Linux).
   `/apps` bekommt mit dem Release `.deb`, Windows-Installer und DMG.
4. **Release:** wie Abschnitt 11 (Version 0.3.0 in `app/pubspec.yaml` ist
   neu). Linux und Android sofort, Windows und macOS werden nachgereicht.
5. **Stationen:**
   - **Website** (`Rosenweg/Website`, `api/lib/stationapps.js`,
     `FESTE_SEITEN`): Eintrag für die Seite `rosenweg-passwort`, sonst bleibt
     die App auf den Stationen unsichtbar («Seite nicht in der Programmliste»):
     `{ id: 'rosenweg-passwort', name: 'Passwort', url: 'https://passwort.rosenweg4303.ch/', gruppe: 'Rosenweg' }`
     (ohne `rechte`: für alle Angemeldeten).
   - **os-stationen:** Nach dem Release legt der Job `stationen` einen PR mit
     `pakete/rosenweg-passwort/paket.conf` an (VERSION, SHA256, SEITE,
     STARTER); von Hand prüfen und mergen, dann lädt os-stationen das `.deb`
     auf den PXE-Server.
   - **authentik:** die Kerberos-Quelle `ad-kerberos` (wie für die übrigen
     Apps) und die Regex-URI aus Schritt 1 (die stille Anmeldung nutzt
     `http://127.0.0.1:0/anmeldung`).
   - Prüfen: an Station A anmelden, App öffnen → still angemeldet → Code →
     offen. Abmelden, an Station B anmelden, App öffnen → **ohne Eingabe**
     offen. Automatisch sperren lassen → *Mit Rosenweg-Konto entsperren*
     → **ohne Browser** wieder offen. Als Admin *Tresor-Dienst* →
     *Bestätigen* → ebenfalls ohne Browser, danach «bestätigt».
   - **Frische Anmeldung an der Station (ab App 0.3.1, Entscheid
     21.12.2026):** Die stille Kerberos-Anmeldung gilt auch nach dem
     automatischen Sperren und beim Bestätigen als frische Anmeldung. Sie
     beginnt jedes Mal eine neue authentik-Sitzung (Quelle `ad-kerberos`,
     Ablauf `default-source-authentication`); `auth_time` im ID-Token ist
     der Zeitpunkt dieser Kerberos-Anmeldung. Die App schickt dafür kein
     `prompt=login` (authentik 2026.5 leitet damit in den Anmeldeablauf mit
     Formular, den die stille Anmeldung nicht ausfüllt), sondern
     `max_age=60`. In authentik ist dafür nichts zu ändern. Geht Kerberos
     nicht (kein Ticket, Fehler), öffnet die App wie bisher den Browser mit
     `prompt=login`.
   - Hinweis zu `prompt=login`/`max_age=0` im Browser (authentik 2026.5,
     `providers/oauth2/views/authorize.py`): `max_age=0` wirkt nicht (0
     zählt als «nicht gesetzt»); `prompt=login` verlangt die Anmeldung nur,
     solange die Sitzung seit der letzten verlangten keine neue hatte. Der
     Server verlässt sich darum nur auf `auth_time` (höchstens 600 s alt)
     und die nonce im ID-Token.
6. **Linux-Rechner:** braucht einen Secret-Service-Dienst (GNOME Keyring,
   KDE Wallet, KeePassXC), sonst merkt sich die App nichts (Code/Freigabe bei
   jedem Start). Das `.deb` empfiehlt `gnome-keyring`.

Prüfen je System:

1. Installieren → *Anmelden* (Browser, zurück in die App) → mit dem
   Wiederherstellungscode entsperren → «Ist das dein persönlicher Computer?»
   *Ja* → macOS Touch ID/Mac-Passwort, Windows Hello; Linux nichts.
2. App schliessen, neu öffnen → macOS/Windows: fragt sofort Touch ID bzw.
   Windows Hello → offen. Linux: *Mit Rosenweg-Konto entsperren* bzw. beim
   Öffnen direkt, wenn die authentik-Anmeldung jünger als 9 min ist.
3. Im Web *Einstellungen → Geräte und Passkeys*: der Computer steht als
   «App auf <Rechner> (Mac/Windows/Linux)», Art «App (Gerätesperre)» bzw.
   «Rosenweg-Konto». Entfernen → in der App sperren und öffnen → «… wurde aus
   deiner Geräteliste entfernt».
4. Schnellsuche: in einem anderen Programm Strg+Umschalt+Leertaste
   (macOS ⌘⇧Leertaste) → App vorne mit Suchfeld → Eintrag suchen → Enter →
   App weg, Passwort in der Zwischenablage → nach 30 s leer. Unter Wayland
   (Linux): Einstellungen → *Schnellsuche* zeigt den Hinweis, Strg+K in der
   App geht.
5. Windows/macOS: Bildschirmfreigabe (Teams, Zoom) bei offenem Tresor →
   Fenster schwarz.
6. Minimieren, 5 min warten → gesperrt.

## 14. Signale (Etappe 3d, App 0.4.0)

Änderungen gehen sofort an alle Geräte: Web und Desktop über einen Strom
(Server-Sent Events, braucht nichts Neues), Android im Hintergrund über FCM und
ohne FCM über den Rosenweg-Broker (MQTT). **Ohne die Zugänge unten läuft alles
weiter**: der Strom geht immer, Android bekommt dann nur bei offener App
Signale. Beim Start loggt der Server `Signale: Strom an, FCM an|aus, MQTT an|aus`.

**Nichts davon ist angelegt** – alles hier ist von Hand einzurichten.

1. **Migration 005** (`005_signale.sql`: Spalten `geraet.zustell_thema`,
   `geraet.zustellung_gemeldet`, `konto.admin`, Trigger mit `NOTIFY
   passwort_signal`) läuft beim Start. Vorher einen Dump ziehen (siehe unten).
2. **Proxy (edge-traefik):** nichts Neues, solange keine Middleware puffert
   oder komprimiert. Der Strom `GET /api/v1/signale` bleibt bis 30 min offen,
   der Server sendet alle 25 s einen Ping und `X-Accel-Buffering: no`. Eine
   `compress`-Middleware darf `text/event-stream` nicht einschliessen
   (Traefik nimmt ihn von sich aus aus). Prüfen:
   `curl -N "https://passwort.rosenweg4303.ch/api/v1/signale?karte=x"` → sofort
   `401 nicht_angemeldet` (nicht hängen bleiben).
3. **FCM (Android mit Google-Diensten):**
   - Firebase-Projekt **`rosenweg-4303`** (gemeinsames Projekt laut Website
     `docs/push-fcm.md`): Android-Apps `ch.rosenweg4303.passwort` und
     `ch.rosenweg4303.passwort.debug` eintragen, dann
     `firebase apps:sdkconfig ANDROID <appId> --project rosenweg-4303 > app/android/app/google-services.json`
     und ins Repo committen (nur öffentliche Client-Angaben, wie Messenger und
     Uhr). Ohne die Datei baut die App trotzdem, Firebase startet dann nicht.
   - Schlüssel eines Dienstkontos mit der Rolle *Firebase Cloud Messaging API
     Admin* (`roles/firebasecloudmessaging.admin`) im selben Projekt – derselbe
     wie die Website (`/run/secrets/fcm/rosenweg-4303.json`, Geheimnisse in
     CT 128) oder besser ein eigener. Datei nach
     `/opt/rosenweg-passwort/geheim/fcm.json` (Modus 0640, Gruppe des
     Containers bzw. 0644 im LXC ohne andere Benutzer) und in `.env`:
     `FCM_SCHLUESSEL=/run/secrets/fcm.json` (compose.yml bindet `./geheim`
     nur lesend ein).
4. **MQTT (Android ohne Google-Dienste):**
   - Broker-Dienstkonto in der Website anlegen (MQTT-Verwaltung, `POST
     /api/mqtt/service-users`, technik): Benutzer `passwort-zustellung`,
     `can_write: true`, `topic_filter: zustellung/+/ch.rosenweg4303.passwort`,
     Beschreibung «Rosenweg Passwort: Signale an Android». Das Passwort wird nur
     einmal angezeigt.
   - In `.env`: `ZUSTELLUNG_MQTT_URL=wss://mqtt.rosenweg4303.ch/mqtt` (oder die
     interne Adresse des Brokers, CT 105, falls der LXC die öffentliche nicht
     erreicht), `ZUSTELLUNG_MQTT_BENUTZER=passwort-zustellung`,
     `ZUSTELLUNG_MQTT_PASSWORT=<Passwort>`.
   - Die Handys holen den Lesezugang selbst bei der Website (`POST
     /api/me/zustellung {app: "ch.rosenweg4303.passwort"}`); dafür braucht es
     auf dem Handy die Rosenweg-Anmeldung (Begleit-App «Rosenweg Anmeldung»).
     Die Website gibt jeder App ihr Thema `zustellung/<uid>/<paket>` ohne
     Freischaltung je App.
5. **Play-Konsole** (erst beim Play-Store, 3e): Erklärung für den
   Vordergrund-Dienst `specialUse` (`ZustellungDienst` aus commons-rosenweg;
   Vorlage clock-rosenweg `docs/play-richtlinien.md`) und Angabe «FCM» im
   Datensicherheits-Formular (`docs/datenschutz.md`).
6. **Optional:** `SIGNALE_JE_KONTO` (Standard 10 offene Ströme je Konto).

Prüfen:

1. `GET /api/v1/konfiguration` → `signale: {strom: true, fcm: true, mqtt: true}`.
2. Web in zwei Browsern mit demselben Konto offen: in A einen Eintrag ändern →
   B zeigt ihn nach unter einer Sekunde (ohne Neuladen). Gruppentresor mit
   einer zweiten Person: Eintrag in A → B sieht ihn sofort.
3. Neues Gerät *Freigabe anfragen* → das offene Gerät zeigt die Anfrage
   sofort (nicht erst nach 10 s).
4. Android (Gerät mit Geräteschlüssel, App geschlossen): im Web eine Freigabe
   anfragen → Meldung «Neues Gerät wartet auf Freigabe»; nach dem Ablehnen
   verschwindet sie. `adb shell dumpsys activity service
   ch.rosenweg4303.zustellung` zeigt bei Handys ohne Google-Dienste den Dienst
   «Eigene Verbindung».
5. Datenbank: `SELECT art, fcm_token IS NOT NULL, zustell_thema FROM geraet;`
   → beim Android-Gerät Token und/oder Thema.

## 15. Geteilte Telefone (Etappe 3e, App 0.5.0)

Auf den geteilten Rosenweg-Telefonen meldet sich die Person nur in Rosenweg
Gerät an; die App holt dort ein Token der Anlage und entsperrt mit der
persönlichen PIN (README «Geteilte Telefone», `docs/sicherheit.md`). Ohne die
Schritte unten läuft alles wie bisher; auf einem geteilten Telefon zeigt die
App dann «Der Passwortmanager ist auf geteilten Telefonen noch nicht
eingerichtet». Beim Start loggt der Server `Geteilte Telefone: an|aus`.

**Nichts davon ist angelegt** – alles hier ist von Hand einzurichten.
Reihenfolge:

1. **Geheimnis erzeugen** (einmal): `openssl rand -base64 48`. Ablegen bei
   den übrigen Geheimnissen (CT 128). Es ist ein **eigenes** Geheimnis, nicht
   `PORTAL_ANLAGE_SECRET`.
2. **Passwort-Server (CT 152):** in `/opt/rosenweg-passwort/.env`
   `PASSWORT_ANLAGE_SECRET=<Wert>` (optional `PIN_VERSUCHE`, Standard 5).
   `AUTHENTIK_API_URL` und `AUTHENTIK_API_TOKEN` müssen gesetzt sein (seit
   Abschnitt 8): Der Server ordnet die E-Mail im Token über den AD-Abgleich
   genau einer aktiven authentik-Person zu. Ohne API-Token gibt es 401
   `anlage_ohne_authentik`. **Migration 006** (`006_geteilt.sql`: Spalten
   `geraet.pin_*`, Art `geteilt` mit Serverhälfte, eindeutig je Person und
   Telefon) läuft beim Start; vorher einen Dump ziehen. Dann Update wie unten.
3. **PBX-API (CT 220):** Website-PR *Rosenweg/Website#464* mergen und
   ausrollen (`POST /api/telefon/passwort-token`), in der Umgebung der PBX-API
   `PASSWORT_ANLAGE_SECRET=<derselbe Wert>`. Ohne den Wert antwortet sie 503.
   Prüfen: `journalctl` der PBX-API beim ersten Aufruf; ein Token lässt sich
   am Passwort-Server mit `GET /api/v1/ich` prüfen.
4. **Rosenweg Gerät 1.4-rosenweg.105** (android-sip-rosenweg#55): neue
   Provider-Methode `passwort_token` (nur für `ch.rosenweg4303.passwort` mit
   derselben Signatur). Ältere Fassungen antworten leer; die App meldet dann
   «Rosenweg Gerät ist zu alt». Die Debug-App
   (`ch.rosenweg4303.passwort.debug`) bekommt kein Token.
5. **Katalog (/smartphones):** Eintrag für `ch.rosenweg4303.passwort` mit
   **`persoenlich: false`** und den Gruppen, die ihn sehen sollen (z. B. alle
   Bewohnerinnen und Bewohner). Wichtig: mit `persoenlich: true` (Standard)
   löscht Rosenweg Gerät beim Abmelden die App-Daten und damit die
   Keystore-Schlüssel – die PIN müsste dann nach jeder Anmeldung neu
   eingerichtet werden. Ausblenden beim Abmelden geschieht auch so.
6. **authentik:** nichts Neues. Die frische Anmeldung (PIN freigeben, neue PIN)
   nutzt die Redirect-URI der App aus Abschnitt 11.
7. **App 0.5.0** über /apps bzw. den Katalog auf die geteilten Telefone.

Prüfen auf einem geteilten Telefon (Person mit PIN in Rosenweg Gerät):

1. In Rosenweg Gerät anmelden → Rosenweg Passwort öffnen → kein Login, «Tresor
   gesperrt, angemeldet als … (über Rosenweg Gerät)».
2. Mit dem Wiederherstellungscode (oder Freigabe) entsperren → «Mit deiner PIN
   entsperren?» → *PIN einrichten*, PIN zweimal.
3. Sperren → mit der PIN entsperren. Fünfmal falsch → «Zu viele falsche PINs»
   → *Mit Rosenweg-Konto freigeben* (authentik im Custom Tab) → PIN geht wieder.
4. In Rosenweg Gerät abmelden → App verschwindet; zweite Person anmelden → App
   zeigt nur deren Tresore, die PIN der ersten öffnet nichts.
5. Ausfüllen in Chrome: fragt die PIN der angemeldeten Person.
6. Person ohne PIN in Rosenweg Gerät: nur Code/Freigabe, Hinweis «PIN in
   Rosenweg Gerät festlegen».
7. Datenbank: `SELECT art, telefon_kennung, pin_fehler, pin_gesperrt FROM geraet WHERE art = 'geteilt';`
   und `SELECT aktion FROM protokoll ORDER BY zeit DESC LIMIT 10;`
   (`geteilt_entsperrt`, `pin_falsch`, `pin_gesperrt`, `pin_freigegeben`).

## 16. Sicherheitsprüfung 12/2026 (App 0.6.1)

Behebt die Funde der Sicherheitsprüfung (`docs/sicherheit.md`, Abschnitt «Sicherheitsprüfung
12/2026»). **Zuerst den Server ausrollen, dann die App** – die neue App verlangt die neuen
Antworten (Zugänge in der Mitgliederliste, Verlauf), die alte App läuft mit dem neuen Server
weiter, ausser «Konto zurücksetzen» (braucht jetzt eine frische Anmeldung, nur die neue App kann das).

1. **Server** wie unter «Update» ausrollen. Die Migration `007_eintrag_verlauf.sql` läuft beim
   Start (Tabelle `eintrag_verlauf`: die letzten fünf Fassungen je Eintrag).
2. **Port nur für den Proxy:** In `compose.yml` hört der Server jetzt nur noch auf
   `${PASSWORT_BIND:-100.64.2.65}:3000` (die Adresse von CT 152, über die edge-traefik CT 245
   ihn erreicht), nicht mehr auf allen Adressen. Hat CT 152 eine andere Adresse, `PASSWORT_BIND`
   in `.env` setzen. Prüfen: `curl -s http://100.64.2.65:3000/api/v1/konfiguration` von CT 245.
3. **Tresor-Dienst** mit demselben Image neu starten (er gibt neuen Mitgliedern verwalteter
   Tresore erst nach der Bestätigung eines Admins Zugang, H2). Es gibt noch keine verwalteten
   Tresore – keine Übergangsregel nötig. Neue Mitglieder erscheinen in der App unter
   *Tresor-Dienst* als «neues Mitglied» zum Bestätigen; der Admin, der den Dienst bestätigt hat,
   braucht selbst keine Bestätigung.
4. **App-Link (T6), optional, danach:**
   - Prüfen: `curl -s https://passwort.rosenweg4303.ch/.well-known/assetlinks.json` zeigt das
     Rosenweg-Zertifikat (SHA-256 `7B:3B:AC:…:A5:AE`, öffentlich, kein Geheimnis). Ein anderes
     Zertifikat nur über `ANDROID_ZERTIFIKAT_SHA256`.
   - In **authentik** (CT 114) beim Provider «Passwort» die Redirect-URI
     `https://passwort.rosenweg4303.ch/app-anmeldung` (Modus *strict*) **zusätzlich** eintragen;
     die bisherigen (`ch.rosenweg4303.passwort.oidc:/anmeldung`, Loopback-Regex, Web) bleiben.
   - Dann `OIDC_APP_RUECKSPRUNG=https://passwort.rosenweg4303.ch/app-anmeldung` in `.env` und
     Server neu starten. Die Android-App (ab 0.6.1) nimmt dann den geprüften App-Link statt des
     eigenen Schemas. Öffnet Android den Link nicht direkt in der App (Prüfung der assetlinks noch
     nicht durch), leitet `/app-anmeldung` auf das alte Schema weiter – die Anmeldung geht trotzdem.
   - Prüfen auf einem Handy: `adb shell pm get-app-links ch.rosenweg4303.passwort` zeigt
     `passwort.rosenweg4303.ch: verified`.
5. **App 0.6.1** wie gewohnt verteilen (Katalog, Desktop-Pakete).

## 17. Anhänge und Einmalcode beim Ausfüllen (Etappe 4b, App 0.7.0)

Verschlüsselte Dateien an Einträgen (README «Anhänge») und der Einmalcode als
eigener Autofill-Vorschlag. Keine neuen Geheimnisse, nichts an authentik.

1. **Dump ziehen** (Migration 008 ersetzt die leere Platzhalter-Tabelle
   `anhang` aus 001 und bricht ab, falls sie wider Erwarten Zeilen hat):
   `pct exec 152 -- sh -c 'cd /opt/rosenweg-passwort && docker compose exec -T db pg_dump -U passwort -Fc passwort > sicherung/vor-008-$(date +%F).dump'`
2. **Optional** in `/opt/rosenweg-passwort/.env`: `ANHANG_MAX_MB` (Standard 10,
   je Datei), `ANHANG_QUOTE_MB` (Standard 100, je Tresor; gezählt wird die
   verschlüsselte Grösse, Papierkorb inklusive) und `ANHANG_PAPIERKORB_TAGE`
   (Standard 30; der Server räumt stündlich auf).
3. **Update** wie unten; **Migration 008** (`008_anhaenge.sql`) läuft beim
   Start. Prüfen: `SELECT max(version) FROM schema_version;` → 8.
4. **Proxy (edge-traefik, CT 245):** Uploads sind bis gut 10 MiB gross. Eine
   `buffering`-Middleware mit kleinerem `maxRequestBodyBytes` würde sie mit 413
   abweisen; ohne Middleware gibt es keine Grenze. Cloudflare (falls die Route
   über Cloudflare läuft) erlaubt 100 MB.
5. **Sicherung:** Die Dumps wachsen mit den Anhängen (höchstens die Quote je
   Tresor). Platz in `sicherung/` (30 Tage) im Auge behalten.
6. **App 0.7.0** über /apps bzw. den Katalog; Desktop und Web kommen mit dem
   Server-Image bzw. dem Release.

Prüfen:

1. Eintrag öffnen → *Datei anhängen* → Bild und PDF hochladen; auf einem
   zweiten Gerät erscheinen sie ohne Neuladen (Signal). Bild öffnet in der App,
   PDF im Systemprogramm; nach dem Sperren ist `rosenweg-oeffnen/` im Cache leer.
2. Datenbank: `SELECT eintrag_id, schluessel_version, groesse FROM anhang;`
   (Grösse in 4-KiB-Schritten, kein Name) und im Protokoll `anhang_angelegt`,
   `anhang_geloescht`.
3. Gruppentresor mit Anhang: Mitglied entfernen → Schlüsselwechsel → oben in
   der Tresorliste «Anhänge … werden neu verschlüsselt», danach weg; der Anhang
   öffnet weiter, in der Datenbank hat er eine neue ID
   (`SELECT count(*) FROM anhang WHERE neu_verschluesseln;` → 0). Verwalteter
   Tresor: nach dem Entfernen über AD erledigt das der Tresor-Dienst (Log
   «Anhänge in «…» neu verschlüsselt»); dafür den Dienst mit demselben Image
   neu starten.
3a. Anhang löschen → Papierkorb im Eintrag → zurückholen; endgültig löschen.
4. Rolle *Lesen*: Anhänge öffnen geht, Hinzufügen und Löschen fehlen.
5. **Einmalcode auf dem Handy** (noch nicht auf einem Gerät getestet): Eintrag
   mit Einmalcode; in Chrome eine Seite mit `autocomplete="one-time-code"`
   (z. B. die zweite Seite einer 2FA-Anmeldung) → Vorschlag «Einmalcode –
   Rosenweg Passwort» → entsperren → Code steht im Feld. Bei sechs einzelnen
   Ziffernfeldern je eine Ziffer. Auf der Passwort-Seite bleibt der Code nach
   dem Ausfüllen wie bisher in der Zwischenablage.
6. Passwort-Gesundheit in einem verwalteten AD-Tresor mit Passwort und
   Einmalcode: Hinweis «Code und Passwort im selben Tresor».

## 18. Nachprüfung 12/2026 (App 0.7.1, Migration 009)

Behebt die Funde der Nachprüfung (`docs/sicherheit.md`, Abschnitt «Nachprüfung 12/2026»).
Reihenfolge: **Voraussetzungen → Server → Tresor-Dienst → App.**

**Voraussetzungen (vor der App):**

- **App-Link in authentik (T6):** Die App 0.7.1 meldet sich auf Android **immer** über
  `https://passwort.rosenweg4303.ch/app-anmeldung` zurück, egal was der Server meldet. Diese
  Redirect-URI muss beim Provider «Passwort» in authentik (CT 114) eingetragen sein (Abschnitt 16,
  Punkt 4) – sonst schlägt die Anmeldung auf Android fehl. Prüfen: `adb shell pm get-app-links
  ch.rosenweg4303.passwort` zeigt `verified`. `OIDC_APP_RUECKSPRUNG` beim Server wird dafür nicht
  mehr gebraucht, schadet aber nicht.
- **Dienstschlüssel in der App (N2):** Die App hat den Prüfcode **des Tresor-Dienstes** eingebaut
  (`39069 24985 76392 83530 74797 40560`, `app/lib/dienste/dienst_pin.dart`). Auf CT 153
  vergleichen: `docker compose run --rm tresor-dienst node tresor-dienst.js pruefcode` muss in
  der Zeile «Prüfcode des Tresor-Dienstes» genau diesen Code zeigen. (Das ist nicht der eigene
  Prüfcode eines Admins; den zeigt die App unter Einstellungen → «Mein Prüfcode».) Die App 0.7.2
  zeigt auf der Seite «Tresor-Dienst» selbst grün an, ob der Dienst beim Server dazu passt. Die Ausgabe enthält auch den vollen öffentlichen Schlüssel (hex); soll die
  App den vollen Schlüssel statt des Prüfcodes prüfen, beim Bauen
  `--dart-define=DIENST_SCHLUESSEL=<hex>` setzen (bzw. die Vorgabe in `dienst_pin.dart` ersetzen).
  **Ein neuer Dienstschlüssel (`einrichten --ersetzen`) braucht ab jetzt eine neue App-Version**
  mit dem neuen Code; bis sie verteilt ist, bleiben verwaltete Tresore in den Apps zu.

**1. Server** wie unter «Update» ausrollen. Die Migration `009_sicherheit_2.sql` läuft beim
Start: Spalte `mitglied.zugang_bindung` (Empfängerbindung, N1), `geaendert_ueber` an Einträgen und
Verlauf (N6), Tabelle `geteilt_sitzung` (PIN-Sitzungen, N6). Neue Einstellung (optional):
`PIN_SITZUNG_S` (Vorgabe 1800, Leerlauf einer PIN-Sitzung; höchstens 12 h gilt fest).

Was mit **älteren Apps** passiert, solange der Server neu ist:

| App | Verhalten |
|---|---|
| bis 0.7.0 auf eigenen Geräten | läuft weiter. Ihre Zugänge haben keine Empfängerbindung (der Server speichert dann NULL); neue Apps lassen solche Mitglieder beim nächsten Schlüsselwechsel aus, wenn ihr Schlüssel nicht geprüft ist – sie warten dann auf Freischaltung mit Prüfcode |
| bis 0.7.0 auf **geteilten Telefonen** | lesen geht, **Schreiben nicht mehr** (Einträge, Anhänge, Papierkorb → 403 `pin_sitzung`), weil die alte App keine PIN-Sitzung mitschickt. Darum die App auf den geteilten Telefonen gleich nach dem Server aktualisieren (Katalog) |
| 0.7.1 mit altem Server | geht; ohne Sitzung im PIN-Ergebnis schickt sie keinen Header, Bindungen ignoriert der alte Server (dann gilt beim Wechsel nur «geprüft») |

**2. Tresor-Dienst** (CT 153) mit demselben Image neu starten. Neu:

- Lokaler Ablage-Stand in `/opt/tresor-dienst/daten/ablage-stand.json` (Volume `./daten:/daten`,
  wie der Schlüssel; **mitsichern**). Beim ersten Lauf legt er ihn an. Liefert der Server später
  eine leere, ältere oder andere Ablage, steht im Log «Tresor-Dienst: ALARM – der Server liefert … Ablage», der Dienst gibt keine
  Zugänge mehr und der Healthcheck wird rot. Dann: klären, warum (Datenbank aus einer Sicherung
  zurückgeholt? Angriff?). Nur wenn erklärt:
  `docker compose run --rm tresor-dienst node tresor-dienst.js ablage-annehmen`, danach neu starten.
  **Danach prüfen** (seit 0.8.4): `… tresor-dienst.js gruppen` – stimmen Gruppen, Versionen und
  Anzahl Konten je Tresor? Bei einer leeren angenommenen Ablage übernimmt der Dienst die Gruppen
  einmal aus den verschlüsselten Tresornamen (Log «aus dem verschlüsselten Tresornamen
  übernommen») und lernt Personen neu (jede braucht wieder die Bestätigung eines Admins). Ebenso
  `… tresor-dienst.js admins` und das grüne Häkchen in den Admin-Apps.
- Admin-Schlüssel werden verankert und nie mehr überschrieben (N4). Gleich nach dem Ausrollen
  prüfen (ab Server/Dienst/App 0.7.2, Abschnitt 19): **Jeder Admin öffnet in der App die Seite
  «Tresor-Dienst» und achtet auf das grüne Häkchen** unter «Dein Admin-Schlüssel» («Dein
  Admin-Schlüssel ist beim Tresor-Dienst richtig hinterlegt»). Die App prüft das selbst; es
  muss kein Code abgelesen werden. Rot («anderer Schlüssel», «nicht hinterlegt», «nicht
  signiert»): Dienst anhalten und melden (die Anker aus der alten Ablage stammen evtl. vom
  Server). Nur von Hand, falls nötig: `node tresor-dienst.js admins` zeigt je Admin dessen
  **eigenen** Prüfcode – zu vergleichen mit Einstellungen → «Mein Prüfcode» in der App dieses
  Admins, **nicht** mit dem Prüfcode des Tresor-Dienstes (`39069 …`).
- Neuer Admin oder Admin mit neuem Schlüssel (Konto zurückgesetzt): Der Dienst fragt eine
  Bestätigung an (Grund «Admin neu» / «Admin-Schlüssel geändert»); ein **anderer**, schon
  verankerter Admin bestätigt sie in der App (dabei den Prüfcode der Person mit **ihrem eigenen**
  Prüfcode vergleichen: ihre App, Einstellungen → «Mein Prüfcode»). Gibt es keinen anderen: am
  Dienst `node tresor-dienst.js admin-verankern <konto-id|sub>` (bei geändertem Schlüssel
  zusätzlich `--ersetzen`); der Befehl zeigt den eigenen Prüfcode der Person zum Vergleich.
- Offene Bestätigungen, um die der Dienst nicht selbst gebeten hat (vor dem Update gestellt),
  fragt er einmal neu an; Admins sehen sie dann nochmals.

**3. App 0.7.1** verteilen (Katalog zuerst für die geteilten Telefone, dann Desktop-Pakete, Web
kommt mit dem Server). Hinweise für die Leute:

- Wer beim nächsten Schlüsselwechsel ausgelassen wird, wartet auf Freischaltung mit Prüfcode –
  einmalig, danach haben die Zugänge die neue Bindung.
- Gruppentresore, deren Aussteller nur «gesehen» war, fragen einmal nach dem Prüfcode.
- Meldet die App «Gruppentresore bleiben zu» (Ablage beim Server leer/älter), **nicht** gleich
  annehmen, sondern einem Admin melden. Annehmen nur, wenn der Grund klar ist (z. B. Datenbank aus
  einer Sicherung zurückgeholt).

**4. Anlage (T5, empfohlen, ausserhalb dieses Repos):**

- Die Anlage (CT 220) sollte im Token für den Passwort-Server zusätzlich den Claim `sub` (authentik-uid
  der Person) senden. Der Server prüft dann `sub` **und** E-Mail; ohne `sub` gilt weiter die E-Mail.
- In authentik das Ändern der eigenen E-Mail für Nutzer abschalten (Benutzer-Einstellungen /
  Flow «default-user-settings»), solange die Anlage kein `sub` sendet.

**Zurückrollen:** Server und Dienst können auf den vorherigen Stand zurück (die neuen Spalten
stören den alten Code nicht). Danach fehlen Sitzungspflicht, Bindungen und Admin-Anker-Schutz
wieder. Die App 0.7.1 bleibt mit dem alten Server lauffähig.

## 19. Admin-Schlüssel selbst prüfen (App 0.7.2, Migration 010)

Der Tresor-Dienst veröffentlicht die bei ihm verankerten Admin-Schlüssel, signiert mit seinem
Dienstschlüssel; die App jedes Admins prüft damit selbst, ob ihr eigener Schlüssel richtig
verankert ist (`docs/krypto.md`, «Admin-Liste»). Ersetzt das Ablesen von Prüfcodes mit
`tresor-dienst.js admins` aus Abschnitt 18. Reihenfolge: **Server → Tresor-Dienst → App.**

1. **Server** wie unter «Update» ausrollen. Die Migration `010_admin_liste.sql` legt die Tabelle
   `dienst_admin_liste` an (eine Zeile je Dienst-Konto). Neue Routen: `PUT /dienst/admin-liste`
   (nur der Dienst), `GET /dienst/admin-liste` (Admins und der Dienst).
2. **Tresor-Dienst** (CT 153) mit demselben Image neu starten. Beim nächsten Lauf (Signal oder
   spätestens nach `DIENST_SEKUNDEN`) steht im Log «Admin-Liste veröffentlicht (Version 1, n
   Admins)». Danach nur noch, wenn sich die Anker ändern. Ein älterer Server (ohne Route) gibt
   einmal «Admin-Liste nicht veröffentlicht» im Log; sonst läuft der Dienst normal weiter.
3. **App 0.7.2** verteilen. Dann **jeder Admin**: Menü → Tresor-Dienst, Abschnitt «Dein
   Admin-Schlüssel»:
   - grün «Dein Admin-Schlüssel ist beim Tresor-Dienst richtig hinterlegt» → fertig.
   - rot «anderer Schlüssel hinterlegt» → Dienst anhalten (`docker compose stop tresor-dienst`)
     und melden: der Anker stammt evtl. vom Server. Richtigstellen am Dienst mit
     `admin-verankern <sub> --ersetzen` nach Vergleich mit dem eigenen Prüfcode dieses Admins.
   - rot «nicht hinterlegt» → ein anderer, schon verankerter Admin bestätigt (Seite
     Tresor-Dienst → Bestätigungen), oder am Dienst `admin-verankern`.
   - rot «noch keine Liste» → Dienst läuft noch nicht mit der neuen Version oder hatte noch
     keinen Lauf (Log prüfen).
   - rot «nicht vom Tresor-Dienst signiert» → melden (Liste beim Server verändert).
   Darunter zeigt die Seite die beim Dienst hinterlegten Admins mit Namen, und im Abschnitt
   «Tresor-Dienst» grün, dass der Dienst zum in die App eingebauten passt. Den dort klein
   gezeigten Code des Tresor-Dienstes braucht man nur beim Einrichten des Dienstes.

**Zurückrollen:** Server und Dienst können zurück (die Tabelle stört den alten Code nicht). Die
App 0.7.2 zeigt mit einem alten Server oder Dienst rot «noch keine Liste»; sonst läuft sie normal.

## 20. Dritte Prüfung 12/2026 (App 0.7.3, Migration 011)

Fixes der dritten Prüfung (`docs/sicherheit.md`, «Dritte Prüfung 12/2026»). Reihenfolge:
**Server und Tresor-Dienst zusammen (gleiches Image) → App 0.7.3 bald danach.**

1. **Dump ziehen** (neue Migration). **Server** wie unter «Update» ausrollen. Migration
   `011_sicherheit_3.sql`: Die Spalte `anhang.groesse` zählt jetzt Kopf + Inhalt (Quote; die
   Belegung je Tresor steigt um höchstens 4 KiB je Anhang). Neu: `GET /tresore/<id>/verlauf`.
   Geändert: Schlüsselwechsel verlangt die umgeschlüsselten früheren Fassungen (`verlauf`),
   freiwillig nur mit *Verwalten*; Ersetzen von Anhängen nur, wenn markiert.
2. **Tresor-Dienst** (CT 153) gleich danach mit demselben Image neu starten. Erster Lauf: je
   verwaltetem Tresor einmal «gemerkte Konten einmalig aus der Mitgliederliste übernommen (n)» im
   Log – das ist der Übergang; danach entscheidet der Dienst selbst. Der Dienst auf CT 153 hat
   schon verankerte Admins (`node tresor-dienst.js admins`); ein Dienst **ohne** Anker gibt ab
   jetzt keine Zugänge mehr, bis `admin-verankern` lief (Log: «Kein Admin-Schlüssel verankert»).
   Ein Dienst der alten Version scheitert mit dem neuen Server an jedem Schlüsselwechsel, sobald
   ein verwalteter Tresor frühere Fassungen hat – darum zusammen ausrollen.
3. **App 0.7.3** verteilen (Android, Computer). Apps bis 0.7.2 können am neuen Server keinen
   Schlüsselwechsel mehr machen, sobald es frühere Fassungen gibt (Meldung «zu viele
   gleichzeitige Änderungen»); Lesen und Schreiben gehen weiter. Nach dem Update erledigt die
   App offene Wechsel beim nächsten Entsperren.
4. **Im Log des Dienstes beobachten** (`docker compose logs tresor-dienst | grep ALARM`):
   - «Server meldet … als aktiv, laut authentik nicht in der Gruppe» oder «Server führt es nicht
     mehr als Mitglied»: Der Server weicht von authentik ab – prüfen.
   - «Zugang … mit älterer Version» / «anderem Schlüssel als gemerkt»: Der Server spielt einen
     alten Stand ein (Dump/Backup zurückgespielt?) – Dienst gibt in diesem Tresor nichts mehr.
   - «Schlüsselwechsel nach Austritt offen – keine neuen Zugänge»: Wechsel scheitert; Grund in
     der Zeile davor.
5. **Admins:** Seite Tresor-Dienst zeigt rot «Veraltete Liste», wenn der Server eine ältere
   Admin-Liste liefert als das Gerät schon gesehen hat → melden.
6. **App-Anmeldung:** Issuer `https://authentik.rosenweg4303.ch/application/o/passwort/` und
   Client `passwort` stehen jetzt fest in den Apps (Web weiter vom Server). Ändert sich das in
   authentik, braucht es eine neue App-Version (oder `--dart-define=OIDC_ISSUER=…`).

**Zurückrollen:** Der alte Server läuft mit der Migration 011 weiter (die Spalte heisst gleich).
Ein alter Dienst liest die neue Ablage (unbekannte Felder bleiben unbeachtet, gehen aber beim
Speichern verloren – danach übernimmt der neue Dienst die gemerkten Konten wieder einmal aus der
Mitgliederliste). Anhänge mit Kopf v2 öffnen Apps bis 0.7.2 normal (sie ignorieren die neuen
Felder, prüfen den Hash aber nicht).

## 21. Passkeys für Webseiten und Apps (Etappe 4c, App 0.8.0; Verzeichnis App 0.8.2)

Rosenweg Passwort als Passkey-Anbieter ab Android 14 (README «Passkeys für Webseiten und
Apps»). **Server, Datenbank, Tresor-Dienst und authentik bleiben unverändert** (keine Migration):
Passkeys sind ein Feld im verschlüsselten Eintrag. Nur die **App 0.8.0** verteilen (/apps bzw.
Katalog); Desktop und Web kommen mit dem Release bzw. dem Server-Image und zeigen Passkeys nur an.
Voraussetzung: Abschnitt 20 ist ausgerollt (App 0.8.0 enthält alles aus 0.7.3).

Gerätetest (Android 14 oder neuer, persönliches Handy mit Bildschirmsperre, App entsperrt mit
der Bildschirmsperre):

1. App → *Einstellungen → Passkeys für Webseiten und Apps → Als Anbieter für Passkeys
   einschalten* → in «Passwörter, Passkeys und Konten» Rosenweg Passwort einschalten. Zurück in
   der App steht «Rosenweg Passwort bietet Passkeys an». (Unter Android 14: «Passkeys gehen ab
   Android 14».)
2. **Chrome:** https://webauthn.io → Benutzername eintragen → *Register* → Android fragt, wo der
   Passkey hin soll → *Rosenweg Passwort* → Bildschirmsperre → *Neuer Eintrag*, Tresor
   *Persönlich* → *Passkey speichern*. webauthn.io meldet Erfolg. Im Eintrag «webauthn.io» steht
   unter «Passkeys» der Benutzer mit `ES256`; auf einem zweiten Gerät (Web oder Computer)
   erscheint er ohne Neuladen.
3. **Anmelden:** auf webauthn.io *Authenticate* → *Passkey aus dem Tresor* → Bildschirmsperre →
   angemeldet ohne weitere Auswahl. Danach ist die Passkey-Seite zu, die App gesperrt.
4. **Nochmals registrieren** mit demselben Benutzer (webauthn.io schickt `excludeCredentials`):
   Rosenweg Passwort lehnt ab («schon ein Passkey»), webauthn.io meldet einen Fehler.
5. **passkeys.io** in Chrome: *Sign up* mit Passkey → bestehenden oder neuen Eintrag wählen →
   anmelden geht; zweiter Passkey im gleichen Tresor für eine andere Seite stört nicht.
6. **Firefox** (und falls installiert Samsung Internet): Schritt 2 und 3 auf webauthn.io
   wiederholen.
7. **Eintrag in einem Gruppentresor:** Passkey in einen Gruppentresor speichern → zweites Mitglied
   meldet sich auf seinem Handy damit an.
8. **App mit Passkeys** (falls vorhanden, z. B. eine App, deren Webseite Digital Asset Links für
   Anmeldedaten hat): Passkey in der App anlegen und anmelden. Eine App ohne Asset Links der
   Webseite bekommt die Meldung «bestätigt diese App nicht».
9. **Entfernen:** Am Computer oder im Web den Eintrag öffnen → Passkey entfernen → *Speichern* →
   auf dem Handy bietet die Anmeldung auf webauthn.io keinen Passkey mehr an («Kein Passkey für
   webauthn.io»).
10. **Geteiltes Telefon** (Android 14+, Rosenweg Gerät): Anmelden mit Passkey fragt die PIN der
    Person statt der Bildschirmsperre.

**Ab App 0.8.2 – lokales Passkey-Verzeichnis und Hinweis bei Gruppentresoren** (weiterhin ohne
Server-Änderung und ohne Migration; nur die App verteilen):

11. App 0.8.2 installieren, App einmal entsperren, sperren. Auf webauthn.io *Authenticate*: Android
    zeigt unter Rosenweg Passwort den **Kontonamen** (z. B. «anna») statt «Passkey aus dem
    Tresor» → wählen → Bildschirmsperre → angemeldet ohne weitere Auswahl.
12. Zwei Konten auf webauthn.io (zwei Benutzer registrieren): Android zeigt beide Namen; der
    gewählte meldet an, ohne dass die Passkey-Seite nochmals fragt.
13. Seite **ohne** Passkey im Tresor (z. B. https://passkeys.io *Sign in* ohne Konto dort): Android
    bietet Rosenweg Passwort **nicht** an (bei gesperrtem Tresor).
14. Neuen Passkey auf der Passkey-Seite speichern, danach sofort *Authenticate*: der neue Name
    steht ohne Öffnen der App im Auswahlblatt.
15. Passkey am Computer entfernen, Handy-App entsperren, sperren: der Name ist weg.
16. Passkey in einen **Gruppentresor** speichern (Tresor wählen oder Eintrag dort): die Seite zeigt
    «Alle Mitglieder dieses Tresors können sich damit anmelden»; speichern geht. Im persönlichen
    Tresor kein Hinweis.
17. **Abmelden** in der App → webauthn.io *Authenticate*: wieder der allgemeine Eintrag «Passkey aus
    dem Tresor» (Verzeichnis gelöscht). Ebenso nach *Gerät entfernen* (dieses Handy) in der
    Geräteliste.
18. **Geteiltes Telefon:** weiterhin der allgemeine Eintrag, nie Kontonamen (kein Verzeichnis).
19. Optional mit adb (Debug-Build): `run-as ch.rosenweg4303.passwort ls files` zeigt
    `passkey-verzeichnis.bin`; der Inhalt ist nicht lesbar (kein «webauthn.io» im Klartext).

Bekannt: Ohne Verzeichnis (geteiltes Telefon, vor dem ersten Entsperren mit 0.8.2) zeigt Android
«Rosenweg Passwort» bei jeder Passkey-Anfrage, auch wenn kein Passkey passt (dann «Kein Passkey
für …»).

**Zurückrollen:** 0.8.2 → 0.8.0/0.8.1: einfach installieren; die ältere App liest die Datei
`passkey-verzeichnis.bin` nicht und bietet wieder den allgemeinen Eintrag an (die Datei bleibt
bis zur Deinstallation liegen; sie enthält keine Schlüssel). Vor 0.8.0: App 0.7.x installieren. Sie behält das Feld `passkeys` beim Speichern (ältere
Apps kennen es nicht, löschen es aber nicht); anmelden geht mit ihr nicht. Den Anbieter vorher in
den Einstellungen des Handys ausschalten.

## 22. Vierte Prüfung 12/2026 (App 0.8.3, keine Migration)

Fixes der vierten Prüfung (`docs/sicherheit.md`, «Vierte Prüfung 12/2026»). **Keine Migration**,
Ablage-Format unverändert. Reihenfolge: **Server und Tresor-Dienst zusammen (gleiches Image) →
App 0.8.3 bald danach.** Voraussetzung: Abschnitte 20 und 21 sind ausgerollt.

1. **Server** wie unter «Update» ausrollen (Dump ist ohne Migration nicht nötig, schadet aber
   nicht). Neu im Schlüsselwechsel: Feld `verwerfen` (unlesbare Fassungen/Anhänge löschen,
   unlesbare Einträge mit Platzhalter in den Papierkorb), Protokoll `beim_wechsel_verworfen`.
2. **Tresor-Dienst** (CT 153) gleich danach mit demselben Image neu starten. Keine
   Ablage-Migration mit Rückfrage nötig: Die gemerkten subs stammen aus der eigenen Ablage
   (`freigegeben` ist nach sub geordnet, `tresore[<id>].konten` hält Konto → sub seit 0.7.3).
   Läuft der Dienst noch mit einer Ablage von vor 0.7.3 (Abschnitt 20 nicht ausgerollt), übernimmt
   er je Tresor einmal die Personen aus `freigegeben`, die laut authentik in der Gruppe sind –
   nie die Zuordnung des Servers; Log «gemerkte Konten einmalig aus der eigenen Freigabeliste
   übernommen (n)». **Grenze:** Wer die Gruppe *vor* diesem Update verlassen hat und noch einen
   alten Zugang hält, ist darin nicht enthalten (wie bisher): nach dem Update die Mitglieder jedes
   verwalteten Tresors (App, Seite Mitglieder) mit der AD-Gruppe vergleichen. Abschnitt 20 und 22
   lassen sich zusammen ausrollen (Migration 011 läuft mit).
3. **Erster Lauf beobachten** (`docker compose logs tresor-dienst | grep -E 'ALARM|verworfen'`):
   - «der Server führt Konto … unter sub …, gemerkt ist …»: Der Server ordnet ein Konto anders
     zu als der Dienst es kennt – das Konto bekommt nichts mehr, in seinen Tresoren wird
     gewechselt. Prüfen (DB `konto.sub` gegen authentik), nicht «wegklicken».
   - «Konto … hatte Zugang … nicht mehr in der AD-Gruppe … trotzdem gewechselt»: Ein Austritt,
     den der Server nicht (mehr) führte – jetzt nachgeholt. Erwartbar einmalig nach dem Update.
   - «… gemerkten Personen fehlen in authentik – nichts getan»: authentik-Token/sub-Modus prüfen;
     der Healthcheck ist dann rot (Status `authentik_zweifel`), bis authentik wieder stimmt.
   - «… nicht lesbar … wird beim Wechsel verworfen»: Jemand hat Unlesbares abgelegt
     (Insider oder Server). Im Tresorprotokoll `beim_wechsel_verworfen` nachsehen, wer es angelegt
     hat (Protokoll der Fassung/des Eintrags).
   - «Zugang zu … von …, das in diesem Tresor nicht (mehr) gemerkt …»: Ein fremder Zugang wurde
     abgelehnt – deutet auf einen Versuch hin, dem Dienst einen Schlüssel unterzuschieben.
4. **App 0.8.3** verteilen (Android, Computer; Web kommt mit dem Server-Image). Nach dem Entfernen
   wechselt sie jetzt immer; meldet der Server «kein Wechsel nötig», steht eine Warnung im
   Ergebnis-Dialog → melden. Beim ersten Entsperren prüft sie die Anhang-Köpfe jedes
   Gruppentresors einmal (ein GET je Tresor).
5. **Ältere Apps** (bis 0.8.2) an diesem Server: wie bisher; nur ein Wechsel in einem Tresor mit
   unlesbaren Stücken scheitert bei ihnen weiter (sie kennen `verwerfen` nicht) – mit 0.8.3
   klappt er.

**Zurückrollen:** Server und Dienst auf das vorige Image (keine Migration, Ablage unverändert).
Ein alter Dienst kennt `verwerfen` nicht (P4-4 wieder offen) und entscheidet wieder mit der
Server-Zuordnung (P4-1 bis P4-3 wieder offen). App 0.8.2 läuft mit dem neuen Server.

## 23. Fünfte Prüfung 12/2026 (App 0.8.4, keine Migration)

Fixes der fünften Prüfung (`docs/sicherheit.md`, «Fünfte Prüfung 12/2026»). **Keine Migration.**
Neue Krypto-Form der Bestätigung (`kontoschluessel-bestaetigt2`, mit sub). Reihenfolge:
**Server und Tresor-Dienst zusammen (gleiches Image) → App 0.8.4 gleich danach.** Voraussetzung:
Abschnitt 22 ist ausgerollt.

1. **Server** wie unter «Update» ausrollen. Neu: `GET /bestaetigungen` liefert `sub`;
   `POST /bestaetigungen/:konto` nimmt für Personen nur noch die Form mit sub an. Eine ältere App
   bekommt beim Bestätigen einer Person `409 app_zu_alt` («Bestätigen ging nicht») – bis die
   Admins 0.8.4 haben, warten neue Mitglieder. Die Bestätigung des Dienstes ist unverändert.
2. **Tresor-Dienst** (CT 153) gleich danach mit demselben Image neu starten. **Einmalige Übernahme
   der Gruppen:** Beim ersten Lauf merkt sich der Dienst je verwaltetem Tresor die AD-Gruppe aus
   dem verschlüsselten Tresornamen. Für **jeden** verwalteten Tresor muss diese Zeile kommen:

   ```
   Tresor-Dienst: AD-Gruppe «<Gruppe>» für Tresor <id> aus dem verschlüsselten Tresornamen übernommen (gemerkt)
   ```

   Prüfen: `docker compose logs tresor-dienst | grep 'Tresornamen übernommen'` (Anzahl = Anzahl
   verwalteter Tresore), dann
   `docker compose run --rm tresor-dienst node tresor-dienst.js gruppen` – jede Zeile mit
   «gemerkt «…»» und ohne «←». Kommt stattdessen «ALARM – AD-Gruppe von Tresor … nicht eindeutig»:
   mit den Mitgliedern klären und
   `docker compose run --rm -it tresor-dienst node tresor-dienst.js gruppe-bestaetigen <tresor-id>`.
3. **Healthcheck** ist jetzt bei jedem ALARM rot (Liste: Abschnitt 9, «ALARM-Meldungen»). Nach dem
   Start `docker compose ps` (healthy) und `docker compose logs tresor-dienst | grep ALARM`.
   Wartet der Dienst laut Server auf Bestätigung, obwohl er Tresore hat, ist das jetzt ein ALARM
   (vorher eine Warnzeile).
4. **Offene Bestätigungen in der alten Form:** Hat ein Admin vor dem Update eine Person bestätigt,
   die der Dienst noch nicht freigegeben hat, fragt der Dienst neu an (Grund wie vorher); ein Admin
   bestätigt mit App 0.8.4 nochmals. Die App zeigt im Dialog klein die «authentik-Kennung» (sub),
   die mitsigniert wird.
5. **App 0.8.4** verteilen (Android, Computer; Web kommt mit dem Server-Image). Neu: Beim
   Schlüsselwechsel bricht sie ab, wenn zu viel unlesbar ist (mehr als 3 Stücke und mehr als 10 %,
   oder eine ganze Sorte ab 2 Stücken) – Meldung «… nichts verworfen … untergeschobenen Schlüssel»
   → melden. Mit einem alten Server zeigt sie beim Bestätigen einer Person «Der Server ist zu alt».
6. **Massenaustritt:** Fehlt wirklich mehr als die Hälfte der gemerkten Personen in authentik
   (Status `authentik_zweifel`), nach dem Nachsehen in authentik:
   `docker compose run --rm -it tresor-dienst node tresor-dienst.js zweifel-bestaetigen`.

**Zurückrollen:** Server und Dienst auf das vorige Image. Der alte Dienst ignoriert die gemerkten
Gruppen (A wieder offen) und verliert sie beim nächsten Speichern; ein späteres Update übernimmt sie
erneut aus den Namen. Der alte Server nimmt nur die alte Bestätigungsform an: Admins mit App 0.8.4
können dann keine Personen bestätigen («Bestätigen ging nicht»), bis wieder aktualisiert ist.

## 24. Sechste Prüfung 12/2026 (App 0.8.5, Migration 012)

Fixes der sechsten Prüfung (`docs/sicherheit.md`, «Sechste Prüfung 12/2026»): Wem ein neues
Konto gehört, sagt nur noch authentik (Bindung, `docs/krypto.md`). **Migration
`012_bindung.sql`** (Spalte `konto.bindung_token`) → vorher einen Dump ziehen. Reihenfolge:
**Server und Tresor-Dienst zusammen (gleiches Image) → App 0.8.5 gleich danach.**
Voraussetzung: Abschnitt 23 ist ausgerollt.

**authentik:** keine Änderung nötig. Der Dienst holt die öffentlichen Schlüssel über **denselben
Weg wie die authentik-API** (`AUTHENTIK_API_URL`, intern `http://100.64.2.37:9000`), Pfad
`/application/o/passwort/jwks/`. Optional in `/opt/tresor-dienst/.env`: `OIDC_JWKS_URL` (anderer
Weg), `OIDC_ISSUER`, `OIDC_CLIENT_ID` (Vorgabe: `https://authentik.rosenweg4303.ch/application/o/passwort/`,
`passwort` – wie fest in der App). Die Admin-App holt die Schlüssel direkt bei
`https://authentik.rosenweg4303.ch/application/o/passwort/jwks/`; in der Web-Oberfläche braucht
das CORS (authentik liefert dort `Access-Control-Allow-Origin: *` – prüfen, siehe Punkt 5).
Das ID-Token im Konto enthält nur Name, Benutzername, E-Mail, Gruppen – keine Geheimnisse;
Access-/Refresh-Token speichert weder App noch Server.

1. **Dump**, dann **Server** wie unter «Update» ausrollen. Neu: `POST /konto` und
   `/konto/zuruecksetzen` nehmen ein optionales `bindung` (ID-Token) an und prüfen es; neu
   `POST /konto/bindung`. `POST /bestaetigungen/:konto` für eine Person ohne Bindung: `409
   ohne_bindung`.
2. **Tresor-Dienst** (CT 153) gleich danach mit demselben Image neu starten. Prüfen:
   ```bash
   docker compose ps                                    # healthy
   docker compose logs tresor-dienst | grep -E 'ALARM|Bindung|warten'
   ```
   - Erwartet: keine `jwks`-, `sub_abweichend`- oder `bindung_ungueltig`-Zeile. `jwks` → Netz zu
     authentik (Punkt oben). Test von Hand:
     `docker compose run --rm tresor-dienst node -e "fetch(process.env.AUTHENTIK_API_URL+'/application/o/passwort/jwks/').then(r=>r.json()).then(j=>console.log(j.keys.length))"`
   - Bestehende Konten (gemerkte Pins, Admin-Anker) arbeiten weiter wie bisher.
   - Konten **ohne** Bindung, die der Dienst noch nicht kennt, warten («ohne Bindung» im Log, in der
     App «nicht mit authentik verbunden (App zu alt)»). Eine schon vor dem Update gegebene
     Bestätigung für ein solches Konto gilt nicht mehr: der Dienst fragt neu an.
   - Ein Admin, dessen Schlüssel beim Server nicht mehr dem Anker entspricht, ist jetzt ALARM
     `admin_schluessel_abweichend` (vorher eine Anfrage an die anderen Admins). Ersetzen nur noch
     am Dienst: `docker compose run --rm -it tresor-dienst node tresor-dienst.js admin-verankern <konto-id> --ersetzen`
     (zeigt Name/Benutzername/E-Mail aus dem authentik-Token; Prüfcode mit dem Admin vergleichen).
   - Tresore mit Gruppe aus dem Übergang (Abschnitt 23) sind schon gemerkt – kein neuer ALARM.
     Wer Abschnitt 23 überspringt: jede Übernahme ist ALARM `gruppe_uebernommen`, quittieren mit
     `gruppe-bestaetigen <tresor-id>` (zeigt die gemerkten Personen und ihre authentik-Gruppen).
3. **App 0.8.5** verteilen (Android, Computer; Web kommt mit dem Server-Image). Die App holt die
   Bindung beim Anlegen/Zurücksetzen (frische authentik-Anmeldung) und für alte Konten beim
   nächsten Entsperren, wenn sie ohnehin bei authentik anmeldet (still); sonst zeigt
   Einstellungen «Mit authentik verbinden». Personen mit älterer App, die noch nicht zugeordnet
   sind: **App aktualisieren und sich neu anmelden** – erst dann können Admins sie bestätigen.
4. **Bestätigen** (Admin, App 0.8.5): Der Dialog zeigt gross Name, Benutzername und E-Mail **aus dem
   authentik-Token** (nicht vom Server). Prüfcode mit **dieser** Person vergleichen. Ohne gültige
   Bindung ist «Bestätigen» gesperrt mit dem Hinweis «Konto muss die App aktualisieren und sich neu
   anmelden». Hat eine Person mit Pin zurückgesetzt, meldet der Dienst nach der Bestätigung
   ALARM `pin_ersetzt` → mit der Person klären, dann
   `docker compose run --rm -it tresor-dienst node tresor-dienst.js ersatz-quittieren` (zeigt die
   offenen, quittiert nach «ja»).
5. **Web-Admin:** In der Web-Oberfläche einmal den Bestätigen-Dialog öffnen. Steht dort «Die Schlüssel
   von authentik liessen sich nicht laden», blockiert vermutlich CORS: in authentik nichts ändern, sondern mit der
   installierten App bestätigen und melden.
6. **ALARM-Liste** (Abschnitt 9) ist ergänzt; neu immer rot, solange der Zustand besteht:
   `pin_ohne_sub`, `admin_schluessel_abweichend`, «Kein Admin-Schlüssel verankert», Anhänge mit
   404 nach 5 Läufen.

**Nachtrag 0.8.6 (App 0.8.6+22, Server/Dienst ohne Migration):** Bindung für bestehende Konten
nachfordern und Zurücksetzen ohne Aufwand am Dienst. Reihenfolge: **Tresor-Dienst (neues Image;
Server-Teil unverändert, gleiches Image) → App 0.8.6.** Voraussetzung: 0.8.5 oben ist ausgerollt.

7. **Tresor-Dienst** neu starten (wie Punkt 2). Neu im Log, einmal je Lauf und **kein** ALARM:
   «n gemerkte Konten noch ohne Bindung durch authentik». Die Liste mit Stand je Konto:
   ```bash
   docker compose run --rm -it tresor-dienst node tresor-dienst.js bindungen
   ```
   (gemerkte Pins, Konten der Tresore, Admin-Anker; «Bindung bestätigt seit …», «ohne Bindung»,
   «nachgereicht, wird beim nächsten Lauf geprüft», «ABWEICHEND …».) Reicht eine App die Bindung
   nach, prüft der Dienst sie selbst: gleicher sub wie gemerkt → Info «Bindung von Konto …
   bestätigt»; anderer sub → ALARM `sub_abweichend` (ALARM-Liste), quittieren mit
   `bindungen --quittieren` nach Prüfung.
8. **App 0.8.6** verteilen. Konten ohne Bindung holen sie bei der nächsten Gelegenheit nach: in der
   App gleich nach jeder ohnehin stattfindenden authentik-Anmeldung (Anmelden/Entsperren mit dem
   Rosenweg-Konto, Bestätigen) ohne Eingabe (authentik leitet sofort zurück, der Browser blitzt
   kurz auf), an der Rosenweg-Station still mit Kerberos; sonst steht oben in der Tresorliste
   «Bitte einmal mit authentik verbinden» (ein Tipp). Im Browser: über den Hinweis oder die
   Einstellungen (verlässt kurz die Seite, danach nochmals entsperren). Am geteilten Telefon über
   die Anmeldung für frische Anmeldungen.
9. **Zurücksetzen** einer Person mit Pin: hat das neue Konto eine Bindung mit **demselben sub** und
   bestätigt ein Admin die neuen Schlüssel, ersetzt der Dienst den Pin ohne ALARM (Info-Zeile).
   `ersatz-quittieren` braucht es nur noch, wenn eins davon fehlte. **Admin-Anker** ersetzt
   weiterhin nur `admin-verankern <konto-id> --ersetzen` (keine Automatik).
10. Fortschritt verfolgen: `bindungen` ab und zu ansehen; wenn «0 gemerkte Konten beim Server
    noch ohne Bindung», ist die Erstzuordnung von vor 0.8.5 für alle aktiven Konten durch
    authentik bestätigt (Grenze «Erstzuordnung» in `docs/sicherheit.md` geschlossen).

**Zurückrollen (0.8.6):** Dienst auf das 0.8.5-Image; die zusätzlichen Felder der Ablage
(`bindungen`, `quittieren` «sub:…») ignoriert er, ein offener Pin-Ersatz ohne Eintrag bleibt still.

**Zurückrollen:** Server und Dienst auf das vorige Image; Spalte `bindung_token` stört den alten
Server nicht. **Nie auf ein Dienst-Image vor 0.8.4 zurückrollen:** der alte Dienst verliert die
gemerkten Gruppen, und ein späteres Update übernimmt sie wieder aus dem Tresornamen (S2 wieder
offen, mit der Prüfung gegen authentik nur noch eingeschränkt). Ist es doch passiert: danach
`gruppen` prüfen und jede `gruppe_uebernommen` mit `gruppe-bestaetigen` bewusst quittieren. Der
Dienst 0.8.4 bestätigt Konten wieder über den sub des Servers (S1 offen) – nur kurz und ohne
offene Bestätigungen zurückrollen.

## 25. Siebte Prüfung 12/2026 (App 0.8.7+23, keine Migration)

Fixes der siebten Prüfung (`docs/sicherheit.md`, «Siebte Prüfung 12/2026»): Ein ersetzter Schlüssel
(Konto zurückgesetzt) kommt nie mehr still zurück, und der Tresor-Dienst spricht mit authentik nur
noch über **https**. Keine Migration, die neuen Felder liegen in der verschlüsselten Ablage des
Dienstes. Reihenfolge: **`.env` des Dienstes auf https → Server und Tresor-Dienst (gleiches Image)
→ App 0.8.7.** Voraussetzung: Abschnitt 24 (inkl. Nachtrag 0.8.6) ist ausgerollt.

**Wichtig:** Das neue Image **startet nicht** mit `AUTHENTIK_API_URL=http://…` – zuerst die `.env`
umstellen (Punkt 1), dann das Image.

1. **CT 153, `.env` auf https** (der Dienst-LXC erreicht `https://authentik.rosenweg4303.ch`,
   geprüft: JWKS 200, `/api/v3` 200):
   ```bash
   cd /opt/tresor-dienst
   cp -p .env .env.vor-https                      # Sicherung (0600 bleibt)
   sed -i 's#^AUTHENTIK_API_URL=.*#AUTHENTIK_API_URL=https://authentik.rosenweg4303.ch#' .env
   grep -E '^(AUTHENTIK_API_URL|OIDC_JWKS_URL|AUTHENTIK_UNSICHER)=' .env
   ```
   Steht dort ein `OIDC_JWKS_URL=http://…`: ebenfalls auf
   `https://authentik.rosenweg4303.ch/application/o/passwort/jwks/` stellen oder die Zeile löschen
   (Vorgabe: über `AUTHENTIK_API_URL`). `AUTHENTIK_UNSICHER` nicht setzen.
   Vorab prüfen (noch mit dem alten Image):
   ```bash
   docker compose run --rm tresor-dienst node -e "fetch('https://authentik.rosenweg4303.ch/application/o/passwort/jwks/').then(r=>r.json()).then(j=>console.log('JWKS', j.keys.length))"
   docker compose run --rm tresor-dienst node -e "fetch('https://authentik.rosenweg4303.ch/api/v3/core/groups/?page_size=1',{headers:{authorization:'Bearer '+process.env.AUTHENTIK_API_TOKEN}}).then(r=>console.log('API', r.status))"
   ```
   Erwartet: `JWKS ≥1`, `API 200`. Ein TLS-Fehler (Zertifikat) heisst: **nicht** auf `http:`
   zurück, sondern melden (der Dienst prüft TLS wie Node üblich; `NODE_TLS_REJECT_UNAUTHORIZED=0`
   verweigert er).
2. **Server** wie unter «Update» ausrollen (Server-Teil unverändert bis auf das Image).
3. **Tresor-Dienst** (CT 153) mit demselben Image neu starten:
   ```bash
   docker compose pull && docker compose up -d
   docker compose ps                                     # healthy
   docker compose logs --since 10m tresor-dienst | grep -E 'ALARM|http|ersetzt|Bindung'
   ```
   - Erwartet: keine Zeile «ist … (http:)», kein `authentik_http`, kein `jwks`, kein `pin_zurueck`.
   - Startet der Dienst nicht («AUTHENTIK_API_URL ist … (http:)»): Punkt 1 nachholen.
   - Beim ersten Lauf ergänzt der Dienst seine Ablage einmalig (frühere Konten von Personen mit
     neuerem Pin als «ersetzt», «seit» je Pin) – still, nur eine neue Ablage-Version.
   - Ist `pin_zurueck` da: ALARM-Liste (Abschnitt 9). Das alte Konto bekommt nichts.
4. **App 0.8.7** verteilen. Neu: Der Bestätigen-Dialog nennt die Person im Titel und in der
   Anleitung nur noch mit dem Namen aus dem geprüften authentik-Token (vorher teils der Name vom
   Server). «Mit authentik verbinden» lädt keine Bindung hoch, wenn sich bei authentik eine andere
   Person angemeldet hat als die in der App angemeldete (Hinweis in den Einstellungen).
5. **Zurücksetzen** einer Person mit Pin bleibt still (Abschnitt 24, Punkt 9), solange die Bindung
   des neuen Kontos **nach** der des alten ausgestellt ist – beim normalen Zurücksetzen immer so.
   Einmalig möglich: Wer **vor** dem Update zurückgesetzt hat und erst danach bestätigt wird, löst
   einmal `pin_ersetzt` aus (für alte Pins ohne gemerktes iat zählt der Zeitpunkt des Updates) –
   mit der Person klären, dann `ersatz-quittieren`.

**Zurückrollen (0.8.7):** Dienst auf das 0.8.6-Image; die `.env` mit https kann bleiben (0.8.6
spricht auch https). Die neuen Felder der Ablage (`ersetzt`, `bindungen[].iat`, `seit` je Pin,
`quittieren` «zurueck:…») ignoriert 0.8.6 und verwirft `ersetzt` beim nächsten Speichern – P7-1 ist
dann wieder offen, und nach einem erneuten Update trägt 0.8.7 die ersetzten Konten nur ohne
Schlüssel-Fingerabdruck nach (Konto-ID). Zurück auf http nur über
`.env.vor-https`, und nur kurz.

## 26. Mail-Hinweis bei offenen Bestätigungen (App 0.8.8+24, Migration 013)

Admins bekommen eine kurze Mail «Im Passwort-Manager wartet eine Bestätigung» (nur Art und Name der
Person, Link auf `https://passwort.rosenweg4303.ch`; nie Prüfcode oder Tresornamen), Erinnerungen
nach 24 h, dann alle 3 Tage, höchstens 3 (README, «Mail-Hinweis bei offenen Bestätigungen»). Der
Passwort-Server hat keine SMTP-Zugangsdaten: Er ruft die interne Route der **Haupt-API** auf
(`POST /api/intern/passwort/mail-hinweis`, website `api/routes/passwort-mail.js`, Doku website
`docs/email.md`), die den festen Text über ihren Mailweg (`loggedSendMail`, Gateway `noreply`) sendet.

Reihenfolge: **Haupt-API mit der Route → Dienst-Token an beiden Orten → Passwort-Server (Migration
013) → App 0.8.8.** Voraussetzung: Abschnitt 25 ist ausgerollt, `AUTHENTIK_API_URL` und
`AUTHENTIK_API_TOKEN` sind beim Server gesetzt (die E-Mail der Admins kommt aus dem AD-Abgleich).
Ohne Token läuft alles wie bisher (Log «Mail-Hinweis: aus (…)»); die App zeigt den Schalter dann mit
dem Hinweis «Der Server sendet zurzeit keine Mails».

1. **Haupt-API:** Website-PR «Interne Route: Mail-Hinweis des Passwort-Managers» mergen und wie üblich
   auf CT 128 ausrollen. Ohne Token antwortet die Route 503 – das ist so gewollt (zu).
2. **Dienst-Token anlegen** (einmal, von Hand, nie ins Repo):
   ```bash
   openssl rand -base64 48 | tr -d '\n'; echo     # mind. 32 Zeichen
   ```
   - im Passwortmanager ablegen (Eintrag «PASSWORT_MAIL_TOKEN – Haupt-API ↔ Passwort-Server»);
   - **CT 128**, `/opt/rosenweg-core/.env`: `PASSWORT_MAIL_TOKEN=<TOKEN>` (Modus 0600 bleibt),
     dann die API neu starten (`docker compose up -d` in `/opt/rosenweg-core`);
   - **CT 152**, `/opt/rosenweg-passwort/.env`:
     ```
     PASSWORT_MAIL_URL=https://www.rosenweg4303.ch/api/intern/passwort/mail-hinweis
     PASSWORT_MAIL_TOKEN=<TOKEN>
     ```
   Optional bei der Haupt-API `PASSWORT_MAIL_GRUPPEN` (Vorgabe `technik,präsident,praesident`, wie
   `ADMIN_GRUPPEN` hier – bei Abweichung angleichen).
3. **Erreichbarkeit prüfen** (aus CT 152, **ohne** echtes Token – erwartet `401`, nicht 404/503/Zeitüberschreitung):
   ```bash
   pct exec 152 -- curl -s -o /dev/null -w '%{http_code}\n' -X POST \
     -H 'Authorization: Bearer falsch-falsch-falsch-falsch-falsch-falsch' -H 'Content-Type: application/json' \
     -d '{}' https://www.rosenweg4303.ch/api/intern/passwort/mail-hinweis
   ```
   `503` heisst: Token bei der Haupt-API fehlt (Punkt 2). `404`: Route noch nicht ausgerollt (Punkt 1).
4. **Compose nachführen:** `betrieb/compose.yml` neu nach `/opt/rosenweg-passwort/compose.yml`
   kopieren (reicht `PASSWORT_MAIL_URL`, `PASSWORT_MAIL_TOKEN`, `MAIL_HINWEIS_S` durch):
   `pct push 152 betrieb/compose.yml /opt/rosenweg-passwort/compose.yml`.
5. **Server:** Dump ziehen (Abschnitt 7), dann Update wie unten. **Migration 013**
   (`013_mail_hinweis.sql`: Spalte `konto.mail_hinweis`, Vorgabe an; Tabelle `mail_hinweis_stand`;
   Trigger, der sie bei erledigten Bestätigungen leert) läuft beim Start. Im Log:
   ```bash
   docker compose logs --since 10m passwort | grep -E 'Mail-Hinweis'
   ```
   Erwartet: «Mail-Hinweis: an». Sonst steht der Grund in Klammern (URL/Token fehlen, nicht https,
   kein authentik-API-Token).
6. **Erster Lauf:** Sind beim Ausrollen schon Bestätigungen offen, bekommen die Admins nach etwa
   20 s **eine** Mail dazu (danach Erinnerungen wie oben). Kontrolle in der Haupt-API:
   `email_log` mit `trigger` `passwort-hinweis` bzw. `passwort-hinweis-erinnerung`. Im Log des
   Passwort-Servers erscheinen nur Konto-IDs, nie Adressen.
   - «abgewiesen (Haupt-API kennt die Adresse nicht als Admin)»: Die Person ist in der Haupt-API
     (`users`) nicht aktiv oder nicht in einer Gruppe aus `PASSWORT_MAIL_GRUPPEN` (z. B. nie im Portal
     angemeldet). Sie bekommt dann keine Mail; der Server versucht es nicht endlos.
   - «fehlgeschlagen (HTTP 5xx/429 …)»: Der Server versucht es nach 15 min nochmals.
7. **App 0.8.8** verteilen. Neu: Einstellungen → «Mail bei offenen Bestätigungen» (nur Admins, an
   per Vorgabe). Ältere Apps: Admins können sich nicht abmelden, bekommen die Mails aber trotzdem.

**Token wechseln:** neuen Wert wie in Punkt 2 an **beiden** Orten setzen, beide neu starten. Bis
beide neu laufen, schlagen Mails fehl (Server versucht es nach 15 min nochmals).

**Zurückrollen:** `PASSWORT_MAIL_TOKEN` in CT 152 leeren → aus. Image 0.8.7 läuft mit Migration 013
weiter (neue Spalte und Tabelle stören nicht).
## 27. Achte Prüfung 12/2026 (App 0.9.0+25, Migrationen 014 und 015)

Fixes der achten Prüfung (`docs/sicherheit.md`, «Achte Prüfung 12/2026»). Voraussetzung:
Abschnitte 25 und 26 (Mail-Hinweis, Migration 013) sind ausgerollt.

Reihenfolge: **.env → Dump → Server (Migrationen 014, 015) → Tresor-Dienst → App 0.9.0.**

0. **.env zuerst** (P8-H2): `OIDC_ISSUER`, `OIDC_ISSUER_INTERN` und `AUTHENTIK_API_URL` müssen
   `https:` sein, sonst startet der neue Server nicht (`http://100.64.2.37:9000` → auf
   `https://authentik.rosenweg4303.ch/…` umstellen, wie beim Dienst in Abschnitt 25). Nur zur Not
   vorübergehend `AUTHENTIK_UNSICHER=1` (stündliche WARNUNG im Log). Vorher prüfen:
   ```bash
   pct exec $CT -- grep -E '^(OIDC_ISSUER|OIDC_ISSUER_INTERN|AUTHENTIK_API_URL|AUTHENTIK_UNSICHER|NODE_TLS)' /opt/rosenweg-passwort/.env
   ```
   Ausserdem prüfen, ob in der DB ein **unsignierter Widerruf** des Dienstes liegt (nach dem
   Update des Dienstes wäre das ALARM `widerruf_ungueltig`):
   ```bash
   pct exec $CT -- sh -c "cd /opt/rosenweg-passwort && docker compose exec -T db psql -U passwort passwort -c \"select konto_id, zweck, widerrufen from bestaetigung where widerrufen is not null\""
   ```

1. **Dump** ziehen (neue Migration, siehe «Update / Zurückrollen»).
2. **Server** wie unter «Update» ausrollen. Migration 014 legt `mitglied.einladung` (jsonb) und
   `mitglied.vorher_*` (Zugang zur Vorversion) an; bestehende Zeilen bleiben leer. Migration 015
   ergänzt `bestaetigung` um Zeit und Signatur von Widerruf und Rücknahme (die einmaligen
   Bestätigungs-nonces nutzen die bestehende Tabelle `konto_nonce`). Ab jetzt
   bekommen Admin-Apps vor 0.9.0 beim Bestätigen und Widerrufen 409 `app_zu_alt` – Admins zuerst
   aktualisieren. Prüfen:
   ```bash
   pct exec $CT -- sh -c 'cd /opt/rosenweg-passwort && docker compose logs --since 10m passwort | grep -i migration'
   ```
3. **Tresor-Dienst** (Abschnitt 9) auf das neue Image: Er prüft Widerrufe selbst gegen die
   verankerten Admins (A1) und verlangt Argon2 mindestens ops 3 / 64 MiB in seinem
   Wiederherstellungsumschlag (P1; mit den Standardwerten angelegte sind nicht betroffen).
   Neue ALARM-Kürzel siehe Tabelle in Abschnitt 9: `widerruf_ungueltig`, `widerruf_unterdrueckt`.
   Einen Widerruf zurücknehmen geht nur noch in der Admin-App (Tresor-Dienst → «Widerruf
   zurücknehmen», frische Anmeldung).
4. **App 0.9.0** verteilen. Was die Leute merken:
   - **Gruppentresore ohne Dienst:** Automatisch freigeschaltet wird nur noch, wer einen schon
     geprüften Schlüssel **und** eine Einladung hat (ab jetzt beim Hinzufügen automatisch). Wer
     vor dem Update hinzugefügt wurde und noch wartet, braucht einmal den Prüfcode-Vergleich mit
     dem Hinweis «niemand hat eingeladen» – das ist erwartet. Alte AD-Tresore (Etappe 2): neu
     eingetragene AD-Mitglieder ebenso.
   - Wer ein Mitglied entfernt hat, sieht es nicht mehr als «freischalten?», falls der Server es
     wieder als wartend meldet («Von dir entfernt»). Soll es zurück: entfernen und neu hinzufügen.
   - Wechselt ein **anderer** Verwalter den Tresorschlüssel, öffnet sich der Tresor bei den
     anderen ohne Rückfrage, sobald dieser Wechsel mit dem neuen Server gemacht wurde (Zugang zur
     Vorversion gespeichert). Ein Wechsel, der vor dem Update lief und noch nicht gesehen wurde,
     fragt einmal nach dem Prüfcode des Wechselnden.
   - **Neues Gerät per Freigabe:** Nach «Stimmt überein – freigeben» zeigt das offene Gerät den
     Prüfcode des Kontos (30 Ziffern), das neue Gerät ebenso; erst nach «Prüfcode stimmt
     überein» auf dem neuen Gerät ist es entsperrt.
   - **Geteilte Telefone:** Die App erkennt Rosenweg Gerät nur noch, wenn es mit demselben
     Schlüssel signiert ist (Release: so). Geräte entfernen geht nur mit PIN-Sitzung. Vor dem
     breiten Ausrollen auf einem geteilten Telefon testen.
   - **Passkeys:** aus Gruppen- und verwalteten Tresoren immer mit Auswahl; Gerätetest mit Passkey
     aus einem Browser, aus einer App und mit einer Overlay-App über der App.
   - «Konto zurücksetzen» zeigt einen Hinweis zu verwalteten Tresoren.
   Ältere Apps laufen weiter (sie schicken keine Einladung und prüfen keine; Mitglieder, die eine
   alte App hinzufügt, brauchen bei neuen Apps den Prüfcode-Vergleich).

**Zurückrollen (0.9.0):** Server-Image zurück; Migrationen 014/015 bleiben (nur zusätzliche Spalten
und Tabellen, das alte Image ignoriert sie). Ein mit dem neuen Server signierter Widerruf bleibt für
den alten Dienst ein gewöhnlicher Widerruf. Apps 0.9.0 laufen auch gegen den alten Server – dann ohne Einladungen
(alle Wartenden mit Prüfcode-Frage) und ohne Zugang zur Vorversion (jeder Wechsel eines anderen
Verwalters fragt nach dem Prüfcode).

## 28. Neunte Prüfung 12/2026 (App 0.9.1+26, keine Migration)

Fixes der neunten Prüfung (`docs/sicherheit.md`, «Neunte Prüfung 12/2026»). Voraussetzung:
Abschnitt 27 ist ausgerollt.

Reihenfolge: **Server → App 0.9.1** (kein Dump nötig, keine Migration).

1. **Server** wie unter «Update» ausrollen. Neu: `PASSWORT_MIN_APP_GRUPPEN` (Vorgabe `0.9.1`).
   Ab jetzt bekommen Apps vor 0.9.1 beim Hinzufügen von Mitgliedern, Rolle ändern, Freischalten
   und Schlüsselwechsel in Gruppentresoren 426 `app_zu_alt` (Lesen und Einträge schreiben gehen
   weiter; der Tresor-Dienst ist ausgenommen; die Web-Oberfläche kommt mit dem Image). Soll das
   bis zum Verteilen der App warten: `PASSWORT_MIN_APP_GRUPPEN=0` in `.env`, nach dem Verteilen
   wieder entfernen. Prüfen:
   ```bash
   pct exec $CT -- sh -c 'cd /opt/rosenweg-passwort && docker compose exec -T passwort printenv PASSWORT_MIN_APP_GRUPPEN'
   ```
2. **App 0.9.1** verteilen. Was die Leute merken:
   - **Schlüsselwechsel:** Mitgenommen wird nur, wer nachweislich zum Tresor gehört (Zugang von
     einem dort vertrauten Mitglied oder Einladung). Mitglieder mit sehr alten Zugängen (vor der
     Empfängerbindung) oder Mitglieder, die jemand freigeschaltet hat, dem die wechselnde App nicht
     vertraut, werden beim ersten Wechsel ausgelassen («Nicht mitgenommen, weil …») und warten auf
     Freischaltung mit Prüfcode – das ist erwartet. Nur freischalten, wenn sie wirklich
     dazugehören.
   - Wer nur «Bearbeiten» hat, wechselt nicht mehr, wenn dafür ein Verwalter ausgelassen werden
     müsste: Hinweis «Der Schlüsselwechsel wartet auf einen Verwalter».
   - Wer den Prüfcode des Erstellers verglichen hat, nimmt ihn (und die von ihm
     Freigeschalteten) beim Wechsel mit, auch wenn der eigene Zugang von jemand anderem kam.
   - **Persönlicher Tresor:** beim ersten Entsperren mit 0.9.1 merkt sich die App, welcher Tresor
     der persönliche ist. Warnung «Der Server meldet … als deinen persönlichen» → Betrieb
     informieren (der Tresor wird wie ein Gruppentresor behandelt).
   - Apps vor 0.9.1: siehe Schritt 1.

**Zurückrollen (0.9.1):** Server-Image zurück (keine Migration). Apps 0.9.1 laufen gegen den
alten Server weiter (der Header wird ignoriert).

## Update / Zurückrollen

```bash
pct exec $CT -- sh -c 'cd /opt/rosenweg-passwort && docker compose pull && docker compose up -d'
# zurück: PASSWORT_TAG=<sha> in .env, dann dasselbe
```

Migrationen laufen beim Start automatisch und nur vorwärts – vor einem Update
mit neuer Migration einen Dump ziehen.

## Nachführen

`Rosenweg/Website`: `docs/infrastruktur.md` (CT-Tabelle, Geheimnis-Datei;
auch den LXC des Tresor-Dienstes), `docs/routing.md` (Host-Tabelle).
