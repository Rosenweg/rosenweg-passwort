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

## Update / Zurückrollen

```bash
pct exec $CT -- sh -c 'cd /opt/rosenweg-passwort && docker compose pull && docker compose up -d'
# zurück: PASSWORT_TAG=<sha> in .env, dann dasselbe
```

Migrationen laufen beim Start automatisch und nur vorwärts – vor einem Update
mit neuer Migration einen Dump ziehen.

## Nachführen

`Rosenweg/Website`: `docs/infrastruktur.md` (CT-Tabelle, Geheimnis-Datei),
`docs/routing.md` (Host-Tabelle).
