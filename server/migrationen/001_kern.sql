-- Rosenweg-Passwortmanager: Grundschema (Etappe 1).
-- Sieben Tabellen nach dem Konzept. Spalten mit «umschlag», «versiegelt»
-- oder «signatur» enthalten nur Bytes, die der Server nicht lesen kann bzw.
-- nicht fälschen kann. Klartext für den Server: IDs, Rollen, Zeiten, Grössen.

CREATE SEQUENCE aenderung_seq;

-- Konto: eine Person (authentik-Benutzer). Öffentliche Schlüssel und das
-- Kontogeheimnis, verschlüsselt mit dem Schlüssel aus dem Wiederherstellungscode.
CREATE TABLE konto (
  id                uuid PRIMARY KEY,
  authentik_sub     text NOT NULL,
  name              text NOT NULL DEFAULT '',
  box_public        bytea NOT NULL CHECK (length(box_public) = 32),
  sign_public       bytea NOT NULL CHECK (length(sign_public) = 32),
  schluessel_signatur bytea NOT NULL CHECK (length(schluessel_signatur) = 64),
  wh_salz           bytea NOT NULL CHECK (length(wh_salz) = 16),
  wh_ops            integer NOT NULL CHECK (wh_ops >= 1),
  wh_mem            bigint NOT NULL CHECK (wh_mem >= 8192),
  wh_umschlag       bytea NOT NULL,
  erstellt          timestamptz NOT NULL DEFAULT now(),
  -- Konto zurückgesetzt (Geräte und Code weg): alte Konten werden mit neuer
  -- ID neu angelegt; die alte Zeile bleibt für das Protokoll.
  ersetzt_durch     uuid REFERENCES konto(id),
  ersetzt_am        timestamptz
);
CREATE UNIQUE INDEX konto_sub_aktiv ON konto (authentik_sub) WHERE ersetzt_durch IS NULL;

-- Gerät: App-Installation, Passkey (Web) oder Person auf geteiltem Telefon.
-- «umschlag» = Kontogeheimnis, verschlüsselt mit dem Geräteschlüssel
-- (Keystore, Passkey-PRF bzw. PIN+Keystore beim geteilten Telefon).
CREATE TABLE geraet (
  id                uuid PRIMARY KEY,
  konto_id          uuid NOT NULL REFERENCES konto(id) ON DELETE CASCADE,
  name              text NOT NULL DEFAULT '',
  art               text NOT NULL CHECK (art IN ('app', 'passkey', 'geteilt')),
  umschlag          bytea NOT NULL,
  credential_id     bytea UNIQUE,           -- nur Passkey: WebAuthn-Credential-ID
  telefon_kennung   text,                   -- nur geteiltes Telefon: Kennung aus Rosenweg Gerät
  freigegeben_von   uuid REFERENCES geraet(id),  -- NULL = Einrichtung oder Wiederherstellungscode
  fcm_token         text,
  erstellt          timestamptz NOT NULL DEFAULT now(),
  zuletzt_gesehen   timestamptz NOT NULL DEFAULT now(),
  CHECK (art <> 'passkey' OR credential_id IS NOT NULL),
  CHECK (art <> 'geteilt' OR telefon_kennung IS NOT NULL)
);
CREATE INDEX geraet_konto ON geraet (konto_id);

-- Tresor: persönlich (genau ein Mitglied), aus AD-Gruppe oder eigene Gruppe.
CREATE TABLE tresor (
  id                uuid PRIMARY KEY,
  art               text NOT NULL CHECK (art IN ('persoenlich', 'ad', 'eigen')),
  name_umschlag     bytea NOT NULL,
  besitzer          uuid REFERENCES konto(id),   -- nur persönlich
  ad_gruppe         text,                        -- nur AD
  schluessel_version integer NOT NULL DEFAULT 1 CHECK (schluessel_version >= 1),
  erstellt          timestamptz NOT NULL DEFAULT now(),
  erstellt_von      uuid REFERENCES konto(id),
  CHECK ((art = 'persoenlich') = (besitzer IS NOT NULL)),
  CHECK ((art = 'ad') = (ad_gruppe IS NOT NULL))
);
CREATE UNIQUE INDEX tresor_persoenlich ON tresor (besitzer) WHERE art = 'persoenlich';

-- Mitglied: Rolle und Status; «zugang_versiegelt» = Tresorschlüssel mit
-- crypto_box_seal für dieses Konto, signiert von «zugang_von».
CREATE TABLE mitglied (
  tresor_id         uuid NOT NULL REFERENCES tresor(id) ON DELETE CASCADE,
  konto_id          uuid NOT NULL REFERENCES konto(id) ON DELETE CASCADE,
  rolle             text NOT NULL DEFAULT 'bearbeiten' CHECK (rolle IN ('lesen', 'bearbeiten', 'verwalten')),
  status            text NOT NULL DEFAULT 'ausstehend' CHECK (status IN ('aktiv', 'ausstehend')),
  quelle            text NOT NULL DEFAULT 'manuell' CHECK (quelle IN ('besitzer', 'ad', 'manuell')),
  zugang_versiegelt bytea,
  zugang_signatur   bytea CHECK (zugang_signatur IS NULL OR length(zugang_signatur) = 64),
  zugang_von        uuid REFERENCES konto(id),
  schluessel_version integer,
  seit              timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tresor_id, konto_id),
  CHECK (status = 'ausstehend' OR (zugang_versiegelt IS NOT NULL AND zugang_signatur IS NOT NULL
                                   AND zugang_von IS NOT NULL AND schluessel_version IS NOT NULL))
);
CREATE INDEX mitglied_konto ON mitglied (konto_id);

-- Eintrag: verschlüsseltes Paket. «version» zählt Änderungen (Konflikte),
-- «aenderung» ist der Sync-Zeiger über alle Tresore. Gelöscht = Papierkorb.
CREATE TABLE eintrag (
  id                uuid PRIMARY KEY,
  tresor_id         uuid NOT NULL REFERENCES tresor(id) ON DELETE CASCADE,
  umschlag          bytea NOT NULL,
  schluessel_version integer NOT NULL,
  version           integer NOT NULL DEFAULT 1 CHECK (version >= 1),
  aenderung         bigint NOT NULL DEFAULT nextval('aenderung_seq'),
  erstellt          timestamptz NOT NULL DEFAULT now(),
  geaendert         timestamptz NOT NULL DEFAULT now(),
  geaendert_von     uuid REFERENCES konto(id),
  geloescht         timestamptz
);
CREATE INDEX eintrag_tresor_aenderung ON eintrag (tresor_id, aenderung);

-- Anhang: verschlüsselte Datei zu einem Eintrag (ab Etappe 4 benutzt).
CREATE TABLE anhang (
  id                uuid PRIMARY KEY,
  eintrag_id        uuid NOT NULL REFERENCES eintrag(id) ON DELETE CASCADE,
  umschlag          bytea NOT NULL,
  schluessel_version integer NOT NULL,
  groesse           integer GENERATED ALWAYS AS (length(umschlag)) STORED,
  erstellt          timestamptz NOT NULL DEFAULT now()
);

-- Protokoll: wer hat wann was getan – nie Inhalte.
CREATE TABLE protokoll (
  id                bigserial PRIMARY KEY,
  zeit              timestamptz NOT NULL DEFAULT now(),
  konto_id          uuid REFERENCES konto(id),
  aktion            text NOT NULL,
  tresor_id         uuid,
  eintrag_id        uuid,
  geraet_id         uuid,
  details           jsonb NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX protokoll_konto ON protokoll (konto_id, zeit DESC);
CREATE INDEX protokoll_tresor ON protokoll (tresor_id, zeit DESC);
