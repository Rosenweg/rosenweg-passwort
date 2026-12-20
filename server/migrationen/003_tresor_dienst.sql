-- SPDX-License-Identifier: GPL-3.0-or-later
-- Tresor-Dienst: verwaltete AD-Tresore, Bestätigungen von Schlüsseln durch
-- Admins, Hinweise an Mitglieder.

-- Konten: Personen (authentik) und der Tresor-Dienst (eigenes Geheimnis).
ALTER TABLE konto ADD COLUMN art text NOT NULL DEFAULT 'person' CHECK (art IN ('person', 'dienst'));

-- Tresore: neue Art «verwaltet». Den Namen setzt der Dienst beim Einrichten.
ALTER TABLE tresor ALTER COLUMN name_umschlag DROP NOT NULL;
DO $$
DECLARE c record;
BEGIN
  FOR c IN SELECT conname FROM pg_constraint WHERE conrelid = 'tresor'::regclass AND contype = 'c' LOOP
    EXECUTE format('ALTER TABLE tresor DROP CONSTRAINT %I', c.conname);
  END LOOP;
  FOR c IN SELECT conname FROM pg_constraint WHERE conrelid = 'mitglied'::regclass AND contype = 'c'
            AND pg_get_constraintdef(oid) LIKE '%quelle%' LOOP
    EXECUTE format('ALTER TABLE mitglied DROP CONSTRAINT %I', c.conname);
  END LOOP;
  FOR c IN SELECT conname FROM pg_constraint WHERE conrelid = 'tresor_entfernt'::regclass AND contype = 'c'
            AND pg_get_constraintdef(oid) LIKE '%grund%' LOOP
    EXECUTE format('ALTER TABLE tresor_entfernt DROP CONSTRAINT %I', c.conname);
  END LOOP;
END $$;
ALTER TABLE tresor ADD CONSTRAINT tresor_art CHECK (art IN ('persoenlich', 'ad', 'eigen', 'verwaltet'));
ALTER TABLE tresor ADD CONSTRAINT tresor_besitzer CHECK ((art = 'persoenlich') = (besitzer IS NOT NULL));
ALTER TABLE tresor ADD CONSTRAINT tresor_ad_gruppe CHECK ((art IN ('ad', 'verwaltet')) = (ad_gruppe IS NOT NULL));
ALTER TABLE tresor ADD CONSTRAINT tresor_name CHECK (art = 'verwaltet' OR name_umschlag IS NOT NULL);
ALTER TABLE tresor ADD CONSTRAINT tresor_version CHECK (schluessel_version >= 1);
CREATE UNIQUE INDEX tresor_verwaltet_gruppe ON tresor (lower(ad_gruppe)) WHERE art = 'verwaltet';

ALTER TABLE mitglied ADD CONSTRAINT mitglied_quelle CHECK (quelle IN ('besitzer', 'ad', 'manuell', 'dienst'));
ALTER TABLE tresor_entfernt ADD CONSTRAINT tresor_entfernt_grund
  CHECK (grund IN ('entfernt', 'ausgetreten', 'ad_gruppe', 'ad_konto', 'zurueckgesetzt', 'dienst_neu'));

-- Bestätigung öffentlicher Schlüssel durch einen Admin, signiert mit dessen
-- Kontoschlüssel: der Schlüssel des Tresor-Dienstes («dienst») und geänderte
-- Schlüssel von Mitgliedern verwalteter Tresore («konto»). Eine Zeile je Konto.
CREATE TABLE bestaetigung (
  konto_id          uuid PRIMARY KEY REFERENCES konto(id) ON DELETE CASCADE,
  zweck             text NOT NULL CHECK (zweck IN ('dienst', 'konto')),
  grund             text NOT NULL DEFAULT '',
  angefragt         timestamptz NOT NULL DEFAULT now(),
  bestaetigt_von    uuid REFERENCES konto(id),
  signatur          bytea CHECK (signatur IS NULL OR length(signatur) = 64),
  bestaetigt        timestamptz,
  widerrufen        timestamptz,
  widerrufen_von    uuid REFERENCES konto(id),
  CHECK ((bestaetigt_von IS NULL) = (signatur IS NULL) AND (signatur IS NULL) = (bestaetigt IS NULL))
);

-- Hinweise an einzelne Konten, z. B. «diese Passwörter ändern» nach einem
-- Schlüsselwechsel, den jemand anders (oder der Dienst) gemacht hat.
CREATE TABLE hinweis (
  id                bigserial PRIMARY KEY,
  konto_id          uuid NOT NULL REFERENCES konto(id) ON DELETE CASCADE,
  tresor_id         uuid REFERENCES tresor(id) ON DELETE CASCADE,
  art               text NOT NULL,
  details           jsonb NOT NULL DEFAULT '{}'::jsonb,
  erstellt          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX hinweis_konto ON hinweis (konto_id, id);
