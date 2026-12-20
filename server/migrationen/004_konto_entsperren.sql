-- SPDX-License-Identifier: GPL-3.0-or-later
-- Entsperren mit dem Rosenweg-Konto: Konto-Hülle je Gerät (doppelt
-- eingepackt) und Freigabe neuer Geräte durch ein offenes Gerät.

-- Geräte: neue Art «konto». «umschlag» ist die äussere Hülle (AES-GCM mit dem
-- nicht exportierbaren Geräteschlüssel im Browser), darin das Kontogeheimnis,
-- verschlüsselt mit der Serverhälfte. Die Serverhälfte (32 Byte Zufall) gibt
-- der Server nur bei frischer authentik-Anmeldung derselben Person heraus.
DO $$
DECLARE c record;
BEGIN
  FOR c IN SELECT conname FROM pg_constraint WHERE conrelid = 'geraet'::regclass AND contype = 'c'
            AND pg_get_constraintdef(oid) LIKE '%''passkey''%' AND pg_get_constraintdef(oid) LIKE '%''geteilt''%'
            AND pg_get_constraintdef(oid) LIKE '%''app''%' LOOP
    EXECUTE format('ALTER TABLE geraet DROP CONSTRAINT %I', c.conname);
  END LOOP;
END $$;
ALTER TABLE geraet ADD CONSTRAINT geraet_art CHECK (art IN ('app', 'passkey', 'geteilt', 'konto'));
ALTER TABLE geraet ADD COLUMN server_haelfte bytea CHECK (server_haelfte IS NULL OR length(server_haelfte) = 32);
ALTER TABLE geraet ADD CONSTRAINT geraet_server_haelfte CHECK ((art = 'konto') = (server_haelfte IS NOT NULL));

-- Freigabe eines neuen Geräts durch ein offenes Gerät desselben Kontos.
-- Ablauf (der Server leitet nur weiter):
--   1. neues Gerät: Kommitment = BLAKE2b(öffentlicher Schlüssel), kurzlebiges X25519-Paar
--   2. offenes Gerät: eigener Zufall (32 Byte)
--   3. neues Gerät: öffentlicher Schlüssel; beide zeigen den Prüfcode
--   4. offenes Gerät (nach Vergleich): Kontogeheimnis, versiegelt an diesen Schlüssel
CREATE TABLE freigabe (
  id                uuid PRIMARY KEY,
  konto_id          uuid NOT NULL REFERENCES konto(id) ON DELETE CASCADE,
  name              text NOT NULL DEFAULT '',
  kommitment        bytea NOT NULL CHECK (length(kommitment) = 32),
  zufall            bytea CHECK (zufall IS NULL OR length(zufall) = 32),
  box_public        bytea CHECK (box_public IS NULL OR length(box_public) = 32),
  versiegelt        bytea,
  erstellt          timestamptz NOT NULL DEFAULT now(),
  ablauf            timestamptz NOT NULL,
  CHECK (box_public IS NULL OR zufall IS NOT NULL),
  CHECK (versiegelt IS NULL OR box_public IS NOT NULL)
);
CREATE INDEX freigabe_konto ON freigabe (konto_id, ablauf);

-- Wiederholungsschutz: Jede Anmeldung zum Entsperren (nonce, gebunden an
-- Gerät und Zufall) gilt nur einmal. Der Server merkt sich den Hash der nonce,
-- bis das ID-Token sowieso nicht mehr frisch wäre, und räumt danach auf.
CREATE TABLE konto_nonce (
  nonce_hash        bytea PRIMARY KEY CHECK (length(nonce_hash) = 32),
  ablauf            timestamptz NOT NULL
);
CREATE INDEX konto_nonce_ablauf ON konto_nonce (ablauf);
