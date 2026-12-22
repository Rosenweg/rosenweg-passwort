-- SPDX-License-Identifier: GPL-3.0-or-later
-- Nachprüfung der Sicherheitsprüfung (12/2026, zweite Runde). (008 ist für
-- Etappe 4b, Anhänge, reserviert.)
--
-- N1: Empfängerbindung der Tresorzugänge (Format 2, docs/krypto.md). Die
-- Signatur «bindung» deckt zusätzlich die öffentlichen Schlüssel des
-- Empfängers ab. Ältere Apps schicken keine (NULL); ihre Zugänge zählen beim
-- Schlüsselwechsel nur für geprüfte Schlüssel.
ALTER TABLE mitglied ADD COLUMN zugang_bindung bytea CHECK (zugang_bindung IS NULL OR length(zugang_bindung) = 64);

-- N6a: Wer eine Fassung geschrieben hat, über welchen Weg: NULL = mit dem
-- eigenen Token (authentik), 'telefon:<Nebenstelle>' = geteiltes Telefon
-- (Token der Anlage). Der Verlauf behält je Schreiber (Konto und Weg) immer
-- die jüngste Fassung, dazu alles der letzten 30 Tage (höchstens 200 je Eintrag).
ALTER TABLE eintrag ADD COLUMN geaendert_ueber text;
ALTER TABLE eintrag_verlauf ADD COLUMN geaendert_ueber text;
CREATE INDEX eintrag_verlauf_eintrag ON eintrag_verlauf (eintrag_id, version DESC);

-- N6b: Sitzungen geteilter Telefone. Einträge schreiben darf das Token der
-- Anlage nur mit einer Sitzung, die der Server nach dem PIN-Nachweis ausgibt
-- (POST /geraete/:id/pin). Gebunden an Gerät, Konto, Telefon und die Sitzung
-- der Anlage; kurzlebig (Leerlauf PIN_SITZUNG_S, höchstens 12 Stunden).
-- Gespeichert wird nur SHA-256 des Tokens.
CREATE TABLE geteilt_sitzung (
  token_hash      bytea PRIMARY KEY CHECK (length(token_hash) = 32),
  geraet_id       uuid NOT NULL REFERENCES geraet(id) ON DELETE CASCADE,
  konto_id        uuid NOT NULL REFERENCES konto(id) ON DELETE CASCADE,
  telefon         text NOT NULL,
  anlage_sitzung  text NOT NULL DEFAULT '',
  erstellt        timestamptz NOT NULL DEFAULT now(),
  zuletzt         timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX geteilt_sitzung_geraet ON geteilt_sitzung (geraet_id);
