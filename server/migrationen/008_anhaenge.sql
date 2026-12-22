-- SPDX-License-Identifier: GPL-3.0-or-later
-- Anhänge an Einträgen (Etappe 4b). Nur vorwärts.
--
-- Die Tabelle «anhang» aus 001 war ein Platzhalter und wurde nie benutzt. Sie
-- bekommt hier ihre endgültige Form. Ein Anhang besteht aus zwei Umschlägen,
-- die der Server nicht lesen kann (docs/krypto.md, «Anhänge»):
--   kopf    Dateischlüssel, Name und Typ der Datei, mit dem Tresorschlüssel
--           verschlüsselt (AAD mit Tresor, Eintrag, Anhang, Schlüsselversion).
--           Wird beim Schlüsselwechsel neu verschlüsselt.
--   inhalt  die Datei, mit ihrem eigenen Dateischlüssel verschlüsselt. Bleibt
--           beim Schlüsselwechsel unverändert.
-- Klartext für den Server: IDs, Grösse (auf 4 KiB aufgerundet), Zeiten, wer.
--
-- Papierkorb: Löschen setzt «geloescht»; nach ANHANG_PAPIERKORB_TAGE (30)
-- löscht der Server endgültig (lib/anhaenge.js, aufraeumer). Die Quote zählt
-- Anhänge im Papierkorb mit.
-- «neu_verschluesseln»: setzt der Schlüsselwechsel nach dem Entfernen eines
-- Mitglieds für Anhänge, die es vorher gab (das frühere Mitglied kannte ihren
-- Dateischlüssel). Die App bietet an, sie mit neuem Schlüssel hochzuladen.
--
-- Signale: Ein neuer oder gelöschter Anhang zählt den Änderungszähler des
-- Eintrags hoch (lib/anhaenge.js). Das löst den bestehenden Trigger
-- eintrag_signal aus (e:<tresor>), die Geräte laden nach wie bei jeder
-- Eintragsänderung.

DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM anhang) THEN
    RAISE EXCEPTION 'Tabelle anhang ist nicht leer – Migration 008 erwartet den unbenutzten Platzhalter aus 001';
  END IF;
END $$;

DROP TABLE anhang;

CREATE TABLE anhang (
  id                 uuid PRIMARY KEY,
  eintrag_id         uuid NOT NULL REFERENCES eintrag(id) ON DELETE CASCADE,
  tresor_id          uuid NOT NULL REFERENCES tresor(id) ON DELETE CASCADE,
  kopf               bytea NOT NULL CHECK (length(kopf) BETWEEN 41 AND 4096),
  schluessel_version integer NOT NULL CHECK (schluessel_version >= 1),
  inhalt             bytea NOT NULL CHECK (length(inhalt) >= 41),
  groesse            integer GENERATED ALWAYS AS (length(inhalt)) STORED,
  erstellt           timestamptz NOT NULL DEFAULT now(),
  erstellt_von       uuid REFERENCES konto(id),
  geloescht          timestamptz,
  geloescht_von      uuid REFERENCES konto(id),
  neu_verschluesseln boolean NOT NULL DEFAULT false
);
CREATE INDEX anhang_eintrag ON anhang (eintrag_id);
CREATE INDEX anhang_tresor ON anhang (tresor_id);
CREATE INDEX anhang_papierkorb ON anhang (geloescht) WHERE geloescht IS NOT NULL;
-- Grosse Umschläge nicht noch einmal komprimieren lassen (Chiffrat ist Zufall).
ALTER TABLE anhang ALTER COLUMN inhalt SET STORAGE EXTERNAL;
