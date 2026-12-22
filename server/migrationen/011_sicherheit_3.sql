-- SPDX-License-Identifier: GPL-3.0-or-later
-- Dritte Sicherheitsprüfung (12/2026). (010 ist für die signierte Admin-Liste
-- reserviert.)
--
-- Quote: Die Grösse eines Anhangs zählt den Kopf mit (bis 4 KiB je Anhang),
-- nicht nur den Inhalt.
ALTER TABLE anhang DROP COLUMN groesse;
ALTER TABLE anhang ADD COLUMN groesse integer GENERATED ALWAYS AS (length(inhalt) + length(kopf)) STORED;
