-- SPDX-License-Identifier: GPL-3.0-or-later
-- Achte Prüfung 12/2026 (A1): Widerruf einer Bestätigung nur mit frischer Anmeldung und
-- Signatur des Admins (docs/krypto.md, «Widerruf und Rücknahme»), Rücknahme eines Widerrufs
-- (nur Tresor-Dienst) ebenso. Der Server speichert Zeit (Text, wie signiert) und Signatur;
-- der Tresor-Dienst prüft sie selbst gegen seine verankerten Admin-Schlüssel.
ALTER TABLE bestaetigung
  ADD COLUMN widerruf_zeit      text,
  ADD COLUMN widerruf_signatur  bytea CHECK (widerruf_signatur IS NULL OR length(widerruf_signatur) = 64),
  ADD COLUMN zurueck            timestamptz,
  ADD COLUMN zurueck_von        uuid REFERENCES konto(id),
  ADD COLUMN zurueck_zeit       text,
  ADD COLUMN zurueck_signatur   bytea CHECK (zurueck_signatur IS NULL OR length(zurueck_signatur) = 64);
