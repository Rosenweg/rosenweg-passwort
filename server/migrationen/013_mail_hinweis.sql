-- SPDX-License-Identifier: GPL-3.0-or-later
-- Mail-Hinweis bei offenen Bestätigungen (0.8.8, lib/mailhinweis.js): Die Admins bekommen eine
-- kurze Mail «Im Passwort-Manager wartet eine Bestätigung» – ohne Prüfcode, ohne Tresornamen.

-- Admins können sich in der App abmelden (Einstellungen). Gilt nur, solange konto.admin.
ALTER TABLE konto ADD COLUMN mail_hinweis boolean NOT NULL DEFAULT true;

-- Was schon gemeldet ist, je offener Bestätigung (eine Zeile je bestaetigung.konto_id):
-- erste Mail beim Entstehen, dann höchstens 3 Erinnerungen (nach 24 h, dann alle 3 Tage).
-- Die Zeile verschwindet, sobald die Bestätigung erledigt (bestätigt oder widerrufen) ist;
-- eine neue Anfrage danach meldet wieder von vorn.
CREATE TABLE mail_hinweis_stand (
  konto_id          uuid PRIMARY KEY REFERENCES bestaetigung(konto_id) ON DELETE CASCADE,
  erste             timestamptz NOT NULL,
  letzte            timestamptz NOT NULL,
  erinnerungen      integer NOT NULL DEFAULT 0 CHECK (erinnerungen >= 0)
);

CREATE FUNCTION mail_hinweis_erledigt() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.bestaetigt IS NOT NULL OR NEW.widerrufen IS NOT NULL THEN
    DELETE FROM mail_hinweis_stand WHERE konto_id = NEW.konto_id;
  END IF;
  RETURN NULL;
END $$;
CREATE TRIGGER bestaetigung_mail_hinweis AFTER UPDATE ON bestaetigung
  FOR EACH ROW EXECUTE FUNCTION mail_hinweis_erledigt();
