-- Rosenweg-Passwortmanager: Signale an die Geräte und den Tresor-Dienst (Etappe 3d). Nur vorwärts.
--
-- Ändert sich etwas, das ein Gerät wissen muss (Einträge, Mitgliedschaft,
-- Schlüsselwechsel, Freigabe-Anfrage eines neuen Geräts, Bestätigung des
-- Tresor-Dienstes), meldet die Datenbank es selbst per NOTIFY – erst beim
-- COMMIT, und gleiche Meldungen einer Transaktion nur einmal (ein
-- Schlüsselwechsel mit 500 Einträgen gibt ein Signal). Der Server
-- (lib/signale.js) macht daraus «Tresor X hat Stand Y» bzw. «Freigabe wartet»
-- und schickt es an die betroffenen Geräte: Server-Sent Events, FCM, MQTT.
-- Inhalte stehen nie darin, nur IDs und Zähler.
--
-- Kanal passwort_signal, Nutzlast «<art>:<uuid>»:
--   e:<tresor>   Eintrag neu, geändert, gelöscht, wiederhergestellt
--   t:<tresor>   Tresor (Name, Schlüsselversion, AD-Gruppe) oder Mitglieder geändert
--   k:<konto>    Konto ist aus einem Tresor entfernt worden
--   f:<konto>    Freigabe-Anfrage eines neuen Geräts angelegt, beantwortet, gelöscht
--   b:<konto>    Bestätigung (Tresor-Dienst, geänderter Schlüssel) angefragt, erteilt, widerrufen
--   d:<id>       für den Tresor-Dienst: Konto eingerichtet, zurückgesetzt oder mit neuen
--                Schlüsseln; verwalteter Tresor angelegt

-- Android-App: Zustell-Kennung der eigenen MQTT-Verbindung (Thema beim
-- Rosenweg-Broker, zustellung/<user_id>/ch.rosenweg4303.passwort). Das
-- FCM-Token hat die Tabelle seit Etappe 1 (fcm_token).
ALTER TABLE geraet ADD COLUMN zustell_thema text
  CHECK (zustell_thema IS NULL OR zustell_thema ~ '^zustellung/[1-9][0-9]{0,9}/ch\.rosenweg4303\.passwort$');
ALTER TABLE geraet ADD COLUMN zustellung_gemeldet timestamptz;

-- Admin des Passwortmanagers zuletzt gesehen (GET /ich): wer Signale über
-- offene Bestätigungen bekommt. Die Rechte prüft der Server weiter je Anfrage.
ALTER TABLE konto ADD COLUMN admin boolean NOT NULL DEFAULT false;

CREATE FUNCTION signal_eintrag() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_notify('passwort_signal', 'e:' || NEW.tresor_id);
  RETURN NULL;
END $$;
CREATE TRIGGER eintrag_signal AFTER INSERT OR UPDATE ON eintrag
  FOR EACH ROW EXECUTE FUNCTION signal_eintrag();

CREATE FUNCTION signal_mitglied() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'DELETE' THEN
    PERFORM pg_notify('passwort_signal', 't:' || OLD.tresor_id);
    PERFORM pg_notify('passwort_signal', 'k:' || OLD.konto_id);
  ELSE
    PERFORM pg_notify('passwort_signal', 't:' || NEW.tresor_id);
  END IF;
  RETURN NULL;
END $$;
CREATE TRIGGER mitglied_signal AFTER INSERT OR UPDATE OR DELETE ON mitglied
  FOR EACH ROW EXECUTE FUNCTION signal_mitglied();

CREATE FUNCTION signal_tresor() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_notify('passwort_signal', 't:' || NEW.id);
  RETURN NULL;
END $$;
CREATE TRIGGER tresor_signal AFTER UPDATE ON tresor
  FOR EACH ROW EXECUTE FUNCTION signal_tresor();

CREATE FUNCTION signal_konto_zeile() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
  z record;
BEGIN
  IF TG_OP = 'DELETE' THEN z := OLD; ELSE z := NEW; END IF;
  PERFORM pg_notify('passwort_signal', TG_ARGV[0] || ':' || z.konto_id);
  RETURN NULL;
END $$;
CREATE TRIGGER freigabe_signal AFTER INSERT OR UPDATE OR DELETE ON freigabe
  FOR EACH ROW EXECUTE FUNCTION signal_konto_zeile('f');
CREATE TRIGGER bestaetigung_signal AFTER INSERT OR UPDATE OR DELETE ON bestaetigung
  FOR EACH ROW EXECUTE FUNCTION signal_konto_zeile('b');

-- Tresor-Dienst: Er wartet sonst auf seinen nächsten Lauf. Mitglieder- und
-- Bestätigungs-Änderungen bekommt er schon über t: und b: (er ist Mitglied
-- der verwalteten Tresore); dazu neue Konten (Person kann freigegeben werden)
-- und neue verwaltete Tresore (einrichten). Nicht bei Ablage oder Admin-Merker.
CREATE FUNCTION signal_dienst() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  PERFORM pg_notify('passwort_signal', 'd:' || NEW.id);
  RETURN NULL;
END $$;
CREATE TRIGGER konto_dienst_signal AFTER INSERT ON konto
  FOR EACH ROW EXECUTE FUNCTION signal_dienst();
CREATE TRIGGER konto_dienst_signal_neu AFTER UPDATE OF box_public, sign_public, ersetzt_durch ON konto
  FOR EACH ROW EXECUTE FUNCTION signal_dienst();
CREATE TRIGGER tresor_dienst_signal AFTER INSERT ON tresor
  FOR EACH ROW WHEN (NEW.art = 'verwaltet') EXECUTE FUNCTION signal_dienst();
