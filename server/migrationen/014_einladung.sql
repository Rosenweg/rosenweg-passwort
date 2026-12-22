-- SPDX-License-Identifier: GPL-3.0-or-later
-- Achte Prüfung 12/2026 (G1/G2). 013 ist für den Mail-Hinweis vergeben.
--
-- Einladung: Wer ein Mitglied hinzufügt, signiert mit seinem Kontoschlüssel
-- 'rwpw1|einladung|<tresor>|<konto>|<rolle>|<zeit>' ‖ box ‖ sign (docs/krypto.md).
-- Der Server speichert sie nur ({von, rolle, zeit, signatur}); die Apps prüfen sie
-- selbst und schalten ohne gültige Einladung niemanden automatisch frei.
ALTER TABLE mitglied ADD COLUMN einladung jsonb;

-- Zugang zur Vorversion (G2): Beim Schlüsselwechsel bleibt der bisherige Zugang jedes
-- Mitglieds hier stehen. Damit kann eine App prüfen, ob der Aussteller einer neuen
-- Schlüsselversion selbst einen von ihr vertrauten Zugang zur Vorversion hatte.
-- Signiert, nicht geheim (versiegelt an den Empfänger).
ALTER TABLE mitglied ADD COLUMN vorher_version integer;
ALTER TABLE mitglied ADD COLUMN vorher_von uuid;
ALTER TABLE mitglied ADD COLUMN vorher_versiegelt bytea;
ALTER TABLE mitglied ADD COLUMN vorher_signatur bytea;
ALTER TABLE mitglied ADD COLUMN vorher_bindung bytea;
