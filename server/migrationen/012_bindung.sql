-- SPDX-License-Identifier: GPL-3.0-or-later
-- Sechste Prüfung 12/2026: Bindung Konto → Person durch authentik.
-- ID-Token von authentik, dessen nonce Konto-ID und Schlüssel nennt (server/lib/bindung.js).
-- Der Server speichert es nur; Tresor-Dienst und Admin-Apps prüfen es selbst. Signiert,
-- nicht geheim (kein Access- oder Refresh-Token).
ALTER TABLE konto ADD COLUMN bindung_token text;
