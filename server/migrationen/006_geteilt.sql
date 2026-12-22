-- SPDX-License-Identifier: GPL-3.0-or-later
-- Geteilte Telefone (Etappe 3e): je Person und Telefon ein Gerät der Art
-- «geteilt». «umschlag» ist die äussere Hülle (AES-GCM mit einem Schlüssel im
-- Android-Keystore des Telefons), darin das Kontogeheimnis, verschlüsselt mit
-- einem Schlüssel aus PIN (Argon2id) und Serverhälfte. Die Serverhälfte gibt
-- der Server nur gegen den PIN-Nachweis heraus; nach PIN_VERSUCHE falschen
-- Versuchen erst wieder nach einer frischen authentik-Anmeldung.

ALTER TABLE geraet DROP CONSTRAINT geraet_server_haelfte;
ALTER TABLE geraet ADD CONSTRAINT geraet_server_haelfte CHECK ((art IN ('konto', 'geteilt')) = (server_haelfte IS NOT NULL));

-- Argon2id-Parameter der PIN (kein Geheimnis) und SHA-256 des PIN-Nachweises
-- (crypto_kdf aus dem PIN-Schlüssel, unabhängig vom Teil, der entschlüsselt).
ALTER TABLE geraet ADD COLUMN pin_salz bytea CHECK (pin_salz IS NULL OR length(pin_salz) = 16);
ALTER TABLE geraet ADD COLUMN pin_ops integer CHECK (pin_ops IS NULL OR pin_ops BETWEEN 1 AND 20);
ALTER TABLE geraet ADD COLUMN pin_mem bigint CHECK (pin_mem IS NULL OR pin_mem >= 8192);
ALTER TABLE geraet ADD COLUMN pin_nachweis bytea CHECK (pin_nachweis IS NULL OR length(pin_nachweis) = 32);
-- Fehlversuche seit dem letzten Erfolg; gesperrt = seit wann (NULL = offen).
ALTER TABLE geraet ADD COLUMN pin_fehler integer NOT NULL DEFAULT 0 CHECK (pin_fehler >= 0);
ALTER TABLE geraet ADD COLUMN pin_gesperrt timestamptz;
ALTER TABLE geraet ADD CONSTRAINT geraet_pin CHECK (
  (art = 'geteilt') = (pin_salz IS NOT NULL AND pin_ops IS NOT NULL AND pin_mem IS NOT NULL AND pin_nachweis IS NOT NULL));

-- Je Konto und Telefon höchstens ein Gerät «geteilt».
CREATE UNIQUE INDEX geraet_geteilt_telefon ON geraet (konto_id, telefon_kennung) WHERE art = 'geteilt';
