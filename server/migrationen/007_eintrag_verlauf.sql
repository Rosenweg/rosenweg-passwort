-- SPDX-License-Identifier: GPL-3.0-or-later
-- Frühere Fassungen von Einträgen (Sicherheitsprüfung, M1): Wer nur ein Token
-- hat (z. B. ein abgegriffenes), kann Einträge mit Unsinn überschreiben. Der
-- Server behält darum bei jedem Ändern den bisherigen Umschlag, die letzten 5
-- je Eintrag; die App kann eine frühere Fassung wiederherstellen. Es sind
-- Umschläge wie im Eintrag selbst (mit dem Tresorschlüssel verschlüsselt, AAD
-- mit Eintrags-ID und Schlüsselversion). Beim Schlüsselwechsel fallen sie weg
-- (alter Schlüssel).

CREATE TABLE eintrag_verlauf (
  id                 bigserial PRIMARY KEY,
  eintrag_id         uuid NOT NULL REFERENCES eintrag(id) ON DELETE CASCADE,
  tresor_id          uuid NOT NULL REFERENCES tresor(id) ON DELETE CASCADE,
  version            integer NOT NULL,
  umschlag           bytea NOT NULL,
  schluessel_version integer NOT NULL,
  geaendert          timestamptz NOT NULL,
  geaendert_von      uuid REFERENCES konto(id),
  ersetzt            timestamptz NOT NULL DEFAULT now(),
  ersetzt_von        uuid REFERENCES konto(id),
  UNIQUE (eintrag_id, version)
);
CREATE INDEX eintrag_verlauf_tresor ON eintrag_verlauf (tresor_id);
