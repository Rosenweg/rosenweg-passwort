-- Rosenweg-Passwortmanager: Gruppentresore (Etappe 2). Nur vorwärts.
--
-- Neu: Ablage je Konto (bekannte Schlüssel, verschlüsselt), entfernte
-- Mitglieder bis zum Schlüsselwechsel, Stand des AD-Abgleichs.

-- Private Ablage des Kontos: Liste der bekannten öffentlichen Schlüssel
-- anderer Personen (Prüfcode bestätigt ja/nein). Nur der Client kann sie lesen;
-- «ablage_version» verhindert, dass zwei Geräte sich gegenseitig überschreiben.
ALTER TABLE konto ADD COLUMN ablage_umschlag bytea;
ALTER TABLE konto ADD COLUMN ablage_version integer NOT NULL DEFAULT 0 CHECK (ablage_version >= 0);

-- Entfernte Mitglieder, deren Tresorschlüssel noch gewechselt werden muss.
-- Die Zeilen verschwinden beim Schlüsselwechsel; das Protokoll behält sie.
-- «entfernt_von» NULL = AD-Abgleich oder Kontorücksetzung.
CREATE TABLE tresor_entfernt (
  tresor_id         uuid NOT NULL REFERENCES tresor(id) ON DELETE CASCADE,
  konto_id          uuid NOT NULL REFERENCES konto(id),
  entfernt          timestamptz NOT NULL DEFAULT now(),
  entfernt_von      uuid REFERENCES konto(id),
  grund             text NOT NULL CHECK (grund IN ('entfernt', 'ausgetreten', 'ad_gruppe', 'ad_konto', 'zurueckgesetzt')),
  schluessel_version integer NOT NULL,
  PRIMARY KEY (tresor_id, konto_id, entfernt)
);
CREATE INDEX tresor_entfernt_tresor ON tresor_entfernt (tresor_id);

-- AD-Gruppen werden ohne Gross/Klein verglichen (authentik: «Präsident»).
CREATE INDEX tresor_ad_gruppe ON tresor (lower(ad_gruppe)) WHERE art = 'ad';

-- Protokoll: Einträge des AD-Abgleichs haben kein Konto.
CREATE INDEX protokoll_zeit ON protokoll (zeit DESC);
