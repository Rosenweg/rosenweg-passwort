-- SPDX-License-Identifier: GPL-3.0-or-later
-- Admin-Liste des Tresor-Dienstes (App 0.7.2): Der Dienst veröffentlicht die
-- bei ihm verankerten Admin-Schlüssel (N4), signiert mit seinem Dienstschlüssel.
-- Die App eines Admins prüft die Signatur gegen den eingebauten Dienstschlüssel
-- (N2) und vergleicht ihren eigenen Schlüssel selbst – ohne Ablesen von Prüfcodes.
-- Eine Zeile je Dienst-Konto (ein neuer Dienstschlüssel beginnt eine neue Liste).
-- inhalt = {dienstKonto, version, zeit, admins: [{sub, kontoId, box, sign}]}
-- (box/sign base64) genau so, wie der Dienst sie signiert hat.
CREATE TABLE dienst_admin_liste (
  dienst_konto  uuid PRIMARY KEY REFERENCES konto(id) ON DELETE CASCADE,
  version       integer NOT NULL CHECK (version >= 1),
  inhalt        jsonb NOT NULL,
  signatur      bytea NOT NULL CHECK (length(signatur) = 64),
  gespeichert   timestamptz NOT NULL DEFAULT now()
);
