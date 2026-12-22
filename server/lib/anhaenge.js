// SPDX-License-Identifier: GPL-3.0-or-later
//
// Anhänge an Einträgen (Etappe 4b): hochladen, auflisten, herunterladen,
// löschen; Teil des Schlüsselwechsels.
//
// Der Server sieht nur zwei Umschläge je Anhang (docs/krypto.md, «Anhänge»):
// den Kopf (Dateischlüssel, Name, Typ; mit dem Tresorschlüssel verschlüsselt)
// und den Inhalt (die Datei, mit dem eigenen Dateischlüssel). Er prüft nur
// Rollen wie bei Einträgen, Schlüsselversion, Grössen und die Quote.
//
// Hochladen geht nicht als JSON (Base64 wäre ein Drittel grösser), sondern
// roh: Body = Länge des Kopfs (u32, Big Endian) ‖ Kopf ‖ Inhalt. Der Parser
// dafür hängt an der Route selbst, liest also erst nach der Anmeldung.
'use strict';
const express = require('express');
const P = require('./pruefen');
const { transaktion } = require('./db');

const UMSCHLAG_MIN = 1 + 24 + 16;
const KOPF_MAX = 4096;
/** Auffüllung des Inhalts (sodium_pad), wie in der App. */
const BLOCK = 4096;
/** Höchstens so viele Anhänge an einem Eintrag. */
const JE_EINTRAG = 20;

/** Grösster zulässiger Inhalt für [maxBytes] Klartext: aufgefüllt plus Umschlag. */
const inhaltMax = (maxBytes) => (Math.floor(maxBytes / BLOCK) + 1) * BLOCK + UMSCHLAG_MIN;

const antwort = (status, body) => ({ status, body });

/** Rohen Body zerlegen: u32 Kopflänge ‖ Kopf ‖ Inhalt. */
function rohLesen(body, maxInhalt) {
  if (!Buffer.isBuffer(body) || body.length < 4) throw new P.EingabeFehler('body', 'kein_anhang');
  const n = body.readUInt32BE(0);
  if (n < UMSCHLAG_MIN || n > KOPF_MAX || body.length < 4 + n) throw new P.EingabeFehler('kopf', 'laenge');
  const kopf = body.subarray(4, 4 + n);
  const inhalt = body.subarray(4 + n);
  if (kopf[0] !== 1) throw new P.EingabeFehler('kopf', 'formatversion');
  if (inhalt.length < UMSCHLAG_MIN || inhalt.length > maxInhalt) throw new P.EingabeFehler('inhalt', 'laenge');
  if (inhalt[0] !== 1) throw new P.EingabeFehler('inhalt', 'formatversion');
  // Kopien: der Puffer des Parsers bleibt so nicht an den Zeilen hängen.
  return { kopf: Buffer.from(kopf), inhalt: Buffer.from(inhalt) };
}

const anhangJson = (a, b64) => ({
  id: a.id,
  eintragId: a.eintrag_id,
  kopf: b64(a.kopf),
  schluesselVersion: a.schluessel_version,
  groesse: a.groesse,
  erstellt: a.erstellt,
  erstelltVon: a.erstellt_von,
});

/** Änderungszähler des Eintrags hochzählen: Signal e:<tresor> und Sync wie bei jeder Änderung. */
async function eintragAnstossen(db, eintragId) {
  await db.query("UPDATE eintrag SET aenderung = nextval('aenderung_seq') WHERE id = $1", [eintragId]);
}

// ───── Schlüsselwechsel (lib/gruppen.js) ─────

/** «anhaenge» aus dem Body des Schlüsselwechsels: [{id, kopf}]; fehlt es, null (ältere Apps). */
function wechselLesen(b) {
  if (b.anhaenge === undefined) return null;
  if (!Array.isArray(b.anhaenge) || b.anhaenge.length > 100000) throw new P.EingabeFehler('anhaenge');
  return b.anhaenge.map((a, i) => ({
    id: P.uuid(a?.id, `anhaenge.${i}.id`),
    kopf: P.umschlag(a?.kopf, `anhaenge.${i}.kopf`, KOPF_MAX),
  }));
}

/**
 * Vor dem Schreiben prüfen (die Transaktion darf danach nichts mehr abweisen):
 * jeder Anhang des Tresors genau einmal mit neuem Kopf. Liefert eine Antwort
 * 409, wenn nicht; sonst null.
 */
async function wechselPruefen(db, tresorId, liste) {
  const { rows } = await db.query('SELECT id FROM anhang WHERE tresor_id = $1 FOR UPDATE', [tresorId]);
  const soll = new Set(rows.map((r) => r.id));
  const ist = liste || [];
  if (soll.size !== ist.length || new Set(ist.map((a) => a.id)).size !== ist.length || ist.some((a) => !soll.has(a.id))) {
    return antwort(409, { fehler: 'anhaenge_geaendert', anhaenge: soll.size });
  }
  return null;
}

/** Neue Köpfe speichern (nach [wechselPruefen]); die Inhalte bleiben, wie sie sind. */
async function wechselSchreiben(db, tresorId, liste, neuVersion) {
  for (const a of liste || []) {
    await db.query('UPDATE anhang SET kopf = $3, schluessel_version = $4 WHERE id = $1 AND tresor_id = $2', [a.id, tresorId, a.kopf, neuVersion]);
  }
}

// ───── Routen ─────

function einbinden(api, h) {
  const { pool, asynchron, mitglied, protokoll, b64, config } = h;
  const maxBytes = config.anhangMaxBytes;
  const quote = config.anhangQuoteBytes;
  const maxInhalt = inhaltMax(maxBytes);
  const roh = express.raw({ type: () => true, limit: 4 + KOPF_MAX + maxInhalt });

  const grenzen = (belegt) => ({ belegt, quote, max: maxBytes });

  // Alle Anhänge eines Tresors (oder eines Eintrags: ?eintrag=…), nur Köpfe.
  api.get('/tresore/:tresor/anhaenge', asynchron(async (req, res) => {
    const m = await mitglied(req, res);
    if (!m) return;
    const eintrag = req.query.eintrag === undefined ? null : P.uuid(req.query.eintrag, 'eintrag');
    const { rows } = await pool.query(
      `SELECT id, eintrag_id, kopf, schluessel_version, groesse, erstellt, erstellt_von FROM anhang
        WHERE tresor_id = $1 AND ($2::uuid IS NULL OR eintrag_id = $2) ORDER BY erstellt, id`, [m.tresorId, eintrag]);
    const { rows: [z] } = await pool.query('SELECT COALESCE(sum(groesse), 0)::bigint AS belegt FROM anhang WHERE tresor_id = $1', [m.tresorId]);
    res.json({ anhaenge: rows.map((a) => anhangJson(a, b64)), ...grenzen(Number(z.belegt)) });
  }));

  // Inhalt herunterladen (roh).
  api.get('/tresore/:tresor/anhaenge/:id', asynchron(async (req, res) => {
    const m = await mitglied(req, res);
    if (!m) return;
    const id = P.uuid(req.params.id, 'id');
    const { rows: [a] } = await pool.query('SELECT inhalt FROM anhang WHERE id = $1 AND tresor_id = $2', [id, m.tresorId]);
    if (!a) return res.status(404).json({ fehler: 'unbekannt' });
    res.set('Content-Type', 'application/octet-stream');
    res.send(a.inhalt);
  }));

  // Hochladen: Rolle Bearbeiten/Verwalten, Eintrag nicht im Papierkorb, aktuelle Schlüsselversion, Quote.
  api.post('/tresore/:tresor/eintraege/:eintrag/anhaenge/:id', roh, asynchron(async (req, res) => {
    const eintragId = P.uuid(req.params.eintrag, 'eintrag');
    const id = P.uuid(req.params.id, 'id');
    const sv = P.ganzzahl(Number(req.query.schluesselVersion), 'schluesselVersion', { min: 1 });
    const { kopf, inhalt } = rohLesen(req.body, maxInhalt);
    const a = await transaktion(pool, async (db) => {
      const m = await mitglied(req, res, db, { schreiben: true });
      if (!m) return null;
      if (sv !== m.schluesselVersion) return antwort(409, { fehler: 'schluessel_veraltet', schluesselVersion: m.schluesselVersion });
      // Gleichzeitiges Hochladen in denselben Tresor nacheinander (Quote).
      await db.query("SELECT pg_advisory_xact_lock(hashtext('anhang:' || $1))", [m.tresorId]);
      const { rows: [e] } = await db.query('SELECT id, geloescht FROM eintrag WHERE id = $1 AND tresor_id = $2', [eintragId, m.tresorId]);
      if (!e) return antwort(404, { fehler: 'unbekannt' });
      if (e.geloescht) return antwort(409, { fehler: 'geloescht' });
      const { rows: [z] } = await db.query(
        `SELECT COALESCE(sum(groesse), 0)::bigint AS belegt, count(*) FILTER (WHERE eintrag_id = $2)::int AS am_eintrag
           FROM anhang WHERE tresor_id = $1`, [m.tresorId, eintragId]);
      const belegt = Number(z.belegt);
      if (z.am_eintrag >= JE_EINTRAG) return antwort(409, { fehler: 'zu_viele', max: JE_EINTRAG });
      if (belegt + inhalt.length > quote) return antwort(413, { fehler: 'quote', ...grenzen(belegt) });
      const r = await db.query(
        `INSERT INTO anhang (id, eintrag_id, tresor_id, kopf, schluessel_version, inhalt, erstellt_von)
         VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (id) DO NOTHING
         RETURNING id, eintrag_id, kopf, schluessel_version, groesse, erstellt, erstellt_von`,
        [id, eintragId, m.tresorId, kopf, sv, inhalt, m.konto.id]);
      if (!r.rowCount) return antwort(409, { fehler: 'id_vergeben' });
      await eintragAnstossen(db, eintragId);
      await protokoll(db, m.konto.id, 'anhang_angelegt', { tresor: m.tresorId, eintrag: eintragId }, { anhang: id, groesse: inhalt.length });
      return antwort(201, { ...anhangJson(r.rows[0], b64), ...grenzen(belegt + inhalt.length) });
    });
    if (a) res.status(a.status).json(a.body);
  }));

  // Löschen: Rolle Bearbeiten/Verwalten (auch an Einträgen im Papierkorb).
  api.delete('/tresore/:tresor/anhaenge/:id', asynchron(async (req, res) => {
    const id = P.uuid(req.params.id, 'id');
    const a = await transaktion(pool, async (db) => {
      const m = await mitglied(req, res, db, { schreiben: true });
      if (!m) return null;
      const r = await db.query('DELETE FROM anhang WHERE id = $1 AND tresor_id = $2 RETURNING eintrag_id, groesse', [id, m.tresorId]);
      if (!r.rowCount) return antwort(404, { fehler: 'unbekannt' });
      await eintragAnstossen(db, r.rows[0].eintrag_id);
      await protokoll(db, m.konto.id, 'anhang_geloescht', { tresor: m.tresorId, eintrag: r.rows[0].eintrag_id }, { anhang: id });
      return antwort(200, { ok: true });
    });
    if (a) res.status(a.status).json(a.body);
  }));
}

module.exports = { einbinden, wechselLesen, wechselPruefen, wechselSchreiben, inhaltMax, BLOCK, KOPF_MAX, JE_EINTRAG };
