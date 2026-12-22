// SPDX-License-Identifier: GPL-3.0-or-later
//
// Anhänge an Einträgen (Etappe 4b): hochladen, auflisten, herunterladen,
// Papierkorb (30 Tage, danach räumt der Server auf), neu verschlüsseln nach
// dem Entfernen eines Mitglieds; Teil des Schlüsselwechsels.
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

const SPALTEN = 'id, eintrag_id, kopf, schluessel_version, groesse, erstellt, erstellt_von, geloescht, neu_verschluesseln';

const anhangJson = (a, b64) => ({
  id: a.id,
  eintragId: a.eintrag_id,
  kopf: b64(a.kopf),
  schluesselVersion: a.schluessel_version,
  groesse: a.groesse,
  erstellt: a.erstellt,
  erstelltVon: a.erstellt_von,
  geloescht: a.geloescht,
  neuVerschluesseln: a.neu_verschluesseln,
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
async function wechselPruefen(db, tresorId, liste, { verwerfen = [] } = {}) {
  const { rows } = await db.query('SELECT id FROM anhang WHERE tresor_id = $1 FOR UPDATE', [tresorId]);
  // Verworfene (unlesbare) Köpfe zählen wie neue (P4-4); sie werden danach gelöscht.
  const soll = new Set(rows.map((r) => r.id));
  const ist = [...(liste || []).map((a) => a.id), ...verwerfen];
  if (soll.size !== ist.length || new Set(ist).size !== ist.length || ist.some((id) => !soll.has(id))) {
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

/**
 * Nach dem Entfernen von Mitgliedern (im Schlüsselwechsel, vor wechselSchreiben): alle
 * Anhänge mit einer älteren Schlüsselversion als [neu] kannte ein Entfernter samt
 * Dateischlüssel. Markieren, damit sie neu verschlüsselt werden. Liefert die Zahl.
 */
async function nachEntfernenMarkieren(db, tresorId, neu) {
  const r = await db.query('UPDATE anhang SET neu_verschluesseln = true WHERE tresor_id = $1 AND schluessel_version < $2', [tresorId, neu]);
  return r.rowCount;
}

// ───── Papierkorb aufräumen ─────

/** Anhänge, die länger als [tage] im Papierkorb liegen, endgültig löschen. Liefert die Zahl. */
async function aufraeumen(pool, protokoll, tage) {
  return transaktion(pool, async (db) => {
    const { rows } = await db.query(
      `DELETE FROM anhang WHERE geloescht < now() - make_interval(days => $1)
       RETURNING id, tresor_id, eintrag_id`, [tage]);
    for (const e of new Set(rows.map((r) => r.eintrag_id))) await eintragAnstossen(db, e);
    for (const r of rows) {
      await protokoll(db, null, 'anhang_endgueltig_geloescht', { tresor: r.tresor_id, eintrag: r.eintrag_id }, { anhang: r.id, grund: 'papierkorb_abgelaufen' });
    }
    return rows.length;
  });
}

/** Stündlich aufräumen (und gleich beim Start). */
function aufraeumer({ pool, protokoll, tage, log = console }) {
  let timer = null;
  const einmal = () => aufraeumen(pool, protokoll, tage)
    .then((n) => n && log.log(`Anhänge: ${n} aus dem Papierkorb endgültig gelöscht`))
    .catch((e) => log.error(`Anhänge aufräumen: ${e.message}`));
  return {
    starten() { einmal(); timer = setInterval(einmal, 3600_000); timer.unref?.(); },
    stoppen() { if (timer) clearInterval(timer); timer = null; },
  };
}

// ───── Routen ─────

function einbinden(api, h) {
  const { pool, asynchron, mitglied, protokoll, b64, config } = h;
  const maxBytes = config.anhangMaxBytes;
  const quote = config.anhangQuoteBytes;
  const maxInhalt = inhaltMax(maxBytes);
  const roh = express.raw({ type: () => true, limit: 4 + KOPF_MAX + maxInhalt });

  const tage = config.anhangPapierkorbTage;
  const grenzen = (belegt) => ({ belegt, quote, max: maxBytes });

  /** Belegt im Tresor (auch Papierkorb) und nicht gelöschte Anhänge an [eintragId]. */
  async function stand(db, tresorId, eintragId) {
    const { rows: [z] } = await db.query(
      `SELECT COALESCE(sum(groesse), 0)::bigint AS belegt,
              count(*) FILTER (WHERE eintrag_id = $2 AND geloescht IS NULL)::int AS am_eintrag
         FROM anhang WHERE tresor_id = $1`, [tresorId, eintragId]);
    return { belegt: Number(z.belegt), amEintrag: z.am_eintrag };
  }

  // Alle Anhänge eines Tresors (oder eines Eintrags: ?eintrag=…), nur Köpfe.
  api.get('/tresore/:tresor/anhaenge', asynchron(async (req, res) => {
    const m = await mitglied(req, res);
    if (!m) return;
    const eintrag = req.query.eintrag === undefined ? null : P.uuid(req.query.eintrag, 'eintrag');
    const { rows } = await pool.query(
      `SELECT ${SPALTEN} FROM anhang
        WHERE tresor_id = $1 AND ($2::uuid IS NULL OR eintrag_id = $2) ORDER BY erstellt, id`, [m.tresorId, eintrag]);
    const { rows: [z] } = await pool.query('SELECT COALESCE(sum(groesse), 0)::bigint AS belegt FROM anhang WHERE tresor_id = $1', [m.tresorId]);
    res.json({ anhaenge: rows.map((a) => anhangJson(a, b64)), ...grenzen(Number(z.belegt)), papierkorbTage: tage });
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
      const { belegt, amEintrag } = await stand(db, m.tresorId, eintragId);
      if (amEintrag >= JE_EINTRAG) return antwort(409, { fehler: 'zu_viele', max: JE_EINTRAG });
      if (belegt + kopf.length + inhalt.length > quote) return antwort(413, { fehler: 'quote', ...grenzen(belegt) });
      const r = await db.query(
        `INSERT INTO anhang (id, eintrag_id, tresor_id, kopf, schluessel_version, inhalt, erstellt_von)
         VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (id) DO NOTHING
         RETURNING ${SPALTEN}`,
        [id, eintragId, m.tresorId, kopf, sv, inhalt, m.konto.id]);
      if (!r.rowCount) return antwort(409, { fehler: 'id_vergeben' });
      await eintragAnstossen(db, eintragId);
      await protokoll(db, m.konto.id, 'anhang_angelegt', { tresor: m.tresorId, eintrag: eintragId }, { anhang: id, groesse: inhalt.length });
      return antwort(201, { ...anhangJson(r.rows[0], b64), ...grenzen(belegt + kopf.length + inhalt.length) });
    });
    if (a) res.status(a.status).json(a.body);
  }));

  // Löschen: Rolle Bearbeiten/Verwalten (auch an Einträgen im Papierkorb). Zuerst in den
  // Papierkorb; ?endgueltig=1 löscht einen Anhang, der schon im Papierkorb liegt.
  api.delete('/tresore/:tresor/anhaenge/:id', asynchron(async (req, res) => {
    const id = P.uuid(req.params.id, 'id');
    const endgueltig = req.query.endgueltig === '1';
    // Am geteilten Telefon (Token der Anlage) nur in den Papierkorb, wie bei Einträgen.
    if (endgueltig && req.nutzer?.geteilt) return res.status(403).json({ fehler: 'nicht_am_geteilten_telefon' });
    const a = await transaktion(pool, async (db) => {
      const m = await mitglied(req, res, db, { schreiben: true });
      if (!m) return null;
      const { rows: [x] } = await db.query('SELECT eintrag_id, geloescht FROM anhang WHERE id = $1 AND tresor_id = $2 FOR UPDATE', [id, m.tresorId]);
      if (!x) return antwort(404, { fehler: 'unbekannt' });
      const ids = { tresor: m.tresorId, eintrag: x.eintrag_id };
      if (endgueltig) {
        if (!x.geloescht) return antwort(409, { fehler: 'nicht_im_papierkorb' });
        await db.query('DELETE FROM anhang WHERE id = $1', [id]);
        await protokoll(db, m.konto.id, 'anhang_endgueltig_geloescht', ids, { anhang: id });
      } else {
        if (x.geloescht) return antwort(200, { ok: true, geloescht: x.geloescht });
        const { rows: [g] } = await db.query('UPDATE anhang SET geloescht = now(), geloescht_von = $2 WHERE id = $1 RETURNING geloescht', [id, m.konto.id]);
        await protokoll(db, m.konto.id, 'anhang_geloescht', ids, { anhang: id });
        await eintragAnstossen(db, x.eintrag_id);
        return antwort(200, { ok: true, geloescht: g.geloescht });
      }
      await eintragAnstossen(db, x.eintrag_id);
      return antwort(200, { ok: true });
    });
    if (a) res.status(a.status).json(a.body);
  }));

  // Aus dem Papierkorb zurückholen: Rolle Bearbeiten/Verwalten, Eintrag nicht im Papierkorb.
  api.post('/tresore/:tresor/anhaenge/:id/wiederherstellen', asynchron(async (req, res) => {
    const id = P.uuid(req.params.id, 'id');
    const a = await transaktion(pool, async (db) => {
      const m = await mitglied(req, res, db, { schreiben: true });
      if (!m) return null;
      await db.query("SELECT pg_advisory_xact_lock(hashtext('anhang:' || $1))", [m.tresorId]);
      const { rows: [x] } = await db.query(
        `SELECT a.eintrag_id, a.geloescht, e.geloescht AS eintrag_geloescht FROM anhang a JOIN eintrag e ON e.id = a.eintrag_id
          WHERE a.id = $1 AND a.tresor_id = $2 FOR UPDATE OF a`, [id, m.tresorId]);
      if (!x) return antwort(404, { fehler: 'unbekannt' });
      if (!x.geloescht) return antwort(200, { ok: true });
      if (x.eintrag_geloescht) return antwort(409, { fehler: 'geloescht' });
      const { amEintrag } = await stand(db, m.tresorId, x.eintrag_id);
      if (amEintrag >= JE_EINTRAG) return antwort(409, { fehler: 'zu_viele', max: JE_EINTRAG });
      await db.query('UPDATE anhang SET geloescht = NULL, geloescht_von = NULL WHERE id = $1', [id]);
      await eintragAnstossen(db, x.eintrag_id);
      await protokoll(db, m.konto.id, 'anhang_wiederhergestellt', { tresor: m.tresorId, eintrag: x.eintrag_id }, { anhang: id });
      return antwort(200, { ok: true });
    });
    if (a) res.status(a.status).json(a.body);
  }));

  // Neu verschlüsseln (nach dem Entfernen eines Mitglieds): neuer Anhang [id] mit neuem
  // Dateischlüssel ersetzt [alt] in einer Transaktion (gleicher Eintrag, gleicher Stand im
  // Papierkorb). Body wie beim Hochladen. Geht auch an Einträgen im Papierkorb.
  api.post('/tresore/:tresor/anhaenge/:alt/ersetzen/:id', roh, asynchron(async (req, res) => {
    const altId = P.uuid(req.params.alt, 'alt');
    const id = P.uuid(req.params.id, 'id');
    const sv = P.ganzzahl(Number(req.query.schluesselVersion), 'schluesselVersion', { min: 1 });
    const { kopf, inhalt } = rohLesen(req.body, maxInhalt);
    const a = await transaktion(pool, async (db) => {
      const m = await mitglied(req, res, db, { schreiben: true });
      if (!m) return null;
      if (sv !== m.schluesselVersion) return antwort(409, { fehler: 'schluessel_veraltet', schluesselVersion: m.schluesselVersion });
      await db.query("SELECT pg_advisory_xact_lock(hashtext('anhang:' || $1))", [m.tresorId]);
      const { rows: [x] } = await db.query(
        'SELECT eintrag_id, groesse, geloescht, geloescht_von, neu_verschluesseln FROM anhang WHERE id = $1 AND tresor_id = $2 FOR UPDATE', [altId, m.tresorId]);
      if (!x) return antwort(404, { fehler: 'unbekannt' });
      // Ersetzen nur, was ein Schlüsselwechsel mit Entfernten markiert hat (sonst wäre es ein
      // Weg, Anhänge an der Versionsprüfung des Eintrags vorbei auszutauschen).
      if (!x.neu_verschluesseln) return antwort(409, { fehler: 'nicht_markiert' });
      const { belegt } = await stand(db, m.tresorId, x.eintrag_id);
      const neuGroesse = kopf.length + inhalt.length;
      if (belegt - x.groesse + neuGroesse > quote) return antwort(413, { fehler: 'quote', ...grenzen(belegt) });
      const r = await db.query(
        `INSERT INTO anhang (id, eintrag_id, tresor_id, kopf, schluessel_version, inhalt, erstellt_von, geloescht, geloescht_von)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT (id) DO NOTHING
         RETURNING ${SPALTEN}`,
        [id, x.eintrag_id, m.tresorId, kopf, sv, inhalt, m.konto.id, x.geloescht, x.geloescht_von]);
      if (!r.rowCount) return antwort(409, { fehler: 'id_vergeben' });
      await db.query('DELETE FROM anhang WHERE id = $1', [altId]);
      await eintragAnstossen(db, x.eintrag_id);
      await protokoll(db, m.konto.id, 'anhang_neu_verschluesselt', { tresor: m.tresorId, eintrag: x.eintrag_id }, { anhang: id, alt: altId });
      return antwort(201, { ...anhangJson(r.rows[0], b64), ...grenzen(belegt - x.groesse + neuGroesse) });
    });
    if (a) res.status(a.status).json(a.body);
  }));
}

module.exports = {
  einbinden, wechselLesen, wechselPruefen, wechselSchreiben, nachEntfernenMarkieren, aufraeumen, aufraeumer,
  inhaltMax, BLOCK, KOPF_MAX, JE_EINTRAG,
};
