// SPDX-License-Identifier: GPL-3.0-or-later
//
// Entsperren mit dem Rosenweg-Konto.
//
// Konto-Hülle: Je Browser liegt das Kontogeheimnis doppelt eingepackt beim
// Server (geraet.art = 'konto'): innen mit der Serverhälfte (32 Byte Zufall,
// nur hier gespeichert), aussen mit einem nicht exportierbaren Schlüssel, der
// nur im Browser liegt (IndexedDB). Die Serverhälfte gibt der Server nur
// heraus, wenn dieselbe Person sich eben frisch bei authentik angemeldet hat
// (ID-Token mit auth_time und nonce = dieses Gerät). Weder Server noch Gerät
// allein können entschlüsseln.
//
// Freigabe: Ein neues Gerät bekommt das Kontogeheimnis von einem offenen
// Gerät desselben Kontos, versiegelt an einen kurzlebigen Schlüssel. Beide
// zeigen einen Prüfcode, den die Person vergleicht. Der Server leitet nur
// weiter. Ablauf und Format: docs/krypto.md.
'use strict';
const crypto = require('node:crypto');
const P = require('./pruefen');
const { transaktion } = require('./db');
const { AnmeldeFehler } = require('./auth');

/**
 * nonce der Anmeldung zum Entsperren: bindet das ID-Token an dieses Gerät
 * (base64url von SHA-256 über 'rwpw1|konto-entsperren|<geraetId>|<zufall>').
 */
function entsperrenNonce(geraetId, zufall) {
  return crypto.createHash('sha256').update(`rwpw1|konto-entsperren|${geraetId}|${zufall}`).digest('base64url');
}

/**
 * nonce der frischen Anmeldung vor «Konto zurücksetzen»
 * (base64url von SHA-256 über 'rwpw1|konto-zuruecksetzen|<zufall>'); `sub` des
 * ID-Tokens muss die angemeldete Person sein.
 */
function zuruecksetzenNonce(zufall) {
  return crypto.createHash('sha256').update(`rwpw1|konto-zuruecksetzen|${zufall}`).digest('base64url');
}

/** Zusätzliche Sekunden, die eine verbrauchte nonce gemerkt bleibt (Uhren-Spielraum). */
const NONCE_SPIELRAUM_S = 120;

/** Höchstens so viele offene Freigabe-Anfragen je Konto. */
const MAX_OFFENE_FREIGABEN = 5;

const antwort = (status, body) => ({ status, body });

/**
 * Wiederholungsschutz: jede nonce (und damit jedes ID-Token) nur einmal.
 * Merken bis auth_time + Frische (+ Uhren-Spielraum), danach wäre das Token
 * ohnehin abgelehnt. false = schon verwendet.
 */
async function nonceVerbrauchen(db, nonce, authTime, frischSekunden) {
  await db.query('DELETE FROM konto_nonce WHERE ablauf <= now()');
  const { rowCount: neu } = await db.query(
    `INSERT INTO konto_nonce (nonce_hash, ablauf)
     VALUES ($1, to_timestamp($2) + make_interval(secs => $3))
     ON CONFLICT (nonce_hash) DO NOTHING`,
    [crypto.createHash('sha256').update(nonce).digest(), authTime, frischSekunden + NONCE_SPIELRAUM_S]);
  return neu === 1;
}

function einbinden(api, h) {
  const { pool, asynchron, mussKonto, protokoll, b64, config, pruefen } = h;

  const mitTransaktion = (fn) => asynchron(async (req, res) => {
    const a = await transaktion(pool, (db) => fn(req, res, db));
    if (a) res.status(a.status).json(a.body);
  });

  // ───── Konto-Hülle: Serverhälfte nur bei frischer Anmeldung ─────

  api.post('/geraete/:id/entsperren', mitTransaktion(async (req, res, db) => {
    const k = await mussKonto(req, res, db);
    if (!k) return null;
    const id = P.uuid(req.params.id, 'id');
    const idToken = P.text(req.body?.idToken, 'idToken', { max: 8192, leer: false });
    const zufall = req.body?.zufall;
    if (typeof zufall !== 'string' || !/^[A-Za-z0-9_-]{22,86}$/.test(zufall)) throw new P.EingabeFehler('zufall');
    const { rows: [g] } = await db.query(
      "SELECT id, server_haelfte FROM geraet WHERE id = $1 AND konto_id = $2 AND art = 'konto' FOR UPDATE", [id, k.id]);
    if (!g) return antwort(404, { fehler: 'unbekannt' });
    const nonce = entsperrenNonce(id, zufall);
    let authTime;
    try {
      ({ authTime } = await pruefen.idToken(idToken, {
        sub: req.nutzer.sub, nonce, hoechstensSekunden: config.kontoFrischSekunden,
      }));
    } catch (e) {
      if (!(e instanceof AnmeldeFehler)) throw e;
      return antwort(403, { fehler: 'frische_anmeldung', grund: e.message });
    }
    if (!await nonceVerbrauchen(db, nonce, authTime, config.kontoFrischSekunden)) {
      return antwort(403, { fehler: 'frische_anmeldung', grund: 'schon_verwendet' });
    }
    await db.query('UPDATE geraet SET zuletzt_gesehen = now() WHERE id = $1', [id]);
    await protokoll(db, k.id, 'konto_entsperrt', { geraet: id }, { anmeldung: new Date(authTime * 1000).toISOString() });
    return antwort(200, { serverHaelfte: b64(g.server_haelfte) });
  }));

  // ───── Freigabe neuer Geräte ─────

  const freigabeJson = (f) => ({
    id: f.id,
    name: f.name,
    kommitment: b64(f.kommitment),
    zufall: b64(f.zufall),
    boxPublic: b64(f.box_public),
    versiegelt: b64(f.versiegelt),
    erstellt: f.erstellt,
    ablauf: f.ablauf,
  });

  async function offeneFreigabe(db, kontoId, id, { sperren = false } = {}) {
    const { rows: [f] } = await db.query(
      `SELECT * FROM freigabe WHERE id = $1 AND konto_id = $2 AND ablauf > now()${sperren ? ' FOR UPDATE' : ''}`, [id, kontoId]);
    return f || null;
  }

  // Neues Gerät: Anfrage mit Kommitment auf seinen kurzlebigen Schlüssel.
  api.post('/freigaben', mitTransaktion(async (req, res, db) => {
    const k = await mussKonto(req, res, db);
    if (!k) return null;
    const id = P.uuid(req.body?.id, 'id');
    const kommitment = P.bytes(req.body?.kommitment, 'kommitment', { genau: 32 });
    const name = P.text(req.body?.name ?? '', 'name', { max: 100 });
    await db.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`freigabe:${k.id}`]);
    await db.query('DELETE FROM freigabe WHERE ablauf <= now()');
    const { rows: [{ offen }] } = await db.query('SELECT count(*)::int AS offen FROM freigabe WHERE konto_id = $1', [k.id]);
    if (offen >= MAX_OFFENE_FREIGABEN) return antwort(429, { fehler: 'zu_viele' });
    const r = await db.query(
      `INSERT INTO freigabe (id, konto_id, name, kommitment, ablauf) VALUES ($1,$2,$3,$4, now() + make_interval(secs => $5))
       ON CONFLICT (id) DO NOTHING RETURNING *`,
      [id, k.id, name, kommitment, config.freigabeSekunden]);
    if (!r.rowCount) return antwort(409, { fehler: 'id_vergeben' });
    await protokoll(db, k.id, 'freigabe_angefragt', {}, { freigabe: id, name });
    return antwort(201, freigabeJson(r.rows[0]));
  }));

  // Offene Anfragen (für das offene Gerät) bzw. eine Anfrage (für das neue).
  api.get('/freigaben', asynchron(async (req, res) => {
    const k = await mussKonto(req, res);
    if (!k) return;
    const { rows } = await pool.query(
      'SELECT * FROM freigabe WHERE konto_id = $1 AND ablauf > now() AND versiegelt IS NULL ORDER BY erstellt', [k.id]);
    res.json({ freigaben: rows.map(freigabeJson) });
  }));

  api.get('/freigaben/:id', asynchron(async (req, res) => {
    const k = await mussKonto(req, res);
    if (!k) return;
    const f = await offeneFreigabe(pool, k.id, P.uuid(req.params.id, 'id'));
    if (!f) return res.status(404).json({ fehler: 'unbekannt' });
    res.json(freigabeJson(f));
  }));

  // Offenes Gerät: eigener Zufall (einmal; wer zuerst kommt).
  api.post('/freigaben/:id/zufall', mitTransaktion(async (req, res, db) => {
    const k = await mussKonto(req, res, db);
    if (!k) return null;
    const zufall = P.bytes(req.body?.zufall, 'zufall', { genau: 32 });
    const f = await offeneFreigabe(db, k.id, P.uuid(req.params.id, 'id'), { sperren: true });
    if (!f) return antwort(404, { fehler: 'unbekannt' });
    if (f.zufall) return antwort(409, { fehler: 'schon_beantwortet' });
    await db.query('UPDATE freigabe SET zufall = $2 WHERE id = $1', [f.id, zufall]);
    return antwort(200, { ok: true });
  }));

  // Neues Gerät: öffentlicher Schlüssel (erst nach dem Zufall des offenen Geräts).
  api.post('/freigaben/:id/schluessel', mitTransaktion(async (req, res, db) => {
    const k = await mussKonto(req, res, db);
    if (!k) return null;
    const box = P.bytes(req.body?.boxPublic, 'boxPublic', { genau: 32 });
    const f = await offeneFreigabe(db, k.id, P.uuid(req.params.id, 'id'), { sperren: true });
    if (!f) return antwort(404, { fehler: 'unbekannt' });
    if (!f.zufall) return antwort(409, { fehler: 'noch_kein_zufall' });
    if (f.box_public) return antwort(409, { fehler: 'schon_gesetzt' });
    await db.query('UPDATE freigabe SET box_public = $2 WHERE id = $1', [f.id, box]);
    return antwort(200, { ok: true });
  }));

  // Offenes Gerät (nach Vergleich des Prüfcodes): Kontogeheimnis, versiegelt.
  api.post('/freigaben/:id/freigeben', mitTransaktion(async (req, res, db) => {
    const k = await mussKonto(req, res, db);
    if (!k) return null;
    // 1 + 16 + 16 + 32 Byte Inhalt + 48 Byte crypto_box_seal
    const versiegelt = P.bytes(req.body?.versiegelt, 'versiegelt', { min: 48 + 65, max: 1024 });
    const f = await offeneFreigabe(db, k.id, P.uuid(req.params.id, 'id'), { sperren: true });
    if (!f) return antwort(404, { fehler: 'unbekannt' });
    if (!f.box_public) return antwort(409, { fehler: 'noch_kein_schluessel' });
    if (f.versiegelt) return antwort(409, { fehler: 'schon_freigegeben' });
    await db.query('UPDATE freigabe SET versiegelt = $2 WHERE id = $1', [f.id, versiegelt]);
    await protokoll(db, k.id, 'freigabe_erteilt', {}, { freigabe: f.id, name: f.name });
    return antwort(200, { ok: true });
  }));

  // Ablehnen (offenes Gerät), abbrechen oder abgeholt (neues Gerät).
  api.delete('/freigaben/:id', mitTransaktion(async (req, res, db) => {
    const k = await mussKonto(req, res, db);
    if (!k) return null;
    const r = await db.query('DELETE FROM freigabe WHERE id = $1 AND konto_id = $2 RETURNING versiegelt, name',
      [P.uuid(req.params.id, 'id'), k.id]);
    if (!r.rowCount) return antwort(404, { fehler: 'unbekannt' });
    if (!r.rows[0].versiegelt) await protokoll(db, k.id, 'freigabe_abgelehnt', {}, { freigabe: req.params.id, name: r.rows[0].name });
    return antwort(200, { ok: true });
  }));
}

module.exports = { einbinden, entsperrenNonce, zuruecksetzenNonce, nonceVerbrauchen, MAX_OFFENE_FREIGABEN };
