// SPDX-License-Identifier: GPL-3.0-or-later
//
// Geteilte Telefone (Etappe 3e): Entsperren mit der persönlichen PIN aus
// Rosenweg Gerät.
//
// Je Person und Telefon ein Gerät der Art «geteilt» (geraet.telefon_kennung =
// Nebenstelle aus dem Anlage-Token). Das Kontogeheimnis liegt dreifach
// gesichert: innen mit einem Schlüssel aus PIN (Argon2id, im Telefon gerechnet)
// UND Serverhälfte, aussen mit einem nicht exportierbaren Schlüssel im
// Android-Keystore des Telefons. Format: docs/krypto.md, «Geteilte Telefone».
//
// Der Server gibt die Serverhälfte nur gegen den PIN-Nachweis heraus und zählt
// die Fehlversuche selbst: Nach PIN_VERSUCHE (5) falschen ist das Gerät
// gesperrt, bis die Person sich frisch bei authentik anmeldet. Darum lässt sich
// die PIN auch mit Root auf dem Telefon nicht durchprobieren (ohne Serverhälfte
// öffnet der Keystore nur die äussere Schicht), und der Server allein hat den
// Keystore-Schlüssel nicht.
'use strict';
const crypto = require('node:crypto');
const P = require('./pruefen');
const { transaktion } = require('./db');
const { AnmeldeFehler } = require('./auth');
const { nonceVerbrauchen } = require('./konto');

/**
 * nonce der frischen Anmeldung für ein geteiltes Telefon: bindet das ID-Token an
 * genau diesen Zweck und dieses Gerät
 * (base64url von SHA-256 über 'rwpw1|geteilt-<zweck>|<geraetId>|<zufall>').
 * Zwecke: «freigeben» (nach zu vielen falschen PINs), «ersetzen» (neue PIN bzw.
 * neu einrichten, wenn das Telefon schon ein Gerät dieser Person hat).
 */
function geteiltNonce(zweck, geraetId, zufall) {
  return crypto.createHash('sha256').update(`rwpw1|geteilt-${zweck}|${geraetId}|${zufall}`).digest('base64url');
}

const antwort = (status, body) => ({ status, body });
const ZUFALL = /^[A-Za-z0-9_-]{22,86}$/;

/** PIN-Teil eines neuen Geräts lesen: Argon2-Parameter und Nachweis (gespeichert wird nur SHA-256). */
function pinLesen(pin) {
  const p = pin || {};
  const nachweis = P.bytes(p.nachweis, 'geraet.pin.nachweis', { genau: 32 });
  return {
    salz: P.bytes(p.salz, 'geraet.pin.salz', { genau: 16 }),
    ops: P.ganzzahl(p.ops, 'geraet.pin.ops', { min: 1, max: 20 }),
    mem: P.ganzzahl(p.mem, 'geraet.pin.mem', { min: 8192, max: 1024 * 1024 * 1024 }),
    nachweisHash: crypto.createHash('sha256').update(nachweis).digest(),
  };
}

/** Für die Geräteliste: was die App zum Entsperren braucht (nichts Geheimes). */
function geraetZusatz(g, nutzer) {
  if (g.art !== 'geteilt') return {};
  return {
    telefon: g.telefon_kennung,
    diesesTelefon: Boolean(nutzer?.geteilt && nutzer.geteilt.telefon === g.telefon_kennung),
    pin: {
      salz: g.pin_salz.toString('base64'),
      ops: g.pin_ops,
      mem: Number(g.pin_mem),
      fehler: g.pin_fehler,
      gesperrt: g.pin_gesperrt !== null,
    },
  };
}

function einbinden(api, h) {
  const { pool, asynchron, mussKonto, protokoll, b64, config, pruefen } = h;

  const mitTransaktion = (fn) => asynchron(async (req, res) => {
    const a = await transaktion(pool, (db) => fn(req, res, db));
    if (a) res.status(a.status).json(a.body);
  });

  /** Frische authentik-Anmeldung derselben Person (ID-Token mit nonce), jede nonce einmal. null = gut. */
  async function frischPruefen(db, req, zweck, geraetId) {
    const idToken = P.text(req.body?.idToken, 'idToken', { max: 8192, leer: false });
    const zufall = req.body?.zufall;
    if (typeof zufall !== 'string' || !ZUFALL.test(zufall)) throw new P.EingabeFehler('zufall');
    const nonce = geteiltNonce(zweck, geraetId, zufall);
    let authTime;
    try {
      ({ authTime } = await pruefen.idToken(idToken, { sub: req.nutzer.sub, nonce, hoechstensSekunden: config.kontoFrischSekunden }));
    } catch (e) {
      if (!(e instanceof AnmeldeFehler)) throw e;
      return antwort(403, { fehler: 'frische_anmeldung', grund: e.message });
    }
    if (!await nonceVerbrauchen(db, nonce, authTime, config.kontoFrischSekunden)) {
      return antwort(403, { fehler: 'frische_anmeldung', grund: 'schon_verwendet' });
    }
    return null;
  }

  /** Gerät dieses Telefons und dieser Person, gesperrt für die Transaktion. */
  async function geraetHier(db, req, kontoId) {
    const { rows: [g] } = await db.query(
      "SELECT * FROM geraet WHERE id = $1 AND konto_id = $2 AND art = 'geteilt' AND telefon_kennung = $3 FOR UPDATE",
      [P.uuid(req.params.id, 'id'), kontoId, req.nutzer.geteilt.telefon]);
    return g || null;
  }

  const nurAmTelefon = (req) => (req.nutzer.geteilt ? null : antwort(403, { fehler: 'nur_am_geteilten_telefon' }));

  /**
   * Gerät «geteilt» anmelden (aus POST /geraete). Hat die Person auf diesem
   * Telefon schon eins (andere PIN, neu eingerichtet), ersetzt das neue es – aber
   * nur mit frischer authentik-Anmeldung (Zweck «ersetzen», nonce mit der neuen ID).
   */
  async function anmelden(req, k, g) {
    if (!req.nutzer.geteilt) return antwort(403, { fehler: 'nur_am_geteilten_telefon' });
    const telefon = req.nutzer.geteilt.telefon;
    return transaktion(pool, async (db) => {
      await db.query('SELECT pg_advisory_xact_lock(hashtext($1))', [`geteilt:${k.id}:${telefon}`]);
      const { rows: alt } = await db.query(
        "SELECT id FROM geraet WHERE konto_id = $1 AND art = 'geteilt' AND telefon_kennung = $2", [k.id, telefon]);
      if (alt.length) {
        if (!req.body?.idToken) return antwort(409, { fehler: 'schon_eingerichtet' });
        const f = await frischPruefen(db, req, 'ersetzen', g.id);
        if (f) return f;
        for (const a of alt) {
          await db.query('UPDATE geraet SET freigegeben_von = NULL WHERE freigegeben_von = $1', [a.id]);
          await db.query('DELETE FROM geraet WHERE id = $1', [a.id]);
          await protokoll(db, k.id, 'geraet_entfernt', { geraet: a.id }, { art: 'geteilt', grund: 'ersetzt' });
        }
      }
      const r = await db.query(
        `INSERT INTO geraet (id, konto_id, name, art, umschlag, server_haelfte, telefon_kennung, pin_salz, pin_ops, pin_mem, pin_nachweis)
         VALUES ($1,$2,$3,'geteilt',$4,$5,$6,$7,$8,$9,$10) ON CONFLICT (id) DO NOTHING`,
        [g.id, k.id, g.name, g.umschlag, g.serverHaelfte, telefon, g.pin.salz, g.pin.ops, g.pin.mem, g.pin.nachweisHash]);
      if (!r.rowCount) return antwort(409, { fehler: 'id_vergeben' });
      await protokoll(db, k.id, 'geraet_angemeldet', { geraet: g.id }, { art: 'geteilt', name: g.name, telefon, ersetzt: alt.length });
      return antwort(201, { id: g.id });
    });
  }

  // ───── PIN: Serverhälfte gegen den Nachweis, Fehlversuche zählt der Server ─────

  api.post('/geraete/:id/pin', mitTransaktion(async (req, res, db) => {
    const k = await mussKonto(req, res, db);
    if (!k) return null;
    const nicht = nurAmTelefon(req);
    if (nicht) return nicht;
    const nachweis = P.bytes(req.body?.nachweis, 'nachweis', { genau: 32 });
    const g = await geraetHier(db, req, k.id);
    if (!g) return antwort(404, { fehler: 'unbekannt' });
    if (g.pin_gesperrt) return antwort(423, { fehler: 'pin_gesperrt', versuche: config.pinVersuche });
    const ist = crypto.createHash('sha256').update(nachweis).digest();
    if (!crypto.timingSafeEqual(ist, g.pin_nachweis)) {
      const fehler = g.pin_fehler + 1;
      const gesperrt = fehler >= config.pinVersuche;
      await db.query('UPDATE geraet SET pin_fehler = $2, pin_gesperrt = CASE WHEN $3 THEN now() END WHERE id = $1', [g.id, fehler, gesperrt]);
      if (gesperrt) await db.query('DELETE FROM geteilt_sitzung WHERE geraet_id = $1', [g.id]);
      await protokoll(db, k.id, gesperrt ? 'pin_gesperrt' : 'pin_falsch', { geraet: g.id }, { fehler, telefon: g.telefon_kennung });
      // Die Transaktion endet normal: der Zähler bleibt, auch bei 403/423.
      return gesperrt
        ? antwort(423, { fehler: 'pin_gesperrt', versuche: config.pinVersuche })
        : antwort(403, { fehler: 'pin_falsch', rest: config.pinVersuche - fehler });
    }
    await db.query('UPDATE geraet SET pin_fehler = 0, zuletzt_gesehen = now() WHERE id = $1', [g.id]);
    await protokoll(db, k.id, 'geteilt_entsperrt', { geraet: g.id }, { telefon: g.telefon_kennung });
    // Sitzung nach dem PIN-Nachweis (N6): Nur damit darf das Token der Anlage Einträge
    // schreiben. Gebunden an Gerät, Konto, Telefon und die Sitzung der Anlage.
    const sitzung = crypto.randomBytes(32).toString('base64url');
    await db.query("DELETE FROM geteilt_sitzung WHERE geraet_id = $1 AND (zuletzt < now() - interval '12 hours' OR erstellt < now() - interval '12 hours')", [g.id]);
    await db.query(
      'INSERT INTO geteilt_sitzung (token_hash, geraet_id, konto_id, telefon, anlage_sitzung) VALUES ($1,$2,$3,$4,$5)',
      [sitzungHash(sitzung), g.id, k.id, g.telefon_kennung, req.nutzer.geteilt.sitzung || '']);
    return antwort(200, { serverHaelfte: b64(g.server_haelfte), sitzung, sitzungSekunden: config.pinSitzungSekunden });
  }));

  // Nach zu vielen falschen PINs: frische authentik-Anmeldung setzt den Zähler zurück.
  api.post('/geraete/:id/pin/freigeben', mitTransaktion(async (req, res, db) => {
    const k = await mussKonto(req, res, db);
    if (!k) return null;
    const nicht = nurAmTelefon(req);
    if (nicht) return nicht;
    const g = await geraetHier(db, req, k.id);
    if (!g) return antwort(404, { fehler: 'unbekannt' });
    const f = await frischPruefen(db, req, 'freigeben', g.id);
    if (f) return f;
    await db.query('UPDATE geraet SET pin_fehler = 0, pin_gesperrt = NULL WHERE id = $1', [g.id]);
    await protokoll(db, k.id, 'pin_freigegeben', { geraet: g.id }, { telefon: g.telefon_kennung });
    return antwort(200, { ok: true, versuche: config.pinVersuche });
  }));

  /**
   * Gilt die Sitzung (Header x-pin-sitzung) für diese Anfrage des Tokens der Anlage?
   * Gleiches Konto, Telefon und gleiche Sitzung der Anlage, nicht zu lange unbenutzt,
   * höchstens 12 Stunden alt. Verlängert den Leerlauf. true = gültig.
   */
  async function sitzungPruefen(req) {
    const t = req.get('x-pin-sitzung');
    if (typeof t !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(t)) return false;
    const { rowCount } = await pool.query(
      `UPDATE geteilt_sitzung s SET zuletzt = now()
         FROM konto k, geraet g
        WHERE s.token_hash = $1 AND s.konto_id = k.id AND k.authentik_sub = $2 AND k.ersetzt_durch IS NULL
          AND g.id = s.geraet_id AND g.konto_id = k.id AND g.pin_gesperrt IS NULL
          AND s.telefon = $3 AND s.anlage_sitzung = $4
          AND s.zuletzt > now() - make_interval(secs => $5) AND s.erstellt > now() - interval '12 hours'`,
      [sitzungHash(t), req.nutzer.sub, req.nutzer.geteilt.telefon, req.nutzer.geteilt.sitzung || '', config.pinSitzungSekunden]);
    return rowCount === 1;
  }

  return { anmelden, sitzungPruefen };
}

const sitzungHash = (t) => crypto.createHash('sha256').update(String(t)).digest();

/**
 * Schreibende Anfragen eines Tokens der Anlage, die eine Sitzung nach dem
 * PIN-Nachweis brauchen (N6): Einträge und Anhänge anlegen, ändern, in den
 * Papierkorb und zurück (alles Schreibende unter /tresore/:t/eintraege bzw. /anhaenge).
 * Seit der achten Prüfung (A3) auch ein Gerät entfernen (DELETE /geraete/:id) – und
 * dann nur das Gerät dieses Telefons (app.js).
 */
const MIT_SITZUNG = /^\/tresore\/[^/]+\/(eintraege|anhaenge)(\/|$)/;
const GERAET_ENTFERNEN = /^\/geraete\/[^/]+$/;
const brauchtSitzung = (methode, pfad) => (methode !== 'GET' && MIT_SITZUNG.test(pfad))
  || (methode === 'DELETE' && GERAET_ENTFERNEN.test(pfad));

module.exports = { einbinden, geteiltNonce, pinLesen, geraetZusatz, brauchtSitzung };
