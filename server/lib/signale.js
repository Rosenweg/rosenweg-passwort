// SPDX-License-Identifier: GPL-3.0-or-later
//
// Signale an die Geräte (Etappe 3d): «Tresor X hat Stand Y», «Freigabe wartet»,
// «Bestätigung wartet» – nie Inhalte. Das Gerät holt danach selbst ab, was
// sich geändert hat (verschlüsselt, wie bisher).
//
// Quelle: NOTIFY aus der Datenbank (migrationen/005_signale.sql), erst nach
// dem COMMIT. So kommen auch Änderungen des AD-Abgleichs und des Tresor-Dienstes
// an, ohne dass jede Route daran denken muss.
//
// Wege, alle zugleich (das Gerät nimmt, was es hat):
//   Server-Sent Events  GET /api/v1/signale?karte=…  (Web, Computer, App solange offen)
//   FCM                 geraet.fcm_token             (Android, gemeinsames Firebase-Projekt)
//   MQTT                geraet.zustell_thema         (Android ohne FCM, Rosenweg-Broker)
//
// Die Karte (POST /api/v1/signale/karte, 60 s, einmal) ersetzt das Bearer-Token
// beim Verbinden, weil EventSource im Browser keine Kopfzeilen setzen kann.
'use strict';
const crypto = require('node:crypto');
const P = require('./pruefen');
const { THEMA } = require('./zustellung');

const APP = 'ch.rosenweg4303.passwort';
const KANAL = 'passwort_signal';
const KARTE_S = 60;
const PING_MS = 25_000;
const STROM_HOECHSTENS_MS = 30 * 60_000;
const SAMMELN_MS = 150;
const FCM_TOKEN = /^[A-Za-z0-9_:\-.]{20,4096}$/;

/**
 * @param {object} o
 * @param {import('pg').Pool} o.pool
 * @param {{aktiv:boolean, senden:Function}} [o.fcm]
 * @param {{aktiv:boolean, melden:Function}} [o.mqtt]
 */
function signalZentrale({ pool, fcm = null, mqtt = null, jeKonto = 10, hoechstens = 1000, kartenJeKonto = 20, uhr = Date.now, log = console } = {}) {
  /** kontoId → Set von Strömen { res, ende } */
  const stroeme = new Map();
  let anzahl = 0;
  /** sha256(karte) → { konto, bis } */
  const karten = new Map();
  let letzte = 0;
  let client = null;
  let gestoppt = false;
  let neuVerbinden = null;
  const gesammelt = new Set();
  let sammler = null;
  /** Laufende Verarbeitungen (stoppen wartet darauf, damit nichts den Pool nach dem Ende braucht). */
  const laufend = new Set();
  /** Zuletzt gesendete Signale (für Tests und den Stand). */
  const verlauf = [];

  /** Zeitstempel in ms, streng steigend (MQTT: die App erkennt alte retained Stände). */
  function version() {
    letzte = Math.max(uhr(), letzte + 1);
    return letzte;
  }

  // ───── Datenbank: LISTEN ─────

  async function verbinden() {
    if (gestoppt) return;
    try {
      const c = await pool.connect();
      if (gestoppt) {
        c.release();
        return;
      }
      c.on('notification', (n) => {
        if (n.channel === KANAL && n.payload) sammeln(n.payload);
      });
      c.on('error', (e) => {
        if (!gestoppt) log.warn(`[signale] Datenbank: ${e.message}`);
        verloren(c);
      });
      await c.query(`LISTEN ${KANAL}`);
      client = c;
    } catch (e) {
      if (gestoppt) return;
      log.warn(`[signale] LISTEN: ${e.message} – neuer Versuch in 5 s`);
      neuVerbinden = setTimeout(verbinden, 5000);
    }
  }

  function verloren(c) {
    if (client !== c) return;
    client = null;
    try {
      c.release(true);
    } catch {
      // schon weg
    }
    if (!gestoppt) neuVerbinden = setTimeout(verbinden, 5000);
  }

  // Ein Schlüsselwechsel oder AD-Abgleich meldet vieles kurz hintereinander: sammeln.
  function sammeln(nutzlast) {
    gesammelt.add(nutzlast);
    sammler ??= setTimeout(() => {
      sammler = null;
      const liste = [...gesammelt];
      gesammelt.clear();
      const p = verarbeiten(liste)
        .catch((e) => { if (!gestoppt) log.warn(`[signale] ${e.message}`); })
        .finally(() => laufend.delete(p));
      laufend.add(p);
    }, SAMMELN_MS);
  }

  async function verarbeiten(liste) {
    for (const n of liste) {
      if (gestoppt) return;
      const [art, id] = [n.slice(0, 1), n.slice(2)];
      if (!/^[0-9a-f-]{36}$/.test(id)) continue;
      if (art === 'e' || art === 't') {
        const { rows: [s] } = await pool.query('SELECT COALESCE(max(aenderung), 0)::bigint AS stand FROM eintrag WHERE tresor_id = $1', [id]);
        // Einträge nur an aktive Mitglieder; alles andere an alle (auch Wartende: «du bist freigeschaltet»).
        const { rows } = await pool.query(
          `SELECT konto_id FROM mitglied WHERE tresor_id = $1${art === 'e' ? " AND status = 'aktiv'" : ''}`, [id]);
        await senden(rows.map((r) => r.konto_id), { art: art === 'e' ? 'eintraege' : 'tresor', tresor: id, stand: Number(s.stand) });
      } else if (art === 'k') {
        await senden([id], { art: 'tresore' });
      } else if (art === 'f') {
        const { rows: [f] } = await pool.query(
          'SELECT count(*)::int AS offen FROM freigabe WHERE konto_id = $1 AND ablauf > now() AND versiegelt IS NULL', [id]);
        await senden([id], { art: 'freigabe', offen: f.offen }, { dringend: true });
      } else if (art === 'b') {
        const { rows: [b] } = await pool.query('SELECT count(*)::int AS offen FROM bestaetigung WHERE bestaetigt IS NULL AND widerrufen IS NULL');
        const { rows } = await pool.query('SELECT id FROM konto WHERE admin AND ersetzt_durch IS NULL');
        // Admins: Zähler offener Bestätigungen; das betroffene Konto: Stand seiner Bestätigung.
        await senden(rows.map((r) => r.id), { art: 'bestaetigung', offen: b.offen }, { dringend: b.offen > 0 });
        if (!rows.some((r) => r.id === id)) await senden([id], { art: 'bestaetigung' });
      } else if (art === 'd') {
        // Tresor-Dienst: nur «es gibt etwas zu tun» (keine Push-Wege, er hat nur den Strom)
        const { rows } = await pool.query("SELECT id FROM konto WHERE art = 'dienst' AND ersetzt_durch IS NULL");
        await senden(rows.map((r) => r.id), { art: 'dienst' });
      }
    }
  }

  /** Signal an alle Geräte dieser Konten. Wirft nie (Fehler nur ins Log). */
  async function senden(konten, inhalt, { dringend = false } = {}) {
    const ziele = [...new Set(konten)];
    if (!ziele.length) return;
    const daten = { ...inhalt, app: APP, version: version() };
    verlauf.push({ konten: ziele, daten });
    if (verlauf.length > 100) verlauf.shift();
    for (const k of ziele) {
      // Jedes Konto bekommt seine ID mit: die App verwirft Signale an ein fremdes Konto
      // (z. B. ein Thema oder Token, das jemand anders gemeldet hat).
      const fuer = { ...daten, konto: k };
      for (const s of stroeme.get(k) || []) s.schreiben('signal', fuer);
    }
    if (!(fcm?.aktiv || mqtt?.aktiv)) return;
    let rows;
    try {
      ({ rows } = await pool.query(
        `SELECT konto_id, fcm_token, zustell_thema FROM geraet
          WHERE konto_id = ANY($1::uuid[]) AND (fcm_token IS NOT NULL OR zustell_thema IS NOT NULL)`, [ziele]));
    } catch (e) {
      log.warn(`[signale] Geräte: ${e.message}`);
      return;
    }
    const themen = new Set();
    await Promise.all(rows.map(async (g) => {
      const fuer = { ...daten, konto: g.konto_id };
      if (g.zustell_thema && mqtt?.aktiv && !themen.has(g.zustell_thema)) {
        themen.add(g.zustell_thema);
        mqtt.melden(g.zustell_thema, fuer);
      }
      if (g.fcm_token && fcm?.aktiv) {
        const a = await fcm.senden(g.fcm_token, fuer, { dringend });
        if (a.tot) await pool.query('UPDATE geraet SET fcm_token = NULL WHERE fcm_token = $1', [g.fcm_token]).catch(() => {});
      }
    }));
  }

  // ───── Server-Sent Events ─────

  function karteAusstellen(kontoId) {
    const karte = crypto.randomBytes(32).toString('base64url');
    const jetzt = uhr();
    for (const [h, k] of karten) if (k.bis <= jetzt) karten.delete(h);
    // Je Konto höchstens [kartenJeKonto] offene Karten (die älteste geht): eine
    // Person allein kann die gemeinsame Grenze so nicht füllen.
    const eigene = [...karten].filter(([, k]) => k.konto === kontoId);
    for (const [h] of eigene.slice(0, Math.max(0, eigene.length - kartenJeKonto + 1))) karten.delete(h);
    if (karten.size > 10_000) return null;
    karten.set(crypto.createHash('sha256').update(karte).digest('hex'), { konto: kontoId, bis: jetzt + KARTE_S * 1000 });
    return karte;
  }

  function karteEinloesen(karte) {
    if (typeof karte !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(karte)) return null;
    const h = crypto.createHash('sha256').update(karte).digest('hex');
    const k = karten.get(h);
    karten.delete(h);
    return k && k.bis > uhr() ? k.konto : null;
  }

  function stromOeffnen(req, res, kontoId) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-store',
      // Proxys (nginx/traefik) sollen nicht puffern.
      'X-Accel-Buffering': 'no',
      Connection: 'keep-alive',
    });
    req.socket.setTimeout(0);
    req.socket.setNoDelay(true);
    let offen = true;
    const s = {
      konto: kontoId,
      schreiben(ereignis, daten) {
        if (offen) res.write(`event: ${ereignis}\ndata: ${JSON.stringify(daten)}\n\n`);
      },
      ende() {
        if (!offen) return;
        offen = false;
        clearInterval(ping);
        clearTimeout(ablauf);
        const set = stroeme.get(kontoId);
        if (set?.delete(s)) anzahl--;
        if (set && !set.size) stroeme.delete(kontoId);
        res.end();
      },
    };
    // Höchstens jeKonto je Konto (der älteste geht), höchstens [hoechstens] insgesamt.
    const set = stroeme.get(kontoId) || new Set();
    while (set.size >= jeKonto) set.values().next().value.ende();
    if (anzahl >= hoechstens) {
      res.end();
      return;
    }
    set.add(s);
    stroeme.set(kontoId, set);
    anzahl++;
    const ping = setInterval(() => offen && res.write(': ping\n\n'), PING_MS);
    // Nach 30 min schliessen: das Gerät verbindet mit einer neuen Karte (also mit gültiger Anmeldung).
    const ablauf = setTimeout(() => s.ende(), STROM_HOECHSTENS_MS);
    res.on('close', () => s.ende());
    s.schreiben('bereit', { konto: kontoId, app: APP, version: version() });
  }

  // ───── Routen ─────

  /** Vor der Anmelde-Middleware: der Strom (mit Karte statt Bearer). */
  function offenEinbinden(api) {
    api.get('/signale', (req, res) => {
      const konto = karteEinloesen(req.query.karte);
      if (!konto) return res.status(401).json({ fehler: 'nicht_angemeldet', grund: 'karte' });
      stromOeffnen(req, res, konto);
    });
  }

  /** Nach der Anmelde-Middleware. */
  function einbinden(api, { asynchron, mussKonto }) {
    api.post('/signale/karte', asynchron(async (req, res) => {
      const k = await mussKonto(req, res);
      if (!k) return;
      const karte = karteAusstellen(k.id);
      if (!karte) return res.status(503).json({ fehler: 'ueberlastet' });
      res.json({ karte, gueltigSekunden: KARTE_S });
    }));

    // Android: FCM-Token und Zustell-Kennung (MQTT-Thema) an den Geräteeintrag.
    // null löscht. Antwort: kann der Server über FCM bzw. MQTT senden?
    api.put('/geraete/:id/zustellung', asynchron(async (req, res) => {
      const k = await mussKonto(req, res);
      if (!k) return;
      const id = P.uuid(req.params.id, 'id');
      const b = req.body || {};
      const token = b.fcmToken ?? null;
      const thema = b.thema ?? null;
      if (token !== null && (typeof token !== 'string' || !FCM_TOKEN.test(token))) throw new P.EingabeFehler('fcmToken');
      if (thema !== null && (typeof thema !== 'string' || !THEMA.test(thema))) throw new P.EingabeFehler('thema');
      // Erst prüfen, dass das Gerät diesem Konto gehört, dann ändern.
      const r = await pool.query(
        `UPDATE geraet SET fcm_token = $3, zustell_thema = $4, zustellung_gemeldet = now()
          WHERE id = $1 AND konto_id = $2 AND art = 'app'`, [id, k.id, token, thema]);
      if (!r.rowCount) return res.status(404).json({ fehler: 'unbekannt' });
      // Ein Token gehört genau einem Gerät (neu eingerichtetes Handy, gleiche Installation) –
      // aufgeräumt wird nur im eigenen Konto (achte Prüfung, A5): Wer ein fremdes Token meldet,
      // nimmt es dem anderen Konto nicht weg (dessen Signale gingen sonst nicht mehr hin). Seine
      // eigenen Signale an dieses Token verwirft die App (fremde Konto-ID).
      if (token) await pool.query('UPDATE geraet SET fcm_token = NULL WHERE fcm_token = $1 AND id <> $2 AND konto_id = $3', [token, id, k.id]);
      res.json({ ok: true, fcm: Boolean(fcm?.aktiv), mqtt: Boolean(mqtt?.aktiv) });
    }));
  }

  return {
    starten: verbinden,
    async stoppen() {
      gestoppt = true;
      clearTimeout(neuVerbinden);
      clearTimeout(sammler);
      for (const set of [...stroeme.values()]) for (const s of [...set]) s.ende();
      await Promise.allSettled([...laufend]);
      const c = client;
      client = null;
      if (c) {
        // nicht in den Pool zurück: die Verbindung schliessen (sonst meldet ein späterer Abbruch
        // der Datenbank den Fehler am Pool)
        try {
          c.release(true);
        } catch {
          // schon weg
        }
      }
    },
    offenEinbinden,
    einbinden,
    senden,
    verlauf,
    get stroeme() { return anzahl; },
    get wege() { return { strom: true, fcm: Boolean(fcm?.aktiv), mqtt: Boolean(mqtt?.aktiv) }; },
  };
}

module.exports = { signalZentrale, APP, KANAL };
