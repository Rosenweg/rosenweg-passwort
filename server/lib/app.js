// SPDX-License-Identifier: GPL-3.0-or-later
//
// API des Passwortmanagers (/api/v1) und Auslieferung der Web-Oberfläche.
// Der Server speichert nur verschlüsselte Umschläge, öffentliche Schlüssel,
// IDs, Rollen und Zeiten.
'use strict';
const path = require('node:path');
const fs = require('node:fs');
const express = require('express');
const { transaktion, protokollieren: protokoll } = require('./db');
const P = require('./pruefen');
const { middleware, AnmeldeFehler } = require('./auth');
const { BindungFehler } = require('./bindung');
const gruppen = require('./gruppen');
const { bindungLesen } = gruppen;
const dienst = require('./dienst');
const kontoEntsperren = require('./konto');
const geteilt = require('./geteilt');
const anhaenge = require('./anhaenge');
const { erlaubtAmTelefon } = require('./anlage');
const { signalZentrale } = require('./signale');

const b64 = (b) => (b ? Buffer.from(b).toString('base64') : null);

/** Strenge CSP für die Web-Oberfläche (Flutter Web, alles vom eigenen Server). */
function cspFuer(oidcIssuer) {
  const authentik = new URL(oidcIssuer).origin;
  return [
    "default-src 'none'",
    "script-src 'self' 'wasm-unsafe-eval'",
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "font-src 'self'",
    `connect-src 'self' ${authentik}`,
    "worker-src 'self' blob:",
    "manifest-src 'self'",
    "frame-src 'none'",
    "object-src 'none'",
    "base-uri 'self'",
    "form-action 'none'",
    "frame-ancestors 'none'",
  ].join('; ');
}

function sicherheitsHeader(csp) {
  return (req, res, next) => {
    res.set({
      'Content-Security-Policy': csp,
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'X-Frame-Options': 'DENY',
      'Cross-Origin-Opener-Policy': 'same-origin',
      'Cross-Origin-Resource-Policy': 'same-origin',
      'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=(), usb=()',
      'Strict-Transport-Security': 'max-age=31536000',
    });
    next();
  };
}

function erstellen({ pool, config, pruefen, anlage = null, abgleich = null, signale = null, mailHinweis = null, protokollFehler = console.error }) {
  const app = express();
  // Signale an die Geräte (Etappe 3d); server.js gibt FCM und MQTT mit.
  app.signale = signale || signalZentrale({ pool });
  app.disable('x-powered-by');
  app.set('trust proxy', config.vertrauteProxies);
  app.use(sicherheitsHeader(cspFuer(config.oidc.issuer)));

  const api = express.Router();
  // JSON bis 256 KB überall. Nur der Schlüsselwechsel schickt alle Einträge
  // eines Tresors auf einmal: Sein grosser Parser hängt an der Route selbst
  // (lib/gruppen.js), also erst nach der Anmeldung; vorher liest der Server
  // dort keinen Body.
  const jsonKlein = express.json({ limit: '256kb' });
  const jsonGross = express.json({ limit: '32mb' });
  const WECHSEL = /^\/tresore\/[^/]+\/schluesselwechsel$/;
  api.use((req, res, next) => (req.method === 'POST' && WECHSEL.test(req.path) ? next() : jsonKlein(req, res, next)));
  api.use((req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });

  // ───── öffentlich ─────
  api.get('/gesundheit', async (req, res) => {
    await pool.query('SELECT 1');
    res.json({ ok: true });
  });

  api.get('/konfiguration', (req, res) => {
    res.json({
      oidc: {
        issuer: config.oidc.issuer,
        clientId: config.oidc.clientId,
        scopes: config.oidc.scopes,
        // Android: Rücksprung als verifizierter App-Link statt eigenem Schema (wenn eingerichtet).
        ...(config.appRuecksprung ? { appRuecksprung: config.appRuecksprung } : {}),
      },
      // Entsperren mit dem Rosenweg-Konto: so frisch muss die Anmeldung sein; so lange gilt eine Freigabe-Anfrage.
      konto: { frischSekunden: config.kontoFrischSekunden, freigabeSekunden: config.freigabeSekunden },
      // Signale an die Geräte: Strom (SSE) immer; FCM und MQTT, wenn eingerichtet.
      signale: app.signale.wege,
    });
  });

  // Signal-Strom (Server-Sent Events): angemeldet über eine Karte statt Bearer.
  app.signale.offenEinbinden(api);

  // ───── ab hier angemeldet ─────
  // Achte Prüfung (A2): gespeicherte Bindungen (ID-Tokens, für Admins und den Dienst sichtbar) nie als Bearer.
  const bindungGesperrt = async (token, nutzer) => (await pool.query(
    'SELECT 1 FROM konto WHERE authentik_sub = $1 AND bindung_token = $2 LIMIT 1', [nutzer.sub, token])).rowCount > 0;
  api.use(middleware(pruefen, { dienstTokenSha256: config.dienstTokenSha256, anlage, bindungGesperrt }));
  // Der Tresor-Dienst darf nur wenige Endpunkte benutzen (kein eigener Tresor, keine Einträge schreiben).
  api.use((req, res, next) => {
    if (!req.nutzer.dienst || dienst.erlaubtFuerDienst(req.method, req.path)) return next();
    res.status(403).json({ fehler: 'nicht_fuer_dienst' });
  });
  // Geteilte Telefone (Anlage-Token): einiges nur mit authentik (lib/anlage.js).
  api.use((req, res, next) => {
    if (!req.nutzer.geteilt || erlaubtAmTelefon(req.method, req.path)) return next();
    res.status(403).json({ fehler: 'nicht_am_geteilten_telefon' });
  });
  // … und Einträge schreiben nur mit einer Sitzung nach dem PIN-Nachweis (N6): Das
  // Token allein (das die Anlage selbst ausstellen kann) überschreibt nichts.
  api.use((req, res, next) => {
    if (!req.nutzer.geteilt || !geteilt.brauchtSitzung(req.method, req.path)) return next();
    geteiltApi.sitzungPruefen(req).then((ok) => {
      if (ok) return next();
      res.status(403).json({ fehler: 'pin_sitzung' });
    }, next);
  });

  const asynchron = (fn) => (req, res, next) => fn(req, res, next).catch(next);

  async function kontoVon(req, db = pool) {
    const { rows } = await db.query('SELECT * FROM konto WHERE authentik_sub = $1 AND ersetzt_durch IS NULL', [req.nutzer.sub]);
    return rows[0] || null;
  }

  async function mussKonto(req, res, db) {
    const k = await kontoVon(req, db);
    if (!k) {
      res.status(409).json({ fehler: 'kein_konto' });
      return null;
    }
    return k;
  }

  /** Admin des Passwortmanagers: authentik-Gruppe aus dem Token, sonst aus dem letzten AD-Abgleich. */
  async function istAdmin(req) {
    // Am geteilten Telefon (nur Karte/Sitzung der Anlage) nie Admin.
    if (req.nutzer.geteilt) return false;
    let g = req.nutzer.gruppen;
    if (!g.length && abgleich?.an) g = abgleich.gruppenVon(req.nutzer.sub) || [];
    return g.some((x) => config.adminGruppen.includes(String(x).toLowerCase()));
  }

  const kontoJson = (k) => ({
    id: k.id,
    name: k.name,
    boxPublic: b64(k.box_public),
    signPublic: b64(k.sign_public),
    signatur: b64(k.schluessel_signatur),
    wiederherstellung: { salz: b64(k.wh_salz), ops: k.wh_ops, mem: Number(k.wh_mem), umschlag: b64(k.wh_umschlag) },
    // Sechste Prüfung: Liegt eine Bindung durch authentik vor? (Sonst legt die App eine nach.)
    bindung: Boolean(k.bindung_token),
  });

  const geraetJson = (g, req) => ({
    id: g.id,
    name: g.name,
    art: g.art,
    umschlag: b64(g.umschlag),
    credentialId: b64(g.credential_id),
    freigegebenVon: g.freigegeben_von,
    erstellt: g.erstellt,
    zuletztGesehen: g.zuletzt_gesehen,
    // Geteiltes Telefon: Telefon, PIN-Parameter und Sperre (lib/geteilt.js)
    ...geteilt.geraetZusatz(g, req?.nutzer),
  });

  api.get('/ich', asynchron(async (req, res) => {
    const k = await kontoVon(req);
    let geraete = [];
    if (k) ({ rows: geraete } = await pool.query('SELECT * FROM geraet WHERE konto_id = $1 ORDER BY erstellt', [k.id]));
    // Anzeigename nachführen (für Mitgliederlisten), wenn er sich in authentik geändert hat.
    if (k && req.nutzer.name && k.name !== req.nutzer.name) {
      await pool.query('UPDATE konto SET name = $2 WHERE id = $1', [k.id, req.nutzer.name]);
      k.name = req.nutzer.name;
    }
    const admin = await istAdmin(req);
    // Für Signale über offene Bestätigungen merken, wer Admin ist.
    if (k && k.admin !== admin) await pool.query('UPDATE konto SET admin = $2 WHERE id = $1', [k.id, admin]);
    let offen = 0;
    if (admin) ({ rows: [{ offen }] } = await pool.query('SELECT count(*)::int AS offen FROM bestaetigung WHERE bestaetigt IS NULL AND widerrufen IS NULL'));
    res.json({
      nutzer: {
        name: req.nutzer.name, email: req.nutzer.email, admin,
        ...(admin ? { offeneBestaetigungen: offen } : {}),
        // Mail bei offenen Bestätigungen (Migration 013): an/ab je Konto; eingerichtet = Server kann senden.
        ...(admin && k ? { mailHinweis: { an: k.mail_hinweis !== false, eingerichtet: Boolean(mailHinweis?.aktiv) } } : {}),
      },
      konto: k ? kontoJson(k) : null,
      geraete: geraete.map((g) => geraetJson(g, req)),
    });
  }));

  /**
   * Gerät (oder Passkey) aus dem Body lesen und die Signatur des Kontos prüfen.
   * Art «konto» (Entsperren mit dem Rosenweg-Konto): «umschlag» ist die äussere
   * Hülle (Formatbyte 1, AES-GCM mit dem Geräteschlüssel des Browsers), dazu die
   * Serverhälfte (32 Byte), die der Server nur bei frischer Anmeldung herausgibt.
   */
  function geraetLesen(g, kontoId, signPublic, { konto = false, amTelefon = false } = {}) {
    const id = P.uuid(g.id, 'geraet.id');
    const art = g.art;
    // Am geteilten Telefon (Anlage-Token) nur die Art «geteilt», und die nur dort.
    if (amTelefon ? art !== 'geteilt' : (art !== 'app' && art !== 'passkey' && !(konto && art === 'konto'))) throw new P.EingabeFehler('geraet.art');
    const huelle = art === 'konto' || art === 'geteilt';
    const umschlag = huelle ? P.bytes(g.umschlag, 'geraet.umschlag', { min: 1 + 12 + 16, max: 1024 }) : P.umschlag(g.umschlag, 'geraet.umschlag', 1024);
    if (umschlag[0] !== 1) throw new P.EingabeFehler('geraet.umschlag', 'formatversion');
    const credentialId = art === 'passkey' ? P.bytes(g.credentialId, 'geraet.credentialId', { max: 1023 }) : null;
    const serverHaelfte = huelle ? P.bytes(g.serverHaelfte, 'geraet.serverHaelfte', { genau: 32 }) : null;
    const signatur = P.bytes(g.signatur, 'geraet.signatur', { genau: 64 });
    const nachricht = P.signText('geraet-anmelden', [kontoId, id, art], umschlag, credentialId || Buffer.alloc(0));
    if (!P.signaturOk(signPublic, nachricht, signatur)) throw new P.EingabeFehler('geraet.signatur', 'signatur');
    const pin = art === 'geteilt' ? geteilt.pinLesen(g.pin) : null;
    return { id, art, umschlag, credentialId, serverHaelfte, pin, name: P.text(g.name ?? '', 'geraet.name', { max: 100 }) };
  }

  async function geraetSpeichern(db, kontoId, g) {
    await db.query(
      'INSERT INTO geraet (id, konto_id, name, art, umschlag, credential_id, server_haelfte) VALUES ($1,$2,$3,$4,$5,$6,$7)',
      [g.id, kontoId, g.name, g.art, g.umschlag, g.credentialId, g.serverHaelfte],
    );
    await protokoll(db, kontoId, 'geraet_angemeldet', { geraet: g.id }, { art: g.art, name: g.name });
  }

  /** Einrichtungsdaten lesen und alle Signaturen prüfen (Einrichtung und Zurücksetzen). */
  function einrichtungLesen(b) {
    const id = P.uuid(b.id, 'id');
    const box = P.bytes(b.boxPublic, 'boxPublic', { genau: 32 });
    const sign = P.bytes(b.signPublic, 'signPublic', { genau: 32 });
    const signatur = P.bytes(b.signatur, 'signatur', { genau: 64 });
    if (!P.signaturOk(sign, P.signText('kontoschluessel', [id], box, sign), signatur)) throw new P.EingabeFehler('signatur', 'signatur');
    const w = b.wiederherstellung || {};
    const salz = P.bytes(w.salz, 'wiederherstellung.salz', { genau: 16 });
    const ops = P.ganzzahl(w.ops, 'wiederherstellung.ops', { min: 1, max: 20 });
    const mem = P.ganzzahl(w.mem, 'wiederherstellung.mem', { min: 8192, max: 1024 * 1024 * 1024 });
    const whUmschlag = P.umschlag(w.umschlag, 'wiederherstellung.umschlag', 1024);
    const t = b.tresor || {};
    const tresorId = P.uuid(t.id, 'tresor.id');
    const name = P.umschlag(t.name, 'tresor.name', 4096);
    const versiegelt = P.bytes(t.zugang?.versiegelt, 'tresor.zugang.versiegelt', { max: 1024 });
    const zSignatur = P.bytes(t.zugang?.signatur, 'tresor.zugang.signatur', { genau: 64 });
    if (!P.signaturOk(sign, P.signText('tresorzugang', [tresorId, 1, id], versiegelt), zSignatur)) {
      throw new P.EingabeFehler('tresor.zugang.signatur', 'signatur');
    }
    const zBindung = bindungLesen(t.zugang?.bindung, 'tresor.zugang.bindung');
    const geraet = b.geraet ? geraetLesen(b.geraet, id, sign) : null;
    // Sechste Prüfung: ID-Token von authentik mit nonce über Konto-ID und Schlüssel (optional:
    // ältere Apps schicken keins; dann gibt der Tresor-Dienst erst nach dem Nachlegen Zugang).
    const bindung = b.bindung == null ? null : P.text(b.bindung, 'bindung', { max: 8192, leer: false });
    return { id, box, sign, signatur, salz, ops, mem, whUmschlag, tresorId, name, versiegelt, zSignatur, zBindung, geraet, bindung };
  }

  /** Bindungs-Token prüfen (nur Plausibilität; Dienst und Admin-Apps prüfen selbst). null = gut. */
  async function bindungPruefen(req, token, kontoId, box, sign) {
    try {
      await pruefen.bindung(token, { sub: req.nutzer.sub, kontoId, box, sign });
      return null;
    } catch (f) {
      if (!(f instanceof BindungFehler)) throw f;
      return { status: 403, body: { fehler: 'bindung_ungueltig', grund: f.message } };
    }
  }

  async function kontoAnlegen(db, req, e) {
    await db.query(
      `INSERT INTO konto (id, authentik_sub, name, box_public, sign_public, schluessel_signatur, wh_salz, wh_ops, wh_mem, wh_umschlag, bindung_token)
       VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
      [e.id, req.nutzer.sub, req.nutzer.name, e.box, e.sign, e.signatur, e.salz, e.ops, e.mem, e.whUmschlag, e.bindung],
    );
    await db.query(
      `INSERT INTO tresor (id, art, name_umschlag, besitzer, erstellt_von) VALUES ($1,'persoenlich',$2,$3,$3)`,
      [e.tresorId, e.name, e.id],
    );
    await db.query(
      `INSERT INTO mitglied (tresor_id, konto_id, rolle, status, quelle, zugang_versiegelt, zugang_signatur, zugang_von, schluessel_version, zugang_bindung)
       VALUES ($1,$2,'verwalten','aktiv','besitzer',$3,$4,$2,1,$5)`,
      [e.tresorId, e.id, e.versiegelt, e.zSignatur, e.zBindung],
    );
  }

  // Einrichtung: Konto, persönlicher Tresor und (optional) erstes Gerät in einem Schritt.
  api.post('/konto', asynchron(async (req, res) => {
    const e = einrichtungLesen(req.body || {});
    if (e.bindung) {
      const f = await bindungPruefen(req, e.bindung, e.id, e.box, e.sign);
      if (f) return res.status(f.status).json(f.body);
    }
    const ergebnis = await transaktion(pool, async (db) => {
      await db.query('SELECT pg_advisory_xact_lock(hashtext($1))', [req.nutzer.sub]);
      if (await kontoVon(req, db)) return null;
      await kontoAnlegen(db, req, e);
      await protokoll(db, e.id, 'konto_eingerichtet', { tresor: e.tresorId });
      if (e.geraet) await geraetSpeichern(db, e.id, e.geraet);
      return true;
    });
    if (!ergebnis) return res.status(409).json({ fehler: 'konto_vorhanden' });
    res.status(201).json({ id: e.id });
  }));

  /**
   * Konto zurücksetzen (Geräte und Code verloren): neues Konto mit neuen
   * Schlüsseln und neuem persönlichem Tresor. Der alte persönliche Tresor ist
   * damit nicht mehr zu öffnen (bleibt aber in der Datenbank). Gruppentresore
   * stehen danach auf «ausstehend», bis ein anderes Mitglied freischaltet; weil
   * der alte Schlüssel in fremde Hände geraten sein kann, ist dort ein
   * Schlüsselwechsel nötig.
   */
  api.post('/konto/zuruecksetzen', asynchron(async (req, res) => {
    const e = einrichtungLesen(req.body || {});
    if (req.body?.bestaetigung !== 'ZURÜCKSETZEN') throw new P.EingabeFehler('bestaetigung');
    if (e.bindung) {
      const f = await bindungPruefen(req, e.bindung, e.id, e.box, e.sign);
      if (f) return res.status(f.status).json(f.body);
    }
    // Nur mit frischer authentik-Anmeldung derselben Person (ein Token allein
    // genügt nicht): ID-Token mit nonce über einen Zufall, jede nonce einmal.
    const idToken = P.text(req.body?.idToken ?? '', 'idToken', { max: 8192 });
    const zufall = req.body?.zufall;
    if (!idToken) return res.status(403).json({ fehler: 'frische_anmeldung', grund: 'ohne_id_token' });
    if (typeof zufall !== 'string' || !/^[A-Za-z0-9_-]{22,86}$/.test(zufall)) throw new P.EingabeFehler('zufall');
    const nonce = kontoEntsperren.zuruecksetzenNonce(zufall);
    let authTime;
    try {
      ({ authTime } = await pruefen.idToken(idToken, { sub: req.nutzer.sub, nonce, hoechstensSekunden: config.kontoFrischSekunden }));
    } catch (f) {
      if (!(f instanceof AnmeldeFehler)) throw f;
      return res.status(403).json({ fehler: 'frische_anmeldung', grund: f.message });
    }
    const ergebnis = await transaktion(pool, async (db) => {
      await db.query('SELECT pg_advisory_xact_lock(hashtext($1))', [req.nutzer.sub]);
      const alt = await kontoVon(req, db);
      if (!alt) return { status: 409, body: { fehler: 'kein_konto' } };
      if (!await kontoEntsperren.nonceVerbrauchen(db, nonce, authTime, config.kontoFrischSekunden)) {
        return { status: 403, body: { fehler: 'frische_anmeldung', grund: 'schon_verwendet' } };
      }
      if (alt.id === e.id) return { status: 409, body: { fehler: 'id_vergeben' } };
      // Erst das alte Konto aus dem eindeutigen Index nehmen, dann das neue anlegen.
      await db.query('UPDATE konto SET ersetzt_durch = id, ersetzt_am = now() WHERE id = $1', [alt.id]);
      await kontoAnlegen(db, req, e);
      await db.query('UPDATE konto SET ersetzt_durch = $2 WHERE id = $1', [alt.id, e.id]);
      await db.query('UPDATE geraet SET freigegeben_von = NULL WHERE freigegeben_von IN (SELECT id FROM geraet WHERE konto_id = $1)', [alt.id]);
      await db.query('DELETE FROM geraet WHERE konto_id = $1', [alt.id]);
      const { rows } = await db.query(
        `SELECT m.tresor_id, m.rolle, m.quelle FROM mitglied m JOIN tresor t ON t.id = m.tresor_id
          WHERE m.konto_id = $1 AND t.art <> 'persoenlich' ORDER BY m.tresor_id`, [alt.id]);
      for (const m of rows) {
        const t = await gruppen.tresorSperren(db, m.tresor_id);
        await gruppen.mitgliedEntfernen(db, protokoll, { tresor: t, kontoId: alt.id, grund: 'zurueckgesetzt' });
        await db.query(
          `INSERT INTO mitglied (tresor_id, konto_id, rolle, status, quelle) VALUES ($1,$2,$3,'ausstehend',$4)`,
          [m.tresor_id, e.id, m.rolle, m.quelle]);
        await protokoll(db, e.id, 'mitglied_hinzugefuegt', { tresor: m.tresor_id }, { konto: e.id, rolle: m.rolle, grund: 'zurueckgesetzt' });
      }
      await protokoll(db, e.id, 'konto_zurueckgesetzt', { tresor: e.tresorId }, { altesKonto: alt.id, gruppentresore: rows.length });
      if (e.geraet) await geraetSpeichern(db, e.id, e.geraet);
      return { status: 201, body: { id: e.id, gruppentresore: rows.length } };
    });
    res.status(ergebnis.status).json(ergebnis.body);
  }));

  /**
   * Bindung nachlegen (sechste Prüfung): Konten von vor 0.8.5 oder wenn die App sie beim Anlegen
   * nicht holen konnte. Ein neueres gültiges Token ersetzt ein älteres (gleiche Person, gleiche
   * Schlüssel – nur das bindet die nonce).
   */
  api.post('/konto/bindung', asynchron(async (req, res) => {
    const k = await mussKonto(req, res);
    if (!k) return;
    const token = P.text(req.body?.idToken, 'idToken', { max: 8192, leer: false });
    const f = await bindungPruefen(req, token, k.id, k.box_public, k.sign_public);
    if (f) return res.status(f.status).json(f.body);
    await pool.query('UPDATE konto SET bindung_token = $2 WHERE id = $1', [k.id, token]);
    await protokoll(pool, k.id, 'konto_gebunden', {});
    res.json({ ok: true });
  }));

  // Mail bei offenen Bestätigungen an- oder abmelden (Einstellungen, nur für Admins von Belang).
  api.put('/konto/mail-hinweis', asynchron(async (req, res) => {
    const k = await mussKonto(req, res);
    if (!k) return;
    if (typeof req.body?.an !== 'boolean') throw new P.EingabeFehler('an');
    await transaktion(pool, async (db) => {
      await db.query('UPDATE konto SET mail_hinweis = $2 WHERE id = $1', [k.id, req.body.an]);
      await protokoll(db, k.id, 'mail_hinweis', {}, { an: req.body.an });
    });
    res.json({ an: req.body.an });
  }));

  // Private Ablage (bekannte Schlüssel), verschlüsselt; mit Versionsprüfung.
  api.get('/konto/ablage', asynchron(async (req, res) => {
    const k = await mussKonto(req, res);
    if (!k) return;
    res.json({ version: k.ablage_version, umschlag: b64(k.ablage_umschlag) });
  }));

  api.put('/konto/ablage', asynchron(async (req, res) => {
    const k = await mussKonto(req, res);
    if (!k) return;
    const basis = P.ganzzahl(req.body?.basisVersion, 'basisVersion');
    const umschlag = P.umschlag(req.body?.umschlag, 'umschlag', 256 * 1024 - 1024);
    const r = await pool.query(
      'UPDATE konto SET ablage_umschlag = $3, ablage_version = ablage_version + 1 WHERE id = $1 AND ablage_version = $2 RETURNING ablage_version',
      [k.id, basis, umschlag]);
    if (!r.rowCount) {
      const { rows: [a] } = await pool.query('SELECT ablage_version, ablage_umschlag FROM konto WHERE id = $1', [k.id]);
      return res.status(409).json({ fehler: 'konflikt', version: a.ablage_version, umschlag: b64(a.ablage_umschlag) });
    }
    res.json({ version: r.rows[0].ablage_version });
  }));

  // Neuer Wiederherstellungscode (nach einer Wiederherstellung oder auf Wunsch).
  api.put('/konto/wiederherstellung', asynchron(async (req, res) => {
    const k = await mussKonto(req, res);
    if (!k) return;
    const w = req.body || {};
    const salz = P.bytes(w.salz, 'salz', { genau: 16 });
    const ops = P.ganzzahl(w.ops, 'ops', { min: 1, max: 20 });
    const mem = P.ganzzahl(w.mem, 'mem', { min: 8192, max: 1024 * 1024 * 1024 });
    const umschlag = P.umschlag(w.umschlag, 'umschlag', 1024);
    const signatur = P.bytes(w.signatur, 'signatur', { genau: 64 });
    if (!P.signaturOk(k.sign_public, P.signText('wiederherstellung-neu', [k.id, ops, mem], salz, umschlag), signatur)) {
      throw new P.EingabeFehler('signatur', 'signatur');
    }
    await transaktion(pool, async (db) => {
      await db.query('UPDATE konto SET wh_salz=$2, wh_ops=$3, wh_mem=$4, wh_umschlag=$5 WHERE id=$1', [k.id, salz, ops, mem, umschlag]);
      await protokoll(db, k.id, 'wiederherstellungscode_neu');
    });
    res.json({ ok: true });
  }));

  api.get('/konten/:id/schluessel', asynchron(async (req, res) => {
    const id = P.uuid(req.params.id, 'id');
    const { rows } = await pool.query(
      `SELECT k.id, k.name, k.art, k.box_public, k.sign_public, k.schluessel_signatur, k.ersetzt_durch,
              b.zweck, b.bestaetigt_von, b.signatur AS b_signatur, b.bestaetigt, b.widerrufen
         FROM konto k LEFT JOIN bestaetigung b ON b.konto_id = k.id WHERE k.id = $1`, [id]);
    if (!rows[0]) return res.status(404).json({ fehler: 'unbekannt' });
    const k = rows[0];
    res.json({
      id: k.id, name: k.name, art: k.art, boxPublic: b64(k.box_public), signPublic: b64(k.sign_public), signatur: b64(k.schluessel_signatur),
      ersetzt: k.ersetzt_durch !== null,
      // Bestätigung durch einen Admin (Tresor-Dienst, geänderte Mitgliedsschlüssel); die App prüft die Signatur selbst.
      bestaetigung: k.zweck ? {
        zweck: k.zweck, vonKonto: k.bestaetigt_von, signatur: b64(k.b_signatur), bestaetigt: k.bestaetigt, widerrufen: k.widerrufen,
      } : null,
    });
  }));

  // ───── Geräte ─────
  api.get('/geraete', asynchron(async (req, res) => {
    const k = await mussKonto(req, res);
    if (!k) return;
    const { rows } = await pool.query('SELECT * FROM geraet WHERE konto_id = $1 ORDER BY erstellt', [k.id]);
    res.json({ geraete: rows.map((g) => geraetJson(g, req)) });
  }));

  api.post('/geraete', asynchron(async (req, res) => {
    const k = await mussKonto(req, res);
    if (!k) return;
    const amTelefon = Boolean(req.nutzer.geteilt);
    const g = geraetLesen(req.body || {}, k.id, k.sign_public, { konto: !amTelefon, amTelefon });
    if (amTelefon) {
      const a = await geteiltApi.anmelden(req, k, g);
      return res.status(a.status).json(a.body);
    }
    await transaktion(pool, (db) => geraetSpeichern(db, k.id, g));
    res.status(201).json({ id: g.id });
  }));

  // Gerät benutzt: «zuletzt gesehen» nachführen.
  api.post('/geraete/:id/gesehen', asynchron(async (req, res) => {
    const k = await mussKonto(req, res);
    if (!k) return;
    const r = await pool.query('UPDATE geraet SET zuletzt_gesehen = now() WHERE id = $1 AND konto_id = $2', [P.uuid(req.params.id, 'id'), k.id]);
    res.status(r.rowCount ? 200 : 404).json({ ok: r.rowCount === 1 });
  }));

  api.delete('/geraete/:id', asynchron(async (req, res) => {
    const k = await mussKonto(req, res);
    if (!k) return;
    const id = P.uuid(req.params.id, 'id');
    const geloescht = await transaktion(pool, async (db) => {
      // Erst prüfen, dass das Gerät diesem Konto gehört (am geteilten Telefon nur das
      // Gerät «geteilt» DIESES Telefons und nur mit PIN-Sitzung, achte Prüfung A3; andere
      // entfernt man dort, wo authentik gilt), dann ändern.
      const telefon = req.nutzer.geteilt ? [req.nutzer.geteilt.telefon] : [];
      const { rows: [g] } = await db.query(
        `SELECT id FROM geraet WHERE id = $1 AND konto_id = $2${req.nutzer.geteilt ? " AND art = 'geteilt' AND telefon_kennung = $3" : ''} FOR UPDATE`,
        [id, k.id, ...telefon]);
      if (!g) return 0;
      await db.query('UPDATE geraet SET freigegeben_von = NULL WHERE freigegeben_von = $1', [id]);
      const r = await db.query('DELETE FROM geraet WHERE id = $1 AND konto_id = $2 RETURNING art, name', [id, k.id]);
      if (r.rowCount) await protokoll(db, k.id, 'geraet_entfernt', { geraet: id }, { art: r.rows[0].art, name: r.rows[0].name });
      return r.rowCount;
    });
    res.status(geloescht ? 200 : 404).json({ ok: geloescht === 1 });
  }));

  // ───── Tresore ─────
  api.get('/tresore', asynchron(async (req, res) => {
    const k = await mussKonto(req, res);
    if (!k) return;
    const { rows } = await pool.query(
      `SELECT t.id, t.art, t.name_umschlag, t.schluessel_version, t.ad_gruppe,
              m.rolle, m.status, m.zugang_versiegelt, m.zugang_signatur, m.zugang_bindung, m.zugang_von, m.schluessel_version AS zugang_version,
              (SELECT count(*)::int FROM mitglied w WHERE w.tresor_id = t.id AND w.status = 'ausstehend') AS wartend,
              (SELECT count(*)::int FROM mitglied v WHERE v.tresor_id = t.id AND v.status = 'aktiv' AND v.rolle = 'verwalten') AS verwalter,
              (SELECT count(*)::int FROM mitglied a WHERE a.tresor_id = t.id) AS mitglieder,
              EXISTS (SELECT 1 FROM tresor_entfernt e WHERE e.tresor_id = t.id) AS wechsel_noetig,
              (SELECT count(*)::int FROM anhang x WHERE x.tresor_id = t.id AND x.neu_verschluesseln) AS anhaenge_offen,
              EXISTS (SELECT 1 FROM bestaetigung b WHERE b.konto_id = m.konto_id AND b.zweck = 'konto' AND b.bestaetigt IS NULL) AS wartet_auf_admin
         FROM mitglied m JOIN tresor t ON t.id = m.tresor_id
        WHERE m.konto_id = $1 ORDER BY t.art <> 'persoenlich', t.erstellt`,
      [k.id],
    );
    res.json({
      tresore: rows.map((r) => ({
        id: r.id,
        art: r.art,
        name: r.status === 'aktiv' ? b64(r.name_umschlag) : null,
        schluesselVersion: r.schluessel_version,
        adGruppe: r.ad_gruppe,
        rolle: r.rolle,
        status: r.status,
        // Verwaltete Tresore: wartet die Person auf den Dienst oder auf die Bestätigung eines Admins?
        ...(r.art === 'verwaltet' && r.status !== 'aktiv' ? { wartetAuf: r.wartet_auf_admin ? 'admin' : 'dienst' } : {}),
        // Nur für aktive Mitglieder: wer wartet, wie viele verwalten, Schlüsselwechsel offen?
        // anhaengeNeuVerschluesseln: Anhänge, die nach dem Entfernen eines Mitglieds noch neu zu verschlüsseln sind.
        ...(r.status === 'aktiv' ? {
          wartend: r.wartend, verwalter: r.verwalter, mitglieder: r.mitglieder, wechselNoetig: r.wechsel_noetig,
          anhaengeNeuVerschluesseln: r.anhaenge_offen,
        } : {}),
        zugang: r.status === 'aktiv'
          ? {
            versiegelt: b64(r.zugang_versiegelt), signatur: b64(r.zugang_signatur), vonKonto: r.zugang_von, version: r.zugang_version,
            ...(r.zugang_bindung ? { bindung: b64(r.zugang_bindung) } : {}),
          }
          : null,
      })),
    });
  }));

  /** Mitgliedschaft prüfen; liefert { konto, tresor, rolle } oder antwortet selbst. */
  async function mitglied(req, res, db = pool, { schreiben = false } = {}) {
    const k = await mussKonto(req, res, db);
    if (!k) return null;
    const tresorId = P.uuid(req.params.tresor, 'tresor');
    const { rows } = await db.query(
      // Beim Schreiben die Tresorzeile teilend sperren: ein gleichzeitiger
      // Schlüsselwechsel (FOR UPDATE) wartet, bis der Eintrag gespeichert ist.
      `SELECT t.id, t.schluessel_version, m.rolle, m.status FROM tresor t
         JOIN mitglied m ON m.tresor_id = t.id AND m.konto_id = $2 WHERE t.id = $1${schreiben ? ' FOR SHARE OF t' : ''}`,
      [tresorId, k.id],
    );
    const m = rows[0];
    if (!m || m.status !== 'aktiv') {
      res.status(404).json({ fehler: 'unbekannt' });
      return null;
    }
    if (schreiben && m.rolle === 'lesen') {
      res.status(403).json({ fehler: 'nur_lesen' });
      return null;
    }
    return { konto: k, tresorId, schluesselVersion: m.schluessel_version, rolle: m.rolle };
  }

  const eintragJson = (e) => ({
    id: e.id,
    umschlag: b64(e.umschlag),
    schluesselVersion: e.schluessel_version,
    version: e.version,
    aenderung: Number(e.aenderung),
    erstellt: e.erstellt,
    geaendert: e.geaendert,
    geaendertVon: e.geaendert_von,
    geloescht: e.geloescht,
  });

  // Sync: alle Einträge, die sich seit «seit» (Änderungszähler) geändert haben – auch gelöschte.
  api.get('/tresore/:tresor/eintraege', asynchron(async (req, res) => {
    const m = await mitglied(req, res);
    if (!m) return;
    const seit = req.query.seit === undefined ? 0 : Number(req.query.seit);
    if (!Number.isSafeInteger(seit) || seit < 0) throw new P.EingabeFehler('seit');
    const { rows } = await pool.query(
      'SELECT * FROM eintrag WHERE tresor_id = $1 AND aenderung > $2 ORDER BY aenderung',
      [m.tresorId, seit],
    );
    const { rows: [z] } = await pool.query(
      'SELECT COALESCE(max(aenderung), 0) AS stand FROM eintrag WHERE tresor_id = $1', [m.tresorId]);
    res.json({ eintraege: rows.map(eintragJson), stand: Math.max(Number(z.stand), seit) });
  }));

  const MAX_EINTRAG = 64 * 1024;
  /**
   * Frühere Fassungen je Eintrag (Wiederherstellen nach Überschreiben, N6): alle der
   * letzten VERLAUF_TAGE, dazu immer die jüngste Fassung jedes Schreibers (Konto und
   * Weg, siehe schreiber()), höchstens VERLAUF_HOECHSTENS (die ältesten fallen zuerst
   * weg, nie aber die jüngste eines Schreibers). So kann niemand mit vielen
   * Änderungen die Fassungen eines anderen aus dem Verlauf drängen.
   */
  const VERLAUF_TAGE = 30;
  const VERLAUF_HOECHSTENS = 200;

  /** Über welchen Weg geschrieben wird: null = eigenes Token, 'telefon:<ext>' = Token der Anlage. */
  const schreiber = (req) => (req.nutzer.geteilt ? `telefon:${req.nutzer.geteilt.telefon}` : null);

  async function verlaufAufraeumen(db, eintragId) {
    await db.query(
      `WITH juengste AS (
         SELECT DISTINCT ON (geaendert_von, COALESCE(geaendert_ueber, '')) id
           FROM eintrag_verlauf WHERE eintrag_id = $1
          ORDER BY geaendert_von, COALESCE(geaendert_ueber, ''), version DESC
       ), rang AS (
         SELECT id, ersetzt, row_number() OVER (ORDER BY version DESC) AS n FROM eintrag_verlauf WHERE eintrag_id = $1
       )
       DELETE FROM eintrag_verlauf v USING rang r
        WHERE v.id = r.id AND v.id NOT IN (SELECT id FROM juengste)
          AND (r.ersetzt < now() - make_interval(days => $2) OR r.n > $3)`,
      [eintragId, VERLAUF_TAGE, VERLAUF_HOECHSTENS]);
  }

  api.post('/tresore/:tresor/eintraege', asynchron(async (req, res) => {
    const b = req.body || {};
    const id = P.uuid(b.id, 'id');
    const umschlag = P.umschlag(b.umschlag, 'umschlag', MAX_EINTRAG);
    const sv = P.ganzzahl(b.schluesselVersion, 'schluesselVersion', { min: 1 });
    const antwort = await transaktion(pool, async (db) => {
      const m = await mitglied(req, res, db, { schreiben: true });
      if (!m) return null;
      if (sv !== m.schluesselVersion) return { status: 409, body: { fehler: 'schluessel_veraltet', schluesselVersion: m.schluesselVersion } };
      const r = await db.query(
        `INSERT INTO eintrag (id, tresor_id, umschlag, schluessel_version, geaendert_von, geaendert_ueber)
         VALUES ($1,$2,$3,$4,$5,$6) ON CONFLICT (id) DO NOTHING RETURNING *`,
        [id, m.tresorId, umschlag, sv, m.konto.id, schreiber(req)],
      );
      if (!r.rowCount) return { status: 409, body: { fehler: 'id_vergeben' } };
      await protokoll(db, m.konto.id, 'eintrag_angelegt', { tresor: m.tresorId, eintrag: id }, { groesse: umschlag.length });
      return { status: 201, body: eintragJson(r.rows[0]) };
    });
    if (antwort) res.status(antwort.status).json(antwort.body);
  }));

  /**
   * Ändern mit Versionsprüfung. Passt «basisVersion» nicht mehr (jemand war
   * schneller), antwortet der Server 409 mit dem aktuellen Stand; der Client
   * legt seine Fassung dann als Kopie an (Konzept: «die erste Änderung gewinnt»).
   */
  api.put('/tresore/:tresor/eintraege/:id', asynchron(async (req, res) => {
    const b = req.body || {};
    const id = P.uuid(req.params.id, 'id');
    const umschlag = P.umschlag(b.umschlag, 'umschlag', MAX_EINTRAG);
    const sv = P.ganzzahl(b.schluesselVersion, 'schluesselVersion', { min: 1 });
    const basis = P.ganzzahl(b.basisVersion, 'basisVersion', { min: 1 });
    const antwort = await transaktion(pool, async (db) => {
      const m = await mitglied(req, res, db, { schreiben: true });
      if (!m) return null;
      if (sv !== m.schluesselVersion) return { status: 409, body: { fehler: 'schluessel_veraltet', schluesselVersion: m.schluesselVersion } };
      const { rows: [alt] } = await db.query('SELECT * FROM eintrag WHERE id = $1 AND tresor_id = $2 FOR UPDATE', [id, m.tresorId]);
      if (!alt) return { status: 404, body: { fehler: 'unbekannt' } };
      if (alt.version !== basis) return { status: 409, body: { fehler: 'konflikt', aktuell: eintragJson(alt) } };
      if (alt.geloescht) return { status: 409, body: { fehler: 'geloescht', aktuell: eintragJson(alt) } };
      // Bisherige Fassung behalten (siehe verlaufAufraeumen).
      await db.query(
        `INSERT INTO eintrag_verlauf (eintrag_id, tresor_id, version, umschlag, schluessel_version, geaendert, geaendert_von, ersetzt_von, geaendert_ueber)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) ON CONFLICT (eintrag_id, version) DO NOTHING`,
        [alt.id, alt.tresor_id, alt.version, alt.umschlag, alt.schluessel_version, alt.geaendert, alt.geaendert_von, m.konto.id, alt.geaendert_ueber]);
      await verlaufAufraeumen(db, alt.id);
      const { rows: [neu] } = await db.query(
        `UPDATE eintrag SET umschlag=$3, schluessel_version=$4, version=version+1, aenderung=nextval('aenderung_seq'),
                geaendert=now(), geaendert_von=$5, geaendert_ueber=$6 WHERE id=$1 AND tresor_id=$2 RETURNING *`,
        [id, m.tresorId, umschlag, sv, m.konto.id, schreiber(req)],
      );
      await protokoll(db, m.konto.id, 'eintrag_geaendert', { tresor: m.tresorId, eintrag: id }, { version: neu.version });
      return { status: 200, body: eintragJson(neu) };
    });
    if (antwort) res.status(antwort.status).json(antwort.body);
  }));

  // Frühere Fassungen eines Eintrags (neueste zuerst). Wiederherstellen macht die
  // App: entschlüsseln und als neue Fassung speichern (PUT, wie jedes Ändern).
  api.get('/tresore/:tresor/eintraege/:id/verlauf', asynchron(async (req, res) => {
    const m = await mitglied(req, res);
    if (!m) return;
    const id = P.uuid(req.params.id, 'id');
    const { rows } = await pool.query(
      `SELECT v.* FROM eintrag_verlauf v JOIN eintrag e ON e.id = v.eintrag_id
        WHERE v.eintrag_id = $1 AND e.tresor_id = $2 ORDER BY v.version DESC`, [id, m.tresorId]);
    res.json({
      fassungen: rows.map((v) => ({
        version: v.version,
        umschlag: b64(v.umschlag),
        schluesselVersion: v.schluessel_version,
        geaendert: v.geaendert,
        geaendertVon: v.geaendert_von,
        ersetzt: v.ersetzt,
        ersetztVon: v.ersetzt_von,
      })),
    });
  }));

  // Alle früheren Fassungen eines Tresors (für den Schlüsselwechsel: umschlüsseln statt löschen).
  api.get('/tresore/:tresor/verlauf', asynchron(async (req, res) => {
    const m = await mitglied(req, res);
    if (!m) return;
    const { rows } = await pool.query(
      'SELECT eintrag_id, version, umschlag, schluessel_version FROM eintrag_verlauf WHERE tresor_id = $1 ORDER BY eintrag_id, version', [m.tresorId]);
    res.json({
      fassungen: rows.map((v) => ({ eintragId: v.eintrag_id, version: v.version, umschlag: b64(v.umschlag), schluesselVersion: v.schluessel_version })),
    });
  }));

  /**
   * Papierkorb hinein/heraus; ebenfalls mit Versionsprüfung. Der Inhalt bleibt, also
   * auch sein Autor (geaendert_von/geaendert_ueber, V1): Wer nur löscht und zurückholt,
   * wird nicht zum Schreiber der Fassung (sonst fiele sie aus «jüngste je Schreiber»).
   */
  function papierkorb(geloescht) {
    return asynchron(async (req, res) => {
      const id = P.uuid(req.params.id, 'id');
      const basis = P.ganzzahl(Number(req.query.basisVersion ?? req.body?.basisVersion), 'basisVersion', { min: 1 });
      const antwort = await transaktion(pool, async (db) => {
        const m = await mitglied(req, res, db, { schreiben: true });
        if (!m) return null;
        const { rows: [alt] } = await db.query('SELECT * FROM eintrag WHERE id = $1 AND tresor_id = $2 FOR UPDATE', [id, m.tresorId]);
        if (!alt) return { status: 404, body: { fehler: 'unbekannt' } };
        if (alt.version !== basis) return { status: 409, body: { fehler: 'konflikt', aktuell: eintragJson(alt) } };
        const { rows: [neu] } = await db.query(
          `UPDATE eintrag SET geloescht=${geloescht ? 'now()' : 'NULL'}, version=version+1, aenderung=nextval('aenderung_seq')
            WHERE id=$1 AND tresor_id=$2 RETURNING *`,
          [id, m.tresorId],
        );
        await protokoll(db, m.konto.id, geloescht ? 'eintrag_geloescht' : 'eintrag_wiederhergestellt', { tresor: m.tresorId, eintrag: id });
        return { status: 200, body: eintragJson(neu) };
      });
      if (antwort) res.status(antwort.status).json(antwort.body);
    });
  }
  api.delete('/tresore/:tresor/eintraege/:id', papierkorb(true));
  api.post('/tresore/:tresor/eintraege/:id/wiederherstellen', papierkorb(false));

  // ───── Protokoll ─────
  api.get('/protokoll', asynchron(async (req, res) => {
    const k = await mussKonto(req, res);
    if (!k) return;
    const { rows } = await pool.query(
      'SELECT zeit, aktion, tresor_id, eintrag_id, geraet_id, details FROM protokoll WHERE konto_id = $1 ORDER BY id DESC LIMIT 200',
      [k.id],
    );
    res.json({
      protokoll: rows.map((r) => ({ zeit: r.zeit, aktion: r.aktion, tresorId: r.tresor_id, eintragId: r.eintrag_id, geraetId: r.geraet_id, details: r.details })),
    });
  }));

  // ───── Hinweise an mich (z. B. «diese Passwörter ändern») ─────
  api.get('/hinweise', asynchron(async (req, res) => {
    const k = await mussKonto(req, res);
    if (!k) return;
    const { rows } = await pool.query('SELECT id, tresor_id, art, details, erstellt FROM hinweis WHERE konto_id = $1 ORDER BY id', [k.id]);
    res.json({ hinweise: rows.map((h) => ({ id: Number(h.id), tresorId: h.tresor_id, art: h.art, details: h.details, erstellt: h.erstellt })) });
  }));

  api.delete('/hinweise/:id', asynchron(async (req, res) => {
    const k = await mussKonto(req, res);
    if (!k) return;
    const id = Number(req.params.id);
    if (!Number.isSafeInteger(id) || id < 1) throw new P.EingabeFehler('id');
    const r = await pool.query('DELETE FROM hinweis WHERE id = $1 AND konto_id = $2', [id, k.id]);
    res.status(r.rowCount ? 200 : 404).json({ ok: r.rowCount === 1 });
  }));

  gruppen.einbinden(api, { pool, asynchron, mussKonto, protokoll, istAdmin, abgleich, b64, jsonGross, minAppGruppen: config.minAppGruppen });
  dienst.einbinden(api, { pool, asynchron, mussKonto, protokoll, istAdmin, b64, config, pruefen });
  kontoEntsperren.einbinden(api, { pool, asynchron, mussKonto, protokoll, b64, config, pruefen });
  const geteiltApi = geteilt.einbinden(api, { pool, asynchron, mussKonto, protokoll, b64, config, pruefen });
  app.signale.einbinden(api, { asynchron, mussKonto });
  anhaenge.einbinden(api, { pool, asynchron, mitglied, protokoll, b64, config });

  api.use((req, res) => res.status(404).json({ fehler: 'unbekannt' }));

  // eslint-disable-next-line no-unused-vars
  api.use((err, req, res, next) => {
    if (err instanceof P.EingabeFehler) return res.status(400).json({ fehler: 'eingabe', feld: err.feld, grund: err.grund });
    if (err.type === 'entity.too.large') return res.status(413).json({ fehler: 'zu_gross' });
    if (err.type === 'entity.parse.failed') return res.status(400).json({ fehler: 'kein_json' });
    protokollFehler(err);
    res.status(500).json({ fehler: 'server' });
  });

  app.use('/api/v1', api);

  // ───── Android: verifizierte App-Links (RFC 8252 §8.6) ─────
  // Android prüft beim Installieren, dass diese Seite die App mit ihrem
  // Signierzertifikat nennt; erst dann öffnet https://…/app-anmeldung die App
  // (keine andere App kann die Adresse für sich anmelden, anders als ein Schema).
  app.get('/.well-known/assetlinks.json', (req, res) => {
    res.set('Cache-Control', 'public, max-age=3600');
    res.json(['ch.rosenweg4303.passwort'].map((paket) => ({
      relation: ['delegate_permission/common.handle_all_urls'],
      target: { namespace: 'android_app', package_name: paket, sha256_cert_fingerprints: config.androidZertifikate },
    })));
  });
  // Rückfall: Ist der App-Link auf einem Gerät nicht verifiziert, landet der
  // Rücksprung hier im Browser. Weiter an das eigene Schema der App (wie bisher;
  // der Code nützt ohne den PKCE-Verifier der App nichts).
  app.get('/app-anmeldung', (req, res) => {
    const i = req.originalUrl.indexOf('?');
    res.set('Cache-Control', 'no-store');
    res.redirect(302, `ch.rosenweg4303.passwort.oidc:/anmeldung${i >= 0 ? req.originalUrl.slice(i) : ''}`);
  });

  // ───── Web-Oberfläche ─────
  if (config.web && fs.existsSync(path.join(config.web, 'index.html'))) {
    app.use(express.static(config.web, {
      index: 'index.html',
      setHeaders(res, datei) {
        // index.html und Bootstrap nie cachen, damit Updates sofort greifen.
        const name = path.basename(datei);
        if (['index.html', 'flutter_bootstrap.js', 'flutter_service_worker.js', 'version.json'].includes(name)) {
          res.set('Cache-Control', 'no-cache');
        }
        if (name.endsWith('.wasm')) res.type('application/wasm');
      },
    }));
    // Rücksprung von authentik und andere Pfade der App → index.html
    app.get(/^\/(?!api\/).*/, (req, res) => {
      res.set('Cache-Control', 'no-cache');
      res.sendFile(path.join(config.web, 'index.html'));
    });
  }
  return app;
}

module.exports = { erstellen, cspFuer };
