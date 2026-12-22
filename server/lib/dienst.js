// SPDX-License-Identifier: GPL-3.0-or-later
//
// Verwaltete AD-Tresore und Tresor-Dienst.
//
// Der Tresor-Dienst ist ein eigenes Programm (tresor-dienst.js, eigener
// Container/LXC) mit eigenem Kontoschlüssel. Er meldet sich mit einem eigenen
// Geheimnis an («Authorization: Dienst …»), nicht über authentik. Er erzeugt
// die Schlüssel verwalteter Tresore, gibt AD-Mitgliedern Zugang und wechselt
// den Schlüssel, wenn jemand die Gruppe verlässt. Der Server prüft wie sonst
// nur Rollen, Versionen und Signaturen – Schlüssel sieht er nie.
//
// Bestätigungen: Ein Admin (technik/Präsident) bestätigt mit frischer
// authentik-Anmeldung und signiert mit seinem Kontoschlüssel
//   - den Schlüssel des Dienstes (die Apps nehmen sonst nichts vom Dienst an),
//   - geänderte Schlüssel von Personen, denen der Dienst schon Zugang gab.
'use strict';
const crypto = require('node:crypto');
const P = require('./pruefen');
const { transaktion } = require('./db');
const { DIENST_SUB, AnmeldeFehler } = require('./auth');
const { nonceVerbrauchen } = require('./konto');
const { mitgliedEntfernen, tresorSperren, bindungLesen } = require('./gruppen');

const UUID = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const DIENST_PFADE = [
  ['GET', new RegExp('^/tresore$')],
  ['GET', new RegExp(`^/tresore/${UUID}/eintraege$`)],
  ['POST', new RegExp(`^/tresore/${UUID}/schluesselwechsel$`)],
  // Frühere Fassungen: beim Schlüsselwechsel umschlüsseln (dritte Prüfung, V2).
  ['GET', new RegExp(`^/tresore/${UUID}/verlauf$`)],
  // Anhänge (Etappe 4b): Köpfe für den Schlüsselwechsel; nach dem Entfernen eines
  // Mitglieds herunterladen und mit neuem Dateischlüssel ersetzen. Sonst nichts.
  ['GET', new RegExp(`^/tresore/${UUID}/anhaenge$`)],
  ['GET', new RegExp(`^/tresore/${UUID}/anhaenge/${UUID}$`)],
  ['POST', new RegExp(`^/tresore/${UUID}/anhaenge/${UUID}/ersetzen/${UUID}$`)],
  ['GET', new RegExp('^/konto/ablage$')],
  ['PUT', new RegExp('^/konto/ablage$')],
  ['GET', new RegExp(`^/konten/${UUID}/schluessel$`)],
  ['*', new RegExp('^/dienst/')],
  // Signale (Etappe 3d): Karte für den Strom, statt alle 60 s abzufragen
  ['POST', new RegExp('^/signale/karte$')],
];

/** Was der Dienst aufrufen darf (alles andere: 403). */
function erlaubtFuerDienst(methode, pfad) {
  return DIENST_PFADE.some(([m, r]) => (m === '*' || m === methode) && r.test(pfad));
}

const ZWECK_TEXT = { dienst: 'dienstschluessel', konto: 'kontoschluessel-bestaetigt' };
const ZWECK_KONTO_SUB = 'kontoschluessel-bestaetigt2';

/** Zufall der App für die nonce einer frischen Anmeldung (wie beim Entsperren). */
const ZUFALL = /^[A-Za-z0-9_-]{22,86}$/;
/** Signierte Zeit eines Widerrufs (ISO 8601, UTC) und wie weit sie von jetzt abweichen darf. */
const ZEIT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$/;
const WIDERRUF_ZEIT_S = 600;
const ZWECK_WIDERRUF = 'bestaetigung-widerruf';
const ZWECK_WIDERRUF_ZURUECK = 'bestaetigung-widerruf-zurueck';

/**
 * nonce der frischen Anmeldung: bindet sie an genau diese Schlüssel und, seit der achten
 * Prüfung (A4), an einen Zufall der App (jede nonce gilt nur einmal, Tabelle konto_nonce)
 * (base64url von SHA-256 über 'rwpw1|bestaetigen|<konto>|<box hex>|<sign hex>|<zufall>').
 */
function bestaetigungNonce(kontoId, box, sign, zufall) {
  if (typeof zufall !== 'string' || !ZUFALL.test(zufall)) throw new P.EingabeFehler('zufall');
  return crypto.createHash('sha256')
    .update(`rwpw1|bestaetigen|${kontoId}|${Buffer.from(box).toString('hex')}|${Buffer.from(sign).toString('hex')}|${zufall}`)
    .digest('base64url');
}

/**
 * nonce der frischen Anmeldung vor einem Widerruf ([zweck] «widerrufen») bzw. dessen
 * Rücknahme («widerruf-zuruecknehmen»), achte Prüfung (A1):
 * base64url(SHA-256('rwpw1|<zweck>|<konto>|<box hex>|<sign hex>|<zufall>')).
 */
function widerrufNonce(zweck, kontoId, box, sign, zufall) {
  if (zweck !== 'widerrufen' && zweck !== 'widerruf-zuruecknehmen') throw new Error(`widerrufNonce: ${zweck}`);
  if (typeof zufall !== 'string' || !ZUFALL.test(zufall)) throw new P.EingabeFehler('zufall');
  return crypto.createHash('sha256')
    .update(`rwpw1|${zweck}|${kontoId}|${Buffer.from(box).toString('hex')}|${Buffer.from(sign).toString('hex')}|${zufall}`)
    .digest('base64url');
}

const antwort = (status, body) => ({ status, body });

function einbinden(api, h) {
  const { pool, asynchron, mussKonto, protokoll, istAdmin, b64, config, pruefen } = h;

  const mitTransaktion = (fn) => asynchron(async (req, res) => {
    const a = await transaktion(pool, (db) => fn(req, res, db));
    if (a) res.status(a.status).json(a.body);
  });

  const nurDienst = (req, res) => {
    if (req.nutzer.dienst) return true;
    res.status(403).json({ fehler: 'nur_dienst' });
    return false;
  };

  async function dienstKonto(db) {
    const { rows: [d] } = await db.query(
      `SELECT k.*, b.bestaetigt, b.widerrufen, b.bestaetigt_von, b.signatur AS b_signatur, b.widerrufen_von, b.widerruf_zeit,
              b.widerruf_signatur, b.zurueck, b.zurueck_von, b.zurueck_zeit, b.zurueck_signatur
         FROM konto k LEFT JOIN bestaetigung b ON b.konto_id = k.id
        WHERE k.authentik_sub = $1 AND k.ersetzt_durch IS NULL`, [DIENST_SUB]);
    return d || null;
  }

  const widerrufJson = (b) => (b.widerrufen
    ? { vonKonto: b.widerrufen_von ?? null, zeit: b.widerruf_zeit ?? null, signatur: b64(b.widerruf_signatur) }
    : null);

  // «signatur» ist die Selbstsignatur des Kontos, die des Admins heisst «bestaetigungSignatur».
  const dienstJson = (d) => ({
    kontoId: d.id, name: d.name, boxPublic: b64(d.box_public), signPublic: b64(d.sign_public), signatur: b64(d.schluessel_signatur),
    bestaetigt: d.bestaetigt, vonKonto: d.bestaetigt_von, bestaetigungSignatur: b64(d.b_signatur), widerrufen: d.widerrufen,
    // Achte Prüfung (A1): Widerruf und Rücknahme mit Signatur des Admins; der Dienst prüft sie selbst.
    widerruf: widerrufJson(d),
    zurueck: d.zurueck_zeit ? { vonKonto: d.zurueck_von, zeit: d.zurueck_zeit, signatur: b64(d.zurueck_signatur), am: d.zurueck } : null,
  });

  /** Der Dienst ist bestätigt und nicht widerrufen. */
  const aktiv = (d) => Boolean(d && d.bestaetigt && !d.widerrufen);

  // ══════════════════ Endpunkte des Dienstes ══════════════════

  api.get('/dienst/konto', asynchron(async (req, res) => {
    if (!nurDienst(req, res)) return;
    const d = await dienstKonto(pool);
    if (!d) return res.status(404).json({ fehler: 'kein_konto' });
    res.json({
      ...dienstJson(d),
      wiederherstellung: { salz: b64(d.wh_salz), ops: d.wh_ops, mem: Number(d.wh_mem), umschlag: b64(d.wh_umschlag) },
    });
  }));

  /**
   * Konto des Dienstes anlegen. Gibt es schon eines mit anderen Schlüsseln
   * (Schlüssel verloren, Dienst neu eingerichtet), wird es ersetzt: Der alte
   * Dienstschlüssel verliert jeden Zugang (Schlüsselwechsel nötig), der neue
   * wartet auf die Bestätigung eines Admins und auf die Freischaltung durch
   * ein Mitglied jedes verwalteten Tresors.
   */
  api.post('/dienst/konto', mitTransaktion(async (req, res, db) => {
    if (!nurDienst(req, res)) return null;
    const b = req.body || {};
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

    await db.query('SELECT pg_advisory_xact_lock(hashtext($1))', [DIENST_SUB]);
    const alt = await dienstKonto(db);
    if (alt && alt.id === id) {
      if (Buffer.compare(alt.box_public, box) || Buffer.compare(alt.sign_public, sign)) return antwort(409, { fehler: 'id_vergeben' });
      return antwort(200, { id, neu: false });
    }
    if (alt) await db.query('UPDATE konto SET ersetzt_durch = id, ersetzt_am = now() WHERE id = $1', [alt.id]);
    await db.query(
      `INSERT INTO konto (id, authentik_sub, name, art, box_public, sign_public, schluessel_signatur, wh_salz, wh_ops, wh_mem, wh_umschlag)
       VALUES ($1,$2,'Rosenweg Tresor-Dienst','dienst',$3,$4,$5,$6,$7,$8,$9)`,
      [id, DIENST_SUB, box, sign, signatur, salz, ops, mem, whUmschlag]);
    await db.query(`INSERT INTO bestaetigung (konto_id, zweck, grund) VALUES ($1, 'dienst', $2)`, [id, alt ? 'ersetzt' : 'neu']);
    if (alt) {
      await db.query('UPDATE konto SET ersetzt_durch = $2 WHERE id = $1', [alt.id, id]);
      await db.query('UPDATE bestaetigung SET widerrufen = COALESCE(widerrufen, now()) WHERE konto_id = $1', [alt.id]);
      const { rows } = await db.query('SELECT tresor_id FROM mitglied WHERE konto_id = $1 ORDER BY tresor_id', [alt.id]);
      for (const r of rows) {
        const t = await tresorSperren(db, r.tresor_id);
        await mitgliedEntfernen(db, protokoll, { tresor: t, kontoId: alt.id, von: null, grund: 'dienst_neu' });
      }
    }
    // In jeden verwalteten Tresor: wartet auf Freischaltung (beim Anlegen sofort Mitglied).
    await db.query(
      `INSERT INTO mitglied (tresor_id, konto_id, rolle, status, quelle)
       SELECT t.id, $1, 'verwalten', 'ausstehend', 'dienst' FROM tresor t WHERE t.art = 'verwaltet'
       ON CONFLICT DO NOTHING`, [id]);
    await protokoll(db, id, 'dienst_angemeldet', {}, { ersetzt: alt?.id ?? null });
    return antwort(201, { id, neu: true, ersetzt: alt?.id ?? null });
  }));

  /** Alles, was der Dienst für einen Lauf braucht. */
  api.get('/dienst/stand', asynchron(async (req, res) => {
    if (!nurDienst(req, res)) return;
    const d = await dienstKonto(pool);
    if (!d) return res.status(409).json({ fehler: 'kein_konto' });
    const { rows: tresore } = await pool.query(
      `SELECT t.id, t.ad_gruppe, t.schluessel_version, t.name_umschlag IS NOT NULL AS eingerichtet,
              EXISTS (SELECT 1 FROM tresor_entfernt e WHERE e.tresor_id = t.id) AS wechsel_noetig,
              (SELECT count(*)::int FROM anhang x WHERE x.tresor_id = t.id AND x.neu_verschluesseln) AS anhaenge_offen
         FROM tresor t WHERE t.art = 'verwaltet' ORDER BY t.erstellt`);
    const { rows: mitglieder } = await pool.query(
      `SELECT m.tresor_id, m.konto_id, m.rolle, m.status, m.quelle, m.schluessel_version
         FROM mitglied m JOIN tresor t ON t.id = m.tresor_id WHERE t.art = 'verwaltet'`);
    const { rows: konten } = await pool.query(
      `SELECT k.id, k.authentik_sub, k.name, k.box_public, k.sign_public, k.schluessel_signatur, k.erstellt, k.bindung_token
         FROM konto k WHERE k.ersetzt_durch IS NULL AND k.art = 'person'`);
    const { rows: best } = await pool.query(
      `SELECT konto_id, zweck, grund, angefragt, bestaetigt_von, signatur, bestaetigt, widerrufen, widerrufen_von, widerruf_zeit, widerruf_signatur
         FROM bestaetigung WHERE zweck = 'konto'`);
    res.json({
      ich: dienstJson(d),
      tresore: tresore.map((t) => ({
        id: t.id, adGruppe: t.ad_gruppe, schluesselVersion: t.schluessel_version, eingerichtet: t.eingerichtet, wechselNoetig: t.wechsel_noetig,
        anhaengeNeuVerschluesseln: t.anhaenge_offen,
        mitglieder: mitglieder.filter((m) => m.tresor_id === t.id).map((m) => ({
          kontoId: m.konto_id, rolle: m.rolle, status: m.status, quelle: m.quelle, schluesselVersion: m.schluessel_version,
        })),
      })),
      konten: konten.map((k) => ({
        id: k.id, sub: k.authentik_sub, name: k.name, erstellt: k.erstellt,
        boxPublic: b64(k.box_public), signPublic: b64(k.sign_public), signatur: b64(k.schluessel_signatur),
        // Sechste Prüfung: ID-Token von authentik, das Konto und Schlüssel an die Person bindet.
        // Der Dienst nimmt den sub nur daraus (sub oben ist nur ein Hinweis).
        bindung: k.bindung_token ?? null,
      })),
      bestaetigungen: best.map((b) => ({
        kontoId: b.konto_id, grund: b.grund, angefragt: b.angefragt, vonKonto: b.bestaetigt_von, signatur: b64(b.signatur),
        bestaetigt: b.bestaetigt, widerrufen: b.widerrufen, widerruf: widerrufJson(b),
      })),
    });
  }));

  /** Verwalteten Tresor des Dienstes (aktiv, bestätigt) sperren und prüfen. */
  async function dienstTresor(req, db, { eingerichtet = true } = {}) {
    const d = await dienstKonto(db);
    if (!aktiv(d)) return { fehler: antwort(409, { fehler: 'dienst_nicht_bestaetigt' }) };
    const tresorId = P.uuid(req.params.tresor, 'tresor');
    const t = await tresorSperren(db, tresorId);
    if (!t || t.art !== 'verwaltet') return { fehler: antwort(404, { fehler: 'unbekannt' }) };
    const { rows: [m] } = await db.query('SELECT * FROM mitglied WHERE tresor_id = $1 AND konto_id = $2', [t.id, d.id]);
    if (eingerichtet && (!m || m.status !== 'aktiv')) return { fehler: antwort(409, { fehler: 'dienst_ohne_zugang' }) };
    return { d, t, m };
  }

  /** Neuen verwalteten Tresor einrichten: Name und eigener Zugang (Version 1). */
  api.post('/dienst/tresore/:tresor/einrichten', mitTransaktion(async (req, res, db) => {
    if (!nurDienst(req, res)) return null;
    const z = await dienstTresor(req, db, { eingerichtet: false });
    if (z.fehler) return z.fehler;
    const { d, t, m } = z;
    if (t.name_umschlag !== null || t.schluessel_version !== 1) return antwort(409, { fehler: 'schon_eingerichtet' });
    const name = P.umschlag(req.body?.name, 'name', 4096);
    const versiegelt = P.bytes(req.body?.zugang?.versiegelt, 'zugang.versiegelt', { min: 48 + 32, max: 1024 });
    const signatur = P.bytes(req.body?.zugang?.signatur, 'zugang.signatur', { genau: 64 });
    if (!P.signaturOk(d.sign_public, P.signText('tresorzugang', [t.id, 1, d.id], versiegelt), signatur)) {
      throw new P.EingabeFehler('zugang.signatur', 'signatur');
    }
    const bindung = bindungLesen(req.body?.zugang?.bindung, 'zugang.bindung');
    await db.query('UPDATE tresor SET name_umschlag = $2 WHERE id = $1', [t.id, name]);
    const werte = [t.id, d.id, versiegelt, signatur, bindung];
    if (m) {
      await db.query(
        `UPDATE mitglied SET status = 'aktiv', rolle = 'verwalten', zugang_versiegelt = $3, zugang_signatur = $4, zugang_von = $2,
                schluessel_version = 1, seit = now(), zugang_bindung = $5 WHERE tresor_id = $1 AND konto_id = $2`, werte);
    } else {
      await db.query(
        `INSERT INTO mitglied (tresor_id, konto_id, rolle, status, quelle, zugang_versiegelt, zugang_signatur, zugang_von, schluessel_version, zugang_bindung)
         VALUES ($1,$2,'verwalten','aktiv','dienst',$3,$4,$2,1,$5)`, werte);
    }
    await protokoll(db, d.id, 'tresor_eingerichtet', { tresor: t.id }, { adGruppe: t.ad_gruppe });
    return antwort(200, { ok: true });
  }));

  /**
   * AD-Mitglied aufnehmen. Mit Zugang: sofort aktiv (automatische Freigabe,
   * im Protokoll). Ohne Zugang: «wartet» (z. B. auf die Bestätigung eines
   * geänderten Schlüssels durch einen Admin).
   */
  api.post('/dienst/tresore/:tresor/mitglieder', mitTransaktion(async (req, res, db) => {
    if (!nurDienst(req, res)) return null;
    const z = await dienstTresor(req, db);
    if (z.fehler) return z.fehler;
    const { d, t } = z;
    const b = req.body || {};
    const kontoId = P.uuid(b.kontoId, 'kontoId');
    const grund = P.text(b.grund ?? 'ad_gruppe', 'grund', { max: 40 });
    const { rows: [k] } = await db.query("SELECT id FROM konto WHERE id = $1 AND ersetzt_durch IS NULL AND art = 'person'", [kontoId]);
    if (!k) return antwort(404, { fehler: 'konto_unbekannt' });
    const { rows: [m] } = await db.query('SELECT status FROM mitglied WHERE tresor_id = $1 AND konto_id = $2', [t.id, kontoId]);
    if (!b.zugang) {
      if (m) return antwort(200, { ok: true, neu: false });
      await db.query(
        `INSERT INTO mitglied (tresor_id, konto_id, rolle, status, quelle) VALUES ($1,$2,'bearbeiten','ausstehend','ad')`, [t.id, kontoId]);
      await protokoll(db, d.id, 'mitglied_hinzugefuegt', { tresor: t.id }, { konto: kontoId, rolle: 'bearbeiten', quelle: 'ad', grund });
      return antwort(201, { ok: true, neu: true });
    }
    if (m?.status === 'aktiv') return antwort(409, { fehler: 'schon_aktiv' });
    const version = t.schluessel_version;
    const versiegelt = P.bytes(b.zugang.versiegelt, 'zugang.versiegelt', { min: 48 + 32, max: 1024 });
    const signatur = P.bytes(b.zugang.signatur, 'zugang.signatur', { genau: 64 });
    if (!P.signaturOk(d.sign_public, P.signText('tresorzugang', [t.id, version, kontoId], versiegelt), signatur)) {
      throw new P.EingabeFehler('zugang.signatur', 'signatur');
    }
    const bindung = bindungLesen(b.zugang.bindung, 'zugang.bindung');
    await db.query(
      `INSERT INTO mitglied (tresor_id, konto_id, rolle, status, quelle, zugang_versiegelt, zugang_signatur, zugang_von, schluessel_version, zugang_bindung)
       VALUES ($1,$2,'bearbeiten','aktiv','ad',$3,$4,$5,$6,$7)
       ON CONFLICT (tresor_id, konto_id) DO UPDATE SET status = 'aktiv', zugang_versiegelt = $3, zugang_signatur = $4,
              zugang_von = $5, schluessel_version = $6, seit = now(), zugang_bindung = $7`,
      [t.id, kontoId, versiegelt, signatur, d.id, version, bindung]);
    await protokoll(db, d.id, 'automatisch_freigegeben', { tresor: t.id }, { konto: kontoId, version, grund });
    return antwort(200, { ok: true });
  }));

  api.delete('/dienst/tresore/:tresor/mitglieder/:konto', mitTransaktion(async (req, res, db) => {
    if (!nurDienst(req, res)) return null;
    const d = await dienstKonto(db);
    if (!d) return antwort(409, { fehler: 'kein_konto' });
    const tresorId = P.uuid(req.params.tresor, 'tresor');
    const kontoId = P.uuid(req.params.konto, 'konto');
    const grund = req.body?.grund ?? 'ad_gruppe';
    if (!['ad_gruppe', 'ad_konto'].includes(grund)) throw new P.EingabeFehler('grund');
    if (kontoId === d.id) return antwort(409, { fehler: 'dienst_selbst' });
    const t = await tresorSperren(db, tresorId);
    if (!t || t.art !== 'verwaltet') return antwort(404, { fehler: 'unbekannt' });
    const weg = await mitgliedEntfernen(db, protokoll, { tresor: t, kontoId, von: d.id, grund });
    if (!weg) return antwort(404, { fehler: 'unbekannt' });
    return antwort(200, { ok: true, wechselNoetig: weg.status === 'aktiv' });
  }));

  /** Geänderter Schlüssel einer Person, der der Dienst schon Zugang gab: Admin soll bestätigen. */
  api.post('/dienst/bestaetigungen', mitTransaktion(async (req, res, db) => {
    if (!nurDienst(req, res)) return null;
    const d = await dienstKonto(db);
    if (!d) return antwort(409, { fehler: 'kein_konto' });
    const kontoId = P.uuid(req.body?.kontoId, 'kontoId');
    const grund = P.text(req.body?.grund ?? 'schluessel_geaendert', 'grund', { max: 40 });
    // erneut: Die bisherige Bestätigung nimmt der Dienst nicht an (z. B. Admin-Schlüssel zu neu) – neu anfragen.
    // «angefragt» bleibt: Admin-Schlüssel, die der Dienst erst danach kennt, zählen nie.
    const erneut = req.body?.erneut === true;
    const { rows: [k] } = await db.query("SELECT id FROM konto WHERE id = $1 AND ersetzt_durch IS NULL AND art = 'person'", [kontoId]);
    if (!k) return antwort(404, { fehler: 'konto_unbekannt' });
    const r = await db.query(
      `INSERT INTO bestaetigung (konto_id, zweck, grund) VALUES ($1, 'konto', $2)
       ON CONFLICT (konto_id) DO UPDATE SET grund = $2, bestaetigt_von = NULL, signatur = NULL, bestaetigt = NULL,
              widerrufen = NULL, widerrufen_von = NULL, widerruf_zeit = NULL, widerruf_signatur = NULL,
              zurueck = NULL, zurueck_von = NULL, zurueck_zeit = NULL, zurueck_signatur = NULL
        WHERE bestaetigung.zweck = 'konto' AND (bestaetigung.widerrufen IS NOT NULL OR $3)`, [kontoId, grund, erneut]);
    if (r.rowCount) await protokoll(db, d.id, 'bestaetigung_angefragt', {}, { konto: kontoId, grund, erneut });
    return antwort(r.rowCount ? 201 : 200, { ok: true, neu: r.rowCount === 1 });
  }));

  /**
   * Admin-Liste veröffentlichen: die beim Dienst verankerten Admin-Schlüssel, signiert
   * mit dem Dienstschlüssel (docs/krypto.md, «Admin-Liste»). Der Server prüft die
   * Signatur nur als Plausibilität; die Apps prüfen sie selbst gegen den eingebauten
   * Dienstschlüssel. Nur vorwärts (Version grösser als die gespeicherte).
   */
  api.put('/dienst/admin-liste', mitTransaktion(async (req, res, db) => {
    if (!nurDienst(req, res)) return null;
    const d = await dienstKonto(db);
    if (!d) return antwort(409, { fehler: 'kein_konto' });
    const b = req.body || {};
    if (!Array.isArray(b.admins) || b.admins.length > 200) throw new P.EingabeFehler('admins');
    const liste = {
      dienstKonto: P.uuid(b.dienstKonto, 'dienstKonto'),
      version: P.ganzzahl(b.version, 'version', { min: 1 }),
      zeit: P.text(b.zeit, 'zeit', { max: 40, leer: false }),
      admins: b.admins.map((a, i) => ({
        sub: P.text(a?.sub, `admins.${i}.sub`, { max: 200, leer: false }),
        kontoId: P.uuid(a?.kontoId, `admins.${i}.kontoId`),
        box: b64(P.bytes(a?.box, `admins.${i}.box`, { genau: 32 })),
        sign: b64(P.bytes(a?.sign, `admins.${i}.sign`, { genau: 32 })),
      })),
    };
    // P.text kürzt Leerzeichen: dann stimmt die Signatur nicht mehr – lieber ablehnen.
    if (liste.zeit !== b.zeit || liste.admins.some((a, i) => a.sub !== b.admins[i].sub)) throw new P.EingabeFehler('admins', 'leerzeichen');
    const signatur = P.bytes(b.signatur, 'signatur', { genau: 64 });
    if (liste.dienstKonto !== d.id) return antwort(409, { fehler: 'anderer_dienst' });
    const text = P.adminListeText({ ...liste, admins: liste.admins.map((a) => ({ ...a, box: Buffer.from(a.box, 'base64'), sign: Buffer.from(a.sign, 'base64') })) });
    if (!P.signaturOk(d.sign_public, text, signatur)) throw new P.EingabeFehler('signatur', 'signatur');
    const { rows: [alt] } = await db.query('SELECT version FROM dienst_admin_liste WHERE dienst_konto = $1 FOR UPDATE', [d.id]);
    if (alt && alt.version >= liste.version) return antwort(409, { fehler: 'version', version: alt.version });
    await db.query(
      `INSERT INTO dienst_admin_liste (dienst_konto, version, inhalt, signatur) VALUES ($1,$2,$3,$4)
       ON CONFLICT (dienst_konto) DO UPDATE SET version = $2, inhalt = $3, signatur = $4, gespeichert = now()`,
      [d.id, liste.version, liste, signatur]);
    await protokoll(db, d.id, 'admin_liste_veroeffentlicht', {}, { version: liste.version, admins: liste.admins.length });
    return antwort(200, { ok: true, version: liste.version });
  }));

  /**
   * Admin-Liste lesen: der Dienst selbst (vergleicht vor dem Veröffentlichen) und Admins.
   * Zu jedem Eintrag liefert der Server den Namen und «ich» (gleiche authentik-sub wie
   * die anfragende Person) mit – beides nicht signiert, nur zur Anzeige.
   */
  api.get('/dienst/admin-liste', asynchron(async (req, res) => {
    if (!req.nutzer.dienst && !(await nurAdmin(req, res))) return;
    const d = await dienstKonto(pool);
    if (!d) return res.status(404).json({ fehler: 'kein_dienst' });
    const { rows: [l] } = await pool.query('SELECT version, inhalt, signatur, gespeichert FROM dienst_admin_liste WHERE dienst_konto = $1', [d.id]);
    if (!l) return res.status(404).json({ fehler: 'keine_liste' });
    const ids = (l.inhalt.admins || []).map((a) => a.kontoId);
    const { rows: konten } = await pool.query('SELECT id, name FROM konto WHERE id = ANY($1::uuid[])', [ids]);
    const name = new Map(konten.map((k) => [k.id, k.name]));
    res.json({
      liste: { ...l.inhalt, signatur: b64(l.signatur) },
      gespeichert: l.gespeichert,
      angaben: (l.inhalt.admins || []).map((a) => ({
        kontoId: a.kontoId, name: name.get(a.kontoId) ?? null, ich: !req.nutzer.dienst && a.sub === req.nutzer.sub,
      })),
    });
  }));

  // ══════════════════ Für Personen ══════════════════

  /** Öffentliche Angaben zum Tresor-Dienst (jede angemeldete Person). */
  api.get('/dienst/status', asynchron(async (req, res) => {
    const d = await dienstKonto(pool);
    res.json({ dienst: d ? dienstJson(d) : null });
  }));

  async function nurAdmin(req, res, db = pool) {
    const k = await mussKonto(req, res, db);
    if (!k) return null;
    if (!(await istAdmin(req))) {
      res.status(403).json({ fehler: 'nur_admin' });
      return null;
    }
    return k;
  }

  /** Verwaltete Tresore (Admin): Stand des Einrichtens, Anzahl Mitglieder. */
  api.get('/verwaltet', asynchron(async (req, res) => {
    if (!(await nurAdmin(req, res))) return;
    const { rows } = await pool.query(
      `SELECT t.id, t.ad_gruppe, t.erstellt, t.name_umschlag IS NOT NULL AS eingerichtet, t.schluessel_version,
              (SELECT count(*)::int FROM mitglied m JOIN konto k ON k.id = m.konto_id WHERE m.tresor_id = t.id AND m.status = 'aktiv' AND k.art = 'person') AS aktiv,
              (SELECT count(*)::int FROM mitglied m WHERE m.tresor_id = t.id AND m.status = 'ausstehend' AND m.quelle <> 'dienst') AS wartend
         FROM tresor t WHERE t.art = 'verwaltet' ORDER BY lower(t.ad_gruppe)`);
    res.json({ tresore: rows.map((t) => ({
      id: t.id, adGruppe: t.ad_gruppe, erstellt: t.erstellt, eingerichtet: t.eingerichtet, schluesselVersion: t.schluessel_version,
      aktiv: t.aktiv, wartend: t.wartend,
    })) });
  }));

  /** Offene und erledigte Bestätigungen (Admin). */
  api.get('/bestaetigungen', asynchron(async (req, res) => {
    const ich = await nurAdmin(req, res);
    if (!ich) return;
    const { rows } = await pool.query(
      `SELECT b.*, k.name, k.authentik_sub, k.box_public, k.sign_public, k.schluessel_signatur, k.bindung_token, a.name AS von_name,
              (SELECT x.id FROM konto x WHERE x.ersetzt_durch = k.id AND x.id <> k.id ORDER BY x.ersetzt_am DESC LIMIT 1) AS ersetzt,
              ARRAY(SELECT t.ad_gruppe FROM mitglied m JOIN tresor t ON t.id = m.tresor_id
                     WHERE m.konto_id = k.id AND t.art = 'verwaltet' ORDER BY t.ad_gruppe) AS gruppen
         FROM bestaetigung b JOIN konto k ON k.id = b.konto_id LEFT JOIN konto a ON a.id = b.bestaetigt_von
        WHERE k.ersetzt_durch IS NULL
        ORDER BY (b.bestaetigt IS NULL AND b.widerrufen IS NULL) DESC, b.angefragt DESC LIMIT 200`);
    res.json({
      ich: ich.id,
      bestaetigungen: rows.map((b) => ({
        kontoId: b.konto_id, name: b.name, zweck: b.zweck, grund: b.grund, angefragt: b.angefragt,
        // Für die Bestätigung mit sub (fünfte Prüfung): die App signiert ihn mit.
        sub: b.zweck === 'konto' ? b.authentik_sub : null,
        // Sechste Prüfung: Die App prüft dieses Token selbst und zeigt und signiert den sub daraus.
        bindung: b.zweck === 'konto' ? b.bindung_token ?? null : null,
        bestaetigt: b.bestaetigt, vonKonto: b.bestaetigt_von, vonName: b.von_name, widerrufen: b.widerrufen,
        // Admin ≠ Betroffener: die eigene Bestätigung ist nicht erlaubt
        selbst: b.authentik_sub === req.nutzer.sub,
        ersetzt: b.ersetzt, gruppen: b.gruppen,
        schluessel: { boxPublic: b64(b.box_public), signPublic: b64(b.sign_public), signatur: b64(b.schluessel_signatur) },
      })),
    });
  }));

  /**
   * Bestätigen: nur Admins, nur mit frischer authentik-Anmeldung (ID-Token mit
   * auth_time und nonce = diese Schlüssel), nie für sich selbst. Die Signatur
   * mit dem Kontoschlüssel des Admins prüfen später Apps und Dienst selbst.
   */
  api.post('/bestaetigungen/:konto', mitTransaktion(async (req, res, db) => {
    const ich = await nurAdmin(req, res, db);
    if (!ich) return null;
    const kontoId = P.uuid(req.params.konto, 'konto');
    // Achte Prüfung (A4): ohne Zufall kommt die Anfrage von einer zu alten App (nonce wiederverwendbar).
    if (req.body?.zufall === undefined) return antwort(409, { fehler: 'app_zu_alt' });
    const signatur = P.bytes(req.body?.signatur, 'signatur', { genau: 64 });
    const idToken = P.text(req.body?.idToken, 'idToken', { max: 8192, leer: false });
    const { rows: [b] } = await db.query(
      `SELECT b.*, k.authentik_sub, k.box_public, k.sign_public, k.ersetzt_durch, k.bindung_token FROM bestaetigung b JOIN konto k ON k.id = b.konto_id
        WHERE b.konto_id = $1 FOR UPDATE OF b`, [kontoId]);
    if (!b || b.ersetzt_durch) return antwort(404, { fehler: 'unbekannt' });
    if (b.widerrufen) return antwort(409, { fehler: 'widerrufen' });
    if (b.bestaetigt) return antwort(409, { fehler: 'schon_bestaetigt' });
    if (b.authentik_sub === req.nutzer.sub || kontoId === ich.id) return antwort(403, { fehler: 'selbst' });
    const frisch = await frischPruefen(db, req, idToken, bestaetigungNonce(kontoId, b.box_public, b.sign_public, req.body.zufall));
    if (frisch) return frisch;
    // Schlüssel einer Person: seit der fünften Prüfung nur noch mit sub (kontoschluessel-bestaetigt2),
    // damit der Dienst sieht, für welche Person der Admin bestätigt hat. Die alte Form (ohne sub)
    // kommt von einer zu alten App: nicht annehmen, verständlich ablehnen.
    if (b.zweck === 'konto') {
      // Sechste Prüfung: Ohne Bindung durch authentik kann niemand den sub dieses Kontos belegen.
      if (!b.bindung_token) return antwort(409, { fehler: 'ohne_bindung' });
      const neu = P.signText(ZWECK_KONTO_SUB, [kontoId, ich.id, b.authentik_sub], b.box_public, b.sign_public);
      if (!P.signaturOk(ich.sign_public, neu, signatur)) {
        if (P.signaturOk(ich.sign_public, P.signText(ZWECK_TEXT.konto, [kontoId, ich.id], b.box_public, b.sign_public), signatur)) {
          return antwort(409, { fehler: 'app_zu_alt' });
        }
        throw new P.EingabeFehler('signatur', 'signatur');
      }
    } else if (!P.signaturOk(ich.sign_public, P.signText(ZWECK_TEXT[b.zweck], [kontoId, ich.id], b.box_public, b.sign_public), signatur)) {
      throw new P.EingabeFehler('signatur', 'signatur');
    }
    await db.query('UPDATE bestaetigung SET bestaetigt_von = $2, signatur = $3, bestaetigt = now() WHERE konto_id = $1', [kontoId, ich.id, signatur]);
    await protokoll(db, ich.id, 'schluessel_bestaetigt', {}, { konto: kontoId, zweck: b.zweck });
    // Im Protokoll der betroffenen verwalteten Tresore sichtbar machen.
    const { rows: tr } = await db.query(
      "SELECT m.tresor_id FROM mitglied m JOIN tresor t ON t.id = m.tresor_id WHERE m.konto_id = $1 AND t.art = 'verwaltet'", [kontoId]);
    for (const r of tr) await protokoll(db, ich.id, 'schluessel_bestaetigt', { tresor: r.tresor_id }, { konto: kontoId, zweck: b.zweck });
    return antwort(200, { ok: true });
  }));

  /**
   * Frische authentik-Anmeldung des Admins (ID-Token mit auth_time und [nonce]); jede nonce
   * nur einmal (konto_nonce, achte Prüfung A4). null = gut, sonst die Antwort.
   * Ein abgelehnter Versuch verbraucht die nonce nicht (die Transaktion rollt zurück).
   */
  async function frischPruefen(db, req, idToken, nonce) {
    let authTime;
    try {
      ({ authTime } = await pruefen.idToken(idToken, { sub: req.nutzer.sub, nonce, hoechstensSekunden: config.frischeSekunden }));
    } catch (e) {
      if (!(e instanceof AnmeldeFehler)) throw e;
      return antwort(403, { fehler: 'frische_anmeldung', grund: e.message });
    }
    if (!await nonceVerbrauchen(db, nonce, authTime, config.frischeSekunden)) {
      return antwort(403, { fehler: 'frische_anmeldung', grund: 'schon_verwendet' });
    }
    return null;
  }

  /**
   * Widerruf bzw. Rücknahme (achte Prüfung, A1): nur mit frischer Anmeldung und Signatur des
   * Admins über 'rwpw1|<zweck>|<konto>|<admin>|<zeit>' ‖ box ‖ sign. Gemeinsame Prüfung, null = gut.
   */
  async function widerrufPruefen(db, req, ich, b, kontoId, { nonceZweck, signZweck }) {
    const signatur = P.bytes(req.body?.signatur, 'signatur', { genau: 64 });
    const idToken = P.text(req.body?.idToken, 'idToken', { max: 8192, leer: false });
    const zeit = P.text(req.body?.zeit, 'zeit', { max: 40, leer: false });
    const ms = Date.parse(zeit);
    if (zeit !== req.body.zeit || !ZEIT.test(zeit) || !Number.isFinite(ms) || Math.abs(Date.now() - ms) > WIDERRUF_ZEIT_S * 1000) {
      throw new P.EingabeFehler('zeit');
    }
    const frisch = await frischPruefen(db, req, idToken, widerrufNonce(nonceZweck, kontoId, b.box_public, b.sign_public, req.body.zufall));
    if (frisch) return { fehler: frisch };
    if (!P.signaturOk(ich.sign_public, P.signText(signZweck, [kontoId, ich.id, zeit], b.box_public, b.sign_public), signatur)) {
      throw new P.EingabeFehler('signatur', 'signatur');
    }
    return { zeit, signatur };
  }

  async function bestaetigungSperren(db, kontoId) {
    const { rows: [b] } = await db.query(
      `SELECT b.*, k.box_public, k.sign_public, k.ersetzt_durch FROM bestaetigung b JOIN konto k ON k.id = b.konto_id
        WHERE b.konto_id = $1 FOR UPDATE OF b`, [kontoId]);
    return b && !b.ersetzt_durch ? b : null;
  }

  /**
   * Widerrufen (Admin): Beim Dienst nehmen die Apps danach nichts mehr von ihm an.
   * Beim Schlüssel einer Person heisst es «abgelehnt»: der Dienst fragt neu an.
   * Seit der achten Prüfung (A1) nur mit frischer Anmeldung (nonce über Konto, Schlüssel
   * und Zufall, einmal) und Signatur des Admins; der Dienst prüft sie selbst.
   */
  api.post('/bestaetigungen/:konto/widerrufen', mitTransaktion(async (req, res, db) => {
    const ich = await nurAdmin(req, res, db);
    if (!ich) return null;
    const kontoId = P.uuid(req.params.konto, 'konto');
    // Ältere Apps schicken nichts mit: verständlich ablehnen.
    if (req.body?.zufall === undefined) return antwort(409, { fehler: 'app_zu_alt' });
    const b = await bestaetigungSperren(db, kontoId);
    if (!b) return antwort(404, { fehler: 'unbekannt' });
    if (b.widerrufen) return antwort(409, { fehler: 'schon_widerrufen' });
    const w = await widerrufPruefen(db, req, ich, b, kontoId, { nonceZweck: 'widerrufen', signZweck: ZWECK_WIDERRUF });
    if (w.fehler) return w.fehler;
    await db.query(
      `UPDATE bestaetigung SET widerrufen = now(), widerrufen_von = $2, widerruf_zeit = $3, widerruf_signatur = $4
        WHERE konto_id = $1`, [kontoId, ich.id, w.zeit, w.signatur]);
    await protokoll(db, ich.id, 'bestaetigung_widerrufen', {}, { konto: kontoId, zweck: b.zweck, zeit: w.zeit });
    return antwort(200, { ok: true });
  }));

  /**
   * Widerruf zurücknehmen (Admin, achte Prüfung A1): nur für den Tresor-Dienst (eine
   * abgelehnte Person fragt der Dienst ohnehin neu an), nur mit frischer Anmeldung und
   * Signatur über eine Zeit nach der des Widerrufs. Die frühere Bestätigung gilt wieder.
   */
  api.post('/bestaetigungen/:konto/widerruf-zuruecknehmen', mitTransaktion(async (req, res, db) => {
    const ich = await nurAdmin(req, res, db);
    if (!ich) return null;
    const kontoId = P.uuid(req.params.konto, 'konto');
    if (req.body?.zufall === undefined) return antwort(409, { fehler: 'app_zu_alt' });
    const b = await bestaetigungSperren(db, kontoId);
    if (!b) return antwort(404, { fehler: 'unbekannt' });
    if (b.zweck !== 'dienst') return antwort(409, { fehler: 'nur_dienst' });
    if (!b.widerrufen) return antwort(409, { fehler: 'nicht_widerrufen' });
    const w = await widerrufPruefen(db, req, ich, b, kontoId, { nonceZweck: 'widerruf-zuruecknehmen', signZweck: ZWECK_WIDERRUF_ZURUECK });
    if (w.fehler) return w.fehler;
    if (b.widerruf_zeit && !(Date.parse(w.zeit) > Date.parse(b.widerruf_zeit))) return antwort(409, { fehler: 'zeit_vor_widerruf' });
    await db.query(
      `UPDATE bestaetigung SET widerrufen = NULL, widerrufen_von = NULL, widerruf_zeit = NULL, widerruf_signatur = NULL,
              zurueck = now(), zurueck_von = $2, zurueck_zeit = $3, zurueck_signatur = $4
        WHERE konto_id = $1`, [kontoId, ich.id, w.zeit, w.signatur]);
    await protokoll(db, ich.id, 'widerruf_zurueckgenommen', {}, { konto: kontoId, zweck: b.zweck, zeit: w.zeit });
    return antwort(200, { ok: true });
  }));
}

module.exports = { einbinden, erlaubtFuerDienst, bestaetigungNonce, widerrufNonce, ZWECK_WIDERRUF, ZWECK_WIDERRUF_ZURUECK };
