// SPDX-License-Identifier: GPL-3.0-or-later
//
// Gruppentresore (Etappe 2): anlegen, Mitglieder, Rollen, Freischalten,
// Schlüsselwechsel, Protokoll, AD-Gruppe verknüpfen.
//
// Der Server kennt keinen Tresorschlüssel. Er kann darum niemandem Zugriff
// geben: Ein Mitglied mit Zugriff versiegelt den Schlüssel für die neue Person
// und signiert diesen Zugang. Der Server prüft nur Rollen, Versionen und dass
// die Signatur vom hochladenden Konto stammt.
'use strict';
const P = require('./pruefen');
const { transaktion } = require('./db');
const { AuthentikFehler } = require('./authentik');
const anhaenge = require('./anhaenge');

const RANG = { lesen: 1, bearbeiten: 2, verwalten: 3 };
const ROLLEN = Object.keys(RANG);

/** Antwort mit Status und Body, die eine Transaktion zurückgibt. */
const antwort = (status, body) => ({ status, body });

/** Verwaltete AD-Tresore pflegt nur der Tresor-Dienst (authentik ist massgebend). */
const VERWALTET = { status: 409, body: { fehler: 'verwaltet' } };

/** «0.9.1+26» → [0, 9, 1]; unlesbar → null. */
function versionLesen(s) {
  const m = /^(\d{1,4})\.(\d{1,4})\.(\d{1,4})(?:[+-].*)?$/.exec(String(s ?? '').trim());
  return m ? [Number(m[1]), Number(m[2]), Number(m[3])] : null;
}

/**
 * Neunte Prüfung: Ist die App (Header x-rosenweg-app) älter als [min]? Leer/0 = keine
 * Mindestversion. Ohne oder mit unlesbarem Header gilt die App als zu alt.
 */
function appZuAlt(kopf, min) {
  const soll = versionLesen(min);
  if (!soll || soll.every((x) => x === 0)) return false;
  const ist = versionLesen(kopf);
  if (!ist) return true;
  for (let i = 0; i < 3; i++) {
    if (ist[i] !== soll[i]) return ist[i] < soll[i];
  }
  return false;
}

function rolleLesen(wert, feld = 'rolle') {
  if (!ROLLEN.includes(wert)) throw new P.EingabeFehler(feld, 'keine_rolle');
  return wert;
}

/** Tresorzeile sperren (FOR UPDATE): serialisiert Mitglieder, Freischalten und Schlüsselwechsel. */
async function tresorSperren(db, tresorId) {
  const { rows: [t] } = await db.query('SELECT * FROM tresor WHERE id = $1 FOR UPDATE', [tresorId]);
  return t || null;
}

async function aktiveVerwalter(db, tresorId) {
  const { rows: [z] } = await db.query(
    "SELECT count(*)::int AS n FROM mitglied WHERE tresor_id = $1 AND rolle = 'verwalten' AND status = 'aktiv'", [tresorId]);
  return z.n;
}

/**
 * Mitglied entfernen (Tresorzeile muss gesperrt sein). War es aktiv, kennt es
 * den Tresorschlüssel: dann ist ein Schlüsselwechsel nötig (tresor_entfernt).
 */
async function mitgliedEntfernen(db, protokoll, { tresor, kontoId, von = null, grund }) {
  const { rows: [m] } = await db.query(
    'DELETE FROM mitglied WHERE tresor_id = $1 AND konto_id = $2 RETURNING status, rolle, quelle', [tresor.id, kontoId]);
  if (!m) return null;
  if (m.status === 'aktiv') {
    await db.query(
      'INSERT INTO tresor_entfernt (tresor_id, konto_id, entfernt_von, grund, schluessel_version) VALUES ($1,$2,$3,$4,$5)',
      [tresor.id, kontoId, von, grund, tresor.schluessel_version]);
  }
  await protokoll(db, von, 'mitglied_entfernt', { tresor: tresor.id },
    { konto: kontoId, grund, rolle: m.rolle, warAktiv: m.status === 'aktiv' });
  return m;
}

/** Zugang aus dem Body lesen und die Signatur des hochladenden Kontos prüfen. */
function zugangLesen(z, feld, { tresorId, version, signPublic }) {
  if (!z || typeof z !== 'object') throw new P.EingabeFehler(feld);
  const kontoId = P.uuid(z.kontoId, `${feld}.kontoId`);
  const versiegelt = P.bytes(z.versiegelt, `${feld}.versiegelt`, { min: 48 + 32, max: 1024 });
  const signatur = P.bytes(z.signatur, `${feld}.signatur`, { genau: 64 });
  if (!P.signaturOk(signPublic, P.signText('tresorzugang', [tresorId, version, kontoId], versiegelt), signatur)) {
    throw new P.EingabeFehler(`${feld}.signatur`, 'signatur');
  }
  return { kontoId, versiegelt, signatur, bindung: bindungLesen(z.bindung, `${feld}.bindung`) };
}

/**
 * Einladung (achte Prüfung, G1, docs/krypto.md): {zeit, signatur} vom hinzufügenden
 * Konto über 'rwpw1|einladung|<tresor>|<konto>|<rolle>|<zeit>' ‖ box ‖ sign. Optional
 * (ältere Apps schicken keine); ist sie da, muss sie zum hochladenden Konto passen.
 * Die Apps prüfen sie selbst – der Server speichert sie nur.
 */
function einladungLesen(e, { tresorId, kontoId, rolle, ziel, von }) {
  if (e === undefined || e === null) return null;
  if (typeof e !== 'object' || Array.isArray(e)) throw new P.EingabeFehler('einladung');
  const zeit = P.ganzzahl(e.zeit, 'einladung.zeit', { min: 1, max: 2 ** 40 });
  const signatur = P.bytes(e.signatur, 'einladung.signatur', { genau: 64 });
  const text = P.signText('einladung', [tresorId, kontoId, rolle, zeit], ziel.box_public, ziel.sign_public);
  if (!P.signaturOk(von.sign_public, text, signatur)) throw new P.EingabeFehler('einladung.signatur', 'signatur');
  return { von: von.id, rolle, zeit, signatur: signatur.toString('base64') };
}

/**
 * Empfängerbindung (Zugang Format 2, App 0.6.2, docs/krypto.md): optional, 64 Byte.
 * Prüfen kann sie nur der Empfänger bzw. ein Mitglied mit dessen Schlüsseln; der
 * Server speichert sie nur (ältere Apps schicken keine).
 */
function bindungLesen(b, feld) {
  if (b === undefined || b === null) return null;
  return P.bytes(b, feld, { genau: 64 });
}

/**
 * Bindet die Endpunkte ein.
 * @param {import('express').Router} api
 * @param {object} h  Hilfen aus app.js
 */
function einbinden(api, h) {
  const { pool, asynchron, mussKonto, protokoll, istAdmin, abgleich, b64, jsonGross, minAppGruppen = '' } = h;

  /**
   * Neunte Prüfung: Schreibaktionen in Gruppentresoren erst ab [minAppGruppen] (alle
   * Mitglieder sollen die Prüfungen ab 0.9.1 machen). Nur eine Bremse, nicht
   * sicherheitstragend. Der Tresor-Dienst ist ausgenommen. null = in Ordnung.
   */
  const versionBremse = (req, z) => (z.konto.art !== 'dienst' && appZuAlt(req.get('x-rosenweg-app'), minAppGruppen)
    ? antwort(426, { fehler: 'app_zu_alt', mindestens: minAppGruppen })
    : null);

  /** Eigene Mitgliedschaft (aktiv) mit Mindestrolle; sperrt die Tresorzeile. */
  async function zugriff(req, res, db, { min = 'lesen', sperren = 'FOR UPDATE' } = {}) {
    const k = await mussKonto(req, res, db);
    if (!k) return null;
    const tresorId = P.uuid(req.params.tresor, 'tresor');
    const { rows: [t] } = await db.query(`SELECT * FROM tresor WHERE id = $1 ${sperren}`, [tresorId]);
    const { rows: [m] } = t
      ? await db.query('SELECT * FROM mitglied WHERE tresor_id = $1 AND konto_id = $2', [tresorId, k.id])
      : { rows: [] };
    if (!t || !m || m.status !== 'aktiv') {
      res.status(404).json({ fehler: 'unbekannt' });
      return null;
    }
    if (RANG[m.rolle] < RANG[min]) {
      res.status(403).json({ fehler: 'keine_berechtigung', noetig: min });
      return null;
    }
    return { konto: k, tresor: t, rolle: m.rolle };
  }

  /**
   * Transaktion mit Antwort; antwortet nicht, wenn fn schon geantwortet hat
   * (null). Ein Fehler mit «antwort» rollt zurück und antwortet damit.
   * [danach] läuft nach erfolgreichem Abschluss (z. B. AD-Abgleich anstossen).
   */
  const mitTransaktion = (fn, danach) => asynchron(async (req, res) => {
    let a;
    try {
      a = await transaktion(pool, (db) => fn(req, res, db));
    } catch (e) {
      if (!e.antwort) throw e;
      a = e.antwort;
    }
    if (a) res.status(a.status).json(a.body);
    if (a && a.status < 300 && danach) danach(req, a);
  });

  /** AD-Abgleich eines Tresors im Hintergrund anstossen (Fehler nur loggen). */
  const abgleichAnstossen = (req, a) => {
    const id = a.body?.id || req.params.tresor;
    if (abgleich?.an && a.body?.abgleichen) abgleich.tresorAbgleichen(id).catch(() => {});
  };

  // ───── Tresor anlegen (Admin) ─────
  api.post('/tresore', mitTransaktion(async (req, res, db) => {
    const k = await mussKonto(req, res, db);
    if (!k) return null;
    if (!(await istAdmin(req))) return antwort(403, { fehler: 'nur_admin' });
    const b = req.body || {};
    const id = P.uuid(b.id, 'id');
    if (b.art === 'verwaltet') return verwaltetAnlegen(db, k, id, b);
    // Neue AD-Verknüpfungen gibt es nur noch als verwaltete Tresore (Tresor-Dienst).
    if (b.art === 'ad') return antwort(409, { fehler: 'ad_nur_verwaltet' });
    if (b.art !== 'eigen') throw new P.EingabeFehler('art');
    const adGruppe = b.art === 'ad' ? P.text(b.adGruppe, 'adGruppe', { max: 150, leer: false }) : null;
    const name = P.umschlag(b.name, 'name', 4096);
    const z = zugangLesen({ ...b.zugang, kontoId: k.id }, 'zugang', { tresorId: id, version: 1, signPublic: k.sign_public });
    const { rowCount } = await db.query(
      `INSERT INTO tresor (id, art, name_umschlag, ad_gruppe, erstellt_von) VALUES ($1,$2,$3,$4,$5) ON CONFLICT (id) DO NOTHING`,
      [id, b.art, name, adGruppe, k.id]);
    if (!rowCount) return antwort(409, { fehler: 'id_vergeben' });
    await db.query(
      `INSERT INTO mitglied (tresor_id, konto_id, rolle, status, quelle, zugang_versiegelt, zugang_signatur, zugang_von, schluessel_version, zugang_bindung)
       VALUES ($1,$2,'verwalten','aktiv','manuell',$3,$4,$2,1,$5)`,
      [id, k.id, z.versiegelt, z.signatur, z.bindung]);
    await protokoll(db, k.id, 'tresor_angelegt', { tresor: id }, { art: b.art, adGruppe });
    return antwort(201, { id, abgleichen: b.art === 'ad' });
  }, abgleichAnstossen));

  /**
   * Verwalteter AD-Tresor: Der Admin legt nur Tresor und AD-Gruppe fest; den
   * Schlüssel erzeugt der Tresor-Dienst («einrichten»). Der Admin wird nicht Mitglied.
   */
  async function verwaltetAnlegen(db, k, id, b) {
    const adGruppe = P.text(b.adGruppe, 'adGruppe', { max: 150, leer: false });
    const { rows: [doppelt] } = await db.query(
      "SELECT id FROM tresor WHERE art = 'verwaltet' AND lower(ad_gruppe) = lower($1)", [adGruppe]);
    if (doppelt) return antwort(409, { fehler: 'gruppe_vergeben', tresor: doppelt.id });
    const { rowCount } = await db.query(
      `INSERT INTO tresor (id, art, name_umschlag, ad_gruppe, erstellt_von) VALUES ($1,'verwaltet',NULL,$2,$3) ON CONFLICT (id) DO NOTHING`,
      [id, adGruppe, k.id]);
    if (!rowCount) return antwort(409, { fehler: 'id_vergeben' });
    const { rows: [d] } = await db.query("SELECT id FROM konto WHERE art = 'dienst' AND ersetzt_durch IS NULL");
    if (d) {
      await db.query(
        `INSERT INTO mitglied (tresor_id, konto_id, rolle, status, quelle) VALUES ($1,$2,'verwalten','ausstehend','dienst')`, [id, d.id]);
    }
    await protokoll(db, k.id, 'tresor_angelegt', { tresor: id }, { art: 'verwaltet', adGruppe });
    return antwort(201, { id, dienst: Boolean(d) });
  }

  // ───── Personen suchen (zum Hinzufügen) ─────
  api.get('/konten', asynchron(async (req, res) => {
    const k = await mussKonto(req, res);
    if (!k) return;
    const suche = P.text(String(req.query.suche ?? ''), 'suche', { max: 100 });
    if (suche.length < 2) return res.json({ konten: [] });
    const { rows } = await pool.query(
      `SELECT id, name FROM konto WHERE ersetzt_durch IS NULL AND art = 'person' AND id <> $1 AND name ILIKE $2 ESCAPE '\\' ORDER BY name LIMIT 20`,
      [k.id, `%${suche.replace(/[\\%_]/g, (c) => `\\${c}`)}%`]);
    res.json({ konten: rows });
  }));

  // ───── Mitglieder ─────
  api.get('/tresore/:tresor/mitglieder', mitTransaktion(async (req, res, db) => {
    const z = await zugriff(req, res, db, { sperren: '' });
    if (!z) return null;
    const { rows } = await db.query(
      // «ersetzt»: Konto, das diese Person vorher hatte (Konto zurückgesetzt) – die App warnt dann.
      `SELECT m.*, k.name, k.box_public, k.sign_public, k.schluessel_signatur,
              (SELECT a.id FROM konto a WHERE a.ersetzt_durch = k.id AND a.id <> k.id ORDER BY a.ersetzt_am DESC LIMIT 1) AS ersetzt
         FROM mitglied m JOIN konto k ON k.id = m.konto_id
        WHERE m.tresor_id = $1 ORDER BY m.status, k.name`, [z.tresor.id]);
    const { rows: entfernt } = await db.query(
      `SELECT e.konto_id, k.name, e.entfernt, e.grund FROM tresor_entfernt e JOIN konto k ON k.id = e.konto_id
        WHERE e.tresor_id = $1 ORDER BY e.entfernt`, [z.tresor.id]);
    return antwort(200, {
      tresor: {
        id: z.tresor.id,
        art: z.tresor.art,
        adGruppe: z.tresor.ad_gruppe,
        schluesselVersion: z.tresor.schluessel_version,
        wechselNoetig: entfernt.length > 0,
        entfernt: entfernt.map((e) => ({ kontoId: e.konto_id, name: e.name, entfernt: e.entfernt, grund: e.grund })),
      },
      ich: { kontoId: z.konto.id, rolle: z.rolle, admin: await istAdmin(req) },
      mitglieder: rows.map((m) => ({
        kontoId: m.konto_id,
        name: m.name,
        rolle: m.rolle,
        status: m.status,
        quelle: m.quelle,
        seit: m.seit,
        zugangVon: m.zugang_von,
        schluesselVersion: m.schluessel_version,
        ersetzt: m.ersetzt,
        schluessel: { boxPublic: b64(m.box_public), signPublic: b64(m.sign_public), signatur: b64(m.schluessel_signatur) },
        // Zugang aktiver Mitglieder: Beim Schlüsselwechsel versiegelt die App nur an
        // Schlüssel, die sie geprüft hat oder deren bisheriger Zugang von einem ihr
        // vertrauten Schlüssel signiert ist (sie prüft die Signatur selbst).
        // bindung (Format 2) deckt auch die Schlüssel des Empfängers ab; ohne sie gilt der
        // Zugang beim Schlüsselwechsel nicht als Nachweis (nur geprüfte Schlüssel).
        zugang: m.status === 'aktiv'
          ? { versiegelt: b64(m.zugang_versiegelt), signatur: b64(m.zugang_signatur), ...(m.zugang_bindung ? { bindung: b64(m.zugang_bindung) } : {}) }
          : null,
        // Achte Prüfung (G1): signierte Einladung; die App prüft sie selbst.
        einladung: m.einladung || null,
        // Achte Prüfung (G2): Zugang zur Vorversion (vor dem letzten Schlüsselwechsel).
        zugangVorher: m.vorher_versiegelt && m.vorher_bindung
          ? { version: m.vorher_version, von: m.vorher_von, versiegelt: b64(m.vorher_versiegelt), signatur: b64(m.vorher_signatur), bindung: b64(m.vorher_bindung) }
          : null,
      })),
    });
  }));

  api.post('/tresore/:tresor/mitglieder', mitTransaktion(async (req, res, db) => {
    const z = await zugriff(req, res, db, { min: 'verwalten' });
    if (!z) return null;
    const alt = versionBremse(req, z);
    if (alt) return alt;
    if (z.tresor.art === 'persoenlich') return antwort(409, { fehler: 'persoenlich' });
    if (z.tresor.art === 'verwaltet') return VERWALTET;
    const b = req.body || {};
    const kontoId = P.uuid(b.kontoId, 'kontoId');
    const rolle = rolleLesen(b.rolle ?? 'bearbeiten');
    const { rows: [ziel] } = await db.query(
      "SELECT id, box_public, sign_public FROM konto WHERE id = $1 AND ersetzt_durch IS NULL AND art = 'person'", [kontoId]);
    if (!ziel) return antwort(404, { fehler: 'konto_unbekannt' });
    const einladung = einladungLesen(b.einladung, { tresorId: z.tresor.id, kontoId, rolle, ziel, von: z.konto });
    const { rowCount } = await db.query(
      `INSERT INTO mitglied (tresor_id, konto_id, rolle, status, quelle, einladung) VALUES ($1,$2,$3,'ausstehend','manuell',$4)
       ON CONFLICT DO NOTHING`, [z.tresor.id, kontoId, rolle, einladung]);
    if (!rowCount) return antwort(409, { fehler: 'schon_mitglied' });
    await protokoll(db, z.konto.id, 'mitglied_hinzugefuegt', { tresor: z.tresor.id }, { konto: kontoId, rolle, einladung: Boolean(einladung) });
    return antwort(201, { ok: true });
  }));

  api.put('/tresore/:tresor/mitglieder/:konto', mitTransaktion(async (req, res, db) => {
    const z = await zugriff(req, res, db, { min: 'verwalten' });
    if (!z) return null;
    const alt = versionBremse(req, z);
    if (alt) return alt;
    if (z.tresor.art === 'persoenlich') return antwort(409, { fehler: 'persoenlich' });
    if (z.tresor.art === 'verwaltet') return VERWALTET;
    const kontoId = P.uuid(req.params.konto, 'konto');
    const rolle = rolleLesen(req.body?.rolle);
    const { rows: [m] } = await db.query('SELECT * FROM mitglied WHERE tresor_id = $1 AND konto_id = $2', [z.tresor.id, kontoId]);
    if (!m) return antwort(404, { fehler: 'unbekannt' });
    if (m.rolle === rolle) return antwort(200, { ok: true });
    if (m.rolle === 'verwalten' && m.status === 'aktiv' && (await aktiveVerwalter(db, z.tresor.id)) <= 1) {
      return antwort(409, { fehler: 'letzter_verwalter' });
    }
    await db.query('UPDATE mitglied SET rolle = $3 WHERE tresor_id = $1 AND konto_id = $2', [z.tresor.id, kontoId, rolle]);
    await protokoll(db, z.konto.id, 'rolle_geaendert', { tresor: z.tresor.id }, { konto: kontoId, von: m.rolle, zu: rolle });
    return antwort(200, { ok: true });
  }));

  api.delete('/tresore/:tresor/mitglieder/:konto', mitTransaktion(async (req, res, db) => {
    const kontoId = P.uuid(req.params.konto, 'konto');
    const k = await mussKonto(req, res, db);
    if (!k) return null;
    const selbst = kontoId === k.id;
    const z = await zugriff(req, res, db, { min: selbst ? 'lesen' : 'verwalten' });
    if (!z) return null;
    if (z.tresor.art === 'persoenlich') return antwort(409, { fehler: 'persoenlich' });
    if (z.tresor.art === 'verwaltet') return VERWALTET;
    const { rows: [m] } = await db.query('SELECT * FROM mitglied WHERE tresor_id = $1 AND konto_id = $2', [z.tresor.id, kontoId]);
    if (!m) return antwort(404, { fehler: 'unbekannt' });
    // AD-Mitglieder kämen beim nächsten Abgleich wieder: in authentik aus der Gruppe nehmen.
    if (m.quelle === 'ad') return antwort(409, { fehler: 'ad_mitglied' });
    if (m.rolle === 'verwalten' && m.status === 'aktiv' && (await aktiveVerwalter(db, z.tresor.id)) <= 1) {
      return antwort(409, { fehler: 'letzter_verwalter' });
    }
    const weg = await mitgliedEntfernen(db, protokoll, { tresor: z.tresor, kontoId, von: k.id, grund: selbst ? 'ausgetreten' : 'entfernt' });
    return antwort(200, { ok: true, wechselNoetig: weg.status === 'aktiv' });
  }));

  // ───── Freischalten: Zugänge für ausstehende Mitglieder hochladen ─────
  api.post('/tresore/:tresor/freischalten', mitTransaktion(async (req, res, db) => {
    const z = await zugriff(req, res, db, { min: 'bearbeiten' });
    if (!z) return null;
    const alt = versionBremse(req, z);
    if (alt) return alt;
    const b = req.body || {};
    const version = P.ganzzahl(b.schluesselVersion, 'schluesselVersion', { min: 1 });
    if (version !== z.tresor.schluessel_version) {
      return antwort(409, { fehler: 'schluessel_veraltet', schluesselVersion: z.tresor.schluessel_version });
    }
    if (!Array.isArray(b.zugaenge) || !b.zugaenge.length || b.zugaenge.length > 500) throw new P.EingabeFehler('zugaenge');
    const zugaenge = b.zugaenge.map((x, i) => zugangLesen(x, `zugaenge.${i}`,
      { tresorId: z.tresor.id, version, signPublic: z.konto.sign_public }));
    if (new Set(zugaenge.map((x) => x.kontoId)).size !== zugaenge.length) throw new P.EingabeFehler('zugaenge', 'doppelt');
    if (z.tresor.art === 'verwaltet') {
      // In verwalteten Tresoren schalten Mitglieder nur den Tresor-Dienst frei (neuer Dienstschlüssel).
      const { rows } = await db.query("SELECT id FROM konto WHERE id = ANY($1::uuid[]) AND art = 'dienst'", [zugaenge.map((x) => x.kontoId)]);
      if (rows.length !== zugaenge.length) return VERWALTET;
    }
    for (const x of zugaenge) {
      const r = await db.query(
        `UPDATE mitglied SET status = 'aktiv', zugang_versiegelt = $3, zugang_signatur = $4, zugang_von = $5,
                schluessel_version = $6, seit = now(), zugang_bindung = $7
          WHERE tresor_id = $1 AND konto_id = $2 AND status = 'ausstehend'`,
        [z.tresor.id, x.kontoId, x.versiegelt, x.signatur, z.konto.id, version, x.bindung]);
      if (!r.rowCount) {
        const e = new Error('nicht_ausstehend');
        e.antwort = antwort(409, { fehler: 'nicht_ausstehend', kontoId: x.kontoId });
        throw e;
      }
      await protokoll(db, z.konto.id, 'freigeschaltet', { tresor: z.tresor.id }, { konto: x.kontoId, version });
    }
    return antwort(200, { freigeschaltet: zugaenge.length });
  }));

  /** «verwerfen» im Schlüsselwechsel lesen (P4-4): {eintraege:[id], verlauf:[{eintragId,version}], anhaenge:[id]}. */
  function verwerfenLesen(v) {
    if (v === undefined || v === null) return { eintraege: [], verlauf: [], anhaenge: [] };
    if (typeof v !== 'object' || Array.isArray(v)) throw new P.EingabeFehler('verwerfen');
    const liste = (x, feld, max) => {
      if (x === undefined) return [];
      if (!Array.isArray(x) || x.length > max) throw new P.EingabeFehler(`verwerfen.${feld}`);
      return x;
    };
    return {
      eintraege: liste(v.eintraege, 'eintraege', 20000).map((x, i) => P.uuid(x, `verwerfen.eintraege.${i}`)),
      verlauf: liste(v.verlauf, 'verlauf', 200000).map((f, i) => ({
        eintragId: P.uuid(f?.eintragId, `verwerfen.verlauf.${i}.eintragId`),
        version: P.ganzzahl(f?.version, `verwerfen.verlauf.${i}.version`, { min: 1 }),
      })),
      anhaenge: liste(v.anhaenge, 'anhaenge', 100000).map((x, i) => P.uuid(x, `verwerfen.anhaenge.${i}`)),
    };
  }

  // ───── Schlüsselwechsel: atomar, mit Versionsprüfung ─────
  // Grosser JSON-Parser (alle Einträge) erst hier, also nach der Anmeldung (app.js).
  api.post('/tresore/:tresor/schluesselwechsel', jsonGross, mitTransaktion(async (req, res, db) => {
    const z = await zugriff(req, res, db, { min: 'bearbeiten' });
    if (!z) return null;
    const alt = versionBremse(req, z);
    if (alt) return alt;
    const t = z.tresor;
    if (t.art === 'verwaltet' && z.konto.art !== 'dienst') return VERWALTET;
    if (t.art !== 'verwaltet' && z.konto.art === 'dienst') return antwort(403, { fehler: 'nicht_fuer_dienst' });
    // V2 (dritte Prüfung): Freiwillig (ohne vorheriges Entfernen) wechselt nur, wer verwaltet.
    // Nach dem Entfernen darf jedes Mitglied mit Schreibrecht den offenen Wechsel erledigen.
    const verwalter = z.rolle === 'verwalten';
    if (!verwalter) {
      const { rows: [o] } = await db.query('SELECT EXISTS (SELECT 1 FROM tresor_entfernt WHERE tresor_id = $1) AS offen', [t.id]);
      if (!o.offen) return antwort(403, { fehler: 'keine_berechtigung', noetig: 'verwalten' });
    }
    const b = req.body || {};
    const basis = P.ganzzahl(b.basisVersion, 'basisVersion', { min: 1 });
    if (basis !== t.schluessel_version) return antwort(409, { fehler: 'schluessel_veraltet', schluesselVersion: t.schluessel_version });
    const neu = basis + 1;
    const name = P.umschlag(b.name, 'name', 4096);
    if (!Array.isArray(b.zugaenge) || b.zugaenge.length > 2000) throw new P.EingabeFehler('zugaenge');
    if (!Array.isArray(b.eintraege) || b.eintraege.length > 20000) throw new P.EingabeFehler('eintraege');
    const zugaenge = b.zugaenge.map((x, i) => zugangLesen(x, `zugaenge.${i}`, { tresorId: t.id, version: neu, signPublic: z.konto.sign_public }));
    // Aktive Mitglieder, deren Schlüssel die App (bzw. der Dienst) nicht als
    // vertraut nachweisen kann: kein neuer Zugang, sie warten danach wieder auf
    // Freischaltung (mit Prüfcode). Wer wechselt, kann sich nicht selbst auslassen.
    if (b.ausgelassen !== undefined && (!Array.isArray(b.ausgelassen) || b.ausgelassen.length > 2000)) throw new P.EingabeFehler('ausgelassen');
    const ausgelassen = (b.ausgelassen || []).map((x, i) => P.uuid(x, `ausgelassen.${i}`));
    if (ausgelassen.includes(z.konto.id)) throw new P.EingabeFehler('ausgelassen', 'selbst');
    const eintraege = b.eintraege.map((e, i) => ({
      id: P.uuid(e?.id, `eintraege.${i}.id`),
      basisVersion: P.ganzzahl(e?.basisVersion, `eintraege.${i}.basisVersion`, { min: 1 }),
      umschlag: P.umschlag(e?.umschlag, `eintraege.${i}.umschlag`, 64 * 1024),
    }));
    // Anhänge (Etappe 4b): nur die Köpfe mit dem Dateischlüssel werden neu verschlüsselt.
    const neueKoepfe = anhaenge.wechselLesen(b);
    // Frühere Fassungen (V2): umgeschlüsselt mitschicken statt löschen.
    if (b.verlauf !== undefined && (!Array.isArray(b.verlauf) || b.verlauf.length > 200000)) throw new P.EingabeFehler('verlauf');
    const verlauf = (b.verlauf || []).map((v, i) => ({
      eintragId: P.uuid(v?.eintragId, `verlauf.${i}.eintragId`),
      version: P.ganzzahl(v?.version, `verlauf.${i}.version`, { min: 1 }),
      umschlag: P.umschlag(v?.umschlag, `verlauf.${i}.umschlag`, 64 * 1024),
    }));
    // Vierte Prüfung (P4-4): Was der Wechselnde mit dem alten Schlüssel nicht lesen kann (z. B. eine
    // Fassung, die ein Insider mit Müll angelegt hat), meldet er unter «verwerfen»: Fassungen und
    // Anhänge werden gelöscht, Einträge (mit Platzhalter) in den Papierkorb gelegt. Sonst
    // blockierte ein einziges unlesbares Stück jeden Wechsel.
    const verwerfen = verwerfenLesen(b.verwerfen);
    // Client entscheidet selbst, dass Anhänge neu verschlüsselt werden (A1): z. B. der Dienst
    // nach einem AD-Austritt, den der Server nicht als Entfernen führt.
    const neuVerschluesseln = b.neuVerschluesseln === true;

    // Alle aktiven Mitglieder brauchen einen neuen Zugang – nicht mehr, nicht weniger.
    const { rows: aktive } = await db.query("SELECT konto_id FROM mitglied WHERE tresor_id = $1 AND status = 'aktiv'", [t.id]);
    const soll = new Set(aktive.map((m) => m.konto_id));
    const ist = new Set([...zugaenge.map((x) => x.kontoId), ...ausgelassen]);
    if (ist.size !== zugaenge.length + ausgelassen.length || soll.size !== ist.size || [...soll].some((id) => !ist.has(id))) {
      return antwort(409, { fehler: 'mitglieder_geaendert', aktiv: [...soll] });
    }
    // V2: Wer nicht verwaltet, lässt nur Mitglieder aus, deren Zugang keine Empfängerbindung
    // hat (alte Apps), und nie Verwalter. Verwalter (und der Dienst) können ohnehin entfernen.
    if (!verwalter && ausgelassen.length) {
      const { rows: verboten } = await db.query(
        `SELECT konto_id FROM mitglied WHERE tresor_id = $1 AND konto_id = ANY($2::uuid[])
            AND (rolle = 'verwalten' OR zugang_bindung IS NOT NULL)`, [t.id, ausgelassen]);
      if (verboten.length) return antwort(403, { fehler: 'auslassen_verboten', konten: verboten.map((r) => r.konto_id) });
    }
    // Alle Einträge (auch im Papierkorb) mit ihrer aktuellen Version.
    const { rows: alle } = await db.query('SELECT id, version, erstellt FROM eintrag WHERE tresor_id = $1 FOR UPDATE', [t.id]);
    const versionen = new Map(alle.map((e) => [e.id, e.version]));
    if (alle.length !== eintraege.length || eintraege.some((e) => versionen.get(e.id) !== e.basisVersion)
        || new Set(eintraege.map((e) => e.id)).size !== eintraege.length) {
      return antwort(409, { fehler: 'eintraege_geaendert' });
    }
    // P4-4: Ein unlesbarer aktueller Eintrag kommt mit einem Platzhalter (neuer Schlüssel) und
    // landet im Papierkorb; seine lesbaren Fassungen bleiben (Wiederherstellen in der App).
    if (new Set(verwerfen.eintraege).size !== verwerfen.eintraege.length || verwerfen.eintraege.some((id) => !versionen.has(id))) {
      return antwort(409, { fehler: 'eintraege_geaendert' });
    }
    const anhangFehler = await anhaenge.wechselPruefen(db, t.id, neueKoepfe, { verwerfen: verwerfen.anhaenge });
    if (anhangFehler) return anhangFehler;
    // Jede frühere Fassung genau einmal: umgeschlüsselt oder verworfen.
    const { rows: fassungen } = await db.query('SELECT eintrag_id, version FROM eintrag_verlauf WHERE tresor_id = $1 FOR UPDATE', [t.id]);
    const fassungSoll = new Set(fassungen.map((f) => `${f.eintrag_id}|${f.version}`));
    const fassungListe = [...verlauf, ...verwerfen.verlauf].map((f) => `${f.eintragId}|${f.version}`);
    const fassungIst = new Set(fassungListe);
    if (fassungIst.size !== fassungListe.length || fassungSoll.size !== fassungIst.size || [...fassungIst].some((x) => !fassungSoll.has(x))) {
      return antwort(409, { fehler: 'verlauf_geaendert', fassungen: fassungSoll.size });
    }

    // Verworfene Fassungen und Anhänge löschen (vor dem Umschreiben), im Protokoll festhalten.
    const etwasVerworfen = verwerfen.eintraege.length || verwerfen.verlauf.length || verwerfen.anhaenge.length;
    for (const f of verwerfen.verlauf) {
      await db.query('DELETE FROM eintrag_verlauf WHERE eintrag_id = $1 AND version = $2 AND tresor_id = $3', [f.eintragId, f.version, t.id]);
    }
    if (verwerfen.anhaenge.length) await db.query('DELETE FROM anhang WHERE tresor_id = $1 AND id = ANY($2::uuid[])', [t.id, verwerfen.anhaenge]);

    // Umschlüsseln ändert den Inhalt nicht: Autor und Zeit der Fassung bleiben (V1).
    for (const e of eintraege) {
      await db.query(
        `UPDATE eintrag SET umschlag = $2, schluessel_version = $3, version = version + 1, aenderung = nextval('aenderung_seq')
          WHERE id = $1`,
        [e.id, e.umschlag, neu]);
    }
    if (verwerfen.eintraege.length) {
      await db.query('UPDATE eintrag SET geloescht = coalesce(geloescht, now()) WHERE tresor_id = $1 AND id = ANY($2::uuid[])', [t.id, verwerfen.eintraege]);
    }
    if (etwasVerworfen) {
      await protokoll(db, z.konto.id, 'beim_wechsel_verworfen', { tresor: t.id }, {
        version: neu, eintraege: verwerfen.eintraege, verlauf: verwerfen.verlauf, anhaenge: verwerfen.anhaenge,
      });
    }
    for (const f of verlauf) {
      await db.query('UPDATE eintrag_verlauf SET umschlag = $3, schluessel_version = $4 WHERE eintrag_id = $1 AND version = $2',
        [f.eintragId, f.version, f.umschlag, neu]);
    }
    for (const x of zugaenge) {
      await db.query(
        // G2: bisherigen Zugang als Vorversion behalten (rechte Seiten lesen die alten Werte).
        `UPDATE mitglied SET vorher_version = schluessel_version, vorher_von = zugang_von, vorher_versiegelt = zugang_versiegelt,
                vorher_signatur = zugang_signatur, vorher_bindung = zugang_bindung,
                zugang_versiegelt = $3, zugang_signatur = $4, zugang_von = $5, schluessel_version = $6, zugang_bindung = $7
          WHERE tresor_id = $1 AND konto_id = $2`,
        [t.id, x.kontoId, x.versiegelt, x.signatur, z.konto.id, neu, x.bindung]);
    }
    for (const id of ausgelassen) {
      await db.query(
        `UPDATE mitglied SET status = 'ausstehend',
                vorher_version = schluessel_version, vorher_von = zugang_von, vorher_versiegelt = zugang_versiegelt,
                vorher_signatur = zugang_signatur, vorher_bindung = zugang_bindung,
                zugang_versiegelt = NULL, zugang_signatur = NULL, zugang_von = NULL,
                schluessel_version = NULL, zugang_bindung = NULL WHERE tresor_id = $1 AND konto_id = $2`, [t.id, id]);
      await protokoll(db, z.konto.id, 'zugang_ausgesetzt', { tresor: t.id }, { konto: id, version: neu, grund: 'nicht_geprueft' });
    }
    // Wer entfernt wurde, kannte den alten Schlüssel: Mit einem böswilligen Server kann er
    // alles lesen, was damit verschlüsselt ist – alle Einträge und Anhänge dieser Version,
    // nicht nur die bis zum Entfernen erstellten.
    const { rows: entfernt } = await db.query(
      `DELETE FROM tresor_entfernt WHERE tresor_id = $1 RETURNING konto_id, entfernt, grund`, [t.id]);
    const zuAendern = entfernt.length ? alle.map((e) => e.id) : [];
    // Anhänge, deren Dateischlüssel ein Entfernter kannte (vor dem Umschreiben der Köpfe markieren).
    const anhaengeNeu = entfernt.length || neuVerschluesseln ? await anhaenge.nachEntfernenMarkieren(db, t.id, neu) : 0;
    await anhaenge.wechselSchreiben(db, t.id, neueKoepfe, neu);
    await db.query('UPDATE tresor SET schluessel_version = $2, name_umschlag = $3 WHERE id = $1', [t.id, neu, name]);
    await protokoll(db, z.konto.id, 'schluessel_gewechselt', { tresor: t.id }, {
      version: neu,
      entfernt: entfernt.map((e) => ({ konto: e.konto_id, grund: e.grund, entfernt: e.entfernt })),
      eintraege: zuAendern,
      anhaengeNeuVerschluesseln: anhaengeNeu,
    });
    // Die anderen Mitglieder erfahren es beim nächsten Öffnen der App («diese Passwörter ändern»).
    if (zuAendern.length) {
      const { rows: namen } = await db.query('SELECT name FROM konto WHERE id = ANY($1::uuid[]) ORDER BY name', [entfernt.map((e) => e.konto_id)]);
      await db.query(
        `INSERT INTO hinweis (konto_id, tresor_id, art, details)
         SELECT m.konto_id, $1, 'passwoerter_aendern', $3 FROM mitglied m JOIN konto k ON k.id = m.konto_id
          WHERE m.tresor_id = $1 AND m.status = 'aktiv' AND m.konto_id <> $2 AND k.art = 'person'`,
        [t.id, z.konto.id, { version: neu, eintraege: zuAendern, entfernt: [...new Set(namen.map((n) => n.name))] }]);
    }
    return antwort(200, {
      schluesselVersion: neu, zuAendern, ausgelassen, anhaengeNeuVerschluesseln: anhaengeNeu,
      verworfen: { eintraege: verwerfen.eintraege.length, verlauf: verwerfen.verlauf.length, anhaenge: verwerfen.anhaenge.length },
    });
  }));

  // ───── Name ändern (Verwalten) ─────
  api.put('/tresore/:tresor/name', mitTransaktion(async (req, res, db) => {
    const z = await zugriff(req, res, db, { min: 'verwalten' });
    if (!z) return null;
    if (z.tresor.art === 'verwaltet') return VERWALTET;
    // Den Namen des persönlichen Tresors legt die Einrichtung fest; ändern lässt er
    // sich nicht (sonst könnte ein Token allein ihn unlesbar machen).
    if (z.tresor.art === 'persoenlich') return antwort(409, { fehler: 'persoenlich' });
    const version = P.ganzzahl(req.body?.schluesselVersion, 'schluesselVersion', { min: 1 });
    const name = P.umschlag(req.body?.name, 'name', 4096);
    if (version !== z.tresor.schluessel_version) return antwort(409, { fehler: 'schluessel_veraltet' });
    await db.query('UPDATE tresor SET name_umschlag = $2 WHERE id = $1', [z.tresor.id, name]);
    await protokoll(db, z.konto.id, 'tresor_umbenannt', { tresor: z.tresor.id });
    return antwort(200, { ok: true });
  }));

  // ───── AD-Verknüpfung lösen (Admin und Verwalter; nur alte AD-Tresore aus Etappe 2) ─────
  api.put('/tresore/:tresor/ad-gruppe', mitTransaktion(async (req, res, db) => {
    const z = await zugriff(req, res, db, { min: 'verwalten' });
    if (!z) return null;
    if (!(await istAdmin(req))) return antwort(403, { fehler: 'nur_admin' });
    if (z.tresor.art === 'persoenlich') return antwort(409, { fehler: 'persoenlich' });
    if (z.tresor.art === 'verwaltet') return VERWALTET;
    // Verknüpfen gibt es nur noch als verwalteter Tresor; bestehende AD-Tresore lassen sich lösen.
    if (req.body?.adGruppe !== null) return antwort(409, { fehler: 'ad_nur_verwaltet' });
    await db.query("UPDATE tresor SET art = 'eigen', ad_gruppe = NULL WHERE id = $1", [z.tresor.id]);
    // bisherige AD-Mitglieder bleiben, werden aber von Hand gepflegt
    await db.query("UPDATE mitglied SET quelle = 'manuell' WHERE tresor_id = $1 AND quelle = 'ad'", [z.tresor.id]);
    await protokoll(db, z.konto.id, 'ad_gruppe_geaendert', { tresor: z.tresor.id }, { von: z.tresor.ad_gruppe, zu: null });
    return antwort(200, { ok: true });
  }));

  // ───── Protokoll eines Tresors (alle aktiven Mitglieder) ─────
  api.get('/tresore/:tresor/protokoll', mitTransaktion(async (req, res, db) => {
    const z = await zugriff(req, res, db, { sperren: '' });
    if (!z) return null;
    const { rows } = await db.query(
      `SELECT p.zeit, p.aktion, p.konto_id, k.name, p.eintrag_id, p.details
         FROM protokoll p LEFT JOIN konto k ON k.id = p.konto_id
        WHERE p.tresor_id = $1 ORDER BY p.id DESC LIMIT 300`, [z.tresor.id]);
    // Namen der in den Details genannten Konten (z. B. wer freigeschaltet wurde)
    const ids = [...new Set(rows.flatMap((r) => [r.details?.konto, ...(r.details?.entfernt || []).map((e) => e.konto)]).filter(Boolean))];
    const { rows: namen } = ids.length ? await db.query('SELECT id, name FROM konto WHERE id = ANY($1::uuid[])', [ids]) : { rows: [] };
    return antwort(200, {
      namen: Object.fromEntries(namen.map((n) => [n.id, n.name])),
      protokoll: rows.map((r) => ({
        zeit: r.zeit, aktion: r.aktion, kontoId: r.konto_id, name: r.name, eintragId: r.eintrag_id, details: r.details,
      })),
    });
  }));

  // ───── AD-Gruppen (Admin) und Abgleich von Hand ─────
  api.get('/ad-gruppen', asynchron(async (req, res) => {
    const k = await mussKonto(req, res);
    if (!k) return;
    if (!(await istAdmin(req))) return res.status(403).json({ fehler: 'nur_admin' });
    if (!abgleich?.an) return res.status(503).json({ fehler: 'abgleich_aus' });
    try {
      const s = await abgleich.aktuellerStand({ hoechstensMs: 5 * 60_000 });
      res.json({ gruppen: [...s.gruppen.values()].sort((a, b) => a.localeCompare(b, 'de')) });
    } catch (e) {
      if (!(e instanceof AuthentikFehler)) throw e;
      res.status(502).json({ fehler: 'authentik', grund: e.message });
    }
  }));

  api.post('/abgleich', asynchron(async (req, res) => {
    const k = await mussKonto(req, res);
    if (!k) return;
    if (!(await istAdmin(req))) return res.status(403).json({ fehler: 'nur_admin' });
    if (!abgleich?.an) return res.status(503).json({ fehler: 'abgleich_aus' });
    try {
      res.json(await abgleich.laufen());
    } catch (e) {
      if (!(e instanceof AuthentikFehler)) throw e;
      res.status(502).json({ fehler: 'authentik', grund: e.message });
    }
  }));
}

module.exports = { appZuAlt, bindungLesen, einbinden, mitgliedEntfernen, tresorSperren, aktiveVerwalter, RANG, ROLLEN };
