// SPDX-License-Identifier: GPL-3.0-or-later
// Regressionstests der dritten Prüfung (12/2026) zu Server und Tresor-Dienst:
// D1 (Entfernen hängt an der Mitgliederliste des Servers), D2 (Rollback des
// Dienst-Zugangs), A1 (Anhang-Inhalt nicht an den Kopf gebunden), V1/V2
// (Verlauf umgehen), N4 (kein Vertrauen beim ersten Mal). Die Angriffe sind die
// PoCs der Prüfung; vor dem Fix gelangen sie, jetzt scheitern sie.
'use strict';
const S = '..';
const test = require('node:test');
const assert = require('node:assert/strict');
const { umgebung, uuid, bestaetigungText } = require('./hilfe');
const K = require('./klient');
const KR = require(`${S}/lib/krypto`);
const { dienst, speicherStand } = require(`${S}/lib/tresordienst`);
const { bestaetigungNonce } = require(`${S}/lib/dienst`);
const authentikLib = require(`${S}/lib/authentik`);
const B = (x) => Buffer.from(x, 'base64');
const b64 = (b) => Buffer.from(b).toString('base64');

const ak = { gruppen: ['technik', 'g3', 'g4', 'g5', 'g6', 'g7', 'g8'], benutzer: [] };
async function holen(url) {
  const u = new URL(url);
  const json = (d) => ({ ok: true, status: 200, json: async () => d });
  if (u.pathname === '/api/v3/core/groups/') return json({ pagination: { next: 0 }, results: ak.gruppen.map((name, i) => ({ pk: `g${i}`, name })) });
  if (u.pathname === '/api/v3/core/users/') {
    return json({ pagination: { next: 0 }, results: ak.benutzer.map((b) => ({
      pk: b.uid, uid: b.uid, username: b.uid, name: b.uid, is_active: true, groups_obj: b.gruppen.map((g) => ({ name: g })),
    })) });
  }
  return { ok: false, status: 404, json: async () => ({}) };
}
const benutzer = (sub, gruppen) => {
  const b = ak.benutzer.find((x) => x.uid === sub);
  if (b) b.gruppen = gruppen; else ak.benutzer.push({ uid: sub, gruppen });
};

let u;
test.before(async () => { u = await umgebung(); await KR.laden(); });
test.after(async () => { await u?.ende(); });

async function person(sub, gruppen = []) {
  const c = await K.neuerClient();
  const api = await u.als(sub, gruppen.length ? { gruppen } : {});
  const r = await api.post('/konto', c.einrichtung);
  assert.equal(r.status, 201, JSON.stringify(r.body));
  benutzer(sub, gruppen);
  return { c, api, sub, id: c.kontoId };
}

/** Bösartiger Server: Antworten an den Dienst verfälschen. */
function boeseApi(echt, h) {
  return {
    ...echt,
    get: async (p) => { const j = await echt.get(p); return h.get ? h.get(p, j) : j; },
    post: async (p, b) => (h.post ? h.post(p, b, () => echt.post(p, b)) : echt.post(p, b)),
    del: async (p, b) => (h.del ? h.del(p, b, () => echt.del(p, b)) : echt.del(p, b)),
  };
}

async function dienstEinrichten(h = {}) {
  const echt = u.dienstApi();
  const api = boeseApi(echt, h);
  const kontoId = KR.neueId();
  const konto = KR.kontoschluesselAus(Buffer.from(require('node:crypto').randomBytes(32)));
  const w = KR.wiederherstellungErstellen(konto, kontoId, Buffer.from(require('node:crypto').randomBytes(16)), { ops: 1, mem: 8 * 1024 * 1024 });
  const o = KR.oeffentlich(konto, kontoId);
  await echt.post('/dienst/konto', {
    id: kontoId, boxPublic: b64(o.box), signPublic: b64(o.sign), signatur: b64(o.signatur),
    wiederherstellung: { salz: b64(w.salz), ops: w.ops, mem: w.mem, umschlag: b64(w.umschlag) },
  });
  const log = { log() {}, warn() {}, error: (m) => process.env.DIENST_LOG && console.error(m) };
  const d = dienst({ api, konto, kontoId, adminGruppen: ['technik'], log, lokal: speicherStand(),
    bindung: u.bindung, authentik: authentikLib.klient({ apiUrl: 'https://authentik.test', apiToken: 't', holen }) });
  return { d, kontoId, o, konto };
}

async function bestaetigen(admin, kontoId, zweck) {
  const sk = (await admin.api.get(`/konten/${kontoId}/schluessel`)).body;
  const signatur = admin.c.signieren(await bestaetigungText(u.pool, zweck, kontoId, admin.id, B(sk.boxPublic), B(sk.signPublic)));
  const zufall = require('node:crypto').randomBytes(24).toString('base64url');
  const idToken = await u.idToken(admin.sub, { nonce: bestaetigungNonce(kontoId, B(sk.boxPublic), B(sk.signPublic), zufall) });
  const r = await admin.api.post(`/bestaetigungen/${kontoId}`, { signatur: b64(signatur), idToken, zufall });
  assert.equal(r.status, 200, JSON.stringify(r.body));
}

const zugangVon = async (tId, kontoId) => (await u.pool.query(
  'SELECT zugang_versiegelt, zugang_signatur, schluessel_version, status FROM mitglied WHERE tresor_id=$1 AND konto_id=$2', [tId, kontoId])).rows[0];

async function aufbau(prefix, gruppe, h) {
  const admin = await person(`${prefix}-admin`, ['technik']);
  const anna = await person(`${prefix}-anna`, [gruppe]);
  const mallory = await person(`${prefix}-mallory`, [gruppe]);
  const { d, kontoId: dId, o: dO, konto: dKonto } = await dienstEinrichten(h);
  await bestaetigen(admin, dId, KR.ZWECK_DIENST);
  // N4 (dritte Prüfung): ohne Anker keine Zugänge – den Admin am Dienst verankern.
  await d.adminManuellVerankern(admin.id, async () => true);
  const tId = uuid();
  assert.equal((await admin.api.post('/tresore', { id: tId, art: 'verwaltet', adGruppe: gruppe })).status, 201);
  await d.lauf();
  await bestaetigen(admin, anna.id, KR.ZWECK_KONTO);
  await bestaetigen(admin, mallory.id, KR.ZWECK_KONTO);
  const e = await d.lauf();
  assert.equal(e.freigegeben, 2, JSON.stringify(e));
  const zm = await zugangVon(tId, mallory.id);
  const t1 = mallory.c.zugangOeffnen(tId, { versiegelt: b64(zm.zugang_versiegelt), signatur: b64(zm.zugang_signatur), version: 1 }, b64(dO.sign));
  return { admin, anna, mallory, d, dId, dO, dKonto, tId, t1 };
}


const tresorVersion = async (tId) => (await u.pool.query('SELECT schluessel_version FROM tresor WHERE id=$1', [tId])).rows[0].schluessel_version;

test('D1a: Server verschweigt ausgetretenes Mitglied – Dienst wechselt trotzdem, aus seiner eigenen Liste', async () => {
  const h = {};
  const x = await aufbau('d1a', 'g3', h);
  benutzer('d1a-mallory', []); // verlässt die AD-Gruppe
  h.get = (p, j) => {
    if (p === '/dienst/stand') for (const t of j.tresore) t.mitglieder = t.mitglieder.filter((m) => m.kontoId !== x.mallory.id);
    return j;
  };
  const e = await x.d.lauf();
  assert.equal(e.gewechselt, 1, JSON.stringify(e));
  assert.equal(await tresorVersion(x.tId), 2, 'neuer Tresorschlüssel');
  const zm = await zugangVon(x.tId, x.mallory.id);
  assert.ok(!zm || zm.status !== 'aktiv', 'mallory ist draussen');
  assert.equal((await zugangVon(x.tId, x.anna.id)).schluessel_version, 2, 'anna hat den neuen Schlüssel');
  assert.deepEqual(Object.keys(x.d.ablage().tresore[x.tId].konten), [x.anna.id]);
});

test('D1b: Server ignoriert das Entfernen – Dienst versiegelt den neuen Schlüssel nicht an den Ausgetretenen', async () => {
  const h = {};
  const x = await aufbau('d1b', 'g4', h);
  benutzer('d1b-mallory', []);
  h.del = async (p, b, weiter) => (p.includes(x.mallory.id) ? { ok: true } : weiter());
  const e = await x.d.lauf();
  assert.equal(e.entfernt, 1);
  assert.equal(e.gewechselt, 1, 'Schlüssel gewechselt');
  const zm = await zugangVon(x.tId, x.mallory.id);
  assert.equal(zm.status, 'ausstehend', 'ausgelassen statt versiegelt');
  assert.equal(zm.zugang_versiegelt, null);
  assert.equal(zm.schluessel_version, null);
  // Nächster Lauf: kein Zugang für mallory, kein weiterer Wechsel
  const e2 = await x.d.lauf();
  assert.equal(e2.gewechselt, 0);
  assert.equal((await zugangVon(x.tId, x.mallory.id)).status, 'ausstehend');
});

test('D1c: Server verschweigt UND ignoriert das Entfernen – kein Wechsel möglich, dann auch keine neuen Zugänge zum alten Schlüssel', async () => {
  const h = {};
  const x = await aufbau('d1c', 'g6', h);
  const neu = await person('d1c-neu', ['g6']);
  await x.d.lauf(); // Dienst fragt die Bestätigung an
  await bestaetigen(x.admin, neu.id, KR.ZWECK_KONTO);
  benutzer('d1c-mallory', []);
  h.get = (p, j) => {
    if (p === '/dienst/stand') for (const t of j.tresore) t.mitglieder = t.mitglieder.filter((m) => m.kontoId !== x.mallory.id);
    return j;
  };
  h.del = async (p, b, weiter) => (p.includes(x.mallory.id) ? { ok: true } : weiter());
  const e = await x.d.lauf();
  assert.equal(e.gewechselt, 0, 'Server lässt den Wechsel scheitern (mallory fehlt)');
  assert.deepEqual(e.wechselOffen, ['g6']);
  assert.equal(e.freigegeben, 0, 'neues Mitglied bekommt den alten Schlüssel nicht');
  assert.notEqual((await zugangVon(x.tId, neu.id))?.status, 'aktiv');
});

test('D2: Rollback des Dienst-Zugangs – Dienst nimmt den alten Schlüssel nicht an, neues Mitglied bekommt ihn nicht', async () => {
  const h = {};
  const x = await aufbau('d2', 'g5', h);
  const alt = (await u.dienstApi().get('/tresore')).tresore.find((t) => t.id === x.tId).zugang;
  benutzer('d2-mallory', []);
  let e = await x.d.lauf();
  assert.equal(e.gewechselt, 1);
  const neu = await person('d2-neu', ['g5']);
  await x.d.lauf();
  await bestaetigen(x.admin, neu.id, KR.ZWECK_KONTO);
  let gesendet = null;
  h.get = (p, j) => {
    if (p === '/tresore') for (const t of j.tresore) if (t.id === x.tId) t.zugang = alt;
    return j;
  };
  h.post = async (p, b, weiter) => {
    if (p === `/dienst/tresore/${x.tId}/mitglieder` && b.kontoId === neu.id && b.zugang) { gesendet = b.zugang; return { ok: true }; }
    return weiter();
  };
  e = await x.d.lauf();
  assert.equal(gesendet, null, 'kein Zugang mit dem alten Schlüssel');
  assert.deepEqual(e.rollback, [x.tId]);
  // Ohne Rollback: das neue Mitglied bekommt den aktuellen Schlüssel
  delete h.get;
  delete h.post;
  e = await x.d.lauf();
  const z = await zugangVon(x.tId, neu.id);
  assert.equal(z.schluessel_version, 2);
});

test('A1: Ex-Mitglied fälscht den Inhalt eines Anhangs – scheitert am Hash im Kopf', async () => {
  const s = (await K.sodium());
  const tId = uuid(); const eId = uuid(); const aId = uuid();
  const T1 = Buffer.from(s.randombytes_buf(32)); const T2 = Buffer.from(s.randombytes_buf(32));
  const a = KR.anhangErstellen({ schl: T1, tresorId: tId, version: 1, eintragId: eId, anhangId: aId, name: 'Vertrag.pdf', typ: 'application/pdf', datei: Buffer.from('echter Vertrag') });
  const F = KR.anhangKopfOeffnen({ schl: T1, tresorId: tId, version: 1, eintragId: eId, anhangId: aId, kopf: a.kopf }).schluessel;
  // Wechsel mit Entfernten: Kopf bekommt «ersetzen»
  const kopf2 = KR.anhangKopfUmschluesseln({ tresorId: tId, eintragId: eId, anhangId: aId, alt: T1, altVersion: 1, neu: T2, neuVersion: 2, kopf: a.kopf, ersetzen: true });
  const gefaelscht = KR.verschluesseln(F, s.pad(Buffer.from('GEFAELSCHT von mallory'), 4096), KR.zusatzdaten('anhang-datei', [tId, eId, aId]));
  const k = KR.anhangKopfOeffnen({ schl: T2, tresorId: tId, version: 2, eintragId: eId, anhangId: aId, kopf: kopf2 });
  assert.equal(k.ersetzen, true, 'Kopf verlangt neu verschlüsseln, egal was der Server meldet');
  assert.throws(() => KR.anhangInhaltOeffnen({ dateiSchluessel: k.schluessel, tresorId: tId, eintragId: eId, anhangId: aId, inhalt: gefaelscht, inhaltHash: k.inhalt }), /passt nicht/);
  assert.equal(KR.anhangInhaltOeffnen({ dateiSchluessel: k.schluessel, tresorId: tId, eintragId: eId, anhangId: aId, inhalt: a.inhalt, inhaltHash: k.inhalt }).toString(), 'echter Vertrag');
});

test('A1: Dienst verschlüsselt Anhänge nach einem AD-Austritt neu (Kopf «ersetzen»), der alte Inhalt ist weg', async () => {
  const h = {};
  const x = await aufbau('a1d', 'g7', h);
  // anna lädt einen Anhang hoch (mit T1, den mallory kennt)
  const eId = uuid();
  assert.equal((await x.anna.api.post(`/tresore/${x.tId}/eintraege`, { id: eId, umschlag: x.anna.c.eintragMit(x.tId, x.t1, 1, eId, { titel: 'Vertrag' }), schluesselVersion: 1 })).status, 201);
  const aId = uuid();
  const a = KR.anhangErstellen({ schl: Buffer.from(x.t1), tresorId: x.tId, version: 1, eintragId: eId, anhangId: aId, name: 'v.pdf', typ: 'application/pdf', datei: Buffer.from('Vertrag') });
  const n = Buffer.alloc(4); n.writeUInt32BE(a.kopf.length);
  const r = await fetch(`${u.basis}/tresore/${x.tId}/eintraege/${eId}/anhaenge/${aId}?schluesselVersion=1`, {
    method: 'POST', headers: { authorization: `Bearer ${await u.token(x.anna.sub)}`, 'content-type': 'application/octet-stream' }, body: Buffer.concat([n, a.kopf, a.inhalt]),
  });
  assert.equal(r.status, 201);
  benutzer('a1d-mallory', []);
  const e = await x.d.lauf();
  assert.deepEqual([e.gewechselt, e.neuVerschluesselt], [1, 1], JSON.stringify(e));
  const { rows } = await u.pool.query('SELECT id, schluessel_version, neu_verschluesseln FROM anhang WHERE eintrag_id = $1', [eId]);
  assert.equal(rows.length, 1);
  assert.notEqual(rows[0].id, aId, 'neue ID, neuer Dateischlüssel');
  assert.deepEqual([rows[0].schluessel_version, rows[0].neu_verschluesseln], [2, false]);
  assert.equal(x.d.ablage().tresore[x.tId].ersetzen, false, 'nichts mehr offen');
});

test('V1: Papierkorb hin und zurück macht nicht zum Autor – die gute Fassung bleibt im Verlauf', async () => {
  const admin = await person('v1-admin', ['technik']);
  const zwei = await person('v1-zwei');
  const id = uuid();
  const schl = admin.c.s.randombytes_buf(32);
  const z = admin.c.zugang(id, 1, schl, admin.c.ich);
  assert.equal((await admin.api.post('/tresore', { id, art: 'eigen', name: admin.c.name(id, 1, schl, 'G'), zugang: z })).status, 201);
  assert.equal((await admin.api.post(`/tresore/${id}/mitglieder`, { kontoId: zwei.id, rolle: 'bearbeiten' })).status, 201);
  assert.equal((await admin.api.post(`/tresore/${id}/freischalten`, { schluesselVersion: 1, zugaenge: [admin.c.zugang(id, 1, schl, zwei.c.ich)] })).status, 200);
  const eId = uuid();
  const um = (txt) => admin.c.eintragMit(id, schl, 1, eId, { titel: 'Bank', passwort: txt });
  assert.equal((await admin.api.post(`/tresore/${id}/eintraege`, { id: eId, umschlag: um('ORIGINAL'), schluesselVersion: 1 })).status, 201);
  assert.equal((await zwei.api.del(`/tresore/${id}/eintraege/${eId}?basisVersion=1`)).status, 200);
  assert.equal((await zwei.api.post(`/tresore/${id}/eintraege/${eId}/wiederherstellen`, { basisVersion: 2 })).status, 200);
  for (let v = 3; v <= 4; v++) assert.equal((await zwei.api.put(`/tresore/${id}/eintraege/${eId}`, { umschlag: um(`kaputt-${v}`), schluesselVersion: 1, basisVersion: v })).status, 200);
  const { rows: vorher } = await u.pool.query('SELECT version, geaendert_von FROM eintrag_verlauf WHERE eintrag_id=$1 ORDER BY version', [eId]);
  assert.equal(vorher.find((r) => r.version === 3).geaendert_von, admin.id, 'ORIGINAL bleibt eine Fassung von admin');
  await u.pool.query("UPDATE eintrag_verlauf SET ersetzt = now() - interval '31 days' WHERE eintrag_id=$1", [eId]);
  assert.equal((await zwei.api.put(`/tresore/${id}/eintraege/${eId}`, { umschlag: um('kaputt-5'), schluesselVersion: 1, basisVersion: 5 })).status, 200);
  const f = (await admin.api.get(`/tresore/${id}/eintraege/${eId}/verlauf`)).body.fassungen.map((x) => admin.c.eintragLesenMit(id, schl, 1, eId, x.umschlag).passwort);
  assert.ok(f.includes('ORIGINAL'), `ORIGINAL bleibt, Verlauf: ${JSON.stringify(f)}`);
});

test('V2: Mitglied mit «bearbeiten» darf nicht freiwillig wechseln; nach dem Entfernen keine Verwalter auslassen; Verlauf bleibt', async () => {
  const admin = await person('v2-admin', ['technik']);
  const zwei = await person('v2-zwei');
  const weg = await person('v2-weg');
  const id = uuid();
  const schl = admin.c.s.randombytes_buf(32);
  assert.equal((await admin.api.post('/tresore', { id, art: 'eigen', name: admin.c.name(id, 1, schl, 'G'), zugang: admin.c.zugang(id, 1, schl, admin.c.ich) })).status, 201);
  for (const p of [zwei, weg]) assert.equal((await admin.api.post(`/tresore/${id}/mitglieder`, { kontoId: p.id, rolle: 'bearbeiten' })).status, 201);
  assert.equal((await admin.api.post(`/tresore/${id}/freischalten`, { schluesselVersion: 1, zugaenge: [admin.c.zugang(id, 1, schl, zwei.c.ich), admin.c.zugang(id, 1, schl, weg.c.ich)] })).status, 200);
  const eId = uuid();
  const um = (s, v, txt) => admin.c.eintragMit(id, s, v, eId, { titel: 'Bank', passwort: txt });
  assert.equal((await admin.api.post(`/tresore/${id}/eintraege`, { id: eId, umschlag: um(schl, 1, 'ORIGINAL'), schluesselVersion: 1 })).status, 201);
  assert.equal((await zwei.api.put(`/tresore/${id}/eintraege/${eId}`, { umschlag: um(schl, 1, 'kaputt'), schluesselVersion: 1, basisVersion: 1 })).status, 200);
  const neu = zwei.c.s.randombytes_buf(32);
  const angriff = (ausgelassen, zugaenge) => zwei.api.post(`/tresore/${id}/schluesselwechsel`, {
    basisVersion: 1, name: zwei.c.name(id, 2, neu, 'G'), zugaenge, ausgelassen,
    eintraege: [{ id: eId, basisVersion: 2, umschlag: zwei.c.eintragMit(id, neu, 2, eId, { titel: 'Bank', passwort: 'kaputt' }) }], anhaenge: [],
  });
  let r = await angriff([admin.id, weg.id], [zwei.c.zugang(id, 2, neu, zwei.c.ich)]);
  assert.deepEqual([r.status, r.body.noetig], [403, 'verwalten'], 'freiwilliger Wechsel nur für Verwalter');
  // Nach dem Entfernen (durch den Verwalter) darf zwei den offenen Wechsel erledigen – aber den Verwalter nicht auslassen
  assert.equal((await admin.api.del(`/tresore/${id}/mitglieder/${weg.id}`)).status, 200);
  r = await angriff([admin.id], [zwei.c.zugang(id, 2, neu, zwei.c.ich)]);
  assert.deepEqual([r.status, r.body.fehler], [403, 'auslassen_verboten']);
  const { rows: [m] } = await u.pool.query('SELECT status FROM mitglied WHERE tresor_id=$1 AND konto_id=$2', [id, admin.id]);
  assert.equal(m.status, 'aktiv', 'Verwalter bleibt');
  const { rows } = await u.pool.query('SELECT count(*)::int AS n FROM eintrag_verlauf WHERE eintrag_id=$1', [eId]);
  assert.equal(rows[0].n, 1, 'Verlauf (mit ORIGINAL) bleibt');
});

test('Admin-Liste: Server spielt eine ältere Liste ein – der Dienst signiert eine höhere Version als je zuvor', async () => {
  const h = {};
  const x = await aufbau('al3', 'g8', h);
  const l1 = (await x.admin.api.get('/dienst/admin-liste')).body.liste;
  assert.ok(l1.version >= 1);
  const admin2 = await person('al3-admin2', ['technik']);
  await x.d.lauf();
  await bestaetigen(x.admin, admin2.id, KR.ZWECK_KONTO);
  await x.d.lauf();
  const l2 = (await x.admin.api.get('/dienst/admin-liste')).body.liste;
  assert.ok(l2.version > l1.version);
  // Server ersetzt die Liste durch die alte (gültig signierte) Version
  const { signatur, ...inhalt1 } = l1;
  await u.pool.query('UPDATE dienst_admin_liste SET inhalt = $2, version = $3, signatur = $4 WHERE dienst_konto = $1', [x.dId, inhalt1, l1.version, B(signatur)]);
  const e = await x.d.lauf();
  assert.equal(e.adminListe, true);
  const l3 = (await x.admin.api.get('/dienst/admin-liste')).body.liste;
  assert.ok(l3.version > l2.version, `neu ${l3.version} > ${l2.version}`);
});
