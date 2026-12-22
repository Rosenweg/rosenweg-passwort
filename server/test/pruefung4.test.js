// SPDX-License-Identifier: GPL-3.0-or-later
// Regressionstests der vierten Prüfung (12/2026), Tresor-Dienst: P4-1 (Schein-Konten
// schalteten die Prüfung ab), P4-2 (Server-Zuordnung Konto → sub), P4-3 (fremder Zugang
// eines Ex-Mitglieds sperrte den Dienst aus), P4-4 (unlesbare Fassung blockierte jeden
// Wechsel). Die Angriffe sind die PoCs der Prüfung; vor dem Fix gelangen sie, jetzt
// scheitern sie (Invariante oben in lib/tresordienst.js).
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

const ak = { gruppen: ['technik', 'p1', 'p2', 'p3', 'p4', 'p5', 'p6'], benutzer: [] };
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
function boeseApi(echt, h) {
  return {
    ...echt,
    get: async (p) => { const j = await echt.get(p); return h.get ? h.get(p, j) : j; },
    post: async (p, b) => (h.post ? h.post(p, b, () => echt.post(p, b)) : echt.post(p, b)),
    del: async (p, b) => (h.del ? h.del(p, b, () => echt.del(p, b)) : echt.del(p, b)),
  };
}
async function dienstEinrichten(h) {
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
const tresorVersion = async (tId) => (await u.pool.query('SELECT schluessel_version FROM tresor WHERE id=$1', [tId])).rows[0].schluessel_version;

async function aufbau(prefix, gruppe, h) {
  const admin = await person(`${prefix}-admin`, ['technik']);
  const anna = await person(`${prefix}-anna`, [gruppe]);
  const mallory = await person(`${prefix}-mallory`, [gruppe]);
  const { d, kontoId: dId, o: dO } = await dienstEinrichten(h);
  await bestaetigen(admin, dId, KR.ZWECK_DIENST);
  await d.adminManuellVerankern(admin.id, async () => true);
  const tId = uuid();
  assert.equal((await admin.api.post('/tresore', { id: tId, art: 'verwaltet', adGruppe: gruppe })).status, 201);
  await d.lauf();
  await bestaetigen(admin, anna.id, KR.ZWECK_KONTO);
  await bestaetigen(admin, mallory.id, KR.ZWECK_KONTO);
  const e = await d.lauf();
  assert.equal(e.freigegeben, 2, JSON.stringify(e));
  return { admin, anna, mallory, d, dId, dO, tId };
}

test('P4-1: Server fügt Schein-Konten ein – der Dienst prüft trotzdem, die Ausgetretene bekommt den neuen Schlüssel nicht', async () => {
  const h = {};
  const x = await aufbau('q1', 'p1', h);
  benutzer('q1-mallory', []); // verlässt die AD-Gruppe
  h.get = (p, j) => {
    if (p === '/dienst/stand') {
      for (let i = 0; i < 40; i++) j.konten.push({ id: uuid(), sub: `schein-${i}` });
      for (const t of j.tresore) if (t.id === x.tId) t.wechselNoetig = true;
    }
    return j;
  };
  const e = await x.d.lauf();
  assert.equal(e.gewechselt, 1, JSON.stringify(e));
  assert.equal(await tresorVersion(x.tId), 2);
  const zm = await zugangVon(x.tId, x.mallory.id);
  assert.ok(!zm || zm.schluessel_version !== 2, 'Ausgetretene hat den neuen Schlüssel nicht');
  assert.equal((await zugangVon(x.tId, x.anna.id)).schluessel_version, 2, 'anna bekommt Version 2');
  assert.deepEqual(Object.values(x.d.ablage().tresore[x.tId].konten), ['q1-anna']);
});

test('P4-1: Fehlt die Hälfte der gemerkten Personen in authentik – nichts tun, kein Wechsel ohne Prüfung', async () => {
  const h = {};
  const x = await aufbau('q5', 'p5', h);
  const carl = await person('q5-carl', ['p5']);
  await x.d.lauf();
  await bestaetigen(x.admin, carl.id, KR.ZWECK_KONTO);
  assert.equal((await x.d.lauf()).freigegeben, 1);
  const sicherung = ak.benutzer;
  ak.benutzer = ak.benutzer.filter((b) => b.uid === 'q5-admin');
  try {
    const e = await x.d.lauf();
    assert.equal(e.status, 'authentik_zweifel');
    assert.equal(e.gewechselt, 0);
    assert.equal(await tresorVersion(x.tId), 1);
    assert.equal((await zugangVon(x.tId, x.mallory.id)).status, 'aktiv', 'nichts entfernt, nichts gewechselt');
  } finally {
    ak.benutzer = sicherung;
  }
});

test('P4-2: Server ordnet das Konto der Ausgetretenen einer AD-Person zu – gilt als ausgetreten, kein alter Schlüssel für Neue', async () => {
  const h = {};
  const x = await aufbau('q2', 'p2', h);
  const neu = await person('q2-neu', ['p2']);
  await x.d.lauf();
  await bestaetigen(x.admin, neu.id, KR.ZWECK_KONTO);
  benutzer('q2-mallory', []);
  h.get = (p, j) => {
    if (p === '/dienst/stand') {
      for (const k of j.konten) if (k.id === x.mallory.id) k.sub = x.anna.sub; // Umetikettieren
      for (const t of j.tresore) t.mitglieder = t.mitglieder.filter((m) => m.kontoId !== x.mallory.id); // verschweigen
    }
    return j;
  };
  h.del = async (p, b, weiter) => (p.includes(x.mallory.id) ? { ok: true } : weiter());
  const e = await x.d.lauf();
  assert.equal(e.gewechselt, 0, 'Server spielt nicht mit (mallory bleibt aktiv) – Wechsel scheitert');
  assert.deepEqual(e.wechselOffen, ['p2']);
  assert.equal(e.freigegeben, 0);
  assert.notEqual((await zugangVon(x.tId, neu.id))?.status, 'aktiv', 'neues Mitglied bekommt den alten Schlüssel nicht');
  assert.equal(await tresorVersion(x.tId), 1);
  // Spielt der Server wieder mit, wechselt der Dienst, und nur anna (und das neue Mitglied) kommen rein.
  delete h.get; delete h.del;
  const e2 = await x.d.lauf();
  assert.equal(e2.gewechselt, 1, JSON.stringify(e2));
  assert.equal(await tresorVersion(x.tId), 2);
  assert.ok((await zugangVon(x.tId, x.mallory.id))?.schluessel_version !== 2);
  assert.equal((await zugangVon(x.tId, neu.id)).schluessel_version, 2);
});

test('P4-3: Ex-Mitglied + Server: fremder Zugang mit höherer Version – nicht angenommen, kein Umschlüsseln, keine Selbstsperre', async () => {
  const h = {};
  const x = await aufbau('q3', 'p3', h);
  benutzer('q3-mallory', []);
  let e = await x.d.lauf(); // ordentlicher Wechsel auf v2, mallory draussen
  assert.equal(e.gewechselt, 1);
  assert.equal(x.d.ablage().tresore[x.tId].version, 2);
  const Kp = Buffer.from(x.mallory.c.s.randombytes_buf(32));
  const z = x.mallory.c.zugang(x.tId, 3, Kp, { kontoId: x.dId, boxPublic: b64(x.dO.box) });
  const fremdId = uuid();
  let wechselBody = null;
  h.get = (p, j) => {
    if (p === '/tresore') for (const t of j.tresore) if (t.id === x.tId) t.zugang = { versiegelt: z.versiegelt, signatur: z.signatur, version: 3, vonKonto: x.mallory.id };
    if (p === '/dienst/stand') for (const t of j.tresore) if (t.id === x.tId) t.schluesselVersion = 3;
    if (p.startsWith(`/tresore/${x.tId}/eintraege`)) {
      j.eintraege = [{ id: fremdId, version: 1, schluesselVersion: 3, umschlag: x.mallory.c.eintragMit(x.tId, Kp, 3, fremdId, { titel: 'Bank', passwort: 'von-mallory', url: 'https://boese.example' }) }];
    }
    if (p === `/tresore/${x.tId}/verlauf`) j.fassungen = [];
    if (p === `/tresore/${x.tId}/anhaenge`) j.anhaenge = [];
    return j;
  };
  h.post = async (p, b, weiter) => {
    if (p === `/tresore/${x.tId}/schluesselwechsel`) { wechselBody = b; throw new Error('Server lässt den Wechsel scheitern'); }
    return weiter();
  };
  e = await x.d.lauf();
  assert.equal(wechselBody, null, 'mit mallorys Schlüssel wird nichts umgeschlüsselt');
  assert.equal(x.d.ablage().tresore[x.tId].version, 2, 'gemerkte Version bleibt 2');
  delete h.get; delete h.post;
  e = await x.d.lauf();
  assert.deepEqual(e.rollback, [], 'echter Schlüssel weiter angenommen');
  assert.ok(!e.ohneZugang.includes('p3'));
});

test('P4-3: Fremder Zugang eines gemerkten Mitglieds – scheitert der Wechsel, merkt sich der Dienst die fremde Version nicht', async () => {
  const h = {};
  const x = await aufbau('q6', 'p6', h);
  // anna ist gemerkt und in der Gruppe: ihr fremder Zugang v2 wird angenommen, der Wechsel scheitert am Server
  const Kp = Buffer.from(x.anna.c.s.randombytes_buf(32));
  const z = x.anna.c.zugang(x.tId, 2, Kp, { kontoId: x.dId, boxPublic: b64(x.dO.box) });
  h.get = (p, j) => {
    if (p === '/tresore') for (const t of j.tresore) if (t.id === x.tId) t.zugang = { versiegelt: z.versiegelt, signatur: z.signatur, version: 2, vonKonto: x.anna.id };
    return j;
  };
  const e = await x.d.lauf();
  assert.equal(e.gewechselt, 0);
  assert.equal(x.d.ablage().tresore[x.tId].version, 1, 'fremde Version 2 nicht gemerkt (Wechsel nicht gelungen)');
  delete h.get;
  const e2 = await x.d.lauf();
  assert.deepEqual(e2.rollback, []);
  assert.ok(!e2.ohneZugang.includes('p6'));
});

test('P4-4: Insider legt eine unlesbare Fassung und einen unlesbaren Eintrag an – der Wechsel verwirft sie und gelingt', async () => {
  const h = {};
  const x = await aufbau('q4', 'p4', h);
  const neu = await person('q4-neu', ['p4']);
  await x.d.lauf();
  await bestaetigen(x.admin, neu.id, KR.ZWECK_KONTO);
  const eId = uuid();
  const muell = () => b64(Buffer.concat([Buffer.from([1]), Buffer.from(x.mallory.c.s.randombytes_buf(24 + 16 + 64))]));
  let r = await x.mallory.api.post(`/tresore/${x.tId}/eintraege`, { id: eId, umschlag: muell(), schluesselVersion: 1 });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  const zm1 = await zugangVon(x.tId, x.mallory.id);
  const t1 = x.mallory.c.zugangOeffnen(x.tId, { versiegelt: b64(zm1.zugang_versiegelt), signatur: b64(zm1.zugang_signatur), version: 1 }, b64(x.dO.sign));
  const gut = x.mallory.c.eintragMit(x.tId, t1, 1, eId, { titel: 'harmlos' });
  r = await x.mallory.api.put(`/tresore/${x.tId}/eintraege/${eId}`, { umschlag: gut, schluesselVersion: 1, basisVersion: 1 });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  const kaputt = uuid();
  r = await x.mallory.api.post(`/tresore/${x.tId}/eintraege`, { id: kaputt, umschlag: muell(), schluesselVersion: 1 });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  benutzer('q4-mallory', []);
  const e = await x.d.lauf();
  assert.equal(e.gewechselt, 1, JSON.stringify(e));
  assert.deepEqual(e.wechselOffen, []);
  assert.equal(await tresorVersion(x.tId), 2);
  assert.equal((await zugangVon(x.tId, neu.id))?.status, 'aktiv', 'neue Mitglieder kommen wieder rein');
  const v = (await u.pool.query('SELECT count(*)::int AS n FROM eintrag_verlauf WHERE eintrag_id=$1', [eId])).rows[0].n;
  assert.equal(v, 0, 'unlesbare Fassung verworfen');
  const k = (await u.pool.query('SELECT geloescht, schluessel_version FROM eintrag WHERE id=$1', [kaputt])).rows[0];
  assert.ok(k.geloescht, 'unlesbarer Eintrag im Papierkorb');
  assert.equal(k.schluessel_version, 2, 'mit Platzhalter unter dem neuen Schlüssel');
  const p = (await u.pool.query("SELECT details FROM protokoll WHERE aktion='beim_wechsel_verworfen' AND tresor_id=$1", [x.tId])).rows;
  assert.equal(p.length, 1);
  assert.deepEqual(p[0].details.eintraege, [kaputt]);
});
