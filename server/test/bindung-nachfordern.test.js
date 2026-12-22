// SPDX-License-Identifier: GPL-3.0-or-later
//
// 0.8.6: Bindung für gemerkte Konten nachfordern (Dienst prüft nachgereichte Bindungen) und
// Zurücksetzen ohne Aufwand am Dienst (Pin-Ersatz mit Bindung + Bestätigung ohne ALARM).
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { umgebung, uuid, bestaetigungText } = require('./hilfe');
const K = require('./klient');
const KR = require('../lib/krypto');
const { dienst, speicherStand, alarmZustand } = require('../lib/tresordienst');
const { bestaetigungNonce } = require('../lib/dienst');
const authentikLib = require('../lib/authentik');

const B = (x) => Buffer.from(x, 'base64');
const b64 = (b) => Buffer.from(b).toString('base64');

const ak = { gruppen: ['technik', 'r1', 'r2', 'r3', 'r4', 'r5', 'r6', 'r7', 'r8', 'r9', 'r10', 'r11', 'alle'], benutzer: [] };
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

async function person(sub, gruppen = [], opt = {}) {
  const c = await K.neuerClient();
  const api = await u.als(sub, { ...(gruppen.length ? { gruppen } : {}), ...opt });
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
    put: async (p, b) => (h.put ? h.put(p, b, () => echt.put(p, b)) : echt.put(p, b)),
    del: async (p, b) => (h.del ? h.del(p, b, () => echt.del(p, b)) : echt.del(p, b)),
    holenRoh: async (p) => (h.holenRoh ? h.holenRoh(p, () => echt.holenRoh(p)) : echt.holenRoh(p)),
  };
}
const logs = [];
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
  const log = { log: (m) => logs.push(['log', m]), warn: (m) => logs.push(['warn', m]), error: (m) => logs.push(['error', m]) };
  const d = dienst({ api, konto, kontoId, adminGruppen: ['technik'], log, lokal: speicherStand(), bindung: u.bindung,
    authentik: authentikLib.klient({ apiUrl: 'https://authentik.test', apiToken: 't', holen }) });
  return { d, kontoId, o, konto, echt };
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

async function grund(prefix, h) {
  const admin = await person(`${prefix}-admin`, ['technik']);
  const x = await dienstEinrichten(h);
  await bestaetigen(admin, x.kontoId, KR.ZWECK_DIENST);
  await x.d.adminManuellVerankern(admin.id, async () => true);
  return { admin, ...x };
}
async function tresor(admin, gruppe) {
  const tId = uuid();
  assert.equal((await admin.api.post('/tresore', { id: tId, art: 'verwaltet', adGruppe: gruppe })).status, 201);
  return tId;
}
const hatAlarm = (e, art) => e.alarme.some((x) => x.startsWith(`${art}:`) || x === art);

/** Grund + Tresor mit bestätigten, freigegebenen Personen. */
async function aufbau(prefix, gruppe, namen, h) {
  const g = await grund(prefix, h);
  const leute = {};
  for (const n of namen) leute[n] = await person(`${prefix}-${n}`, [gruppe]);
  const t = await tresor(g.admin, gruppe);
  await g.d.lauf();
  for (const n of namen) await bestaetigen(g.admin, leute[n].id, KR.ZWECK_KONTO);
  await g.d.lauf();
  for (const n of namen) assert.equal((await zugangVon(t, leute[n].id))?.status, 'aktiv', n);
  return { ...g, t, ...leute };
}
async function ablageAendern(x, f) {
  const a = await x.echt.get('/konto/ablage');
  const j = KR.ablageEntschluesseln(x.konto, x.kontoId, a.version, B(a.umschlag));
  f(j);
  await x.echt.put('/konto/ablage', { basisVersion: a.version, umschlag: b64(KR.ablageVerschluesseln(x.konto, x.kontoId, a.version + 1, j)) });
}


/** Wie ein Konto von vor 0.8.5: keine Bindung beim Server, keine bestätigte in der Ablage. */
async function alsAltesKonto(x, ...leute) {
  for (const p of leute) await u.pool.query('UPDATE konto SET bindung_token = NULL WHERE id = $1', [p.id]);
  await ablageAendern(x, (j) => { for (const p of leute) delete j.bindungen?.[p.id]; });
}
const logText = (start) => logs.slice(start).map(([, m]) => m).join('\n');

test('Bindung nachfordern: gemerktes Konto ohne Bindung – Log (kein ALARM), nachgereicht → bestätigt', async () => {
  const h = {};
  const x = await aufbau('bn', 'r1', ['vera'], h);
  assert.equal(x.d.ablage().bindungen[x.vera.id].sub, 'bn-vera', 'neues Konto: Bindung gleich bei der Freigabe gemerkt');
  await alsAltesKonto(x, x.vera);
  let l = logs.length;
  let e = await x.d.lauf();
  assert.equal(e.gemerktOhneBindung, 1);
  assert.match(logText(l), /1 gemerkte Konten noch ohne Bindung/);
  assert.ok(!alarmZustand(e), JSON.stringify(e.alarme));
  let liste = await x.d.bindungenListe();
  const v = liste.find((y) => y.kontoId === x.vera.id);
  assert.equal(v.bestaetigt, false);
  assert.equal(v.pin, true);
  assert.equal(v.tresore, 1);
  assert.equal(liste.find((y) => y.kontoId === x.admin.id).admin, true);
  // Die App reicht die Bindung nach (POST /konto/bindung prüft der Server selbst).
  const t = u.bindungToken('bn-vera', x.vera.id, B(x.vera.c.einrichtung.boxPublic), B(x.vera.c.einrichtung.signPublic));
  const r = await x.vera.api.post('/konto/bindung', { idToken: await t });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  l = logs.length;
  e = await x.d.lauf();
  assert.match(logText(l), /Bindung von Konto .* bestätigt/);
  assert.equal(e.gemerktOhneBindung, 0);
  assert.ok(!alarmZustand(e), JSON.stringify(e.alarme));
  assert.equal(x.d.ablage().bindungen[x.vera.id].sub, 'bn-vera');
  liste = await x.d.bindungenListe();
  assert.equal(liste.find((y) => y.kontoId === x.vera.id).bestaetigt, true);
  // Nur einmal gemerkt (kein Schreiben in jedem Lauf).
  l = logs.length;
  await x.d.lauf();
  assert.doesNotMatch(logText(l), /bestätigt – sub/);
});

test('Bindung nachfordern: nachgereichte Bindung nennt einen anderen sub – ALARM dauerhaft, nichts Neues, quittieren', async () => {
  const h = {};
  const x = await aufbau('ba', 'r2', ['walt'], h);
  await alsAltesKonto(x, x.walt);
  // Jemand meldet sich mit der nonce über Walts öffentliche Schlüssel als Mallory an (die nonce braucht
  // nur öffentliche Schlüssel); der Server legt das Token zu Walts Konto.
  const fremd = await u.bindungToken('ba-mallory', x.walt.id, B(x.walt.c.einrichtung.boxPublic), B(x.walt.c.einrichtung.signPublic));
  await u.pool.query('UPDATE konto SET bindung_token = $2 WHERE id = $1', [x.walt.id, fremd]);
  let e = await x.d.lauf();
  assert.ok(e.alarme.includes(`sub_abweichend:${x.walt.id}`), JSON.stringify(e.alarme));
  assert.equal(x.d.ablage().quittieren[`sub:${x.walt.id}`].laut, 'ba-mallory');
  // Gemerkter sub bleibt, bestehender Zugang bleibt (kein Austritt, kein Wechsel).
  assert.equal(x.d.ablage().tresore[x.t].konten[x.walt.id], 'ba-walt');
  assert.equal((await zugangVon(x.t, x.walt.id))?.status, 'aktiv');
  assert.equal(e.gewechselt, 0);
  // Dauerhaft: auch wenn der Server das Token wieder entfernt.
  await u.pool.query('UPDATE konto SET bindung_token = NULL WHERE id = $1', [x.walt.id]);
  e = await x.d.lauf();
  assert.ok(e.alarme.includes(`sub_abweichend:${x.walt.id}`), 'ALARM bleibt');
  assert.ok(alarmZustand(e));
  // Neue Tresore: Walt bekommt keinen Zugang, solange offen.
  benutzer('ba-walt', ['r2', 'r10']);
  const t2 = await tresor(x.admin, 'r10');
  await x.d.lauf();
  assert.notEqual((await zugangVon(t2, x.walt.id))?.status, 'aktiv', 'kein neuer Zugang');
  // Liste zeigt die Abweichung.
  const w = (await x.d.bindungenListe()).find((y) => y.kontoId === x.walt.id);
  assert.equal(w.abweichend.laut, 'ba-mallory');
  // Am Dienst quittieren: ALARM weg; dasselbe fremde Token meldet er danach nicht mehr.
  await assert.rejects(x.d.bindungQuittieren(['falsch']), /geändert/);
  await x.d.bindungQuittieren([x.walt.id]);
  await u.pool.query('UPDATE konto SET bindung_token = $2 WHERE id = $1', [x.walt.id, fremd]);
  e = await x.d.lauf();
  assert.ok(!hatAlarm(e, 'sub_abweichend'), JSON.stringify(e.alarme));
  assert.equal((await zugangVon(t2, x.walt.id))?.status, 'aktiv', 'nach dem Quittieren wieder wie gemerkt');
  // Ein Token mit einem dritten sub: wieder ALARM.
  const dritt = await u.bindungToken('ba-trudy', x.walt.id, B(x.walt.c.einrichtung.boxPublic), B(x.walt.c.einrichtung.signPublic));
  await u.pool.query('UPDATE konto SET bindung_token = $2 WHERE id = $1', [x.walt.id, dritt]);
  e = await x.d.lauf();
  assert.ok(e.alarme.includes(`sub_abweichend:${x.walt.id}`), JSON.stringify(e.alarme));
});

test('Bindung nachfordern: abweichende Bindung eines Admins – nicht verankerbar, bis geklärt', async () => {
  const h = {};
  const g = await grund('bv', h);
  const a2 = await person('bv-admin2', ['technik']);
  await g.d.adminManuellVerankern(a2.id, async () => true);
  await alsAltesKonto(g, a2);
  const fremd = await u.bindungToken('bv-mallory', a2.id, B(a2.c.einrichtung.boxPublic), B(a2.c.einrichtung.signPublic));
  await u.pool.query('UPDATE konto SET bindung_token = $2 WHERE id = $1', [a2.id, fremd]);
  const e = await g.d.lauf();
  assert.ok(e.alarme.includes(`sub_abweichend:${a2.id}`), JSON.stringify(e.alarme));
  assert.equal(g.d.ablage().admins['bv-admin2'].kontoId, a2.id, 'Anker bleibt');
  await assert.rejects(g.d.adminManuellVerankern(a2.id, async () => true, { ersetzen: true }), /anderen sub als gemerkt/);
});

test('Zurücksetzen: neues Konto mit Bindung (gleicher sub) + Bestätigung – Pin still ersetzt, kein ALARM', async () => {
  const h = {};
  const x = await aufbau('zr', 'r3', ['bea'], h);
  const c2 = await K.neuerClient();
  // Siebte Prüfung: still nur mit einer Bindung, die nach der alten ausgestellt ist (iat in Sekunden).
  const bindung = await u.bindungToken('zr-bea', c2.kontoId, B(c2.einrichtung.boxPublic), B(c2.einrichtung.signPublic), { iat: Math.floor(Date.now() / 1000) + 1 });
  const r = await x.bea.api.post('/konto/zuruecksetzen', { ...c2.einrichtung, bindung, bestaetigung: 'ZURÜCKSETZEN', ...(await u.zuruecksetzenFrisch('zr-bea')) });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  await x.d.lauf();
  await bestaetigen(x.admin, c2.kontoId, KR.ZWECK_KONTO);
  const l = logs.length;
  const e = await x.d.lauf();
  assert.equal(x.d.ablage().freigegeben['zr-bea'].kontoId, c2.kontoId, 'Pin ersetzt');
  assert.ok(!hatAlarm(e, 'pin_ersetzt'), JSON.stringify(e.alarme));
  assert.deepEqual(e.alarme.filter((a) => a.includes(c2.kontoId) || a.includes(x.bea.id) || a.includes('zr-')), []);
  assert.match(logText(l), /Schlüssel von .* ersetzt: Konto .* \(Bindung durch authentik mit demselben sub, neuer als die alte, bestätigt durch/);
  assert.equal(x.d.ablage().bindungen[c2.kontoId].sub, 'zr-bea');
  assert.deepEqual(await x.d.ersatzListe(), []);
  assert.equal((await zugangVon(x.t, c2.kontoId))?.status, 'aktiv');
});

test('Zurücksetzen: neues Konto ohne Bindung (alte App) – Pin bleibt, kein Zugang', async () => {
  const h = {};
  const x = await aufbau('zo', 'r4', ['bea'], h);
  const c2 = await K.neuerClient();
  const api = await u.als('zo-bea', { gruppen: ['r4'], ohneBindung: true });
  const r = await api.post('/konto/zuruecksetzen', { ...c2.einrichtung, bestaetigung: 'ZURÜCKSETZEN', ...(await u.zuruecksetzenFrisch('zo-bea')) });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  const e = await x.d.lauf();
  assert.ok(e.ohneBindung.length, 'wartet auf Bindung');
  assert.equal(x.d.ablage().freigegeben['zo-bea'].kontoId, x.bea.id, 'Pin unverändert');
  assert.notEqual((await zugangVon(x.t, c2.kontoId))?.status, 'aktiv');
});

test('Zurücksetzen: Bindung des neuen Kontos nennt einen anderen sub – kein Ersatz, ALARM', async () => {
  const h = {};
  const x = await aufbau('zs', 'r5', ['bea'], h);
  const c2 = await K.neuerClient();
  const fremd = await u.bindungToken('zs-mallory', c2.kontoId, B(c2.einrichtung.boxPublic), B(c2.einrichtung.signPublic));
  const r = await x.bea.api.post('/konto/zuruecksetzen', { ...c2.einrichtung, bestaetigung: 'ZURÜCKSETZEN', ...(await u.zuruecksetzenFrisch('zs-bea')) });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  await u.pool.query('UPDATE konto SET bindung_token = $2 WHERE id = $1', [c2.kontoId, fremd]);
  const e = await x.d.lauf();
  assert.ok(e.alarme.includes(`sub_abweichend:${c2.kontoId}`), JSON.stringify(e.alarme));
  assert.equal(x.d.ablage().freigegeben['zs-bea'].kontoId, x.bea.id, 'Pin unverändert');
  assert.notEqual((await zugangVon(x.t, c2.kontoId))?.status, 'aktiv');
});
