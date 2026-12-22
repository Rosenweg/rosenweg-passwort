// SPDX-License-Identifier: GPL-3.0-or-later
//
// Siebte Prüfung 12/2026.
// P7-1: Nach «Zurücksetzen» (Pin still auf K2) spielt ein bösartiger Server das alte Konto K1
// (alte Bindung, exp egal) und die alte Admin-Bestätigung von K1 wieder ein. Erwartet: Pin bleibt
// K2, keine Anfrage und kein Zugang für K1, ALARM «pin_zurueck» bis «ersatz-quittieren».
// P7-1 b: Eine Bindung, die nicht neuer ist als die des Pins, ersetzt ihn nie still.
// P7-2: authentik nur über https:, http: nur mit AUTHENTIK_UNSICHER=1 und dann dauerhaft ALARM.
'use strict';
const S = require('node:path').join(__dirname, '..');
const test = require('node:test');
const assert = require('node:assert/strict');
const { umgebung, uuid, bestaetigungText } = require(`${S}/test/hilfe`);
const K = require(`${S}/test/klient`);
const KR = require(`${S}/lib/krypto`);
const { dienst, speicherStand, alarmZustand } = require(`${S}/lib/tresordienst`);
const { bestaetigungNonce } = require(`${S}/lib/dienst`);
const authentikLib = require(`${S}/lib/authentik`);
const B = (x) => Buffer.from(x, 'base64');
const b64 = (b) => Buffer.from(b).toString('base64');
const ak = { gruppen: ['technik', 'r3'], benutzer: [] };
async function holen(url) {
  const u = new URL(url);
  const json = (d) => ({ ok: true, status: 200, json: async () => d });
  if (u.pathname === '/api/v3/core/groups/') return json({ pagination: { next: 0 }, results: ak.gruppen.map((name, i) => ({ pk: `g${i}`, name })) });
  if (u.pathname === '/api/v3/core/users/') return json({ pagination: { next: 0 }, results: ak.benutzer.map((b) => ({ pk: b.uid, uid: b.uid, username: b.uid, name: b.uid, is_active: true, groups_obj: b.gruppen.map((g) => ({ name: g })) })) });
  return { ok: false, status: 404, json: async () => ({}) };
}
let u;
test.before(async () => { u = await umgebung(); await KR.laden(); });
test.after(async () => { await u?.ende(); });
async function person(sub, gruppen) {
  const c = await K.neuerClient();
  const api = await u.als(sub, { gruppen });
  const r = await api.post('/konto', c.einrichtung);
  assert.equal(r.status, 201);
  ak.benutzer.push({ uid: sub, gruppen });
  return { c, api, sub, id: c.kontoId };
}
async function bestaetigen(admin, kontoId, zweck) {
  const sk = (await admin.api.get(`/konten/${kontoId}/schluessel`)).body;
  const signatur = admin.c.signieren(await bestaetigungText(u.pool, zweck, kontoId, admin.id, B(sk.boxPublic), B(sk.signPublic)));
  const zufall = require('node:crypto').randomBytes(24).toString('base64url');
  const idToken = await u.idToken(admin.sub, { nonce: bestaetigungNonce(kontoId, B(sk.boxPublic), B(sk.signPublic), zufall) });
  assert.equal((await admin.api.post(`/bestaetigungen/${kontoId}`, { signatur: b64(signatur), idToken, zufall })).status, 200);
}
const logs = [];
let d;
let bea;
let admin;
let c2;
test('P7-1: Rückfall auf altes Konto nach Zurücksetzen ist ALARM, nie still', async () => {
  const h = {};
  const echt = u.dienstApi();
  const api = { ...echt, get: async (p) => { const j = await echt.get(p); return h.get ? h.get(p, j) : j; },
    post: async (p, b) => (h.post ? h.post(p, b, () => echt.post(p, b)) : echt.post(p, b)) };
  const kontoId = KR.neueId();
  const konto = KR.kontoschluesselAus(Buffer.from(require('node:crypto').randomBytes(32)));
  const w = KR.wiederherstellungErstellen(konto, kontoId, Buffer.from(require('node:crypto').randomBytes(16)), { ops: 1, mem: 8 * 1024 * 1024 });
  const o = KR.oeffentlich(konto, kontoId);
  await echt.post('/dienst/konto', { id: kontoId, boxPublic: b64(o.box), signPublic: b64(o.sign), signatur: b64(o.signatur), wiederherstellung: { salz: b64(w.salz), ops: w.ops, mem: w.mem, umschlag: b64(w.umschlag) } });
  const log = { log: (m) => logs.push(['log', m]), warn: (m) => logs.push(['warn', m]), error: (m) => logs.push(['error', m]) };
  d = dienst({ api, konto, kontoId, adminGruppen: ['technik'], log, lokal: speicherStand(), bindung: u.bindung, authentik: authentikLib.klient({ apiUrl: 'https://authentik.test', apiToken: 't', holen }) });
  admin = await person('rf-admin', ['technik']);
  await bestaetigen(admin, kontoId, KR.ZWECK_DIENST);
  await d.adminManuellVerankern(admin.id, async () => true);
  bea = await person('rf-bea', ['r3']);
  const t = uuid();
  assert.equal((await admin.api.post('/tresore', { id: t, art: 'verwaltet', adGruppe: 'r3' })).status, 201);
  await d.lauf();
  await bestaetigen(admin, bea.id, KR.ZWECK_KONTO);
  await d.lauf();
  assert.equal(d.ablage().freigegeben['rf-bea'].kontoId, bea.id);
  // Server merkt sich K1-Eintrag und K1-Bestätigung.
  const alt = await echt.get('/dienst/stand');
  const k1 = alt.konten.find((k) => k.id === bea.id);
  const b1 = alt.bestaetigungen.find((b) => b.kontoId === bea.id);
  assert.ok(k1 && k1.bindung && b1?.bestaetigt, JSON.stringify(b1));
  // Zurücksetzen → K2, bestätigt, Pin still ersetzt.
  c2 = await K.neuerClient();
  // Bindung von K2 eine Sekunde nach der von K1 (iat in Sekunden; im Test sonst dieselbe Sekunde).
  const e2 = c2.einrichtung;
  const bindung2 = await u.bindungToken('rf-bea', e2.id, B(e2.boxPublic), B(e2.signPublic), { iat: Math.floor(Date.now() / 1000) + 1 });
  assert.equal((await bea.api.post('/konto/zuruecksetzen', { ...e2, bindung: bindung2, bestaetigung: 'ZURÜCKSETZEN', ...(await u.zuruecksetzenFrisch('rf-bea')) })).status, 201);
  await d.lauf();
  await bestaetigen(admin, c2.kontoId, KR.ZWECK_KONTO);
  await d.lauf();
  assert.equal(d.ablage().freigegeben['rf-bea'].kontoId, c2.kontoId, 'Pin K2');
  assert.ok(!d.ablage().quittieren['pin:rf-bea'], 'Zurücksetzen mit neuerer Bindung bleibt still');
  // Angriff: K1 wieder einspielen (ohne K2), K1 aus Mitgliederlisten nehmen, alte Bestätigung zurück.
  h.get = (p, j) => {
    if (p === '/dienst/stand') {
      j.konten = [...j.konten.filter((k) => k.id !== bea.id && k.id !== c2.kontoId), k1];
      const offen = j.bestaetigungen.find((b) => b.kontoId === bea.id);
      j.bestaetigungen = j.bestaetigungen.filter((b) => b.kontoId !== bea.id);
      // Erst offen (Dienst fragt an), dann die alte Bestätigung.
      if (h.replay) j.bestaetigungen.push(b1); else if (offen) j.bestaetigungen.push(offen);
    }
    if (p.startsWith('/dienst/tresore') && j?.tresore) for (const x of j.tresore) x.mitglieder = (x.mitglieder || []).filter((m) => m.kontoId !== bea.id);
    return j;
  };
  h.post = async (p, b, weiter) => { if (b?.kontoId === bea.id) { h.posts = [...(h.posts||[]), [p, Boolean(b.zugang)]]; return { ok: true }; } return weiter(); };
  let e = await d.lauf();
  assert.ok(e.alarme.includes('pin_zurueck:rf-bea'), JSON.stringify(e.alarme));
  assert.equal(d.ablage().anfragen[bea.id], undefined, 'für das ersetzte Konto nicht neu anfragen');
  h.replay = true;
  e = await d.lauf();
  assert.equal(d.ablage().freigegeben['rf-bea'].kontoId, c2.kontoId, 'Pin bleibt K2');
  assert.equal(e.freigegeben, 0);
  assert.ok(e.alarme.includes('pin_zurueck:rf-bea'), JSON.stringify(e.alarme));
  assert.ok(alarmZustand(e));
  assert.equal(h.posts, undefined, `keine Anfrage, kein Mitglied, kein Zugang für K1: ${JSON.stringify(h.posts)}`);
  assert.ok(logs.some(([a, m]) => a === 'error' && m.includes('ersetztes Konto')));
  // Am Dienst quittieren: ALARM weg, K1 bleibt gesperrt.
  const liste = await d.ersatzListe();
  assert.deepEqual(liste.map((x) => [x.art, x.sub]), [['zurueck', 'rf-bea']]);
  await d.ersatzQuittieren(['rf-bea']);
  e = await d.lauf();
  assert.ok(!e.alarme.some((a) => a.startsWith('pin_')), JSON.stringify(e.alarme));
  assert.equal(d.ablage().freigegeben['rf-bea'].kontoId, c2.kontoId);
  assert.equal(h.posts, undefined);
  delete h.get;
  delete h.post;
  delete h.replay;
});

test('P7-1 b: Bindung, die nicht neuer ist als die des Pins, ersetzt nie still', async () => {
  await d.lauf();
  const iatK2 = d.ablage().bindungen[c2.kontoId]?.iat;
  assert.equal(typeof iatK2, 'number', 'iat der Bindung gemerkt');
  // Drittes Konto mit einer Bindung, die VOR der von K2 ausgestellt ist (sonst gültig, Admin bestätigt).
  const c3 = await K.neuerClient();
  const e3 = c3.einrichtung;
  const bindung = await u.bindungToken('rf-bea', e3.id, B(e3.boxPublic), B(e3.signPublic), { iat: iatK2 - 3600 });
  assert.equal((await bea.api.post('/konto/zuruecksetzen', { ...e3, bindung, bestaetigung: 'ZURÜCKSETZEN', ...(await u.zuruecksetzenFrisch('rf-bea')) })).status, 201);
  await d.lauf();
  await bestaetigen(admin, c3.kontoId, KR.ZWECK_KONTO);
  const e = await d.lauf();
  assert.equal(d.ablage().freigegeben['rf-bea'].kontoId, c3.kontoId);
  assert.ok(e.alarme.includes('pin_ersetzt:rf-bea'), `nicht still: ${JSON.stringify(e.alarme)}`);
  assert.ok(d.ablage().ersetzt['rf-bea'].some((x) => x.kontoId === c2.kontoId), 'K2 als ersetzt gemerkt');
  assert.ok(d.ablage().ersetzt['rf-bea'].some((x) => x.kontoId === bea.id), 'K1 als ersetzt gemerkt');
});

test('P7-1: Ablage von vor 0.8.7 – frühere Konten nachgetragen, Pins bekommen «seit»', async () => {
  // Nur Laden der Ablage (Server als Ersatz).
  const kontoId = KR.neueId();
  const konto = KR.kontoschluesselAus(Buffer.from(require('node:crypto').randomBytes(32)));
  let gespeichert = null;
  const alt = {
    v: 1, freigegeben: { s1: { kontoId: 'k-neu', box: 'aa', sign: 'bb' } }, admins: {}, anfragen: {}, quittieren: {}, ausgetreten: {},
    tresore: { t1: { version: 2, fp: 'x', konten: { 'k-alt': 's1', 'k-neu': 's1' }, gruppe: 'r3' } }, bindungen: { 'k-aelter': { sub: 's1', seit: 'x' } },
  };
  const umschlag = b64(KR.ablageVerschluesseln(konto, kontoId, 1, alt));
  const fake = {
    get: async (p) => {
      if (p === '/konto/ablage') return gespeichert ?? { version: 1, umschlag };
      if (p === '/dienst/stand') return { ich: { bestaetigt: false } };
      throw new Error(p);
    },
    put: async (p, b) => { gespeichert = { version: b.basisVersion + 1, umschlag: b.umschlag }; return { version: gespeichert.version }; },
  };
  const d2 = dienst({ api: fake, konto, kontoId, adminGruppen: ['technik'], log: { log() {}, warn() {}, error() {} }, lokal: speicherStand(), bindung: u.bindung, authentik: null });
  assert.deepEqual(await d2.ersatzListe(), []);
  const a = d2.ablage();
  assert.deepEqual(a.ersetzt.s1.map((x) => x.kontoId).sort(), ['k-aelter', 'k-alt']);
  assert.ok(a.freigegeben.s1.seit, 'Pin bekommt seit');
});

test('P7-2: authentik nur über https:, http: nur mit AUTHENTIK_UNSICHER=1 (ALARM)', async () => {
  const { transportPruefen, AuthentikFehler } = authentikLib;
  const env = {};
  assert.equal(transportPruefen('AUTHENTIK_API_URL', 'https://authentik.rosenweg4303.ch', { env }), false);
  assert.throws(() => transportPruefen('AUTHENTIK_API_URL', 'http://100.64.2.37:9000', { env }), (f) => f instanceof AuthentikFehler && /https/.test(f.message));
  assert.equal(transportPruefen('AUTHENTIK_API_URL', 'http://100.64.2.37:9000', { unsicher: true, env }), true);
  assert.throws(() => transportPruefen('AUTHENTIK_API_URL', 'ftp://x', { unsicher: true, env }));
  assert.throws(() => transportPruefen('AUTHENTIK_API_URL', 'https://a', { env: { NODE_TLS_REJECT_UNAUTHORIZED: '0' } }), /TLS/);
  // Dauer-ALARM: jeder Lauf, Healthcheck rot – auch wenn sonst nichts zu tun ist.
  const kontoId = KR.neueId();
  const konto = KR.kontoschluesselAus(Buffer.from(require('node:crypto').randomBytes(32)));
  const fake = { get: async (p) => (p === '/konto/ablage' ? { version: 0 } : { ich: { bestaetigt: false } }) };
  const fehler = [];
  const d2 = dienst({
    api: fake, konto, kontoId, adminGruppen: [], log: { log() {}, warn() {}, error: (m) => fehler.push(m) }, lokal: speicherStand(), bindung: null, authentik: null,
    dauerAlarme: ['authentik_http:AUTHENTIK_API_URL'],
  });
  for (let i = 0; i < 2; i++) {
    const e = await d2.lauf();
    assert.ok(e.alarme.includes('authentik_http:AUTHENTIK_API_URL'));
    assert.ok(alarmZustand(e));
  }
  assert.equal(fehler.filter((m) => m.includes('http:')).length, 1, 'Log einmal');
});

test('Bindung: nur gescheitertes Holen der JWKS ist «netz», fremde Fehler sind ungültig', async () => {
  const { bindungPruefer, BindungFehler } = require(`${S}/lib/bindung`);
  const box = Buffer.alloc(32, 1);
  const sign = Buffer.alloc(32, 2);
  const konto = { kontoId: 'x', box, sign };
  const echt = await u.bindungToken('s', 'x', box, sign);
  const mit = (holen) => bindungPruefer({ issuer: 'https://authentik.test/application/o/passwort/', clientId: 'passwort', jwksUrl: 'https://authentik.test/jwks/', holen });
  const fall = async (holen, token) => {
    try {
      await mit(holen).pruefen(token, konto);
      return 'ok';
    } catch (f) {
      assert.ok(f instanceof BindungFehler, f.stack);
      return f.netz ? 'netz' : f.message;
    }
  };
  assert.equal(await fall(async () => { throw new TypeError('fetch failed'); }, echt), 'netz');
  assert.equal(await fall(async () => new Response('nein', { status: 502 }), echt), 'netz');
  assert.equal(await fall(async () => new Response('kein json', { status: 200 }), echt), 'netz');
  assert.equal(await fall(async () => new Response('{"x":1}', { status: 200 }), echt), 'netz');
  // JWKS kommt an, das Token ist Unsinn: nie «netz».
  const jwks = async () => new Response(JSON.stringify({ keys: [] }), { status: 200 });
  for (const t of ['a.b.c', 'a.b.c.d', `${Buffer.from('{"alg":"RS256","kid":"k"}').toString('base64url')}.e30.AA`]) {
    const r = await fall(jwks, t);
    assert.notEqual(r, 'netz', t);
    assert.match(r, /^signatur:/);
  }
});

test('Bindung: negatives iat ist ungültig', async () => {
  const box = Buffer.alloc(32, 1);
  const sign = Buffer.alloc(32, 2);
  const t = await u.bindungToken('s', 'x', box, sign, { iat: -5 });
  await assert.rejects(u.bindung.pruefen(t, { kontoId: 'x', box, sign }), /iat/);
});
