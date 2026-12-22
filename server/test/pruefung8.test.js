// SPDX-License-Identifier: GPL-3.0-or-later
//
// Achte Prüfung 12/2026 (Teil A, PoC als Regressionstest, Erwartung umgedreht: jeder Angriff
// muss scheitern).
// A1: Widerruf des Tresor-Dienstes bzw. einer Bestätigung nur mit frischer Anmeldung und Signatur
//     des Admins; der Dienst prüft die Signatur selbst (unsigniert → ALARM, gilt nicht), merkt sich
//     einen gültigen Widerruf und nimmt ihn nur mit gültiger Rücknahme zurück.
// A2: Bindungs-ID-Tokens (Admins und Dienst sehen sie) gelten nicht als Bearer.
// A3: Anlage-Token entfernt nur das Gerät des eigenen Telefons und nur mit PIN-Sitzung.
// A4: Die nonce der frischen Anmeldung beim Bestätigen hat Zufall und gilt nur einmal.
// A5: FCM-Token eines anderen Kontos melden nimmt es diesem nicht weg.
// P8-H2: Der Server spricht authentik nur über https: an.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { umgebung, uuid, bestaetigungText, widerrufen } = require('./hilfe');
const K = require('./klient');
const KR = require('../lib/krypto');
const { dienst, speicherStand, alarmZustand } = require('../lib/tresordienst');
const { bestaetigungNonce } = require('../lib/dienst');
const authentikLib = require('../lib/authentik');
const { lesen } = require('../lib/config');

const B = (x) => Buffer.from(x, 'base64');
const b64 = (b) => Buffer.from(b).toString('base64');
const zufallText = () => crypto.randomBytes(24).toString('base64url');

// authentik als Attrappe: für den Dienst (Gruppen) und für Anlage-Tokens (E-Mail → sub).
const ak = { gruppen: ['technik'], benutzer: [] };
async function holen(url) {
  const a = new URL(url);
  const json = (d) => ({ ok: true, status: 200, json: async () => d });
  if (a.pathname === '/api/v3/core/groups/') return json({ pagination: { next: 0 }, results: ak.gruppen.map((name, i) => ({ pk: `g${i}`, name })) });
  if (a.pathname === '/api/v3/core/users/') {
    return json({
      pagination: { next: 0 },
      results: ak.benutzer.map((b) => ({
        pk: b.uid, uid: b.uid, username: b.uid, name: b.uid, email: `${b.uid}@rosenweg.test`, is_active: true,
        groups_obj: b.gruppen.map((g) => ({ name: g })),
      })),
    });
  }
  return { ok: false, status: 404, json: async () => ({}) };
}

let u;
test.before(async () => { u = await umgebung({ authentik: holen }); await KR.laden(); });
test.after(async () => { await u?.ende(); });

async function person(sub, gruppen = []) {
  const c = await K.neuerClient();
  ak.benutzer.push({ uid: sub, gruppen });
  const api = await u.als(sub, gruppen.length ? { gruppen } : {});
  const r = await api.post('/konto', c.einrichtung);
  assert.equal(r.status, 201, JSON.stringify(r.body));
  return { c, api, sub, id: c.kontoId, geraet: c.einrichtung.geraet.id };
}

/** Admin bestätigt wie die App (frische Anmeldung mit Zufall, Signatur); liefert auch, was er schickte. */
async function bestaetigen(admin, kontoId, zweck) {
  const sk = (await admin.api.get(`/konten/${kontoId}/schluessel`)).body;
  const signatur = admin.c.signieren(await bestaetigungText(u.pool, zweck, kontoId, admin.id, B(sk.boxPublic), B(sk.signPublic)));
  const zufall = zufallText();
  const idToken = await u.idToken(admin.sub, { nonce: bestaetigungNonce(kontoId, B(sk.boxPublic), B(sk.signPublic), zufall) });
  const body = { signatur: b64(signatur), idToken, zufall };
  const r = await admin.api.post(`/bestaetigungen/${kontoId}`, body);
  assert.equal(r.status, 200, JSON.stringify(r.body));
  return body;
}

// Gemeinsam: Tresor-Dienst mit verankertem Admin.
const logs = [];
let d;
let dienstKonto;
let admin;
test('Aufbau: Dienst bestätigt, Admin verankert', async () => {
  const api = u.dienstApi();
  dienstKonto = KR.neueId();
  const konto = KR.kontoschluesselAus(crypto.randomBytes(32));
  const w = KR.wiederherstellungErstellen(konto, dienstKonto, crypto.randomBytes(16), { ops: 1, mem: 8 * 1024 * 1024 });
  const o = KR.oeffentlich(konto, dienstKonto);
  await api.post('/dienst/konto', { id: dienstKonto, boxPublic: b64(o.box), signPublic: b64(o.sign), signatur: b64(o.signatur),
    wiederherstellung: { salz: b64(w.salz), ops: w.ops, mem: w.mem, umschlag: b64(w.umschlag) } });
  const log = { log: (m) => logs.push(['log', m]), warn: (m) => logs.push(['warn', m]), error: (m) => logs.push(['error', m]) };
  d = dienst({ api, konto, kontoId: dienstKonto, adminGruppen: ['technik'], log, lokal: speicherStand(), bindung: u.bindung,
    authentik: authentikLib.klient({ apiUrl: 'https://authentik.test', apiToken: 't', holen }) });
  admin = await person('p8-admin', ['technik']);
  await bestaetigen(admin, dienstKonto, KR.ZWECK_DIENST);
  await d.adminManuellVerankern(admin.id, async () => true);
  assert.equal((await d.lauf()).status, 'bestaetigt');
});

test('A1: Widerruf nur mit frischer Anmeldung und Signatur; der Dienst prüft selbst', async () => {
  const status = async () => (await admin.api.get('/dienst/status')).body.dienst;
  // PoC: nur das Zugriffstoken (kein ID-Token, keine Signatur) – früher 200 und endgültig widerrufen.
  let r = await admin.api.post(`/bestaetigungen/${dienstKonto}/widerrufen`, {});
  assert.deepEqual([r.status, r.body.fehler], [409, 'app_zu_alt']);
  assert.equal((await status()).widerrufen, null, 'nicht widerrufen');
  // Ohne frische Anmeldung, mit falscher Signatur, mit einer Bestätigung statt Widerruf: nein.
  r = await widerrufen(u, admin, dienstKonto, { authTime: Math.floor(Date.now() / 1000) - 3600 });
  assert.deepEqual([r.status, r.body.fehler, r.body.grund], [403, 'frische_anmeldung', 'nicht_frisch']);
  r = await widerrufen(u, admin, dienstKonto, { signatur: Buffer.alloc(64, 7) });
  assert.deepEqual([r.status, r.body.feld], [400, 'signatur']);
  const sk = (await admin.api.get(`/konten/${dienstKonto}/schluessel`)).body;
  r = await widerrufen(u, admin, dienstKonto, { signatur: admin.c.signieren(KR.signText(KR.ZWECK_DIENST, [dienstKonto, admin.id], B(sk.boxPublic), B(sk.signPublic))) });
  assert.equal(r.status, 400, 'eine Bestätigung ist kein Widerruf');
  r = await widerrufen(u, admin, dienstKonto, { zeit: new Date(Date.now() - 3600_000).toISOString() });
  assert.deepEqual([r.status, r.body.feld], [400, 'zeit'], 'alte Zeit');
  assert.equal((await status()).widerrufen, null);

  // Server fälscht einen Widerruf (ohne Signatur): der Dienst nimmt ihn nicht als Widerruf, ALARM.
  await u.pool.query('UPDATE bestaetigung SET widerrufen = now() WHERE konto_id = $1', [dienstKonto]);
  let e = await d.lauf();
  assert.equal(e.status, 'widerruf_ungueltig');
  assert.ok(e.alarme.includes('widerruf_ungueltig') && alarmZustand(e), JSON.stringify(e.alarme));
  assert.equal(d.ablage().widerruf, undefined, 'nicht gemerkt');
  await u.pool.query('UPDATE bestaetigung SET widerrufen = NULL WHERE konto_id = $1', [dienstKonto]);
  assert.equal((await d.lauf()).status, 'bestaetigt');

  // Gültig: frische Anmeldung und Signatur → widerrufen, der Dienst merkt es sich.
  r = await widerrufen(u, admin, dienstKonto);
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.ok((await status()).widerruf?.signatur);
  assert.equal((await widerrufen(u, admin, dienstKonto)).status, 409, 'schon widerrufen');
  e = await d.lauf();
  assert.equal(e.status, 'widerrufen');
  assert.equal(d.ablage().widerruf?.kontoId, dienstKonto);

  // Rücknahme: auch nur mit frischer Anmeldung und Signatur (eigener Zweck).
  r = await admin.api.post(`/bestaetigungen/${dienstKonto}/widerruf-zuruecknehmen`, {});
  assert.deepEqual([r.status, r.body.fehler], [409, 'app_zu_alt']);
  r = await widerrufen(u, admin, dienstKonto, { zurueck: true, signatur: admin.c.signieren(KR.widerrufText(KR.ZWECK_WIDERRUF, dienstKonto, admin.id, new Date().toISOString(), B(sk.boxPublic), B(sk.signPublic))) });
  assert.equal(r.status, 400, 'ein Widerruf ist keine Rücknahme');
  r = await widerrufen(u, admin, dienstKonto, { zurueck: true });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal((await status()).widerrufen, null);
  e = await d.lauf();
  assert.equal(e.status, 'bestaetigt');
  assert.equal(d.ablage().widerruf, undefined, 'Rücknahme geprüft, Widerruf vergessen');

  // Nochmals gültig widerrufen; danach verschweigt der Server den Widerruf: der Dienst bleibt widerrufen.
  assert.equal((await widerrufen(u, admin, dienstKonto)).status, 200);
  assert.equal((await d.lauf()).status, 'widerrufen');
  await u.pool.query(
    'UPDATE bestaetigung SET widerrufen = NULL, widerrufen_von = NULL, widerruf_zeit = NULL, widerruf_signatur = NULL WHERE konto_id = $1', [dienstKonto]);
  e = await d.lauf();
  assert.equal(e.status, 'widerrufen');
  assert.ok(e.alarme.includes('widerruf_unterdrueckt'), JSON.stringify(e.alarme));
  // Eine alte Rücknahme (Zeit vor dem Widerruf) hilft dem Server nicht.
  const { rows: [z] } = await u.pool.query('SELECT zurueck_zeit FROM bestaetigung WHERE konto_id = $1', [dienstKonto]);
  assert.ok(z.zurueck_zeit, 'alte Rücknahme noch beim Server');
  assert.equal((await d.lauf()).status, 'widerrufen');
});

test('A2: Bindungs-ID-Token (Admins sehen es) gilt nicht als Bearer', async () => {
  const opfer = await person('p8-opfer');
  const zweiter = await person('p8-admin2', ['technik']);
  await u.dienstApi().post('/dienst/bestaetigungen', { kontoId: opfer.id, grund: 'neues_mitglied' });
  const liste = (await zweiter.api.get('/bestaetigungen')).body.bestaetigungen;
  const tok = liste.find((b) => b.kontoId === opfer.id).bindung;
  assert.ok(tok, 'Admin sieht das ID-Token der Person (braucht es zum Prüfen)');
  const mit = async (t) => fetch(`${u.basis}/ich`, { headers: { authorization: `Bearer ${t}` } });
  let r = await mit(tok);
  assert.equal(r.status, 401, 'Bindung ist kein Zugangstoken');
  // Auch mit azp (falls authentik es in ID-Tokens setzt): gespeichert → nie als Bearer.
  const sk = (await zweiter.api.get(`/konten/${opfer.id}/schluessel`)).body;
  const mitAzp = await u.bindungToken('p8-opfer', opfer.id, B(sk.boxPublic), B(sk.signPublic), { azp: 'passwort' });
  await u.pool.query('UPDATE konto SET bindung_token = $2 WHERE id = $1', [opfer.id, mitAzp]);
  r = await mit(mitAzp);
  assert.deepEqual([r.status, (await r.json()).grund], [401, 'bindung']);
  // Andere ID-Tokens mit nonce (frische Anmeldung) ebenso nicht.
  r = await mit(await u.idToken('p8-opfer', { nonce: 'x'.repeat(43) }));
  assert.deepEqual([r.status, (await r.json()).grund], [401, 'id_token']);
  // Access-Token nach einer Anmeldung mit nonce (authentik: nonce und azp) geht weiter.
  r = await mit(await u.token('p8-opfer', { nonce: 'y'.repeat(43) }));
  assert.equal(r.status, 200);
});

test('A3: Anlage-Token entfernt nur das Gerät dieses Telefons und nur mit PIN-Sitzung', async () => {
  const gina = await person('p8-gina');
  const geteilt = async (telefon, nachweis) => {
    const id = uuid();
    await u.pool.query(
      `INSERT INTO geraet (id, konto_id, name, art, umschlag, server_haelfte, telefon_kennung, pin_salz, pin_ops, pin_mem, pin_nachweis)
       VALUES ($1, $2, 'Telefon', 'geteilt', '\\x01', $3, $4, $5, 2, 8388608, $6)`,
      [id, gina.id, crypto.randomBytes(32), telefon, crypto.randomBytes(16), crypto.createHash('sha256').update(nachweis).digest()]);
    return id;
  };
  const n1 = crypto.randomBytes(32);
  const n2 = crypto.randomBytes(32);
  const g1 = await geteilt('201', n1);
  const g2 = await geteilt('202', n2);
  const kopf = {};
  const tel2 = await u.als(null, { anlage: { email: 'p8-gina@rosenweg.test', ext: '202' }, kopf });
  // PoC: ohne PIN-Sitzung das Gerät auf dem ANDEREN Telefon entfernen – früher 200.
  let r = await tel2.del(`/geraete/${g1}`);
  assert.deepEqual([r.status, r.body.fehler], [403, 'pin_sitzung']);
  // Mit PIN-Sitzung (eigenes Telefon): fremdes Telefon trotzdem nicht, eigenes ja.
  r = await tel2.post(`/geraete/${g2}/pin`, { nachweis: b64(n2) });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  kopf['x-pin-sitzung'] = r.body.sitzung;
  r = await tel2.del(`/geraete/${g1}`);
  assert.equal(r.status, 404, 'Gerät auf einem anderen Telefon');
  assert.equal((await u.pool.query('SELECT count(*)::int AS n FROM geraet WHERE id = $1', [g1])).rows[0].n, 1);
  assert.equal((await tel2.del(`/geraete/${g2}`)).status, 200);
});

test('A4: nonce beim Bestätigen mit Zufall, jede nur einmal', async () => {
  const p = await person('p8-pia');
  const api = u.dienstApi();
  await api.post('/dienst/bestaetigungen', { kontoId: p.id, grund: 'neues_mitglied' });
  const zweiter = await person('p8-admin3', ['technik']);
  // Ältere App (deterministische nonce, ohne Zufall): abgelehnt.
  const sk = (await zweiter.api.get(`/konten/${p.id}/schluessel`)).body;
  const sig = zweiter.c.signieren(await bestaetigungText(u.pool, KR.ZWECK_KONTO, p.id, zweiter.id, B(sk.boxPublic), B(sk.signPublic)));
  const alt = await u.idToken(zweiter.sub, { nonce: crypto.createHash('sha256')
    .update(`rwpw1|bestaetigen|${p.id}|${B(sk.boxPublic).toString('hex')}|${B(sk.signPublic).toString('hex')}`).digest('base64url') });
  let r = await zweiter.api.post(`/bestaetigungen/${p.id}`, { signatur: b64(sig), idToken: alt });
  assert.deepEqual([r.status, r.body.fehler], [409, 'app_zu_alt']);
  r = await zweiter.api.post(`/bestaetigungen/${p.id}`, { signatur: b64(sig), idToken: alt, zufall: zufallText() });
  assert.deepEqual([r.status, r.body.grund], [403, 'nonce'], 'alte nonce passt nicht mehr');
  // Gültig bestätigt; der Dienst fragt erneut an (z. B. Ablehnung) – der Server spielt dieselbe
  // Anmeldung und Signatur nochmals ein: früher ging das, solange auth_time frisch war.
  const body = await bestaetigen(zweiter, p.id, KR.ZWECK_KONTO);
  await api.post('/dienst/bestaetigungen', { kontoId: p.id, grund: 'neues_mitglied', erneut: true });
  r = await zweiter.api.post(`/bestaetigungen/${p.id}`, body);
  assert.deepEqual([r.status, r.body.grund], [403, 'schon_verwendet']);
});

test('A5: FCM-Token eines anderen Kontos melden nimmt es diesem nicht weg', async () => {
  const a = await person('p8-fa');
  const b = await person('p8-fb');
  const token = `fcm-token-${'a'.repeat(40)}`;
  assert.equal((await a.api.put(`/geraete/${a.geraet}/zustellung`, { fcmToken: token, thema: null })).status, 200);
  assert.equal((await b.api.put(`/geraete/${b.geraet}/zustellung`, { fcmToken: token, thema: null })).status, 200);
  const { rows: [g] } = await u.pool.query('SELECT fcm_token FROM geraet WHERE id = $1', [a.geraet]);
  assert.equal(g.fcm_token, token, 'Signale von a gehen weiter an a');
  // Im eigenen Konto wandert das Token wie bisher (eine Installation, neues Gerät).
  const zweites = uuid();
  await u.pool.query("INSERT INTO geraet (id, konto_id, name, art, umschlag) SELECT $1, konto_id, 'zwei', art, umschlag FROM geraet WHERE id = $2", [zweites, a.geraet]);
  assert.equal((await a.api.put(`/geraete/${zweites}/zustellung`, { fcmToken: token, thema: null })).status, 200);
  const { rows: [g2] } = await u.pool.query('SELECT fcm_token FROM geraet WHERE id = $1', [a.geraet]);
  assert.equal(g2.fcm_token, null);
});

test('P8-H2: Server spricht authentik nur über https:', () => {
  assert.deepEqual(lesen({}).authentikHttp, []);
  assert.throws(() => lesen({ AUTHENTIK_API_URL: 'http://100.64.2.37:9000' }), /https/);
  assert.throws(() => lesen({ OIDC_ISSUER_INTERN: 'http://100.64.2.37:9000/application/o/passwort/' }), /https/);
  assert.throws(() => lesen({ OIDC_ISSUER: 'http://authentik.test/application/o/passwort/' }), /https/);
  assert.throws(() => lesen({ NODE_TLS_REJECT_UNAUTHORIZED: '0' }), /TLS/);
  assert.deepEqual(lesen({ AUTHENTIK_API_URL: 'http://100.64.2.37:9000', AUTHENTIK_UNSICHER: '1' }).authentikHttp, ['AUTHENTIK_API_URL']);
  assert.deepEqual(lesen({ AUTHENTIK_API_URL: 'https://authentik.rosenweg4303.ch', OIDC_ISSUER_INTERN: 'https://authentik.rosenweg4303.ch/application/o/passwort/' }).authentikHttp, []);
});
