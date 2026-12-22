// SPDX-License-Identifier: GPL-3.0-or-later
// Geteilte Telefone (Etappe 3e): Anlage-Token statt authentik, Gerät «geteilt»,
// Serverhälfte nur gegen den PIN-Nachweis, Fehlversuche zählt der Server.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { umgebung, uuid } = require('./hilfe');
const K = require('./klient');
const { geteiltNonce } = require('../lib/geteilt');
const anlage = require('../lib/anlage');

// authentik-API als Attrappe (für E-Mail → sub über den AD-Abgleich).
const ak = {
  gruppen: ['technik'],
  benutzer: [
    { uid: 'sub-gina', email: 'Gina@Rosenweg.test', gruppen: ['technik'] },
    { uid: 'sub-hans', email: 'hans@rosenweg.test', gruppen: [] },
    { uid: 'sub-alt', email: 'alt@rosenweg.test', gruppen: [], aktiv: false },
    { uid: 'sub-d1', email: 'doppelt@rosenweg.test', gruppen: [] },
    { uid: 'sub-d2', email: 'doppelt@rosenweg.test', gruppen: [] },
  ],
};
async function authentikAttrappe(url) {
  const u = new URL(url);
  const json = (j) => ({ ok: true, status: 200, json: async () => j });
  if (u.pathname === '/api/v3/core/groups/') return json({ pagination: { next: 0 }, results: ak.gruppen.map((name, i) => ({ pk: `g${i}`, name })) });
  if (u.pathname === '/api/v3/core/users/') {
    return json({
      pagination: { next: 0 },
      results: ak.benutzer.map((b) => ({
        pk: b.uid, uid: b.uid, username: b.uid, name: `Name ${b.uid}`, email: b.email, is_active: b.aktiv !== false,
        groups_obj: b.gruppen.map((g) => ({ name: g })),
      })),
    });
  }
  return { ok: false, status: 404, json: async () => ({}) };
}

let u;
test.before(async () => { u = await umgebung({ authentik: authentikAttrappe, env: { PIN_VERSUCHE: '5' } }); });
test.after(async () => { await u?.ende(); });

const GINA = { email: 'gina@rosenweg.test' };
const zufallText = () => crypto.randomBytes(24).toString('base64url');

/** Konto über authentik einrichten (wie am eigenen Gerät), danach am Telefon benutzen. */
async function eingerichtet(sub, email, ext = '201') {
  const c = await K.neuerClient();
  const r = await (await u.als(sub)).post('/konto', c.einrichtung);
  assert.equal(r.status, 201);
  return { c, tel: await u.als(null, { anlage: { email, ext } }), web: await u.als(sub) };
}

/**
 * Hülle wie die App am geteilten Telefon: PIN → Argon2id → Nachweis und Teil;
 * innen mit BLAKE2b(Serverhälfte, Teil), aussen AES-GCM (Keystore).
 */
function pinSchluessel(s, pin, salz, ops = 2, mem = 8 * 1024 * 1024) {
  const p = s.crypto_pwhash(32, Buffer.from(pin), salz, ops, mem, s.crypto_pwhash_ALG_ARGON2ID13);
  return { nachweis: Buffer.from(s.crypto_kdf_derive_from_key(32, 1, 'rwpwpin1', p)), teil: Buffer.from(s.crypto_kdf_derive_from_key(32, 2, 'rwpwpin1', p)) };
}
const innenSchluessel = (s, haelfte, teil, kontoId, geraetId) =>
  s.crypto_generichash(32, K.verbinden(K.zusatzdaten('geteilt-schluessel', [kontoId, geraetId]), teil), haelfte);

function huelle(c, pin, { geraetId = uuid(), ops = 2, mem = 8 * 1024 * 1024 } = {}) {
  const s = c.s;
  const salz = crypto.randomBytes(16);
  const haelfte = crypto.randomBytes(32);
  const { nachweis, teil } = pinSchluessel(s, pin, salz, ops, mem);
  const innen = K.verschluesseln(s, innenSchluessel(s, haelfte, teil, c.kontoId, geraetId), c.konto.geheimnis, K.zusatzdaten('geteilt-huelle', [c.kontoId, geraetId]));
  const keystore = crypto.randomBytes(32);
  const iv = crypto.randomBytes(12);
  const aes = crypto.createCipheriv('aes-256-gcm', keystore, iv);
  aes.setAAD(K.zusatzdaten('geteilt-geraet', [c.kontoId, geraetId]));
  const aussen = Buffer.concat([Buffer.from([1]), iv, aes.update(innen), aes.final(), aes.getAuthTag()]);
  const body = {
    id: geraetId, art: 'geteilt', name: 'Rosenweg Smartphone 3', umschlag: c.b64(aussen), serverHaelfte: c.b64(haelfte),
    pin: { salz: c.b64(salz), ops, mem, nachweis: c.b64(nachweis) },
    signatur: c.b64(c.signieren(K.verbinden(K.zusatzdaten('geraet-anmelden', [c.kontoId, geraetId, 'geteilt']), aussen, Buffer.alloc(0)))),
  };
  /** Wie die App: PIN eingeben → Nachweis; mit Serverhälfte und Keystore öffnen. */
  const nachweisFuer = (p) => c.b64(pinSchluessel(s, p, salz, ops, mem).nachweis);
  const oeffnen = (haelfteB64, p = pin) => {
    const a = Buffer.from(body.umschlag, 'base64');
    const d = crypto.createDecipheriv('aes-256-gcm', keystore, a.subarray(1, 13));
    d.setAAD(K.zusatzdaten('geteilt-geraet', [c.kontoId, geraetId]));
    d.setAuthTag(a.subarray(a.length - 16));
    const i = Buffer.concat([d.update(a.subarray(13, a.length - 16)), d.final()]);
    const k = innenSchluessel(s, Buffer.from(haelfteB64, 'base64'), pinSchluessel(s, p, salz, ops, mem).teil, c.kontoId, geraetId);
    return K.entschluesseln(s, k, i, K.zusatzdaten('geteilt-huelle', [c.kontoId, geraetId]));
  };
  return { geraetId, body, haelfte, nachweisFuer, oeffnen };
}

test('Testvektor «geteilt» (gleich in app/test/geteilt_test.dart, dort mit sodium aus Dart)', async () => {
  const s = await K.sodium();
  const salz = Buffer.from([...Array(16).keys()].map((i) => i + 1));
  const kontoId = '11111111-1111-4111-8111-111111111111';
  const geraetId = '22222222-2222-4222-8222-222222222222';
  const { nachweis, teil } = pinSchluessel(s, '4711', salz, 2, 8 * 1024 * 1024);
  assert.equal(nachweis.toString('hex'), 'c8731e77342a754254cf6b2165a67e504183d6af7c1debd80b039cb8bb7d556c');
  const k = innenSchluessel(s, Buffer.alloc(32, 0x33), teil, kontoId, geraetId);
  assert.equal(Buffer.from(k).toString('hex'), 'deda9953d2e4e48d8da8df6521ee198b45fb74fb9a1287fc7d5e709e0a89220b');
  const innen = K.verschluesseln(s, k, Buffer.alloc(32, 0x44), K.zusatzdaten('geteilt-huelle', [kontoId, geraetId]), Buffer.alloc(24, 0x55));
  assert.equal(innen.toString('hex'), '01555555555555555555555555555555555555555555555555ce549a3b5d48c769a469d32a98918b9f17f6caa93d69899a76d02274564dceb64717deee3dbbb12f9bea1d5aea819e7e');
});

test('Anlage-Token: Signatur, Empfänger, Frist, Paket; Person über die E-Mail in authentik', async () => {
  const ich = async (t) => {
    const r = await fetch(`${u.basis}/ich`, { headers: { authorization: `Bearer ${t}` } });
    return { status: r.status, body: await r.json() };
  };
  let r = await ich(u.anlageToken('gina@rosenweg.test'));
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.nutzer.email, 'gina@rosenweg.test');
  assert.equal(r.body.nutzer.admin, false, 'am geteilten Telefon nie Admin, auch in «technik»');
  // Gross/Klein der E-Mail egal
  assert.equal((await ich(u.anlageToken('GINA@rosenweg.TEST'))).status, 200);
  const grund = async (t) => (await ich(t)).body.grund;
  assert.equal(await grund(u.anlageToken('gina@rosenweg.test', { geheimnis: 'falsch' })), 'anlage_signatur');
  assert.equal(await grund(u.anlageToken('gina@rosenweg.test', { aud: 'rosenweg-portal' })), 'anlage_empfaenger');
  assert.equal(await grund(u.anlageToken('gina@rosenweg.test', { paket: 'ch.rosenweg4303.salz' })), 'anlage_paket');
  assert.equal(await grund(u.anlageToken('gina@rosenweg.test', { ext: '../x' })), 'anlage_telefon');
  assert.equal(await grund(u.anlageToken('niemand@rosenweg.test')), 'anlage_person_unbekannt');
  assert.equal(await grund(u.anlageToken('doppelt@rosenweg.test')), 'anlage_person_unbekannt', 'E-Mail nicht eindeutig');
  assert.equal(await grund(u.anlageToken('alt@rosenweg.test')), 'anlage_konto_inaktiv');
  const jetzt = Math.floor(Date.now() / 1000);
  assert.equal(await grund(anlage.tokenAusstellen('anlage-geheimnis-fuer-tests-0123456789abcdef',
    { email: 'gina@rosenweg.test', ext: '201' }, { jetzt: jetzt - 700, leben: 600 })), 'anlage_abgelaufen');
  assert.equal(await grund(anlage.tokenAusstellen('anlage-geheimnis-fuer-tests-0123456789abcdef',
    { email: 'gina@rosenweg.test', ext: '201' }, { leben: 3600 })), 'anlage_frist');
  // Portal-Token der Haupt-API (anderer Empfänger) und authentik gelten weiter wie bisher
  assert.equal((await ich(await u.token('sub-gina'))).status, 200);
});

test('Am geteilten Telefon gesperrt: Konto zurücksetzen, Konto-Hülle, Bestätigungen, Abgleich; nur Geräte «geteilt»', async () => {
  const { c, tel, web } = await eingerichtet('sub-hans', 'hans@rosenweg.test');
  let r = await tel.post('/konto/zuruecksetzen', {});
  assert.deepEqual([r.status, r.body.fehler], [403, 'nicht_am_geteilten_telefon']);
  r = await tel.post(`/geraete/${uuid()}/entsperren`, {});
  assert.equal(r.status, 403);
  r = await tel.post('/abgleich', {});
  assert.equal(r.status, 403);
  r = await tel.get('/bestaetigungen');
  assert.equal(r.status, 403);
  // Lesen geht: Tresore, Protokoll
  assert.equal((await tel.get('/tresore')).status, 200);
  // Art «app» am Telefon nicht, «geteilt» nur am Telefon
  r = await tel.post('/geraete', c.einrichtung.geraet);
  assert.deepEqual([r.status, r.body.feld], [400, 'geraet.art']);
  const h = huelle(c, '1234');
  r = await web.post('/geraete', h.body);
  assert.deepEqual([r.status, r.body.feld], [400, 'geraet.art']);
  // Andere Geräte entfernen nur dort, wo authentik gilt (seit der achten Prüfung braucht
  // Entfernen am Telefon zudem die PIN-Sitzung)
  r = await tel.del(`/geraete/${c.einrichtung.geraet.id}`);
  assert.deepEqual([r.status, r.body.fehler], [403, 'pin_sitzung']);
  // Ohne PIN-Teil oder Serverhälfte nicht
  r = await tel.post('/geraete', { ...h.body, pin: undefined });
  assert.equal(r.body.feld, 'geraet.pin.nachweis');
  r = await tel.post('/geraete', { ...h.body, serverHaelfte: undefined });
  assert.equal(r.body.feld, 'geraet.serverHaelfte');
});

test('PIN: Serverhälfte nur mit dem richtigen Nachweis; nach 5 Fehlversuchen gesperrt bis zur frischen authentik-Anmeldung', async () => {
  const { c, tel, web } = await eingerichtet('sub-gina', GINA.email);
  const h = huelle(c, '4711');
  let r = await tel.post('/geraete', h.body);
  assert.equal(r.status, 201, JSON.stringify(r.body));

  // Geräteliste: PIN-Parameter, dieses Telefon, nie Serverhälfte oder Nachweis
  r = await tel.get('/geraete');
  const g = r.body.geraete.find((x) => x.id === h.geraetId);
  assert.deepEqual([g.art, g.telefon, g.diesesTelefon, g.pin.ops, g.pin.fehler, g.pin.gesperrt], ['geteilt', '201', true, 2, 0, false]);
  assert.equal(JSON.stringify(r.body).includes(h.body.serverHaelfte), false);
  assert.equal(JSON.stringify(r.body).includes(h.body.pin.nachweis), false);
  const { rows: [z] } = await u.pool.query('SELECT pin_nachweis FROM geraet WHERE id = $1', [h.geraetId]);
  assert.equal(z.pin_nachweis.toString('base64') === h.body.pin.nachweis, false, 'nur der Hash liegt beim Server');
  // Anderes Telefon: nicht «dieses Telefon», PIN dort nicht (404)
  const anderes = await u.als(null, { anlage: { ...GINA, ext: '202' } });
  r = await anderes.get('/geraete');
  assert.equal(r.body.geraete.find((x) => x.id === h.geraetId).diesesTelefon, false);
  const pfad = `/geraete/${h.geraetId}/pin`;
  r = await anderes.post(pfad, { nachweis: h.nachweisFuer('4711') });
  assert.equal(r.status, 404);
  // Mit authentik (anderes Gerät) gibt es die Serverhälfte nicht
  r = await web.post(pfad, { nachweis: h.nachweisFuer('4711') });
  assert.deepEqual([r.status, r.body.fehler], [403, 'nur_am_geteilten_telefon']);
  // Eine andere Person am selben Telefon auch nicht
  const hans = await u.als(null, { anlage: { email: 'hans@rosenweg.test', ext: '201' } });
  r = await hans.post(pfad, { nachweis: h.nachweisFuer('4711') });
  assert.equal(r.status, 404);

  // richtig
  r = await tel.post(pfad, { nachweis: h.nachweisFuer('4711') });
  assert.equal(r.status, 200);
  assert.equal(h.oeffnen(r.body.serverHaelfte).toString('hex'), Buffer.from(c.konto.geheimnis).toString('hex'));
  // falsche PIN: Rest zählt herunter, ein Erfolg setzt zurück
  r = await tel.post(pfad, { nachweis: h.nachweisFuer('0000') });
  assert.deepEqual([r.status, r.body.fehler, r.body.rest], [403, 'pin_falsch', 4]);
  r = await tel.post(pfad, { nachweis: h.nachweisFuer('4711') });
  assert.equal(r.status, 200);
  for (let i = 4; i >= 1; i--) {
    r = await tel.post(pfad, { nachweis: h.nachweisFuer(`000${i}`) });
    assert.deepEqual([r.status, r.body.rest], [403, i]);
  }
  r = await tel.post(pfad, { nachweis: h.nachweisFuer('9999') });
  assert.deepEqual([r.status, r.body.fehler], [423, 'pin_gesperrt']);
  // gesperrt: auch die richtige PIN nicht
  r = await tel.post(pfad, { nachweis: h.nachweisFuer('4711') });
  assert.deepEqual([r.status, r.body.fehler], [423, 'pin_gesperrt']);
  assert.equal((await tel.get('/geraete')).body.geraete.find((x) => x.id === h.geraetId).pin.gesperrt, true);
  const akt = (await tel.get('/protokoll')).body.protokoll.map((p) => p.aktion);
  assert.ok(akt.includes('pin_gesperrt') && akt.includes('pin_falsch') && akt.includes('geteilt_entsperrt'));

  // freigeben: nur mit frischer authentik-Anmeldung derselben Person, nonce an Zweck und Gerät gebunden
  const zufall = zufallText();
  const frei = `${pfad}/freigeben`;
  r = await tel.post(frei, { idToken: await u.idToken('sub-gina', { nonce: geteiltNonce('ersetzen', h.geraetId, zufall) }), zufall });
  assert.deepEqual([r.status, r.body.grund], [403, 'nonce']);
  r = await tel.post(frei, { idToken: await u.idToken('sub-hans', { nonce: geteiltNonce('freigeben', h.geraetId, zufall) }), zufall });
  assert.deepEqual([r.status, r.body.grund], [403, 'andere_person']);
  r = await tel.post(frei, { idToken: await u.idToken('sub-gina', { nonce: geteiltNonce('freigeben', h.geraetId, zufall), authTime: Math.floor(Date.now() / 1000) - 900 }), zufall });
  assert.deepEqual([r.status, r.body.grund], [403, 'nicht_frisch']);
  const id = await u.idToken('sub-gina', { nonce: geteiltNonce('freigeben', h.geraetId, zufall) });
  r = await tel.post(frei, { idToken: id, zufall });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  r = await tel.post(frei, { idToken: id, zufall });
  assert.deepEqual([r.status, r.body.grund], [403, 'schon_verwendet']);
  r = await tel.post(pfad, { nachweis: h.nachweisFuer('4711') });
  assert.equal(r.status, 200);
});

test('Neu einrichten bzw. neue PIN: ersetzt das Gerät dieses Telefons nur mit frischer authentik-Anmeldung', async () => {
  const c = await K.neuerClient();
  ak.benutzer.push({ uid: 'sub-ida', email: 'ida@rosenweg.test', gruppen: [] });
  assert.equal((await (await u.als('sub-ida')).post('/konto', c.einrichtung)).status, 201);
  const kopf = {};
  const tel = await u.als(null, { anlage: { email: 'ida@rosenweg.test', ext: '205' }, kopf });
  const alt = huelle(c, '1111');
  assert.equal((await tel.post('/geraete', alt.body)).status, 201);
  const neu = huelle(c, '2222');
  let r = await tel.post('/geraete', neu.body);
  assert.deepEqual([r.status, r.body.fehler], [409, 'schon_eingerichtet']);
  const zufall = zufallText();
  r = await tel.post('/geraete', { ...neu.body, zufall, idToken: await u.idToken('sub-ida', { nonce: geteiltNonce('ersetzen', alt.geraetId, zufall) }) });
  assert.deepEqual([r.status, r.body.grund], [403, 'nonce'], 'nonce gilt für die neue ID');
  r = await tel.post('/geraete', { ...neu.body, zufall, idToken: await u.idToken('sub-ida', { nonce: geteiltNonce('ersetzen', neu.geraetId, zufall) }) });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  const ids = (await tel.get('/geraete')).body.geraete.filter((g) => g.art === 'geteilt').map((g) => g.id);
  assert.deepEqual(ids, [neu.geraetId]);
  r = await tel.post(`/geraete/${neu.geraetId}/pin`, { nachweis: neu.nachweisFuer('2222') });
  assert.equal(r.status, 200);
  kopf['x-pin-sitzung'] = r.body.sitzung;
  // Auf einem anderen Telefon geht ein eigenes Gerät ohne Rückfrage
  const tel2 = await u.als(null, { anlage: { email: 'ida@rosenweg.test', ext: '206' } });
  assert.equal((await tel2.post('/geraete', huelle(c, '3333').body)).status, 201);
  // Entfernen (am Telefon) löscht Serverhälfte und Gerät
  assert.equal((await tel.del(`/geraete/${neu.geraetId}`)).status, 200);
  r = await tel.post(`/geraete/${neu.geraetId}/pin`, { nachweis: neu.nachweisFuer('2222') });
  assert.equal(r.status, 404);
  // Datenbank: «geteilt» nur mit PIN-Teil und Serverhälfte
  await assert.rejects(u.pool.query(
    "INSERT INTO geraet (id, konto_id, art, umschlag, telefon_kennung, server_haelfte) VALUES ($1, $2, 'geteilt', '\\x01', '9', $3)",
    [uuid(), c.kontoId, crypto.randomBytes(32)]));
});

// ───── Nachprüfung 12/2026: N6 (Schreiben nur mit Sitzung nach PIN), T5 (sub statt E-Mail) ─────

test('N6: Einträge schreiben mit dem Token der Anlage nur in einer Sitzung nach dem PIN-Nachweis (Gerät, Telefon, Sitzung der Anlage)', async () => {
  const c = await K.neuerClient();
  ak.benutzer.push({ uid: 'sub-jo', email: 'jo@rosenweg.test', gruppen: [] });
  assert.equal((await (await u.als('sub-jo')).post('/konto', c.einrichtung)).status, 201);
  const kopf = {};
  const tel = await u.als(null, { anlage: { email: 'jo@rosenweg.test', ext: '207' }, kopf });
  const tId = c.tresorId;
  const eId = uuid();
  const um = (txt) => c.eintragMit(tId, c.tresorSchl, 1, eId, { titel: txt });
  // PBX allein (kein Gerät, keine PIN): kein Schreiben
  let r = await tel.post(`/tresore/${tId}/eintraege`, { id: eId, umschlag: um('x'), schluesselVersion: 1 });
  assert.deepEqual([r.status, r.body.fehler], [403, 'pin_sitzung']);
  assert.equal((await tel.get(`/tresore/${tId}/eintraege`)).status, 200, 'Lesen geht');
  const h = huelle(c, '5555');
  assert.equal((await tel.post('/geraete', h.body)).status, 201);
  r = await tel.post(`/geraete/${h.geraetId}/pin`, { nachweis: h.nachweisFuer('5555') });
  assert.equal(r.status, 200);
  assert.match(r.body.sitzung, /^[A-Za-z0-9_-]{43}$/);
  const { rows: [roh] } = await u.pool.query('SELECT token_hash FROM geteilt_sitzung WHERE geraet_id = $1', [h.geraetId]);
  assert.notEqual(roh.token_hash.toString('base64url'), r.body.sitzung, 'nur der Hash liegt beim Server');
  kopf['x-pin-sitzung'] = r.body.sitzung;
  r = await tel.post(`/tresore/${tId}/eintraege`, { id: eId, umschlag: um('am Telefon'), schluesselVersion: 1 });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  r = await tel.put(`/tresore/${tId}/eintraege/${eId}`, { umschlag: um('geändert'), schluesselVersion: 1, basisVersion: 1 });
  assert.equal(r.status, 200);
  const { rows: [e] } = await u.pool.query('SELECT geaendert_ueber FROM eintrag WHERE id = $1', [eId]);
  assert.equal(e.geaendert_ueber, 'telefon:207');
  // Dieselbe Sitzung gilt nicht an einem anderen Telefon, nicht für eine andere Anmeldung der Anlage, nicht für eine andere Person
  for (const anders of [{ ext: '208' }, { sitzung: 'andere-marke' }]) {
    const t2 = await u.als(null, { anlage: { email: 'jo@rosenweg.test', ext: '207', ...anders }, kopf });
    r = await t2.put(`/tresore/${tId}/eintraege/${eId}`, { umschlag: um('fremd'), schluesselVersion: 1, basisVersion: 2 });
    assert.deepEqual([r.status, r.body.fehler], [403, 'pin_sitzung'], JSON.stringify(anders));
  }
  const gina = await u.als(null, { anlage: { ...GINA, ext: '207' }, kopf });
  r = await gina.post(`/tresore/${tId}/eintraege`, { id: uuid(), umschlag: um('x'), schluesselVersion: 1 });
  assert.notEqual(r.status, 201);
  // Leerlauf abgelaufen
  await u.pool.query("UPDATE geteilt_sitzung SET zuletzt = now() - interval '2 hours' WHERE geraet_id = $1", [h.geraetId]);
  r = await tel.del(`/tresore/${tId}/eintraege/${eId}?basisVersion=2`);
  assert.deepEqual([r.status, r.body.fehler], [403, 'pin_sitzung']);
  // Neue Sitzung; nach PIN-Sperre ist sie weg
  kopf['x-pin-sitzung'] = (await tel.post(`/geraete/${h.geraetId}/pin`, { nachweis: h.nachweisFuer('5555') })).body.sitzung;
  assert.equal((await tel.del(`/tresore/${tId}/eintraege/${eId}?basisVersion=2`)).status, 200);
  for (let i = 0; i < 5; i++) await tel.post(`/geraete/${h.geraetId}/pin`, { nachweis: h.nachweisFuer('0000') });
  r = await tel.post(`/tresore/${tId}/eintraege/${eId}/wiederherstellen`, { basisVersion: 3 });
  assert.deepEqual([r.status, r.body.fehler], [403, 'pin_sitzung']);
  // Mit authentik (eigenes Gerät) braucht es keine Sitzung
  assert.equal((await (await u.als('sub-jo')).post(`/tresore/${tId}/eintraege/${eId}/wiederherstellen`, { basisVersion: 3 })).status, 200);
});

test('T5: Anlage-Token mit sub – Person über den sub, E-Mail muss passen; ohne sub wie bisher über die E-Mail', async () => {
  ak.benutzer.push({ uid: 'sub-kim', email: 'kim@rosenweg.test', gruppen: [] });
  ak.benutzer.push({ uid: 'sub-mia', email: 'mia@rosenweg.test', gruppen: [] });
  const c = await K.neuerClient();
  assert.equal((await (await u.als('sub-kim')).post('/konto', c.einrichtung)).status, 201);
  let r = await (await u.als(null, { anlage: { email: 'kim@rosenweg.test', sub: 'sub-kim' } })).get('/ich');
  assert.equal(r.status, 200);
  assert.equal(r.body.konto.id, c.kontoId);
  // sub und E-Mail passen nicht zusammen (z. B. E-Mail in authentik von jemandem geändert): nichts
  r = await (await u.als(null, { anlage: { email: 'kim@rosenweg.test', sub: 'sub-mia' } })).get('/ich');
  assert.deepEqual([r.status, r.body.grund], [401, 'anlage_person_unbekannt']);
  r = await (await u.als(null, { anlage: { email: 'kim@rosenweg.test', sub: 42 } })).get('/ich');
  assert.deepEqual([r.status, r.body.grund], [401, 'anlage_sub']);
  // ohne sub: E-Mail (bisher)
  r = await (await u.als(null, { anlage: { email: 'kim@rosenweg.test' } })).get('/ich');
  assert.equal(r.body.konto.id, c.kontoId);
});
