// SPDX-License-Identifier: GPL-3.0-or-later
// Entsperren mit dem Rosenweg-Konto: Konto-Hülle je Gerät (Serverhälfte nur
// bei frischer Anmeldung), Geräteliste, Freigabe neuer Geräte.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const { umgebung, uuid } = require('./hilfe');
const K = require('./klient');
const { entsperrenNonce, MAX_OFFENE_FREIGABEN } = require('../lib/konto');
const { lesen } = require('../lib/config');

let u;
test.before(async () => { u = await umgebung(); });
test.after(async () => { await u?.ende(); });

async function eingerichtet(sub) {
  const c = await K.neuerClient();
  const api = await u.als(sub);
  const r = await api.post('/konto', c.einrichtung);
  assert.equal(r.status, 201);
  return { c, api };
}

/**
 * Konto-Hülle wie die App: innen mit der Serverhälfte (XChaCha20-Poly1305),
 * aussen AES-256-GCM mit dem Geräteschlüssel (im Browser nicht exportierbar).
 */
function huelle(c, { geraetId = uuid(), art = 'konto', ohneServerHaelfte = false, signatur } = {}) {
  const s = c.s;
  const serverHaelfte = crypto.randomBytes(32);
  const geraeteSchl = crypto.randomBytes(32);
  const innen = K.verschluesseln(s, serverHaelfte, c.konto.geheimnis, K.zusatzdaten('konto-huelle', [c.kontoId, geraetId]));
  const iv = crypto.randomBytes(12);
  const aes = crypto.createCipheriv('aes-256-gcm', geraeteSchl, iv);
  aes.setAAD(K.zusatzdaten('konto-huelle-geraet', [c.kontoId, geraetId]));
  const aussen = Buffer.concat([Buffer.from([1]), iv, aes.update(innen), aes.final(), aes.getAuthTag()]);
  const sig = signatur ?? c.signieren(K.verbinden(K.zusatzdaten('geraet-anmelden', [c.kontoId, geraetId, art]), aussen, Buffer.alloc(0)));
  const body = { id: geraetId, art, name: 'Firefox auf Linux', umschlag: c.b64(aussen), signatur: c.b64(sig), ...(ohneServerHaelfte ? {} : { serverHaelfte: c.b64(serverHaelfte) }) };
  /** Wie die App: äussere Schicht mit dem Geräteschlüssel, innere mit der Serverhälfte öffnen. */
  const oeffnen = (aussenB64, haelfteB64) => {
    const a = Buffer.from(aussenB64, 'base64');
    const d = crypto.createDecipheriv('aes-256-gcm', geraeteSchl, a.subarray(1, 13));
    d.setAAD(K.zusatzdaten('konto-huelle-geraet', [c.kontoId, geraetId]));
    d.setAuthTag(a.subarray(a.length - 16));
    const i = Buffer.concat([d.update(a.subarray(13, a.length - 16)), d.final()]);
    return K.entschluesseln(s, Buffer.from(haelfteB64, 'base64'), i, K.zusatzdaten('konto-huelle', [c.kontoId, geraetId]));
  };
  return { geraetId, body, serverHaelfte, oeffnen };
}

const zufallText = () => crypto.randomBytes(24).toString('base64url');

test('Konfiguration: Frische und Ablauf der Freigabe, einstellbar', async () => {
  const j = await (await fetch(`${u.basis}/konfiguration`)).json();
  assert.deepEqual(j.konto, { frischSekunden: 600, freigabeSekunden: 600 });
  const c = lesen({ KONTO_FRISCH_S: '120', FREIGABE_ABLAUF_S: '300' });
  assert.equal(c.kontoFrischSekunden, 120);
  assert.equal(c.freigabeSekunden, 300);
});

test('Konto-Hülle anmelden: nur mit Serverhälfte und Kontosignatur; Serverhälfte nie in Listen', async () => {
  const { c, api } = await eingerichtet('huelle');
  let h = huelle(c, { ohneServerHaelfte: true });
  let r = await api.post('/geraete', h.body);
  assert.deepEqual([r.status, r.body.feld], [400, 'geraet.serverHaelfte']);
  h = huelle(c, { signatur: Buffer.alloc(64, 7) });
  r = await api.post('/geraete', h.body);
  assert.deepEqual([r.status, r.body.feld], [400, 'geraet.signatur']);
  // Signatur für eine andere Art gilt nicht
  const fremd = huelle(c);
  r = await api.post('/geraete', { ...fremd.body, art: 'app' });
  assert.equal(r.status, 400);
  // nicht bei der Einrichtung (dort nur App/Passkey)
  const neu = await K.neuerClient();
  const hn = huelle(neu);
  r = await (await u.als('huelle-einrichtung')).post('/konto', { ...neu.einrichtung, geraet: hn.body });
  assert.deepEqual([r.status, r.body.feld], [400, 'geraet.art']);

  h = huelle(c);
  r = await api.post('/geraete', h.body);
  assert.equal(r.status, 201, JSON.stringify(r.body));
  r = await api.get('/geraete');
  const g = r.body.geraete.find((x) => x.id === h.geraetId);
  assert.equal(g.art, 'konto');
  assert.equal(g.name, 'Firefox auf Linux');
  assert.equal(g.umschlag, h.body.umschlag);
  assert.equal(JSON.stringify(r.body).includes(c.b64(h.serverHaelfte)), false, 'Serverhälfte nie in der Geräteliste');
  r = await api.get('/ich');
  assert.equal(JSON.stringify(r.body).includes(c.b64(h.serverHaelfte)), false);

  // Datenbank: Art «konto» nur mit Serverhälfte
  await assert.rejects(u.pool.query(
    "INSERT INTO geraet (id, konto_id, art, umschlag) VALUES ($1, $2, 'konto', '\\x01')", [uuid(), c.kontoId]));
  await assert.rejects(u.pool.query(
    "INSERT INTO geraet (id, konto_id, art, umschlag, server_haelfte) VALUES ($1, $2, 'app', '\\x01', $3)", [uuid(), c.kontoId, h.serverHaelfte]));
});

test('Entsperren: Serverhälfte nur bei frischer Anmeldung derselben Person für genau dieses Gerät', async () => {
  const { c, api } = await eingerichtet('anna-konto');
  const h = huelle(c);
  assert.equal((await api.post('/geraete', h.body)).status, 201);
  const zufall = zufallText();
  const nonce = entsperrenNonce(h.geraetId, zufall);
  const pfad = `/geraete/${h.geraetId}/entsperren`;
  const jetzt = Math.floor(Date.now() / 1000);

  let r = await api.post(pfad, { zufall });
  assert.deepEqual([r.status, r.body.feld], [400, 'idToken']);
  r = await api.post(pfad, { idToken: await u.idToken('anna-konto', { nonce }), zufall: 'kurz' });
  assert.deepEqual([r.status, r.body.feld], [400, 'zufall']);
  // zu alt (Standard 600 s)
  r = await api.post(pfad, { idToken: await u.idToken('anna-konto', { nonce, authTime: jetzt - 700 }), zufall });
  assert.deepEqual([r.status, r.body.fehler, r.body.grund], [403, 'frische_anmeldung', 'nicht_frisch']);
  // nonce für ein anderes Gerät bzw. anderen Zufall
  r = await api.post(pfad, { idToken: await u.idToken('anna-konto', { nonce: entsperrenNonce(uuid(), zufall) }), zufall });
  assert.deepEqual([r.status, r.body.grund], [403, 'nonce']);
  r = await api.post(pfad, { idToken: await u.idToken('anna-konto', { nonce }), zufall: zufallText() });
  assert.deepEqual([r.status, r.body.grund], [403, 'nonce']);
  // ID-Token einer anderen Person oder für einen fremden Client
  r = await api.post(pfad, { idToken: await u.idToken('bert-konto', { nonce }), zufall });
  assert.deepEqual([r.status, r.body.grund], [403, 'andere_person']);
  r = await api.post(pfad, { idToken: await u.idToken('anna-konto', { nonce, aud: 'anderer-client' }), zufall });
  assert.equal(r.status, 403);
  // ohne auth_time
  r = await api.post(pfad, { idToken: await u.idToken('anna-konto', { nonce, authTime: null }), zufall });
  assert.deepEqual([r.status, r.body.grund], [403, 'ohne_auth_time']);

  // frisch (eben, oder knapp unter der Grenze)
  r = await api.post(pfad, { idToken: await u.idToken('anna-konto', { nonce, authTime: jetzt - 590 }), zufall });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.serverHaelfte, c.b64(h.serverHaelfte));
  // Gerät allein + Serverhälfte → Kontogeheimnis
  assert.equal(h.oeffnen(h.body.umschlag, r.body.serverHaelfte).toString('hex'), Buffer.from(c.konto.geheimnis).toString('hex'));

  const p = (await api.get('/protokoll')).body.protokoll;
  assert.equal(p[0].aktion, 'konto_entsperrt');
  assert.equal(p[0].geraetId, h.geraetId);

  // eine andere Person kommt mit derselben Geräte-ID nicht an die Serverhälfte
  const bert = await eingerichtet('bert-konto');
  r = await bert.api.post(pfad, { idToken: await u.idToken('bert-konto', { nonce }), zufall });
  assert.equal(r.status, 404);
  // Passkey/App-Geräte haben keine Serverhälfte
  const app = c.einrichtung.geraet.id;
  r = await api.post(`/geraete/${app}/entsperren`, { idToken: await u.idToken('anna-konto', { nonce: entsperrenNonce(app, zufall) }), zufall });
  assert.equal(r.status, 404);

  // Entfernen löscht die Serverhälfte: danach geht nichts mehr
  r = await api.del(`/geraete/${h.geraetId}`);
  assert.equal(r.status, 200);
  const { rows } = await u.pool.query('SELECT 1 FROM geraet WHERE id = $1', [h.geraetId]);
  assert.equal(rows.length, 0);
  r = await api.post(pfad, { idToken: await u.idToken('anna-konto', { nonce }), zufall });
  assert.equal(r.status, 404);
});

test('Entsperren: Frische einstellbar (KONTO_FRISCH_S)', async () => {
  const { c, api } = await eingerichtet('frisch-einstellbar');
  const h = huelle(c);
  await api.post('/geraete', h.body);
  const zufall = zufallText();
  const nonce = entsperrenNonce(h.geraetId, zufall);
  const vorher = u.config.kontoFrischSekunden;
  u.config.kontoFrischSekunden = 60;
  try {
    const r = await api.post(`/geraete/${h.geraetId}/entsperren`,
      { idToken: await u.idToken('frisch-einstellbar', { nonce, authTime: Math.floor(Date.now() / 1000) - 120 }), zufall });
    assert.deepEqual([r.status, r.body.grund], [403, 'nicht_frisch']);
  } finally {
    u.config.kontoFrischSekunden = vorher;
  }
});

test('Entsperren: jedes ID-Token (jede nonce) gilt nur einmal, gemerkt bis zum Ablauf der Frische', async () => {
  const { c, api } = await eingerichtet('wiederholung');
  const h = huelle(c);
  assert.equal((await api.post('/geraete', h.body)).status, 201);
  const pfad = `/geraete/${h.geraetId}/entsperren`;
  const zufall = zufallText();
  const nonce = entsperrenNonce(h.geraetId, zufall);
  const jetzt = Math.floor(Date.now() / 1000);
  const hash = crypto.createHash('sha256').update(nonce).digest();

  // abgelehnte Versuche verbrauchen die nonce nicht
  let r = await api.post(pfad, { idToken: await u.idToken('wiederholung', { nonce, authTime: jetzt - 700 }), zufall });
  assert.deepEqual([r.status, r.body.grund], [403, 'nicht_frisch']);
  const { rows: vorher } = await u.pool.query('SELECT 1 FROM konto_nonce WHERE nonce_hash = $1', [hash]);
  assert.equal(vorher.length, 0);

  const idToken = await u.idToken('wiederholung', { nonce, authTime: jetzt - 100 });
  r = await api.post(pfad, { idToken, zufall });
  assert.equal(r.status, 200);
  // dasselbe Token nochmals: abgelehnt, auch ein anderes Token mit derselben nonce
  r = await api.post(pfad, { idToken, zufall });
  assert.deepEqual([r.status, r.body.fehler, r.body.grund], [403, 'frische_anmeldung', 'schon_verwendet']);
  r = await api.post(pfad, { idToken: await u.idToken('wiederholung', { nonce }), zufall });
  assert.deepEqual([r.status, r.body.grund], [403, 'schon_verwendet']);
  // gleichzeitig zweimal: genau einer kommt durch
  const z2 = zufallText();
  const t2 = await u.idToken('wiederholung', { nonce: entsperrenNonce(h.geraetId, z2) });
  const beide = await Promise.all([api.post(pfad, { idToken: t2, zufall: z2 }), api.post(pfad, { idToken: t2, zufall: z2 })]);
  assert.deepEqual(beide.map((x) => x.status).sort(), [200, 403]);
  // neue Anmeldung (neuer Zufall) geht wieder
  const z3 = zufallText();
  r = await api.post(pfad, { idToken: await u.idToken('wiederholung', { nonce: entsperrenNonce(h.geraetId, z3) }), zufall: z3 });
  assert.equal(r.status, 200);
  // nur der Hash der nonce liegt in der Datenbank, gemerkt bis auth_time + Frische + Spielraum
  const { rows: [n] } = await u.pool.query('SELECT extract(epoch FROM ablauf)::float8 AS ablauf FROM konto_nonce WHERE nonce_hash = $1', [hash]);
  assert.ok(n, 'nonce gemerkt');
  assert.ok(Math.abs(n.ablauf - (jetzt - 100 + u.config.kontoFrischSekunden + 120)) < 5, `Ablauf ${n.ablauf}`);
  const { rows: alle } = await u.pool.query('SELECT nonce_hash FROM konto_nonce');
  assert.ok(!JSON.stringify(alle).includes(nonce));
  // Aufräumen: abgelaufene Einträge verschwinden beim nächsten Entsperren
  await u.pool.query("UPDATE konto_nonce SET ablauf = now() - interval '1 second' WHERE nonce_hash = $1", [hash]);
  const z4 = zufallText();
  r = await api.post(pfad, { idToken: await u.idToken('wiederholung', { nonce: entsperrenNonce(h.geraetId, z4) }), zufall: z4 });
  assert.equal(r.status, 200);
  const { rows: weg } = await u.pool.query('SELECT 1 FROM konto_nonce WHERE nonce_hash = $1', [hash]);
  assert.equal(weg.length, 0);
});

test('Freigabe: neues Gerät ↔ offenes Gerät, der Server leitet nur weiter', async () => {
  const { c, api: offen } = await eingerichtet('cleo');
  const neu = await u.als('cleo'); // zweite Sitzung derselben Person
  const s = c.s;
  const fId = uuid();
  const paar = s.crypto_box_keypair();
  const kommitment = s.crypto_generichash(32, K.verbinden(K.zusatzdaten('freigabe-kommitment', [fId]), paar.publicKey));

  let r = await neu.post('/freigaben', { id: fId, kommitment: c.b64(Buffer.alloc(31)), name: 'Laptop' });
  assert.deepEqual([r.status, r.body.feld], [400, 'kommitment']);
  r = await neu.post('/freigaben', { id: fId, kommitment: c.b64(kommitment), name: 'Safari auf macOS' });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  const ablauf = new Date(r.body.ablauf).getTime();
  assert.ok(Math.abs(ablauf - (Date.now() + 600_000)) < 30_000, 'läuft nach 10 Minuten ab');
  r = await neu.post('/freigaben', { id: fId, kommitment: c.b64(kommitment) });
  assert.equal(r.status, 409);

  // Das offene Gerät sieht die Anfrage (eine andere Person nicht)
  r = await offen.get('/freigaben');
  assert.equal(r.body.freigaben.length, 1);
  assert.equal(r.body.freigaben[0].name, 'Safari auf macOS');
  assert.equal(r.body.freigaben[0].kommitment, c.b64(kommitment));
  assert.equal(r.body.freigaben[0].boxPublic, null);
  const fremd = await eingerichtet('dora');
  assert.equal((await fremd.api.get('/freigaben')).body.freigaben.length, 0);
  assert.equal((await fremd.api.get(`/freigaben/${fId}`)).status, 404);
  assert.equal((await fremd.api.post(`/freigaben/${fId}/zufall`, { zufall: c.b64(crypto.randomBytes(32)) })).status, 404);
  assert.equal((await fremd.api.del(`/freigaben/${fId}`)).status, 404);

  // Reihenfolge: erst der Zufall des offenen Geräts, dann der Schlüssel des neuen
  r = await neu.post(`/freigaben/${fId}/schluessel`, { boxPublic: c.b64(paar.publicKey) });
  assert.deepEqual([r.status, r.body.fehler], [409, 'noch_kein_zufall']);
  const zufall = crypto.randomBytes(32);
  r = await offen.post(`/freigaben/${fId}/zufall`, { zufall: c.b64(zufall) });
  assert.equal(r.status, 200);
  r = await offen.post(`/freigaben/${fId}/zufall`, { zufall: c.b64(crypto.randomBytes(32)) });
  assert.deepEqual([r.status, r.body.fehler], [409, 'schon_beantwortet']);
  r = await offen.post(`/freigaben/${fId}/freigeben`, { versiegelt: c.b64(crypto.randomBytes(113)) });
  assert.deepEqual([r.status, r.body.fehler], [409, 'noch_kein_schluessel']);
  r = await neu.get(`/freigaben/${fId}`);
  assert.equal(r.body.zufall, c.b64(zufall));
  r = await neu.post(`/freigaben/${fId}/schluessel`, { boxPublic: c.b64(paar.publicKey) });
  assert.equal(r.status, 200);
  r = await neu.post(`/freigaben/${fId}/schluessel`, { boxPublic: c.b64(paar.publicKey) });
  assert.deepEqual([r.status, r.body.fehler], [409, 'schon_gesetzt']);

  // Offenes Gerät: Kommitment prüfen, Code zeigen, versiegeln
  r = await offen.get('/freigaben');
  const f = r.body.freigaben[0];
  const box = Buffer.from(f.boxPublic, 'base64');
  assert.ok(Buffer.from(s.crypto_generichash(32, K.verbinden(K.zusatzdaten('freigabe-kommitment', [fId]), box))).equals(Buffer.from(f.kommitment, 'base64')));
  const versiegelt = s.crypto_box_seal(K.verbinden([1], K.uuidBytes(fId), K.uuidBytes(c.kontoId), c.konto.geheimnis), box);
  r = await offen.post(`/freigaben/${fId}/freigeben`, { versiegelt: c.b64(versiegelt) });
  assert.equal(r.status, 200);
  r = await offen.post(`/freigaben/${fId}/freigeben`, { versiegelt: c.b64(versiegelt) });
  assert.deepEqual([r.status, r.body.fehler], [409, 'schon_freigegeben']);
  assert.equal((await offen.get('/freigaben')).body.freigaben.length, 0, 'erledigte Anfragen nicht mehr in der Liste');

  // Neues Gerät holt ab, öffnet, löscht
  r = await neu.get(`/freigaben/${fId}`);
  const inhalt = Buffer.from(s.crypto_box_seal_open(Buffer.from(r.body.versiegelt, 'base64'), paar.publicKey, paar.privateKey));
  assert.ok(inhalt.subarray(33).equals(Buffer.from(c.konto.geheimnis)));
  assert.equal((await neu.del(`/freigaben/${fId}`)).status, 200);
  assert.equal((await neu.get(`/freigaben/${fId}`)).status, 404);

  const aktionen = (await offen.get('/protokoll')).body.protokoll.map((p) => p.aktion);
  assert.ok(aktionen.includes('freigabe_angefragt'));
  assert.ok(aktionen.includes('freigabe_erteilt'));
  assert.ok(!aktionen.includes('freigabe_abgelehnt'));
});

test('Freigabe: Ablauf, Ablehnen, höchstens fünf offene', async () => {
  const { c, api } = await eingerichtet('emil');
  const anfrage = async (id = uuid()) => ({ id, r: await api.post('/freigaben', { id, kommitment: c.b64(crypto.randomBytes(32)), name: 'x' }) });

  // abgelaufen: weg für beide Seiten
  const a = await anfrage();
  await u.pool.query("UPDATE freigabe SET ablauf = now() - interval '1 second' WHERE id = $1", [a.id]);
  assert.equal((await api.get('/freigaben')).body.freigaben.length, 0);
  assert.equal((await api.get(`/freigaben/${a.id}`)).status, 404);
  assert.equal((await api.post(`/freigaben/${a.id}/zufall`, { zufall: c.b64(crypto.randomBytes(32)) })).status, 404);

  // abgelehnt
  const b = await anfrage();
  assert.equal((await api.del(`/freigaben/${b.id}`)).status, 200);
  assert.equal((await api.get(`/freigaben/${b.id}`)).status, 404);
  assert.ok((await api.get('/protokoll')).body.protokoll.some((p) => p.aktion === 'freigabe_abgelehnt'));

  // höchstens fünf offene (abgelaufene werden beim nächsten Anfragen gelöscht)
  for (let i = 0; i < MAX_OFFENE_FREIGABEN; i++) assert.equal((await anfrage()).r.status, 201);
  const zuViel = await anfrage();
  assert.deepEqual([zuViel.r.status, zuViel.r.body.fehler], [429, 'zu_viele']);
  const { rows } = await u.pool.query('SELECT count(*)::int AS n FROM freigabe WHERE id = $1', [a.id]);
  assert.equal(rows[0].n, 0, 'abgelaufene Anfrage gelöscht');
});
