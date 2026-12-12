// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { umgebung, uuid, ISSUER } = require('./hilfe');
const K = require('./klient');

let u;
test.before(async () => { u = await umgebung(); });
test.after(async () => { await u?.ende(); });

test('öffentlich: Gesundheit und Konfiguration, mit strengen Headern', async () => {
  const r = await fetch(`${u.basis}/konfiguration`);
  assert.equal(r.status, 200);
  const j = await r.json();
  assert.equal(j.oidc.clientId, 'passwort');
  assert.equal(j.oidc.issuer, ISSUER);
  const csp = r.headers.get('content-security-policy');
  assert.match(csp, /default-src 'none'/);
  assert.match(csp, /script-src 'self' 'wasm-unsafe-eval'/);
  assert.match(csp, /frame-ancestors 'none'/);
  assert.match(csp, /base-uri 'self'/);
  assert.doesNotMatch(csp, / 'unsafe-eval'/);
  assert.equal(r.headers.get('cache-control'), 'no-store');
  assert.equal((await fetch(`${u.basis}/gesundheit`)).status, 200);
});

test('Anmeldung: ohne, fremder Client, fremder Aussteller, abgelaufen → 401', async () => {
  const mit = async (t) => (await fetch(`${u.basis}/ich`, { headers: t ? { authorization: `Bearer ${t}` } : {} })).status;
  assert.equal(await mit(null), 401);
  assert.equal(await mit(await u.token('a', { aud: 'anderer-client' })), 401);
  assert.equal(await mit(await u.token('a', { iss: 'https://boese.test/' })), 401);
  assert.equal(await mit(await u.token('a', { ablauf: '-10m' })), 401);
  assert.equal(await mit('kein.jwt.token'), 401);
  assert.equal(await mit(await u.token('a')), 200);
});

test('Einrichtung: Konto, persönlicher Tresor, Gerät', async () => {
  const c = await K.neuerClient();
  const api = await u.als('einrichtung');
  let r = await api.get('/ich');
  assert.equal(r.body.konto, null);
  assert.equal(r.body.nutzer.name, 'Person einrichtung');

  // falsche Selbstsignatur
  r = await api.post('/konto', { ...c.einrichtung, signatur: c.b64(Buffer.alloc(64, 1)) });
  assert.equal(r.status, 400);
  assert.equal(r.body.feld, 'signatur');
  // Tresorzugang eines anderen Kontos
  const fremd = await K.neuerClient();
  r = await api.post('/konto', { ...c.einrichtung, tresor: { ...c.einrichtung.tresor, zugang: fremd.einrichtung.tresor.zugang } });
  assert.equal(r.status, 400);
  // Gerät ohne gültige Signatur
  r = await api.post('/konto', { ...c.einrichtung, geraet: { ...c.einrichtung.geraet, art: 'passkey', credentialId: 'AAAA' } });
  assert.equal(r.status, 400);

  r = await api.post('/konto', c.einrichtung);
  assert.equal(r.status, 201, JSON.stringify(r.body));
  r = await api.post('/konto', c.einrichtung);
  assert.equal(r.status, 409);

  r = await api.get('/ich');
  assert.equal(r.body.konto.id, c.kontoId);
  assert.equal(r.body.konto.wiederherstellung.ops, 3);
  assert.equal(r.body.geraete.length, 1);
  assert.equal(r.body.geraete[0].umschlag, c.einrichtung.geraet.umschlag);

  r = await api.get('/tresore');
  assert.equal(r.body.tresore.length, 1);
  const t = r.body.tresore[0];
  assert.equal(t.id, c.tresorId);
  assert.equal(t.art, 'persoenlich');
  assert.equal(t.rolle, 'verwalten');
  assert.equal(t.zugang.vonKonto, c.kontoId);
  assert.equal(t.zugang.versiegelt, c.einrichtung.tresor.zugang.versiegelt);

  r = await api.get(`/konten/${c.kontoId}/schluessel`);
  assert.equal(r.body.boxPublic, c.einrichtung.boxPublic);
});

async function eingerichtet(sub) {
  const c = await K.neuerClient();
  const api = await u.als(sub);
  const r = await api.post('/konto', c.einrichtung);
  assert.equal(r.status, 201);
  return { c, api };
}

test('Einträge: anlegen, ändern, Konflikt, Papierkorb, Sync', async () => {
  const { c, api } = await eingerichtet('eintraege');
  const p = `/tresore/${c.tresorId}/eintraege`;
  const id = uuid();
  let r = await api.post(p, { id, umschlag: c.eintrag(id, { titel: 'Bank', passwort: 'geheim-1' }), schluesselVersion: 1 });
  assert.equal(r.status, 201);
  assert.equal(r.body.version, 1);
  const stand1 = r.body.aenderung;

  r = await api.post(p, { id, umschlag: c.eintrag(id, { titel: 'x' }), schluesselVersion: 1 });
  assert.equal(r.status, 409);
  assert.equal(r.body.fehler, 'id_vergeben');
  r = await api.post(p, { id: uuid(), umschlag: c.eintrag(id, {}), schluesselVersion: 2 });
  assert.equal(r.body.fehler, 'schluessel_veraltet');

  // Gerät A ändert (Basis 1) → Version 2
  r = await api.put(`${p}/${id}`, { umschlag: c.eintrag(id, { titel: 'Bank', passwort: 'geheim-2' }), basisVersion: 1, schluesselVersion: 1 });
  assert.equal(r.status, 200);
  assert.equal(r.body.version, 2);
  // Gerät B ändert gleichzeitig (auch Basis 1) → Konflikt mit aktuellem Stand
  r = await api.put(`${p}/${id}`, { umschlag: c.eintrag(id, { titel: 'Bank', passwort: 'geheim-B' }), basisVersion: 1, schluesselVersion: 1 });
  assert.equal(r.status, 409);
  assert.equal(r.body.fehler, 'konflikt');
  assert.equal(r.body.aktuell.version, 2);
  assert.equal(c.eintragLesen(id, r.body.aktuell.umschlag).passwort, 'geheim-2');

  // Sync seit Stand 1: nur die Änderung
  r = await api.get(`${p}?seit=${stand1}`);
  assert.equal(r.body.eintraege.length, 1);
  assert.equal(r.body.eintraege[0].version, 2);
  const stand2 = r.body.stand;
  r = await api.get(`${p}?seit=${stand2}`);
  assert.equal(r.body.eintraege.length, 0);
  assert.equal(r.body.stand, stand2);

  // Papierkorb mit Versionsprüfung
  r = await api.del(`${p}/${id}?basisVersion=1`);
  assert.equal(r.status, 409);
  r = await api.del(`${p}/${id}?basisVersion=2`);
  assert.equal(r.status, 200);
  assert.ok(r.body.geloescht);
  r = await api.get(`${p}?seit=${stand2}`);
  assert.equal(r.body.eintraege.length, 1, 'Löschung kommt im Sync');
  r = await api.put(`${p}/${id}`, { umschlag: c.eintrag(id, {}), basisVersion: 3, schluesselVersion: 1 });
  assert.equal(r.body.fehler, 'geloescht');
  r = await api.post(`${p}/${id}/wiederherstellen`, { basisVersion: 3 });
  assert.equal(r.status, 200);
  assert.equal(r.body.geloescht, null);
  assert.equal(r.body.version, 4);

  // Eingaben
  r = await api.post(p, { id: 'nicht-uuid', umschlag: c.eintrag(id, {}), schluesselVersion: 1 });
  assert.equal(r.body.feld, 'id');
  r = await api.post(p, { id: uuid(), umschlag: Buffer.alloc(80, 2).toString('base64'), schluesselVersion: 1 });
  assert.equal(r.body.grund, 'formatversion');
  r = await api.post(p, { id: uuid(), umschlag: Buffer.concat([Buffer.from([1]), Buffer.alloc(70 * 1024)]).toString('base64'), schluesselVersion: 1 });
  assert.equal(r.status, 400);
});

test('Fremde sehen keinen Tresor, Rolle «lesen» darf nicht schreiben', async () => {
  const a = await eingerichtet('person-a');
  const b = await eingerichtet('person-b');
  const p = `/tresore/${a.c.tresorId}/eintraege`;
  assert.equal((await b.api.get(p)).status, 404);
  const id = uuid();
  assert.equal((await b.api.post(p, { id, umschlag: a.c.eintrag(id, {}), schluesselVersion: 1 })).status, 404);
  assert.equal((await (await u.als('ohne-konto')).get(p)).status, 409);

  await u.pool.query(`UPDATE mitglied SET rolle = 'lesen' WHERE tresor_id = $1`, [a.c.tresorId]);
  const r = await a.api.post(p, { id, umschlag: a.c.eintrag(id, {}), schluesselVersion: 1 });
  assert.equal(r.status, 403);
  assert.equal((await a.api.get(p)).status, 200);
  await u.pool.query(`UPDATE mitglied SET rolle = 'verwalten' WHERE tresor_id = $1`, [a.c.tresorId]);
});

test('Geräte: anmelden nur mit Kontosignatur, entfernen, Protokoll', async () => {
  const { c, api } = await eingerichtet('geraete');
  const id = uuid();
  const umschlag = K.verschluesseln(c.s, c.s.randombytes_buf(32), c.konto.geheimnis, K.zusatzdaten('geraet', [c.kontoId, id]));
  const credentialId = Buffer.from('cred-123');
  const sig = c.signieren(K.verbinden(K.zusatzdaten('geraet-anmelden', [c.kontoId, id, 'passkey']), umschlag, credentialId));
  const g = { id, art: 'passkey', name: 'Browser', umschlag: c.b64(umschlag), credentialId: c.b64(credentialId), signatur: c.b64(sig) };

  let r = await api.post('/geraete', { ...g, art: 'app' });
  assert.equal(r.status, 400, 'Signatur deckt die Art ab');
  r = await api.post('/geraete', { ...g, art: 'geteilt' });
  assert.equal(r.status, 400);
  r = await api.post('/geraete', g);
  assert.equal(r.status, 201);
  r = await api.get('/geraete');
  assert.equal(r.body.geraete.length, 2);
  assert.equal(r.body.geraete[1].credentialId, c.b64(credentialId));
  assert.equal((await api.post(`/geraete/${id}/gesehen`)).status, 200);

  const andere = await u.als('fremd-geraet');
  assert.equal((await andere.del(`/geraete/${id}`)).status, 409);
  assert.equal((await api.del(`/geraete/${id}`)).status, 200);
  assert.equal((await api.del(`/geraete/${id}`)).status, 404);

  r = await api.get('/protokoll');
  const aktionen = r.body.protokoll.map((e) => e.aktion);
  assert.deepEqual(aktionen.slice(0, 3), ['geraet_entfernt', 'geraet_angemeldet', 'geraet_angemeldet']);
  assert.ok(aktionen.includes('konto_eingerichtet'));
});

test('Neuer Wiederherstellungscode nur mit Kontosignatur', async () => {
  const { c, api } = await eingerichtet('neuer-code');
  const salz = c.s.randombytes_buf(16);
  const umschlag = K.verschluesseln(c.s, c.s.randombytes_buf(32), c.konto.geheimnis, K.zusatzdaten('wiederherstellung', [c.kontoId]));
  const sig = c.signieren(K.verbinden(K.zusatzdaten('wiederherstellung-neu', [c.kontoId, 3, 67108864]), salz, umschlag));
  const body = { salz: c.b64(salz), ops: 3, mem: 67108864, umschlag: c.b64(umschlag), signatur: c.b64(sig) };
  assert.equal((await api.put('/konto/wiederherstellung', { ...body, ops: 4 })).status, 400);
  assert.equal((await api.put('/konto/wiederherstellung', body)).status, 200);
  const r = await api.get('/ich');
  assert.equal(r.body.konto.wiederherstellung.umschlag, body.umschlag);
});

test('Zero-Knowledge: kein Klartext in der Datenbank', async () => {
  const { c, api } = await eingerichtet('zero-knowledge');
  const id = uuid();
  const geheim = 'Sehr-Geheimes-Passwort-4303';
  await api.post(`/tresore/${c.tresorId}/eintraege`, { id, umschlag: c.eintrag(id, { titel: 'Titel-Unsichtbar', passwort: geheim, urls: ['https://bank.example'] }), schluesselVersion: 1 });
  const tabellen = ['konto', 'geraet', 'tresor', 'mitglied', 'eintrag', 'anhang', 'protokoll'];
  for (const t of tabellen) {
    const { rows } = await u.pool.query(`SELECT * FROM ${t}`);
    const alles = JSON.stringify(rows, (k, v) => (v && v.type === 'Buffer' ? Buffer.from(v.data).toString('latin1') : v));
    for (const wort of [geheim, 'Titel-Unsichtbar', 'bank.example', 'Persönlich', 'Persnlich']) {
      assert.ok(!alles.includes(wort), `${wort} in Tabelle ${t}`);
    }
  }
});
