// SPDX-License-Identifier: GPL-3.0-or-later
// Regressionstests zur Sicherheitsprüfung (12/2026): Anlage-Token nur mit
// Erlaubnisliste (H3), Name des persönlichen Tresors fest und frühere Fassungen
// von Einträgen (M1), grosser JSON-Parser erst nach der Anmeldung (M2), Karten je
// Konto (T1), erst Eigentum prüfen (T2), Schlüsselwechsel mit ausgelassenen
// Mitgliedern (K1), App-Links (T6).
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { umgebung, uuid } = require('./hilfe');
const K = require('./klient');
const { ROSENWEG_ZERTIFIKAT } = require('../lib/config');

const ak = {
  gruppen: ['technik', 'vorstand'],
  benutzer: [
    { uid: 'sub-anna', email: 'anna@rosenweg.test', gruppen: ['vorstand'] },
    { uid: 'sub-admin', email: 'admin@rosenweg.test', gruppen: ['technik'] },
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
        pk: b.uid, uid: b.uid, username: b.uid, name: `Name ${b.uid}`, email: b.email, is_active: true, groups_obj: b.gruppen.map((g) => ({ name: g })),
      })),
    });
  }
  return { ok: false, status: 404, json: async () => ({}) };
}

let u;
test.before(async () => {
  u = await umgebung({ authentik: authentikAttrappe, env: { OIDC_APP_RUECKSPRUNG: 'https://passwort.rosenweg4303.ch/app-anmeldung' } });
});
test.after(async () => { await u?.ende(); });

async function person(sub, gruppen) {
  const c = await K.neuerClient();
  const api = await u.als(sub, gruppen ? { gruppen } : {});
  const r = await api.post('/konto', c.einrichtung);
  assert.equal(r.status, 201, JSON.stringify(r.body));
  return { c, api, sub, id: c.kontoId };
}

async function gruppe(admin) {
  const id = uuid();
  const schl = admin.c.s.randombytes_buf(32);
  const z = admin.c.zugang(id, 1, schl, admin.c.ich);
  const r = await admin.api.post('/tresore', { id, art: 'eigen', name: admin.c.name(id, 1, schl, 'Vorstand'), zugang: { versiegelt: z.versiegelt, signatur: z.signatur } });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  return { id, schl, version: 1 };
}

async function mitglied(admin, t, wer, rolle = 'bearbeiten') {
  assert.equal((await admin.api.post(`/tresore/${t.id}/mitglieder`, { kontoId: wer.id, rolle })).status, 201);
  const r = await admin.api.post(`/tresore/${t.id}/freischalten`, { schluesselVersion: t.version, zugaenge: [admin.c.zugang(t.id, t.version, t.schl, wer.c.ich)] });
  assert.equal(r.status, 200, JSON.stringify(r.body));
}

// ───── H3: Anlage-Token (geteiltes Telefon) nur mit Erlaubnisliste ─────

test('PoC H3: Anlage-Token darf kein Konto anlegen (POST /konto)', async () => {
  const tel = await u.als(null, { anlage: { email: 'anna@rosenweg.test' } });
  const c = await K.neuerClient();
  const r = await tel.post('/konto', c.einrichtung);
  assert.deepEqual([r.status, r.body.fehler], [403, 'nicht_am_geteilten_telefon']);
  const ich = await (await u.als('sub-anna')).get('/ich');
  assert.equal(ich.body.konto, null, 'kein Konto für die echte Person angelegt');
});

test('Anlage-Token: Erlaubnisliste – Verwalten, Ablage, Zurücksetzen, Austreten gesperrt; Lesen und Einträge gehen', async () => {
  const anna = await person('sub-anna');
  const admin = await person('sub-admin', ['technik']);
  const t = await gruppe(admin);
  await mitglied(admin, t, anna, 'verwalten');
  const tel = await u.als(null, { anlage: { email: 'anna@rosenweg.test' } });
  const persoenlich = (await anna.api.get('/tresore')).body.tresore.find((x) => x.art === 'persoenlich');
  const gesperrt = [
    ['post', '/konto', anna.c.einrichtung],
    ['post', '/konto/zuruecksetzen', {}],
    ['put', '/konto/ablage', { basisVersion: 0, umschlag: 'AAAA' }],
    ['put', '/konto/wiederherstellung', {}],
    ['put', `/tresore/${persoenlich.id}/name`, { schluesselVersion: 1, name: 'AAAA' }],
    ['put', `/tresore/${t.id}/name`, { schluesselVersion: 1, name: 'AAAA' }],
    ['del', `/tresore/${t.id}/mitglieder/${anna.id}`],
    ['post', `/tresore/${t.id}/mitglieder`, { kontoId: admin.id }],
    ['put', `/tresore/${t.id}/mitglieder/${admin.id}`, { rolle: 'lesen' }],
    ['post', `/tresore/${t.id}/freischalten`, {}],
    ['post', `/tresore/${t.id}/schluesselwechsel`, {}],
    ['post', '/tresore', {}],
    ['post', `/freigaben/${uuid()}/zufall`, {}],
    ['post', `/freigaben/${uuid()}/freigeben`, {}],
    ['put', `/geraete/${uuid()}/zustellung`, {}],
    ['post', `/geraete/${uuid()}/entsperren`, {}],
    ['get', '/bestaetigungen'],
    ['get', '/ad-gruppen'],
    ['post', '/abgleich', {}],
    ['get', '/dienst/status'],
  ];
  for (const [m, pfad, body] of gesperrt) {
    const r = await tel[m](pfad, body);
    assert.deepEqual([r.status, r.body?.fehler], [403, 'nicht_am_geteilten_telefon'], `${m} ${pfad}`);
  }
  // Lesen und Einträge schreiben gehen weiter
  for (const pfad of ['/ich', '/tresore', '/geraete', '/konto/ablage', '/protokoll', '/hinweise', '/freigaben',
    `/tresore/${t.id}/eintraege`, `/tresore/${t.id}/mitglieder`, `/konten/${admin.id}/schluessel`]) {
    assert.equal((await tel.get(pfad)).status, 200, pfad);
  }
  // Einträge schreiben: erlaubt, aber nur mit Sitzung nach dem PIN-Nachweis (N6, geteilt.test.js)
  const eId = uuid();
  let r = await tel.post(`/tresore/${t.id}/eintraege`, { id: eId, umschlag: anna.c.eintragMit(t.id, t.schl, 1, eId, { titel: 'Am Telefon' }), schluesselVersion: 1 });
  assert.deepEqual([r.status, r.body.fehler], [403, 'pin_sitzung']);
  assert.equal((await anna.api.post(`/tresore/${t.id}/eintraege`, { id: eId, umschlag: anna.c.eintragMit(t.id, t.schl, 1, eId, { titel: 'Am Telefon' }), schluesselVersion: 1 })).status, 201);
  r = await tel.put(`/tresore/${t.id}/eintraege/${eId}`, { umschlag: anna.c.eintragMit(t.id, t.schl, 1, eId, { titel: 'Am Telefon 2' }), schluesselVersion: 1, basisVersion: 1 });
  assert.deepEqual([r.status, r.body.fehler], [403, 'pin_sitzung']);
  assert.equal((await tel.get(`/tresore/${t.id}/eintraege/${eId}/verlauf`)).status, 200);
  assert.equal((await tel.del(`/tresore/${t.id}/eintraege/${eId}?basisVersion=1`)).status, 403);
  assert.equal((await tel.post(`/tresore/${t.id}/eintraege/${eId}/wiederherstellen`, { basisVersion: 1 })).status, 403);
  // Freigabe anfragen (dieses Telefon ist das neue Gerät)
  const fId = uuid();
  assert.equal((await tel.post('/freigaben', { id: fId, kommitment: Buffer.alloc(32, 1).toString('base64'), name: 'Telefon' })).status, 201);
  assert.equal((await tel.get(`/freigaben/${fId}`)).status, 200);
  assert.equal((await tel.del(`/freigaben/${fId}`)).status, 200);
  assert.equal((await tel.post('/signale/karte', {})).status, 200);
});

// ───── M1: Sabotage mit einem blossen Token ─────

test('PoC M1: Name des persönlichen Tresors lässt sich nicht überschreiben', async () => {
  const p = await person('m1-name');
  const tr = (await p.api.get('/tresore')).body.tresore[0];
  const muell = Buffer.concat([Buffer.from([1]), Buffer.alloc(24 + 32, 7)]).toString('base64');
  const r = await p.api.put(`/tresore/${tr.id}/name`, { schluesselVersion: 1, name: muell });
  assert.deepEqual([r.status, r.body.fehler], [409, 'persoenlich']);
  assert.equal((await p.api.get('/tresore')).body.tresore[0].name, tr.name);
});

test('M1: Server behält frühere Fassungen eines Eintrags (N6: 30 Tage alle); Schlüsselwechsel schlüsselt sie um (V2)', async () => {
  const admin = await person('m1-admin', ['technik']);
  const zwei = await person('m1-zwei');
  const t = await gruppe(admin);
  await mitglied(admin, t, zwei);
  const eId = uuid();
  const um = (n) => admin.c.eintragMit(t.id, t.schl, 1, eId, { titel: `Bank ${n}`, passwort: `pw-${n}` });
  assert.equal((await admin.api.post(`/tresore/${t.id}/eintraege`, { id: eId, umschlag: um(1), schluesselVersion: 1 })).status, 201);
  for (let v = 1; v <= 7; v++) {
    const r = await zwei.api.put(`/tresore/${t.id}/eintraege/${eId}`, { umschlag: um(v + 1), schluesselVersion: 1, basisVersion: v });
    assert.equal(r.status, 200, JSON.stringify(r.body));
  }
  let r = await admin.api.get(`/tresore/${t.id}/eintraege/${eId}/verlauf`);
  assert.equal(r.status, 200);
  assert.deepEqual(r.body.fassungen.map((f) => f.version), [7, 6, 5, 4, 3, 2, 1]);
  const f = r.body.fassungen[0];
  assert.equal(admin.c.eintragLesenMit(t.id, t.schl, f.schluesselVersion, eId, f.umschlag).passwort, 'pw-7');
  assert.equal(f.ersetztVon, zwei.id);
  // Nur Mitglieder sehen sie, und nur im eigenen Tresor
  const fremd = await person('m1-fremd');
  assert.equal((await fremd.api.get(`/tresore/${t.id}/eintraege/${eId}/verlauf`)).status, 404);
  const eigen = (await fremd.api.get('/tresore')).body.tresore[0];
  assert.deepEqual((await fremd.api.get(`/tresore/${eigen.id}/eintraege/${eId}/verlauf`)).body.fassungen, []);

  // Schlüsselwechsel: frühere Fassungen werden umgeschlüsselt, nicht gelöscht (dritte Prüfung, V2)
  const neu = admin.c.s.randombytes_buf(32);
  const { body: { eintraege } } = await admin.api.get(`/tresore/${t.id}/eintraege`);
  const body = {
    basisVersion: 1, name: admin.c.name(t.id, 2, neu, 'Vorstand'),
    zugaenge: [admin.c.zugang(t.id, 2, neu, admin.c.ich), admin.c.zugang(t.id, 2, neu, zwei.c.ich)],
    eintraege: eintraege.map((e) => ({ id: e.id, basisVersion: e.version, umschlag: admin.c.eintragMit(t.id, neu, 2, e.id, admin.c.eintragLesenMit(t.id, t.schl, 1, e.id, e.umschlag)) })),
  };
  r = await admin.api.post(`/tresore/${t.id}/schluesselwechsel`, body);
  assert.equal(r.body.fehler, 'verlauf_geaendert', 'ohne Fassungen kein Wechsel');
  const { body: { fassungen } } = await admin.api.get(`/tresore/${t.id}/verlauf`);
  assert.equal(fassungen.length, 7);
  const umV = (x) => ({ eintragId: x.eintragId, version: x.version, umschlag: admin.c.eintragMit(t.id, neu, 2, x.eintragId, admin.c.eintragLesenMit(t.id, t.schl, 1, x.eintragId, x.umschlag)) });
  r = await admin.api.post(`/tresore/${t.id}/schluesselwechsel`, { ...body, verlauf: fassungen.slice(1).map(umV) });
  assert.equal(r.body.fehler, 'verlauf_geaendert', 'alle Fassungen, nicht weniger');
  r = await admin.api.post(`/tresore/${t.id}/schluesselwechsel`, { ...body, verlauf: fassungen.map(umV) });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  const danach = (await admin.api.get(`/tresore/${t.id}/eintraege/${eId}/verlauf`)).body.fassungen;
  assert.deepEqual(danach.map((x) => [x.version, x.schluesselVersion]), [7, 6, 5, 4, 3, 2, 1].map((v) => [v, 2]));
  assert.equal(admin.c.eintragLesenMit(t.id, neu, 2, eId, danach[6].umschlag).passwort, 'pw-1');
  assert.equal(danach[6].geaendertVon, admin.id, 'Autor der Fassung bleibt');
  const { rows: [e] } = await u.pool.query('SELECT geaendert_von FROM eintrag WHERE id = $1', [eId]);
  assert.equal(e.geaendert_von, zwei.id, 'Umschlüsseln macht den Wechselnden nicht zum Autor');
});

// ───── K1 (Server-Teil): Mitglieder ohne nachweisbaren Schlüssel auslassen ─────

test('K1: Mitgliederliste zeigt Zugänge; Schlüsselwechsel kann Mitglieder auslassen (danach ausstehend)', async () => {
  const admin = await person('k1-admin', ['technik']);
  const zwei = await person('k1-zwei');
  const drei = await person('k1-drei');
  const t = await gruppe(admin);
  await mitglied(admin, t, zwei);
  await mitglied(admin, t, drei);
  let r = await admin.api.get(`/tresore/${t.id}/mitglieder`);
  const m2 = r.body.mitglieder.find((m) => m.kontoId === zwei.id);
  assert.ok(m2.zugang?.versiegelt && m2.zugang?.signatur, 'Zugang aktiver Mitglieder für die Prüfung in der App');
  assert.deepEqual(zwei.c.zugangOeffnen(t.id, { ...m2.zugang, version: 1 }, admin.c.ich.signPublic), Buffer.from(t.schl));

  const neu = admin.c.s.randombytes_buf(32);
  const body = {
    basisVersion: 1, name: admin.c.name(t.id, 2, neu, 'Vorstand'), eintraege: [],
    zugaenge: [admin.c.zugang(t.id, 2, neu, admin.c.ich), admin.c.zugang(t.id, 2, neu, zwei.c.ich)],
  };
  r = await admin.api.post(`/tresore/${t.id}/schluesselwechsel`, body);
  assert.equal(r.body.fehler, 'mitglieder_geaendert', 'ohne Angabe: alle aktiven brauchen einen Zugang');
  r = await admin.api.post(`/tresore/${t.id}/schluesselwechsel`, { ...body, ausgelassen: [drei.id, admin.id] });
  assert.equal(r.status, 400, 'doppelt bzw. sich selbst auslassen');
  r = await admin.api.post(`/tresore/${t.id}/schluesselwechsel`, { ...body, ausgelassen: [drei.id, uuid()] });
  assert.equal(r.body.fehler, 'mitglieder_geaendert');
  r = await admin.api.post(`/tresore/${t.id}/schluesselwechsel`, { ...body, ausgelassen: [drei.id] });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.deepEqual(r.body.ausgelassen, [drei.id]);
  const t3 = (await drei.api.get('/tresore')).body.tresore.find((x) => x.id === t.id);
  assert.deepEqual([t3.status, t3.zugang], ['ausstehend', null]);
  r = await admin.api.get(`/tresore/${t.id}/protokoll`);
  assert.ok(r.body.protokoll.some((p) => p.aktion === 'zugang_ausgesetzt' && p.details.konto === drei.id));
});

// ───── M2: grosser JSON-Parser nur nach der Anmeldung an der echten Route ─────

test('PoC M2: 30-MB-JSON ohne Anmeldung wird nicht geparst', async () => {
  const gross = JSON.stringify({ x: 'a'.repeat(30 * 1024 * 1024) });
  const senden = (pfad, token) => fetch(`${u.basis}${pfad}`, {
    method: 'POST', headers: { 'content-type': 'application/json', ...(token ? { authorization: `Bearer ${token}` } : {}) }, body: gross,
  });
  // Pfad endet auf /schluesselwechsel, ist aber nicht die Route: kleiner Parser
  let r = await senden('/x/schluesselwechsel');
  assert.equal(r.status, 413);
  r = await senden(`/tresore/${uuid()}/x/schluesselwechsel`);
  assert.equal(r.status, 413);
  // Die echte Route liest den Body erst nach der Anmeldung
  r = await senden(`/tresore/${uuid()}/schluesselwechsel`);
  assert.equal(r.status, 401);
  // Angemeldet: grosser Body geht durch (Tresor unbekannt → 404, nicht 413)
  const p = await person('m2-person');
  r = await fetch(`${u.basis}/tresore/${uuid()}/schluesselwechsel`, {
    method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${await u.token(p.sub)}` },
    body: JSON.stringify({ x: 'a'.repeat(1024 * 1024) }),
  });
  assert.equal(r.status, 404);
});

// ───── T1, T2 ─────

test('T1: höchstens 20 offene Strom-Karten je Konto (älteste fällt weg)', async () => {
  const p = await person('t1-person');
  const karten = [];
  for (let i = 0; i < 25; i++) karten.push((await p.api.post('/signale/karte', {})).body.karte);
  const oeffnen = async (k) => {
    const ac = new AbortController();
    const r = await fetch(`${u.basis}/signale?karte=${k}`, { signal: ac.signal });
    ac.abort();
    return r.status;
  };
  assert.equal(await oeffnen(karten[0]), 401, 'älteste Karte verdrängt');
  assert.equal(await oeffnen(karten[24]), 200);
});

test('T2: fremde Geräte bleiben unberührt (erst Eigentum prüfen, dann ändern)', async () => {
  const anna = await person('t2-anna');
  const bert = await person('t2-bert');
  const bertGeraet = bert.c.einrichtung.geraet.id;
  // freigegeben_von eines Geräts von bert zeigt auf ein anderes Gerät von bert
  const zweites = uuid();
  await u.pool.query(
    "INSERT INTO geraet (id, konto_id, name, art, umschlag, freigegeben_von) SELECT $1, konto_id, 'zwei', art, umschlag, id FROM geraet WHERE id = $2",
    [zweites, bertGeraet]);
  let r = await anna.api.del(`/geraete/${bertGeraet}`);
  assert.equal(r.status, 404);
  const { rows: [g] } = await u.pool.query('SELECT freigegeben_von FROM geraet WHERE id = $1', [zweites]);
  assert.equal(g.freigegeben_von, bertGeraet, 'anna kann berts Verweise nicht löschen');

  const token = `fcm-token-${'x'.repeat(40)}`;
  r = await bert.api.put(`/geraete/${bertGeraet}/zustellung`, { fcmToken: token, thema: null });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  r = await anna.api.put(`/geraete/${uuid()}/zustellung`, { fcmToken: token, thema: null });
  assert.equal(r.status, 404);
  const { rows: [b] } = await u.pool.query('SELECT fcm_token FROM geraet WHERE id = $1', [bertGeraet]);
  assert.equal(b.fcm_token, token, 'anna kann berts FCM-Token nicht löschen');
});

// ───── T6: App-Links ─────

test('T6: assetlinks.json, Rückfall /app-anmeldung, App-Rücksprung in der Konfiguration', async () => {
  const wurzel = u.basis.replace(/\/api\/v1$/, '');
  let r = await fetch(`${wurzel}/.well-known/assetlinks.json`);
  assert.equal(r.status, 200);
  const j = await r.json();
  assert.deepEqual(j, [{
    relation: ['delegate_permission/common.handle_all_urls'],
    target: { namespace: 'android_app', package_name: 'ch.rosenweg4303.passwort', sha256_cert_fingerprints: [ROSENWEG_ZERTIFIKAT] },
  }]);
  assert.match(ROSENWEG_ZERTIFIKAT, /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
  r = await fetch(`${wurzel}/app-anmeldung?code=abc&state=xyz`, { redirect: 'manual' });
  assert.equal(r.status, 302);
  assert.equal(r.headers.get('location'), 'ch.rosenweg4303.passwort.oidc:/anmeldung?code=abc&state=xyz');
  r = await fetch(`${u.basis}/konfiguration`);
  assert.equal((await r.json()).oidc.appRuecksprung, 'https://passwort.rosenweg4303.ch/app-anmeldung');
});
