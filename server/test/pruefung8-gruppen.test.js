// SPDX-License-Identifier: GPL-3.0-or-later
// Achte Prüfung 12/2026, Server-Teil von G1/G2 (Migration 014): signierte Einladung
// speichern und ausliefern, Zugang zur Vorversion beim Schlüsselwechsel behalten.
// Prüfen tun das die Apps (app/test/pruefung8_test.dart); der Server lehnt nur
// offensichtlich falsche Einladungen ab.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { umgebung, uuid } = require('./hilfe');
const K = require('./klient');

let u;
test.before(async () => { u = await umgebung(); });
test.after(async () => { await u?.ende(); });

async function person(sub, gruppen) {
  const c = await K.neuerClient();
  const api = await u.als(sub, gruppen ? { gruppen } : {});
  const r = await api.post('/konto', c.einrichtung);
  assert.equal(r.status, 201, JSON.stringify(r.body));
  return { c, api, sub, id: c.kontoId };
}

/** Zugang Format 2 (mit Empfängerbindung) von [von] für [fuer]. */
function zugang2(von, tId, version, schl, fuer) {
  const z = von.c.zugang(tId, version, schl, fuer.c.ich);
  const bindung = von.c.signieren(K.verbinden(K.zusatzdaten('tresorzugang2', [tId, version, fuer.id]),
    Buffer.from(fuer.c.ich.boxPublic, 'base64'), Buffer.from(fuer.c.ich.signPublic, 'base64'), Buffer.from(z.versiegelt, 'base64')));
  return { ...z, bindung: von.c.b64(bindung) };
}

function einladung(von, tId, wer, rolle, zeit) {
  const text = K.verbinden(K.zusatzdaten('einladung', [tId, wer.id, rolle, zeit]),
    Buffer.from(wer.c.ich.boxPublic, 'base64'), Buffer.from(wer.c.ich.signPublic, 'base64'));
  return { zeit, signatur: von.c.b64(von.c.signieren(text)) };
}

async function tresor(admin) {
  const id = uuid();
  const schl = admin.c.s.randombytes_buf(32);
  const r = await admin.api.post('/tresore', { id, art: 'eigen', name: admin.c.name(id, 1, schl, 'Team'), zugang: zugang2(admin, id, 1, schl, admin) });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  return { id, schl };
}

test('G1: Einladung wird gespeichert und mit den Mitgliedern geliefert; falsche abgelehnt', async () => {
  const anna = await person('p8g-anna', ['technik']);
  const bert = await person('p8g-bert');
  const t = await tresor(anna);
  const andererTresor = uuid();
  const zeit = 1798000000;
  // falsch: anderer Tresor im signierten Text, andere Rolle, fremder Aussteller
  for (const e of [einladung(anna, andererTresor, bert, 'lesen', zeit), einladung(anna, t.id, bert, 'verwalten', zeit), einladung(bert, t.id, bert, 'lesen', zeit)]) {
    const r = await anna.api.post(`/tresore/${t.id}/mitglieder`, { kontoId: bert.id, rolle: 'lesen', einladung: e });
    assert.equal(r.status, 400, JSON.stringify(r.body));
  }
  const r = await anna.api.post(`/tresore/${t.id}/mitglieder`, { kontoId: bert.id, rolle: 'lesen', einladung: einladung(anna, t.id, bert, 'lesen', zeit) });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  const m = (await anna.api.get(`/tresore/${t.id}/mitglieder`)).body.mitglieder.find((x) => x.kontoId === bert.id);
  assert.deepEqual({ von: m.einladung.von, rolle: m.einladung.rolle, zeit: m.einladung.zeit }, { von: anna.id, rolle: 'lesen', zeit });
  assert.equal(m.einladung.signatur.length, 88);
  // ohne Einladung (ältere App) geht weiter
  const cleo = await person('p8g-cleo');
  assert.equal((await anna.api.post(`/tresore/${t.id}/mitglieder`, { kontoId: cleo.id, rolle: 'lesen' })).status, 201);
  const mc = (await anna.api.get(`/tresore/${t.id}/mitglieder`)).body.mitglieder.find((x) => x.kontoId === cleo.id);
  assert.equal(mc.einladung, null);
});

test('G2: Schlüsselwechsel behält den Zugang zur Vorversion (zugangVorher)', async () => {
  const anna = await person('p8g-anna2', ['technik']);
  const bert = await person('p8g-bert2');
  const t = await tresor(anna);
  assert.equal((await anna.api.post(`/tresore/${t.id}/mitglieder`, { kontoId: bert.id, rolle: 'verwalten' })).status, 201);
  const f = await anna.api.post(`/tresore/${t.id}/freischalten`, { schluesselVersion: 1, zugaenge: [zugang2(anna, t.id, 1, t.schl, bert)] });
  assert.equal(f.status, 200, JSON.stringify(f.body));
  const z1 = (await anna.api.get(`/tresore/${t.id}/mitglieder`)).body.mitglieder.find((x) => x.kontoId === bert.id).zugang;
  // Bert wechselt freiwillig (verwaltet) auf Version 2
  const schl2 = bert.c.s.randombytes_buf(32);
  const w = await bert.api.post(`/tresore/${t.id}/schluesselwechsel`, {
    basisVersion: 1, name: bert.c.name(t.id, 2, schl2, 'Team'),
    zugaenge: [zugang2(bert, t.id, 2, schl2, anna), zugang2(bert, t.id, 2, schl2, bert)], eintraege: [], verlauf: [],
  });
  assert.equal(w.status, 200, JSON.stringify(w.body));
  const mb = (await anna.api.get(`/tresore/${t.id}/mitglieder`)).body.mitglieder.find((x) => x.kontoId === bert.id);
  assert.equal(mb.zugangVorher.version, 1);
  assert.equal(mb.zugangVorher.von, anna.id);
  assert.equal(mb.zugangVorher.versiegelt, z1.versiegelt);
  assert.equal(mb.zugangVorher.bindung, z1.bindung);
  assert.notEqual(mb.zugang.versiegelt, z1.versiegelt);
});
