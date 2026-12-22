// SPDX-License-Identifier: GPL-3.0-or-later
// Neunte Prüfung 12/2026: Mindestversion der App für Schreibaktionen in Gruppentresoren
// (Header x-rosenweg-app). Nur eine Bremse gegen alte Apps, nicht sicherheitstragend.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { umgebung, uuid } = require('./hilfe');
const K = require('./klient');
const { appZuAlt } = require('../lib/gruppen');

let u;
test.before(async () => { u = await umgebung({ env: { PASSWORT_MIN_APP_GRUPPEN: '0.9.1' } }); });
test.after(async () => { await u?.ende(); });

async function person(sub, { gruppen, version } = {}) {
  const c = await K.neuerClient();
  const api = await u.als(sub, { ...(gruppen ? { gruppen } : {}), ...(version ? { kopf: { 'x-rosenweg-app': version } } : {}) });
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

test('appZuAlt vergleicht Versionen; leer/0 = aus; ohne Header zu alt', () => {
  assert.equal(appZuAlt('0.9.1+26', '0.9.1'), false);
  assert.equal(appZuAlt('0.10.0', '0.9.1'), false);
  assert.equal(appZuAlt('1.0.0', '0.9.1'), false);
  assert.equal(appZuAlt('0.9.0+25', '0.9.1'), true);
  assert.equal(appZuAlt('0.8.9', '0.9.1'), true);
  assert.equal(appZuAlt(undefined, '0.9.1'), true);
  assert.equal(appZuAlt('quatsch', '0.9.1'), true);
  assert.equal(appZuAlt(undefined, ''), false);
  assert.equal(appZuAlt(undefined, '0'), false);
  assert.equal(appZuAlt(undefined, '0.0.0'), false);
});

test('Gruppen-Schreibaktionen: alte App (ohne/mit altem Header) 426, ab 0.9.1 geht es', async () => {
  const alt = await person('p9-alt', { gruppen: ['technik'], version: '0.9.0+25' });
  const neu = await person('p9-neu', { gruppen: ['technik'], version: '0.9.1+26' });
  const bert = await person('p9-bert');
  for (const admin of [alt, neu]) {
    const id = uuid();
    const schl = admin.c.s.randombytes_buf(32);
    // Anlegen bleibt erlaubt (noch keine anderen Mitglieder).
    const r = await admin.api.post('/tresore', { id, art: 'eigen', name: admin.c.name(id, 1, schl, 'Team'), zugang: zugang2(admin, id, 1, schl, admin) });
    assert.equal(r.status, 201, JSON.stringify(r.body));
    const h = await admin.api.post(`/tresore/${id}/mitglieder`, { kontoId: bert.id, rolle: 'lesen' });
    if (admin === alt) {
      assert.equal(h.status, 426, JSON.stringify(h.body));
      assert.equal(h.body.fehler, 'app_zu_alt');
      const w = await admin.api.post(`/tresore/${id}/schluesselwechsel`, { basisVersion: 1, name: admin.c.name(id, 2, schl, 'Team'), zugaenge: [], eintraege: [] });
      assert.equal(w.status, 426, JSON.stringify(w.body));
      const f = await admin.api.post(`/tresore/${id}/freischalten`, { schluesselVersion: 1, zugaenge: [zugang2(admin, id, 1, schl, bert)] });
      assert.equal(f.status, 426, JSON.stringify(f.body));
      // Lesen geht weiter.
      assert.equal((await admin.api.get(`/tresore/${id}/mitglieder`)).status, 200);
    } else {
      assert.equal(h.status, 201, JSON.stringify(h.body));
      const f = await admin.api.post(`/tresore/${id}/freischalten`, { schluesselVersion: 1, zugaenge: [zugang2(admin, id, 1, schl, bert)] });
      assert.equal(f.status, 200, JSON.stringify(f.body));
    }
  }
});
