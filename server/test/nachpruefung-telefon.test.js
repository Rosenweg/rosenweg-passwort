// SPDX-License-Identifier: GPL-3.0-or-later
// Regressionstest der Nachprüfung (12/2026, zweite Runde), N6: Mit dem blossen
// Token der Anlage (das die PBX selbst ausstellen kann) liess sich ein Eintrag
// sechsmal überschreiben, bis das Original aus dem Verlauf (5 Fassungen) fiel.
// Jetzt: Schreiben nur mit Sitzung nach PIN-Nachweis (geteilt.test.js), und der
// Verlauf behält 30 Tage alles und immer die jüngste Fassung jedes Schreibers.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { umgebung, uuid } = require('./hilfe');
const K = require('./klient');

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
  u = await umgebung({ authentik: authentikAttrappe });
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

test('N6 (PoC): PBX-Token ohne Gerät/PIN überschreibt nichts und legt nichts in den Papierkorb', async () => {
  const admin = await person('sub-admin', ['technik']);
  const anna = await person('sub-anna');
  const t = await gruppe(admin);
  await mitglied(admin, t, anna);
  const eId = uuid();
  const um = (txt) => admin.c.eintragMit(t.id, t.schl, 1, eId, { titel: 'Bank', passwort: txt });
  assert.equal((await admin.api.post(`/tresore/${t.id}/eintraege`, { id: eId, umschlag: um('ORIGINAL'), schluesselVersion: 1 })).status, 201);
  // PBX stellt sich selbst ein Token für anna aus (kein geteiltes Gerät, keine PIN)
  const tel = await u.als(null, { anlage: { email: 'anna@rosenweg.test' } });
  for (let v = 1; v <= 6; v++) {
    const r = await tel.put(`/tresore/${t.id}/eintraege/${eId}`, { umschlag: Buffer.concat([Buffer.from([1]), require('node:crypto').randomBytes(200)]).toString('base64'), schluesselVersion: 1, basisVersion: v });
    assert.deepEqual([r.status, r.body.fehler], [403, 'pin_sitzung']);
  }
  assert.deepEqual([(await tel.del(`/tresore/${t.id}/eintraege/${eId}?basisVersion=1`)).status], [403]);
  const { body: { eintraege: [e] } } = await admin.api.get(`/tresore/${t.id}/eintraege`);
  assert.equal(admin.c.eintragLesenMit(t.id, t.schl, 1, eId, e.umschlag).passwort, 'ORIGINAL');
  assert.equal(e.geloescht, null);
});

test('N6: Verlauf – viele Änderungen eines Schreibers drängen die Fassung eines anderen nicht hinaus; 30 Tage, höchstens 200', async () => {
  const admin = await person('sub-admin2', ['technik']);
  const zwei = await person('sub-zwei');
  const t = await gruppe(admin);
  await mitglied(admin, t, zwei);
  const eId = uuid();
  const um = (n) => admin.c.eintragMit(t.id, t.schl, 1, eId, { titel: 'Bank', passwort: `pw-${n}` });
  assert.equal((await admin.api.post(`/tresore/${t.id}/eintraege`, { id: eId, umschlag: um('ORIGINAL'), schluesselVersion: 1 })).status, 201);
  for (let v = 1; v <= 8; v++) {
    const r = await zwei.api.put(`/tresore/${t.id}/eintraege/${eId}`, { umschlag: um(v), schluesselVersion: 1, basisVersion: v });
    assert.equal(r.status, 200);
  }
  const lesen = async () => (await admin.api.get(`/tresore/${t.id}/eintraege/${eId}/verlauf`)).body.fassungen
    .map((f) => admin.c.eintragLesenMit(t.id, t.schl, 1, eId, f.umschlag).passwort);
  assert.deepEqual(await lesen(), ['pw-7', 'pw-6', 'pw-5', 'pw-4', 'pw-3', 'pw-2', 'pw-1', 'pw-ORIGINAL'], 'innert 30 Tagen alles');
  // Nach 30 Tagen: nur noch die jüngste Fassung je Schreiber (admin: ORIGINAL, zwei: pw-8 von eben)
  await u.pool.query("UPDATE eintrag_verlauf SET ersetzt = now() - interval '31 days' WHERE eintrag_id = $1", [eId]);
  assert.equal((await zwei.api.put(`/tresore/${t.id}/eintraege/${eId}`, { umschlag: um(9), schluesselVersion: 1, basisVersion: 9 })).status, 200);
  assert.deepEqual(await lesen(), ['pw-8', 'pw-ORIGINAL']);
  // Obergrenze: 250 alte Fassungen von «zwei» → höchstens 200, die jüngste je Schreiber bleibt
  await u.pool.query(
    `INSERT INTO eintrag_verlauf (eintrag_id, tresor_id, version, umschlag, schluessel_version, geaendert, geaendert_von, ersetzt_von)
     SELECT $1, $2, 1000 + g, '\\x01', 1, now(), $3, $3 FROM generate_series(1, 250) g`, [eId, t.id, zwei.id]);
  await u.pool.query('UPDATE eintrag SET version = 2000 WHERE id = $1', [eId]);
  assert.equal((await zwei.api.put(`/tresore/${t.id}/eintraege/${eId}`, { umschlag: um(10), schluesselVersion: 1, basisVersion: 2000 })).status, 200);
  const { rows } = await u.pool.query('SELECT version, geaendert_von FROM eintrag_verlauf WHERE eintrag_id = $1 ORDER BY version DESC', [eId]);
  assert.ok(rows.length <= 201, `${rows.length} Fassungen`);
  assert.ok(rows.some((r) => r.geaendert_von === admin.id), 'ORIGINAL (anderer Schreiber) bleibt');
});
