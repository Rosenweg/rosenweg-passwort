// SPDX-License-Identifier: GPL-3.0-or-later
// Admin-Liste des Tresor-Dienstes (App 0.7.2): gemeinsamer Testvektor mit der App
// (test/admin-liste-vektor.json, app/test/admin_liste_test.dart), Veröffentlichen
// durch den Dienst und Ausliefern an Admins.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { umgebung, uuid, bestaetigungText } = require('./hilfe');
const K = require('./klient');
const KR = require('../lib/krypto');
const { dienst, speicherStand } = require('../lib/tresordienst');
const { bestaetigungNonce } = require('../lib/dienst');
const authentikLib = require('../lib/authentik');

const B = (x) => Buffer.from(x, 'base64');
const b64 = (b) => Buffer.from(b).toString('base64');
const v = JSON.parse(fs.readFileSync(path.join(__dirname, 'admin-liste-vektor.json'), 'utf8'));
const roh = (l) => ({ ...l, admins: l.admins.map((a) => ({ ...a, box: B(a.box), sign: B(a.sign) })) });

test('Vektor: Text, Signatur und Schlüssel stimmen', async () => {
  await KR.laden();
  const dk = KR.kontoschluesselAus(Buffer.from(v.dienst.geheimnis, 'hex'));
  const d = KR.oeffentlich(dk, v.dienst.kontoId);
  assert.equal(b64(d.box), v.dienst.box);
  assert.equal(b64(d.sign), v.dienst.sign);
  assert.equal(KR.pruefcode(d.box, d.sign), v.dienst.pruefcode);
  for (const [i, a] of v.admins.entries()) {
    const o = KR.oeffentlich(KR.kontoschluesselAus(Buffer.from(a.geheimnis, 'hex')), a.kontoId);
    assert.equal(b64(o.box), v.liste.admins[i].box);
    assert.equal(b64(o.sign), v.liste.admins[i].sign);
  }
  assert.equal(KR.adminListeText(roh(v.liste)).toString('hex'), v.text);
  assert.equal(b64(KR.adminListeSignieren(dk, roh(v.liste))), v.liste.signatur);
  assert.equal(KR.adminListePruefen(d.sign, roh(v.liste), B(v.liste.signatur)), true);
});

test('Vektor: Fälschung, fremder Schlüssel, fehlende Signatur → ungültig', async () => {
  await KR.laden();
  const sign = B(v.dienst.sign);
  const sig = B(v.liste.signatur);
  const falsch = (l, s = sig, k = sign) => assert.equal(KR.adminListePruefen(k, roh(l), s), false);
  const l = v.liste;
  // anderer Schlüssel für den ersten Admin
  falsch({ ...l, admins: [{ ...l.admins[0], sign: l.admins[1].sign }, l.admins[1]] });
  falsch({ ...l, admins: [{ ...l.admins[0], kontoId: l.admins[1].kontoId }, l.admins[1]] });
  falsch({ ...l, admins: [{ ...l.admins[0], sub: 'jemand' }, l.admins[1]] });
  falsch({ ...l, admins: [l.admins[1], l.admins[0]] }); // Reihenfolge
  falsch({ ...l, admins: [l.admins[0]] }); // einer weggelassen
  falsch({ ...l, version: l.version + 1 });
  falsch({ ...l, zeit: '2026-12-22T10:15:31.123Z' });
  falsch({ ...l, dienstKonto: '0d1e2f30-4152-4637-8899-aabbccddeef0' });
  // mit einem fremden Schlüssel signiert
  const fremd = KR.kontoschluesselAus(Buffer.alloc(32, 0x44));
  falsch(l, KR.adminListeSignieren(fremd, roh(l)));
  // gegen einen fremden Schlüssel geprüft
  falsch(l, sig, B(KR.oeffentlich(fremd, uuid()).sign.toString('base64')));
  // ohne oder mit kaputter Signatur
  falsch(l, Buffer.alloc(0));
  falsch(l, Buffer.alloc(64));
  const kaputt = Buffer.from(sig);
  kaputt[3] ^= 1;
  falsch(l, kaputt);
});

// ───── Mit Server und Dienst ─────
const ak = { gruppen: ['technik', 'al-gruppe'], benutzer: [] };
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

let u;
test.before(async () => { u = await umgebung(); await KR.laden(); });
test.after(async () => { await u?.ende(); });

async function person(sub, gruppen = []) {
  const c = await K.neuerClient();
  const api = await u.als(sub, gruppen.length ? { gruppen } : {});
  const r = await api.post('/konto', c.einrichtung);
  assert.equal(r.status, 201, JSON.stringify(r.body));
  ak.benutzer.push({ uid: sub, gruppen });
  return { c, api, sub, id: c.kontoId };
}

async function bestaetigen(admin, kontoId, zweck) {
  const sk = (await admin.api.get(`/konten/${kontoId}/schluessel`)).body;
  const o = { kontoId, box: B(sk.boxPublic), sign: B(sk.signPublic) };
  const signatur = admin.c.signieren(await bestaetigungText(u.pool, zweck, kontoId, admin.id, o.box, o.sign));
  const zufall = require('node:crypto').randomBytes(24).toString('base64url');
  const idToken = await u.idToken(admin.sub, { nonce: bestaetigungNonce(kontoId, o.box, o.sign, zufall) });
  return admin.api.post(`/bestaetigungen/${kontoId}`, { signatur: b64(signatur), idToken, zufall });
}

test('Dienst veröffentlicht die Admin-Liste; Admins lesen sie, prüfen die Signatur und finden sich', async () => {
  const admin = await person('al-admin', ['technik']);
  const admin2 = await person('al-admin2', ['technik']);
  const anna = await person('al-anna', ['al-gruppe']);
  const dApi = u.dienstApi();
  const kontoId = KR.neueId();
  const konto = KR.kontoschluesselAus(Buffer.from(require('node:crypto').randomBytes(32)));
  const w = KR.wiederherstellungErstellen(konto, kontoId, Buffer.alloc(16, 1), { ops: 1, mem: 8 * 1024 * 1024 });
  const o = KR.oeffentlich(konto, kontoId);
  assert.equal((await dApi.post('/dienst/konto', {
    id: kontoId, boxPublic: b64(o.box), signPublic: b64(o.sign), signatur: b64(o.signatur),
    wiederherstellung: { salz: b64(w.salz), ops: w.ops, mem: w.mem, umschlag: b64(w.umschlag) },
  })).neu, true);
  const log = { log() {}, warn() {}, error: (m) => process.env.DIENST_LOG && console.error(m) };
  const d = dienst({
    api: dApi, konto, kontoId, adminGruppen: ['technik'], log, lokal: speicherStand(),
    bindung: u.bindung, authentik: authentikLib.klient({ apiUrl: 'https://authentik.test', apiToken: 't', holen }),
  });

  // Vor dem ersten Lauf: keine Liste
  let r = await admin.api.get('/dienst/admin-liste');
  assert.equal(r.status, 404);
  assert.equal(r.body.fehler, 'keine_liste');

  assert.equal((await bestaetigen(admin, kontoId, KR.ZWECK_DIENST)).status, 200);
  // Dritte Prüfung (N4): den ersten Admin am Dienst verankern (kein Vertrauen beim ersten Mal).
  await d.adminManuellVerankern(admin.id, async () => true);
  let e = await d.lauf();
  assert.equal(e.adminListe, true);
  r = await admin.api.get('/dienst/admin-liste');
  assert.equal(r.status, 200, JSON.stringify(r.body));
  const l = r.body.liste;
  assert.equal(l.dienstKonto, kontoId);
  assert.equal(l.version, 1);
  assert.equal(KR.adminListePruefen(o.sign, roh(l), B(l.signatur)), true, 'mit dem Dienstschlüssel signiert');
  assert.deepEqual(l.admins.map((a) => a.kontoId), [admin.id]);
  const meins = l.admins[0];
  assert.equal(meins.box, admin.c.einrichtung.boxPublic);
  assert.equal(meins.sign, admin.c.einrichtung.signPublic);
  assert.equal(meins.sub, 'al-admin');
  assert.deepEqual(r.body.angaben, [{ kontoId: admin.id, name: r.body.angaben[0].name, ich: true }]);

  // Ohne Änderung: nicht neu veröffentlicht
  e = await d.lauf();
  assert.equal(e.adminListe, false);
  assert.equal((await admin.api.get('/dienst/admin-liste')).body.liste.version, 1);

  // Zweiter Admin wird verankert → neue Version mit beiden
  assert.equal((await bestaetigen(admin, admin2.id, KR.ZWECK_KONTO)).status, 200);
  e = await d.lauf();
  assert.equal(e.adminListe, true);
  r = await admin2.api.get('/dienst/admin-liste');
  assert.equal(r.body.liste.version, 2);
  assert.deepEqual(r.body.liste.admins.map((a) => a.kontoId).sort(), [admin.id, admin2.id].sort());
  assert.equal(r.body.angaben.find((x) => x.ich).kontoId, admin2.id);
  assert.equal(KR.adminListePruefen(o.sign, roh(r.body.liste), B(r.body.liste.signatur)), true);

  // Nicht-Admins sehen sie nicht und dürfen nicht schreiben
  assert.equal((await anna.api.get('/dienst/admin-liste')).status, 403);
  assert.equal((await anna.api.put('/dienst/admin-liste', { ...r.body.liste })).status, 403);
  assert.equal((await admin.api.put('/dienst/admin-liste', { ...r.body.liste })).status, 403);

  // Dienst: gefälschte Signatur und ältere Version weist der Server ab
  const neu = { ...r.body.liste, version: 3, zeit: new Date().toISOString() };
  assert.equal((await dApi.put('/dienst/admin-liste', { ...neu, signatur: r.body.liste.signatur }).catch((f) => f)).status, 400);
  const alt = { ...r.body.liste, version: 1 };
  assert.equal((await dApi.put('/dienst/admin-liste', { ...alt, signatur: b64(KR.adminListeSignieren(konto, roh(alt))) }).catch((f) => f)).status, 409);

  // Server tauscht die Liste gegen eine eigene (gefälschte Signatur): der Dienst veröffentlicht neu
  await u.pool.query(`UPDATE dienst_admin_liste SET inhalt = jsonb_set(inhalt, '{admins,0,sign}', to_jsonb($2::text)) WHERE dienst_konto = $1`,
    [kontoId, b64(Buffer.alloc(32, 7))]);
  e = await d.lauf();
  assert.equal(e.adminListe, true);
  r = await admin.api.get('/dienst/admin-liste');
  assert.equal(r.body.liste.version, 3);
  assert.equal(KR.adminListePruefen(o.sign, roh(r.body.liste), B(r.body.liste.signatur)), true);
});
