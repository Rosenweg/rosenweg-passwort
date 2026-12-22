// SPDX-License-Identifier: GPL-3.0-or-later
// Anhänge (Etappe 4b): Krypto-Rundlauf und Testvektor, hochladen, auflisten,
// herunterladen, löschen – mit Rechten, Grenzen, Quote, Signal und Schlüsselwechsel.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { umgebung, uuid } = require('./hilfe');
const K = require('./klient');
const KD = require('../lib/krypto');
const dienst = require('../lib/dienst');

let u;
// Kleine Grenzen, damit Quote und Grösse schnell erreicht sind: 1 MB je Datei, 2 MB je Tresor.
test.before(async () => {
  await KD.laden();
  u = await umgebung({ env: { ANHANG_MAX_MB: '1', ANHANG_QUOTE_MB: '2' } });
});
test.after(async () => { await u?.ende(); });

const MB = 1024 * 1024;

async function person(sub, gruppen) {
  const c = await K.neuerClient();
  const api = await u.als(sub, gruppen ? { gruppen } : {});
  const r = await api.post('/konto', c.einrichtung);
  assert.equal(r.status, 201, JSON.stringify(r.body));
  return { c, api, sub, id: c.kontoId };
}

async function eintragAnlegen(wer, t, daten = { titel: 'Mit Anhang' }) {
  const id = uuid();
  const r = await wer.api.post(`/tresore/${t.id}/eintraege`, { id, umschlag: wer.c.eintragMit(t.id, t.schl, t.version, id, daten), schluesselVersion: t.version });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  return id;
}

/** Roh hochladen: u32 Kopflänge ‖ Kopf ‖ Inhalt. */
async function hochladen(wer, tId, eintragId, anhangId, { kopf, inhalt }, sv = 1) {
  const n = Buffer.alloc(4);
  n.writeUInt32BE(kopf.length);
  const r = await fetch(`${u.basis}/tresore/${tId}/eintraege/${eintragId}/anhaenge/${anhangId}?schluesselVersion=${sv}`, {
    method: 'POST',
    headers: { authorization: `Bearer ${await u.token(wer.sub)}`, 'content-type': 'application/octet-stream' },
    body: Buffer.concat([n, kopf, inhalt]),
  });
  const text = await r.text();
  return { status: r.status, body: text ? JSON.parse(text) : null };
}

async function herunterladen(wer, tId, anhangId) {
  const r = await fetch(`${u.basis}/tresore/${tId}/anhaenge/${anhangId}`, { headers: { authorization: `Bearer ${await u.token(wer.sub)}` } });
  return { status: r.status, bytes: Buffer.from(await r.arrayBuffer()) };
}

const persoenlich = (p) => ({ id: p.c.tresorId, schl: p.c.tresorSchl, version: 1 });

const anhang = (t, eintragId, anhangId, datei, name = 'ausweis.pdf', typ = 'application/pdf') =>
  KD.anhangErstellen({ schl: t.schl, tresorId: t.id, version: t.version, eintragId, anhangId, name, typ, datei });

// Testvektor: gleich in app/test/anhaenge_test.dart (unabhängig mit dem Dart-Code nachgerechnet).
const VEKTOR = {
  tresorId: '11111111-1111-4111-8111-111111111111',
  eintragId: '22222222-2222-4222-8222-222222222222',
  anhangId: '33333333-3333-4333-8333-333333333333',
  version: 3,
  tresorSchluessel: '44'.repeat(32),
  dateiSchluessel: '55'.repeat(32),
  nonceKopf: '66'.repeat(24),
  nonceInhalt: '77'.repeat(24),
  name: 'notiz.txt',
  typ: 'text/plain',
  datei: 'Hallo Anhang',
};

test('Krypto: Testvektor und Rundlauf (Kopf mit Tresorschlüssel, Inhalt mit Dateischlüssel)', () => {
  const v = VEKTOR;
  const h = (x) => Buffer.from(x, 'hex');
  const a = KD.anhangErstellen({
    schl: h(v.tresorSchluessel), tresorId: v.tresorId, version: v.version, eintragId: v.eintragId, anhangId: v.anhangId,
    name: v.name, typ: v.typ, datei: Buffer.from(v.datei),
    zufall: { schluessel: h(v.dateiSchluessel), nonceKopf: h(v.nonceKopf), nonceInhalt: h(v.nonceInhalt) },
  });
  assert.equal(a.kopf.length, 1 + 24 + 256 + 16);
  assert.equal(a.inhalt.length, 1 + 24 + 4096 + 16);
  // Fingerabdrücke (BLAKE2b-256) statt der 4 KiB Inhalt; app/test/anhaenge_test.dart prüft dieselben Werte.
  const sodium = require('libsodium-wrappers-sumo');
  const fp = (b) => Buffer.from(sodium.crypto_generichash(32, b)).toString('hex');
  assert.equal(fp(a.kopf), '2946ace5643615da7c63805d48c5410692b689034562035feb6aa70c3f716712');
  assert.equal(fp(a.inhalt), '7f09d2cce020928d40fe2e618c8b0b39fd4d5f21f7df7a55a4963f71824dbc5e');

  const k = KD.anhangKopfOeffnen({ schl: h(v.tresorSchluessel), tresorId: v.tresorId, version: v.version, eintragId: v.eintragId, anhangId: v.anhangId, kopf: a.kopf });
  assert.deepEqual({ name: k.name, typ: k.typ, groesse: k.groesse, v: k.v }, { name: v.name, typ: v.typ, groesse: 12, v: 1 });
  assert.ok(k.schluessel.equals(h(v.dateiSchluessel)));
  const d = KD.anhangInhaltOeffnen({ dateiSchluessel: k.schluessel, tresorId: v.tresorId, eintragId: v.eintragId, anhangId: v.anhangId, inhalt: a.inhalt });
  assert.equal(d.toString(), v.datei);

  // Gebunden an Eintrag, Anhang und Version: woanders hin verschoben lässt er sich nicht öffnen.
  assert.throws(() => KD.anhangKopfOeffnen({ schl: h(v.tresorSchluessel), tresorId: v.tresorId, version: v.version, eintragId: uuid(), anhangId: v.anhangId, kopf: a.kopf }));
  assert.throws(() => KD.anhangKopfOeffnen({ schl: h(v.tresorSchluessel), tresorId: v.tresorId, version: v.version + 1, eintragId: v.eintragId, anhangId: v.anhangId, kopf: a.kopf }));
  assert.throws(() => KD.anhangInhaltOeffnen({ dateiSchluessel: k.schluessel, tresorId: v.tresorId, eintragId: v.eintragId, anhangId: uuid(), inhalt: a.inhalt }));

  // Schlüsselwechsel: nur der Kopf, Dateischlüssel bleibt
  const neu = Buffer.alloc(32, 0x88);
  const kopf2 = KD.anhangKopfUmschluesseln({
    tresorId: v.tresorId, eintragId: v.eintragId, anhangId: v.anhangId, alt: h(v.tresorSchluessel), altVersion: v.version, neu, neuVersion: v.version + 1, kopf: a.kopf,
  });
  const k2 = KD.anhangKopfOeffnen({ schl: neu, tresorId: v.tresorId, version: v.version + 1, eintragId: v.eintragId, anhangId: v.anhangId, kopf: kopf2 });
  assert.ok(k2.schluessel.equals(h(v.dateiSchluessel)));
});

test('Hochladen, auflisten, herunterladen, löschen im persönlichen Tresor; Signal über den Änderungszähler', async () => {
  const p = await person('anh-ich');
  const t = persoenlich(p);
  const e = await eintragAnlegen(p, t);
  const { body: { stand } } = await p.api.get(`/tresore/${t.id}/eintraege`);

  const id = uuid();
  const datei = Buffer.from('%PDF-1.7 geheim');
  const a = anhang(t, e, id, datei);
  let r = await hochladen(p, t.id, e, id, a);
  assert.equal(r.status, 201, JSON.stringify(r.body));
  assert.equal(r.body.eintragId, e);
  assert.equal(r.body.groesse, a.inhalt.length);
  assert.equal(r.body.quote, 2 * MB);
  assert.equal(r.body.max, MB);
  assert.equal((await hochladen(p, t.id, e, id, a)).body.fehler, 'id_vergeben');

  // Der Eintrag kommt beim nächsten Sync wieder (Geräte laden die Anhänge nach); Version bleibt.
  r = await p.api.get(`/tresore/${t.id}/eintraege?seit=${stand}`);
  assert.deepEqual(r.body.eintraege.map((x) => [x.id, x.version]), [[e, 1]]);

  r = await p.api.get(`/tresore/${t.id}/anhaenge`);
  assert.equal(r.status, 200);
  assert.equal(r.body.anhaenge.length, 1);
  assert.equal(r.body.belegt, a.inhalt.length);
  const k = KD.anhangKopfOeffnen({ schl: t.schl, tresorId: t.id, version: 1, eintragId: e, anhangId: id, kopf: Buffer.from(r.body.anhaenge[0].kopf, 'base64') });
  assert.equal(k.name, 'ausweis.pdf');
  assert.equal((await p.api.get(`/tresore/${t.id}/anhaenge?eintrag=${uuid()}`)).body.anhaenge.length, 0);
  assert.equal((await p.api.get(`/tresore/${t.id}/anhaenge?eintrag=${e}`)).body.anhaenge.length, 1);

  const d = await herunterladen(p, t.id, id);
  assert.equal(d.status, 200);
  assert.ok(d.bytes.equals(a.inhalt), 'Server gibt das Chiffrat unverändert zurück');
  assert.ok(KD.anhangInhaltOeffnen({ dateiSchluessel: k.schluessel, tresorId: t.id, eintragId: e, anhangId: id, inhalt: d.bytes }).equals(datei));

  // In der Datenbank steht nur Chiffrat
  const { rows: [z] } = await u.pool.query('SELECT kopf, inhalt FROM anhang WHERE id = $1', [id]);
  assert.ok(!Buffer.concat([z.kopf, z.inhalt]).includes(Buffer.from('ausweis')));
  assert.ok(!z.inhalt.includes(Buffer.from('geheim')));

  r = await p.api.del(`/tresore/${t.id}/anhaenge/${id}`);
  assert.equal(r.status, 200);
  assert.equal((await p.api.del(`/tresore/${t.id}/anhaenge/${id}`)).status, 404);
  assert.equal((await herunterladen(p, t.id, id)).status, 404);
  const prot = (await p.api.get('/protokoll')).body.protokoll.map((x) => x.aktion);
  assert.ok(prot.includes('anhang_angelegt') && prot.includes('anhang_geloescht'));
});

test('Eingaben, Grenzen, Quote und Schlüsselversion', async () => {
  const p = await person('anh-grenzen');
  const t = persoenlich(p);
  const e = await eintragAnlegen(p, t);
  const a = anhang(t, e, uuid(), Buffer.from('x'));

  // kaputter Body
  let r = await hochladen(p, t.id, e, uuid(), { kopf: Buffer.alloc(10, 1), inhalt: a.inhalt });
  assert.equal(r.status, 400);
  assert.equal(r.body.feld, 'kopf');
  r = await hochladen(p, t.id, e, uuid(), { kopf: a.kopf, inhalt: Buffer.from([2, ...a.inhalt.subarray(1)]) });
  assert.equal(r.body.grund, 'formatversion');
  r = await hochladen(p, t.id, e, uuid(), a, 2);
  assert.equal(r.body.fehler, 'schluessel_veraltet');
  r = await hochladen(p, t.id, uuid(), uuid(), a);
  assert.equal(r.status, 404, 'Eintrag gibt es nicht');

  // zu gross (1 MB Klartext erlaubt; aufgefüllt + Umschlag passt, mehr nicht)
  const gross = anhang(t, e, uuid(), Buffer.alloc(MB));
  r = await hochladen(p, t.id, e, uuid(), gross);
  assert.equal(r.status, 201, 'genau 1 MB geht');
  r = await hochladen(p, t.id, e, uuid(), { kopf: gross.kopf, inhalt: Buffer.concat([gross.inhalt, Buffer.alloc(1)]) });
  assert.equal(r.status, 400);
  assert.equal(r.body.feld, 'inhalt');
  r = await hochladen(p, t.id, e, uuid(), { kopf: gross.kopf, inhalt: Buffer.alloc(3 * MB, 1) });
  assert.equal(r.status, 413, 'Body grösser als der Parser nimmt');

  // Quote 2 MB je Tresor: knapp unter 2 MB geht noch, dann nicht mehr
  r = await hochladen(p, t.id, e, uuid(), anhang(t, e, uuid(), Buffer.alloc(MB - 3 * 4096)));
  assert.equal(r.status, 201);
  r = await hochladen(p, t.id, e, uuid(), anhang(t, e, uuid(), Buffer.alloc(64 * 1024)));
  assert.equal(r.status, 413);
  assert.equal(r.body.fehler, 'quote');
  assert.ok(r.body.belegt > MB);

  // Papierkorb: kein neuer Anhang, Löschen geht
  const { body: [eintrag] } = { body: (await p.api.get(`/tresore/${t.id}/eintraege`)).body.eintraege.filter((x) => x.id === e) };
  await p.api.del(`/tresore/${t.id}/eintraege/${e}?basisVersion=${eintrag.version}`);
  r = await hochladen(p, t.id, e, uuid(), a);
  assert.equal(r.body.fehler, 'geloescht');
  const liste = (await p.api.get(`/tresore/${t.id}/anhaenge`)).body.anhaenge;
  assert.equal((await p.api.del(`/tresore/${t.id}/anhaenge/${liste[0].id}`)).status, 200);
});

test('Rechte wie beim Eintrag: Lesen nur herunterladen, Fremde sehen nichts, Tresore nicht vertauschbar', async () => {
  const admin = await person('anh-admin', ['technik']);
  const leser = await person('anh-leser');
  const fremd = await person('anh-fremd');
  const id = uuid();
  const schl = admin.c.s.randombytes_buf(32);
  const z = admin.c.zugang(id, 1, schl, admin.c.ich);
  let r = await admin.api.post('/tresore', { id, art: 'eigen', name: admin.c.name(id, 1, schl, 'Team'), zugang: { versiegelt: z.versiegelt, signatur: z.signatur } });
  assert.equal(r.status, 201);
  const t = { id, schl, version: 1 };
  assert.equal((await admin.api.post(`/tresore/${id}/mitglieder`, { kontoId: leser.id, rolle: 'lesen' })).status, 201);
  r = await admin.api.post(`/tresore/${id}/freischalten`, { schluesselVersion: 1, zugaenge: [admin.c.zugang(id, 1, schl, leser.c.ich)] });
  assert.equal(r.status, 200);

  const e = await eintragAnlegen(admin, t);
  const aid = uuid();
  const a = anhang(t, e, aid, Buffer.from('Vertrag'));
  assert.equal((await hochladen(admin, id, e, aid, a)).status, 201);

  // Lesen: auflisten und herunterladen ja, hochladen und löschen nein
  assert.equal((await leser.api.get(`/tresore/${id}/anhaenge`)).body.anhaenge.length, 1);
  assert.equal((await herunterladen(leser, id, aid)).status, 200);
  r = await hochladen(leser, id, e, uuid(), anhang(t, e, uuid(), Buffer.from('x')));
  assert.equal(r.status, 403);
  assert.equal(r.body.fehler, 'nur_lesen');
  assert.equal((await leser.api.del(`/tresore/${id}/anhaenge/${aid}`)).status, 403);

  // Fremde: nichts
  assert.equal((await fremd.api.get(`/tresore/${id}/anhaenge`)).status, 404);
  assert.equal((await herunterladen(fremd, id, aid)).status, 404);
  assert.equal((await hochladen(fremd, id, e, uuid(), a)).status, 404);
  assert.equal((await fremd.api.del(`/tresore/${id}/anhaenge/${aid}`)).status, 404);
  // über den eigenen Tresor an einen fremden Anhang bzw. Eintrag
  const ft = persoenlich(fremd);
  assert.equal((await herunterladen(fremd, ft.id, aid)).status, 404);
  assert.equal((await fremd.api.del(`/tresore/${ft.id}/anhaenge/${aid}`)).status, 404);
  r = await hochladen(fremd, ft.id, e, uuid(), anhang(ft, e, uuid(), Buffer.from('x')));
  assert.equal(r.status, 404, 'Eintrag eines anderen Tresors');

  // Der Tresor-Dienst darf nur die Köpfe lesen (für den Schlüsselwechsel)
  assert.ok(dienst.erlaubtFuerDienst('GET', `/tresore/${id}/anhaenge`));
  assert.ok(!dienst.erlaubtFuerDienst('GET', `/tresore/${id}/anhaenge/${aid}`));
  assert.ok(!dienst.erlaubtFuerDienst('POST', `/tresore/${id}/eintraege/${e}/anhaenge/${aid}`));
  assert.ok(!dienst.erlaubtFuerDienst('DELETE', `/tresore/${id}/anhaenge/${aid}`));
});

test('Schlüsselwechsel: alle Köpfe neu (sonst 409, nichts geändert), Dateien bleiben', async () => {
  const p = await person('anh-wechsel', ['technik']);
  const t = persoenlich(p);
  const e = await eintragAnlegen(p, t);
  const ids = [uuid(), uuid()];
  const dateien = [Buffer.from('eins'), Buffer.from('zwei')];
  const hoch = ids.map((x, i) => anhang(t, e, x, dateien[i], `d${i}.txt`, 'text/plain'));
  for (const [i, x] of ids.entries()) assert.equal((await hochladen(p, t.id, e, x, hoch[i])).status, 201);

  const neu = p.c.s.randombytes_buf(32);
  const { body: { eintraege } } = await p.api.get(`/tresore/${t.id}/eintraege`);
  const body = {
    basisVersion: 1,
    name: p.c.name(t.id, 2, neu, 'Persönlich'),
    zugaenge: [p.c.zugang(t.id, 2, neu, p.c.ich)],
    eintraege: eintraege.map((x) => ({ id: x.id, basisVersion: x.version, umschlag: p.c.eintragMit(t.id, neu, 2, x.id, p.c.eintragLesenMit(t.id, t.schl, 1, x.id, x.umschlag)) })),
  };
  const { body: { anhaenge } } = await p.api.get(`/tresore/${t.id}/anhaenge`);
  const koepfe = anhaenge.map((a) => ({
    id: a.id,
    kopf: KD.anhangKopfUmschluesseln({ tresorId: t.id, eintragId: a.eintragId, anhangId: a.id, alt: t.schl, altVersion: 1, neu, neuVersion: 2, kopf: Buffer.from(a.kopf, 'base64') }).toString('base64'),
  }));

  // ältere App ohne «anhaenge», unvollständig, doppelt, fremde ID: abgelehnt, nichts geändert
  for (const falsch of [undefined, koepfe.slice(1), [koepfe[0], koepfe[0]], [koepfe[0], { id: uuid(), kopf: koepfe[1].kopf }]]) {
    const r = await p.api.post(`/tresore/${t.id}/schluesselwechsel`, { ...body, ...(falsch ? { anhaenge: falsch } : {}) });
    assert.equal(r.status, 409, JSON.stringify(r.body));
    assert.equal(r.body.fehler, 'anhaenge_geaendert');
  }
  assert.equal((await p.api.get('/tresore')).body.tresore.find((x) => x.id === t.id).schluesselVersion, 1);

  const vorher = (await herunterladen(p, t.id, ids[0])).bytes;
  const r = await p.api.post(`/tresore/${t.id}/schluesselwechsel`, { ...body, anhaenge: koepfe });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  const liste = (await p.api.get(`/tresore/${t.id}/anhaenge`)).body.anhaenge;
  for (const a of liste) {
    assert.equal(a.schluesselVersion, 2);
    const k = KD.anhangKopfOeffnen({ schl: neu, tresorId: t.id, version: 2, eintragId: e, anhangId: a.id, kopf: Buffer.from(a.kopf, 'base64') });
    const d = await herunterladen(p, t.id, a.id);
    const i = ids.indexOf(a.id);
    assert.ok(KD.anhangInhaltOeffnen({ dateiSchluessel: k.schluessel, tresorId: t.id, eintragId: e, anhangId: a.id, inhalt: d.bytes }).equals(dateien[i]));
  }
  assert.ok((await herunterladen(p, t.id, ids[0])).bytes.equals(vorher), 'Datei unverändert');
  // alte Version danach abgewiesen
  assert.equal((await hochladen(p, t.id, e, uuid(), anhang(t, e, uuid(), Buffer.from('x')))).body.fehler, 'schluessel_veraltet');
});
