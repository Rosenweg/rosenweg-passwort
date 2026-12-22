// SPDX-License-Identifier: GPL-3.0-or-later
//
// Fünfte Prüfung 12/2026 (docs/sicherheit.md): Regressionstests aus den PoCs A–F gegen
// 79188fb. Vor dem Fix gelangen die Angriffe; jetzt scheitern sie, und der Dienst meldet
// jeden Zustand, in dem er nicht arbeiten kann, als ALARM (Healthcheck rot).
//   A  Server etikettiert die AD-Gruppe eines bekannten Tresors um
//   B  dito, um einen Austritt zu verschweigen
//   C  Ablage-Speichern scheitert nach gelungenem Wechsel
//   D  Mitglied + Server schieben einen eigenen Schlüssel höherer Version unter
//   E  Server meldet den Dienst als nicht bestätigt
//   F  Server enthält dem Dienst seinen Zugang vor
// Dazu: Gruppe aus dem Tresornamen übernehmen, Erstzuordnung mit sub, zweifel-bestaetigen.
'use strict';
const S = '..';
const test = require('node:test');
const assert = require('node:assert/strict');
const { umgebung, uuid, bestaetigungText } = require('./hilfe');
const K = require('./klient');
const KR = require(`${S}/lib/krypto`);
const { dienst, speicherStand, ApiFehler, alarmZustand, zuVielUnlesbar } = require(`${S}/lib/tresordienst`);
const { bestaetigungNonce } = require(`${S}/lib/dienst`);
const authentikLib = require(`${S}/lib/authentik`);
const B = (x) => Buffer.from(x, 'base64');
const b64 = (b) => Buffer.from(b).toString('base64');

const ak = { gruppen: ['technik', 'r1', 'r2', 'r3', 'r4', 'r5', 'r6', 'r7', 'r8', 'r9', 'r10', 'r11', 'alle'], benutzer: [] };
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
const benutzer = (sub, gruppen) => {
  const b = ak.benutzer.find((x) => x.uid === sub);
  if (b) b.gruppen = gruppen; else ak.benutzer.push({ uid: sub, gruppen });
};
let u;
test.before(async () => { u = await umgebung(); await KR.laden(); });
test.after(async () => { await u?.ende(); });

async function person(sub, gruppen = []) {
  const c = await K.neuerClient();
  const api = await u.als(sub, gruppen.length ? { gruppen } : {});
  const r = await api.post('/konto', c.einrichtung);
  assert.equal(r.status, 201, JSON.stringify(r.body));
  benutzer(sub, gruppen);
  return { c, api, sub, id: c.kontoId };
}
function boeseApi(echt, h) {
  return {
    ...echt,
    get: async (p) => { const j = await echt.get(p); return h.get ? h.get(p, j) : j; },
    post: async (p, b) => (h.post ? h.post(p, b, () => echt.post(p, b)) : echt.post(p, b)),
    put: async (p, b) => (h.put ? h.put(p, b, () => echt.put(p, b)) : echt.put(p, b)),
    del: async (p, b) => (h.del ? h.del(p, b, () => echt.del(p, b)) : echt.del(p, b)),
  };
}
const logs = [];
async function dienstEinrichten(h) {
  const echt = u.dienstApi();
  const api = boeseApi(echt, h);
  const kontoId = KR.neueId();
  const konto = KR.kontoschluesselAus(Buffer.from(require('node:crypto').randomBytes(32)));
  const w = KR.wiederherstellungErstellen(konto, kontoId, Buffer.from(require('node:crypto').randomBytes(16)), { ops: 1, mem: 8 * 1024 * 1024 });
  const o = KR.oeffentlich(konto, kontoId);
  await echt.post('/dienst/konto', {
    id: kontoId, boxPublic: b64(o.box), signPublic: b64(o.sign), signatur: b64(o.signatur),
    wiederherstellung: { salz: b64(w.salz), ops: w.ops, mem: w.mem, umschlag: b64(w.umschlag) },
  });
  const log = { log: (m) => logs.push(['log', m]), warn: (m) => logs.push(['warn', m]), error: (m) => logs.push(['error', m]) };
  const d = dienst({ api, konto, kontoId, adminGruppen: ['technik'], log, lokal: speicherStand(),
    bindung: u.bindung, authentik: authentikLib.klient({ apiUrl: 'https://authentik.test', apiToken: 't', holen }) });
  return { d, kontoId, o, konto, echt };
}
async function bestaetigen(admin, kontoId, zweck) {
  const sk = (await admin.api.get(`/konten/${kontoId}/schluessel`)).body;
  const signatur = admin.c.signieren(await bestaetigungText(u.pool, zweck, kontoId, admin.id, B(sk.boxPublic), B(sk.signPublic)));
  const zufall = require('node:crypto').randomBytes(24).toString('base64url');
  const idToken = await u.idToken(admin.sub, { nonce: bestaetigungNonce(kontoId, B(sk.boxPublic), B(sk.signPublic), zufall) });
  const r = await admin.api.post(`/bestaetigungen/${kontoId}`, { signatur: b64(signatur), idToken, zufall });
  assert.equal(r.status, 200, JSON.stringify(r.body));
}
const zugangVon = async (tId, kontoId) => (await u.pool.query(
  'SELECT zugang_versiegelt, zugang_signatur, schluessel_version, status FROM mitglied WHERE tresor_id=$1 AND konto_id=$2', [tId, kontoId])).rows[0];
const tresorVersion = async (tId) => (await u.pool.query('SELECT schluessel_version FROM tresor WHERE id=$1', [tId])).rows[0].schluessel_version;
const schlVon = (p, tId, z, dO) => p.c.zugangOeffnen(tId, { versiegelt: b64(z.zugang_versiegelt), signatur: b64(z.zugang_signatur), version: z.schluessel_version }, b64(dO.sign));

async function grund(prefix, h) {
  const admin = await person(`${prefix}-admin`, ['technik']);
  const x = await dienstEinrichten(h);
  await bestaetigen(admin, x.kontoId, KR.ZWECK_DIENST);
  await x.d.adminManuellVerankern(admin.id, async () => true);
  return { admin, ...x };
}
async function tresor(admin, gruppe) {
  const tId = uuid();
  assert.equal((await admin.api.post('/tresore', { id: tId, art: 'verwaltet', adGruppe: gruppe })).status, 201);
  return tId;
}

const fehlerLogs = () => logs.filter((l) => l[0] === 'error').map((l) => l[1]);
const hatAlarm = (e, art) => e.alarme.some((x) => x.startsWith(`${art}:`) || x === art);

/** Grund + Tresor mit bestätigten, freigegebenen Personen. */
async function aufbau(prefix, gruppe, namen, h, { weitereGruppen = [] } = {}) {
  const g = await grund(prefix, h);
  const leute = {};
  for (const n of namen) leute[n] = await person(`${prefix}-${n}`, [gruppe, ...weitereGruppen]);
  const t = await tresor(g.admin, gruppe);
  await g.d.lauf();
  for (const n of namen) await bestaetigen(g.admin, leute[n].id, KR.ZWECK_KONTO);
  await g.d.lauf();
  for (const n of namen) assert.equal((await zugangVon(t, leute[n].id))?.status, 'aktiv', n);
  return { ...g, t, ...leute };
}

test('A: Server etikettiert die AD-Gruppe eines bekannten Tresors um – keine Fremden, ALARM, Healthcheck rot', async () => {
  const h = {};
  const g = await grund('a', h);
  const anna = await person('a-anna', ['r1', 'alle']);
  const eve = await person('a-eve', ['alle']); // nie in r1
  const t1 = await tresor(g.admin, 'r1');
  const t2 = await tresor(g.admin, 'alle');
  await g.d.lauf();
  await bestaetigen(g.admin, anna.id, KR.ZWECK_KONTO);
  await bestaetigen(g.admin, eve.id, KR.ZWECK_KONTO);
  await g.d.lauf();
  assert.equal((await zugangVon(t1, anna.id)).status, 'aktiv');
  assert.equal((await zugangVon(t2, eve.id)).status, 'aktiv');
  assert.equal(g.d.ablage().tresore[t1].gruppe, 'r1', 'Gruppe beim Einrichten gemerkt');
  h.get = (p, j) => {
    if (p === '/dienst/stand' || p === '/tresore') for (const t of j.tresore) if (t.id === t1) t.adGruppe = 'alle';
    return j;
  };
  logs.length = 0;
  const e = await g.d.lauf();
  assert.equal(await zugangVon(t1, eve.id), undefined, 'eve bekommt nichts in t1');
  assert.ok(hatAlarm(e, 'gruppe_abweichend'), JSON.stringify(e.alarme));
  assert.ok(alarmZustand(e), 'Healthcheck rot');
  assert.ok(fehlerLogs().some((m) => m.includes('ALARM') && m.includes('gemerkt ist «r1»')));
  assert.equal(e.freigegeben, 0);
});

test('B: Austritt + Umetikettierung – ALARM statt Stille; mit der richtigen Gruppe folgt der Wechsel', async () => {
  const h = {};
  const x = await aufbau('b', 'r2', ['anna', 'mallory'], h, { weitereGruppen: ['alle'] });
  benutzer('b-mallory', ['alle']); // tritt aus r2 aus
  for (const falsch of ['alle', 'gibtsnicht']) {
    h.get = (p, j) => {
      if (p === '/dienst/stand' || p === '/tresore') for (const t of j.tresore) if (t.id === x.t) t.adGruppe = falsch;
      return j;
    };
    logs.length = 0;
    const e = await x.d.lauf();
    assert.ok(hatAlarm(e, 'gruppe_abweichend'), `${falsch}: ${JSON.stringify(e.alarme)}`);
    assert.ok(alarmZustand(e));
    assert.ok(fehlerLogs().length > 0, 'nicht still');
  }
  h.get = null;
  const e = await x.d.lauf();
  assert.equal(e.gewechselt, 1, JSON.stringify(e));
  assert.equal(await tresorVersion(x.t), 2);
  assert.equal(await zugangVon(x.t, x.mallory.id), undefined, 'mallory entfernt');
});

test('C: Ablage-Speichern scheitert nach gelungenem Wechsel – keine Freigabe mit dem alten Schlüssel', async () => {
  const h = {};
  const x = await aufbau('c', 'r3', ['anna', 'mallory'], h);
  const kMallory = schlVon(x.mallory, x.t, await zugangVon(x.t, x.mallory.id), x.o);
  const carl = await person('c-carl', ['r3']);
  await x.d.lauf();
  await bestaetigen(x.admin, carl.id, KR.ZWECK_KONTO);
  benutzer('c-mallory', []); // Austritt
  let putFehler = 1;
  const carlZugaenge = [];
  h.put = async (p, b, weiter) => {
    if (p === '/konto/ablage' && putFehler-- > 0) throw new ApiFehler(500, { fehler: 'kaputt' }, p);
    return weiter();
  };
  h.post = async (p, b, weiter) => {
    if (p === `/dienst/tresore/${x.t}/mitglieder` && b.kontoId === carl.id && b.zugang) carlZugaenge.push(b.zugang);
    return weiter();
  };
  logs.length = 0;
  const e = await x.d.lauf();
  assert.equal(await tresorVersion(x.t), 2, 'Wechsel beim Server gelungen');
  assert.deepEqual(carlZugaenge, [], 'in diesem Lauf keine Freigabe');
  assert.ok(hatAlarm(e, 'ablage_nicht_gespeichert'), JSON.stringify(e.alarme));
  assert.ok(!fehlerLogs().some((m) => m.includes('gescheitert')), 'Log sagt nicht «gescheitert»');
  assert.ok(fehlerLogs().some((m) => m.includes('gewechselt (Version 2), aber die Ablage ist nicht gespeichert')));
  assert.equal(x.d.ablage().tresore[x.t].version, 2, 'am Ende des Laufs nachgespeichert');
  // Nächster Lauf: carl bekommt Version 2 – nicht den Schlüssel, den mallory kennt.
  const e2 = await x.d.lauf();
  assert.equal(e2.freigegeben, 1, JSON.stringify(e2));
  const zc = await zugangVon(x.t, carl.id);
  assert.equal(zc.schluessel_version, 2);
  assert.ok(!Buffer.from(schlVon(carl, x.t, zc, x.o)).equals(Buffer.from(kMallory)));
  assert.equal(carlZugaenge.length, 1);
});

test('D: Mitglied + Server schieben einen eigenen Schlüssel höherer Version unter – abgelehnt, nichts verworfen', async () => {
  const h = {};
  const x = await aufbau('d', 'r4', ['anna', 'bob'], h);
  const kBob = schlVon(x.bob, x.t, await zugangVon(x.t, x.bob.id), x.o);
  const ids = [uuid(), uuid(), uuid()];
  for (const id of ids) {
    const r = await x.bob.api.post(`/tresore/${x.t}/eintraege`, { id, umschlag: x.bob.c.eintragMit(x.t, kBob, 1, id, { titel: `echt-${id}`, passwort: 'geheim' }), schluesselVersion: 1 });
    assert.equal(r.status, 201, JSON.stringify(r.body));
  }
  const Kp = Buffer.from(x.anna.c.s.randombytes_buf(32));
  const z = x.anna.c.zugang(x.t, 2, Kp, { kontoId: x.kontoId, boxPublic: b64(x.o.box) });
  let wechselBody = null;
  h.get = (p, j) => {
    if (p === '/tresore') for (const t of j.tresore) if (t.id === x.t) t.zugang = { versiegelt: z.versiegelt, signatur: z.signatur, version: 2, vonKonto: x.anna.id };
    if (p === '/dienst/stand') for (const t of j.tresore) if (t.id === x.t) t.schluesselVersion = 2;
    return j;
  };
  h.post = async (p, b, weiter) => {
    if (p === `/tresore/${x.t}/schluesselwechsel`) { wechselBody = b; return { zuAendern: [], ausgelassen: [] }; }
    return weiter();
  };
  logs.length = 0;
  const e = await x.d.lauf();
  assert.equal(wechselBody, null, 'kein Wechsel mit dem fremden Schlüssel');
  assert.ok(hatAlarm(e, 'fremder_schluessel'), JSON.stringify(e.alarme));
  assert.ok(alarmZustand(e));
  assert.equal(x.d.ablage().tresore[x.t].version, 1, 'gemerkter Schlüssel bleibt');
  const n = (await u.pool.query('SELECT count(*)::int AS n FROM eintrag WHERE tresor_id=$1 AND geloescht IS NULL', [x.t])).rows[0].n;
  assert.equal(n, 3, 'echte Einträge bleiben');
});

test('D2: Plausibilitätsgrenze – viel Unlesbares bricht den Wechsel ab, ein einzelnes Stück nicht', async () => {
  assert.equal(zuVielUnlesbar({ eintraege: [1, 1], verlauf: [0, 0], anhaenge: [0, 0] }), false, 'einzelnes Stück');
  assert.equal(zuVielUnlesbar({ eintraege: [1, 2], verlauf: [1, 1], anhaenge: [0, 0] }), false, 'P4-4');
  assert.equal(zuVielUnlesbar({ eintraege: [2, 2], verlauf: [0, 5], anhaenge: [0, 0] }), true, 'alle einer Sorte');
  assert.equal(zuVielUnlesbar({ eintraege: [4, 10], verlauf: [0, 0], anhaenge: [0, 0] }), true, '4 von 10');
  assert.equal(zuVielUnlesbar({ eintraege: [4, 100], verlauf: [0, 0], anhaenge: [0, 0] }), false, '4 von 100');
  assert.equal(zuVielUnlesbar({ eintraege: [3, 5], verlauf: [0, 0], anhaenge: [0, 0] }), false, '3 Stücke');
  // Im Dienst: drei unlesbare Einträge (Müll) in einem Tresor mit drei echten → mehr als 10 % und > 3? nein: 3.
  // Mit vier unlesbaren von acht bricht er ab.
  const h = {};
  const x = await aufbau('d2', 'r9', ['anna', 'mallory'], h);
  const kA = schlVon(x.anna, x.t, await zugangVon(x.t, x.anna.id), x.o);
  const muell = () => b64(Buffer.concat([Buffer.from([1]), Buffer.from(x.mallory.c.s.randombytes_buf(24 + 16 + 64))]));
  for (let i = 0; i < 4; i++) {
    const id = uuid();
    assert.equal((await x.anna.api.post(`/tresore/${x.t}/eintraege`, { id, umschlag: x.anna.c.eintragMit(x.t, kA, 1, id, { titel: 'echt' }), schluesselVersion: 1 })).status, 201);
    assert.equal((await x.mallory.api.post(`/tresore/${x.t}/eintraege`, { id: uuid(), umschlag: muell(), schluesselVersion: 1 })).status, 201);
  }
  benutzer('d2-mallory', []);
  logs.length = 0;
  const e = await x.d.lauf();
  assert.equal(e.gewechselt, 0);
  assert.ok(hatAlarm(e, 'wechsel_abgebrochen'), JSON.stringify(e.alarme));
  assert.ok(hatAlarm(e, 'wechsel_offen'));
  assert.equal(await tresorVersion(x.t), 1);
  assert.ok(fehlerLogs().some((m) => m.includes('nichts verworfen')));
});

test('E: Server meldet den Dienst als «nicht bestätigt» – ALARM je Lauf, Healthcheck rot', async () => {
  const h = {};
  const x = await aufbau('e', 'r5', ['anna', 'mallory'], h);
  benutzer('e-mallory', []);
  h.get = (p, j) => { if (p === '/dienst/stand') j.ich.bestaetigt = false; return j; };
  logs.length = 0;
  const e1 = await x.d.lauf();
  const e2 = await x.d.lauf();
  assert.equal(e1.status, 'wartet');
  assert.ok(hatAlarm(e1, 'dienst_wartet') && hatAlarm(e2, 'dienst_wartet'), 'je Lauf');
  assert.ok(alarmZustand(e1) && alarmZustand(e2));
  assert.equal(fehlerLogs().filter((m) => m.includes('nicht bestätigt')).length, 2);
  h.get = (p, j) => { if (p === '/dienst/stand') j.ich.widerrufen = new Date().toISOString(); return j; };
  // Seit der achten Prüfung (A1): ein unsignierter Widerruf gilt nicht, ist aber ALARM.
  const e3 = await x.d.lauf();
  assert.equal(e3.status, 'widerruf_ungueltig');
  assert.ok(hatAlarm(e3, 'widerruf_ungueltig') && alarmZustand(e3));
});

test('F: Server enthält dem Dienst seinen Zugang oder den Tresor vor – ALARM mit offenem Austritt', async () => {
  const h = {};
  const x = await aufbau('f', 'r6', ['anna', 'mallory'], h);
  benutzer('f-mallory', []);
  h.get = (p, j) => { if (p === '/tresore') j.tresore = j.tresore.filter((t) => t.id !== x.t); return j; };
  logs.length = 0;
  const e = await x.d.lauf();
  assert.equal(e.gewechselt, 0);
  assert.ok(hatAlarm(e, 'ohne_zugang'), JSON.stringify(e.alarme));
  assert.ok(alarmZustand(e));
  assert.ok(fehlerLogs().some((m) => m.includes('offene Austritte') && m.includes('f-mallory')), JSON.stringify(logs));
  // Tresor ganz weg aus /dienst/stand
  h.get = (p, j) => { if (p === '/dienst/stand' || p === '/tresore') j.tresore = j.tresore.filter((t) => t.id !== x.t); return j; };
  const e2 = await x.d.lauf();
  assert.ok(hatAlarm(e2, 'tresor_fehlt'), JSON.stringify(e2.alarme));
  // Wieder da: Wechsel nach dem Austritt
  h.get = null;
  const e3 = await x.d.lauf();
  assert.equal(e3.gewechselt, 1);
});

/** Ablage des Dienstes ändern, wie eine ältere Version sie geschrieben hätte. */
async function ablageAendern(x, f) {
  const a = await x.echt.get('/konto/ablage');
  const j = KR.ablageEntschluesseln(x.konto, x.kontoId, a.version, B(a.umschlag));
  f(j);
  await x.echt.put('/konto/ablage', { basisVersion: a.version, umschlag: b64(KR.ablageVerschluesseln(x.konto, x.kontoId, a.version + 1, j)) });
}

test('Übergang: Gruppe einmalig aus dem verschlüsselten Tresornamen; nicht eindeutig → ALARM und gruppe-bestaetigen', async () => {
  const h = {};
  const x = await aufbau('g', 'r7', ['anna'], h);
  await ablageAendern(x, (j) => { delete j.tresore[x.t].gruppe; });
  logs.length = 0;
  let e = await x.d.lauf();
  // Sechste Prüfung: Übernahme nur mit allen gemerkten Konten in der Gruppe, danach ALARM bis quittiert.
  assert.deepEqual(e.alarme, [`gruppe_uebernommen:${x.t}`]);
  assert.equal(x.d.ablage().tresore[x.t].gruppe, 'r7');
  assert.ok(logs.some(([, m]) => m.includes('aus dem verschlüsselten Tresornamen übernommen')), JSON.stringify(logs));
  // Nochmals ohne Gruppe, und der Server meldet eine andere: nicht übernehmen.
  await ablageAendern(x, (j) => { delete j.tresore[x.t].gruppe; });
  h.get = (p, j) => {
    if (p === '/dienst/stand' || p === '/tresore') for (const t of j.tresore) if (t.id === x.t) t.adGruppe = 'alle';
    return j;
  };
  e = await x.d.lauf();
  assert.ok(hatAlarm(e, 'gruppe_unklar'), JSON.stringify(e.alarme));
  assert.equal(x.d.ablage().tresore[x.t].gruppe, undefined);
  h.get = null;
  let gesehen = null;
  const r = await x.d.gruppeBestaetigen(x.t, async (info) => { gesehen = info; return 'R7'; });
  assert.equal(r.gruppe, 'r7');
  assert.equal(gesehen.name, 'r7', 'zeigt den entschlüsselten Namen');
  e = await x.d.lauf();
  assert.deepEqual(e.alarme, []);
  assert.equal(x.d.ablage().tresore[x.t].gruppe, 'r7');
  await assert.rejects(x.d.gruppeBestaetigen(x.t, async () => 'gibtsnicht'), /gibt es in authentik nicht/);
});

test('Gemerkte Gruppe fehlt in authentik – ALARM (Zweifel) statt übersprungen', async () => {
  const h = {};
  const x = await aufbau('ga', 'r8', ['anna'], h);
  ak.gruppen = ak.gruppen.filter((g) => g !== 'r8');
  try {
    const e = await x.d.lauf();
    assert.ok(hatAlarm(e, 'gruppe_fehlt'), JSON.stringify(e.alarme));
    assert.equal(e.gewechselt, 0);
  } finally {
    ak.gruppen.push('r8');
  }
});

test('Erstzuordnung: Bestätigung bindet den sub – der Server kann ein bestätigtes Konto nicht umhängen', async () => {
  const h = {};
  const x = await aufbau('z', 'r10', ['anna'], h);
  const neu = await person('z-neu', ['r10']);
  await x.d.lauf();
  // Alte Form (ohne sub) nimmt der Server nicht mehr an.
  const sk = (await x.admin.api.get(`/konten/${neu.id}/schluessel`)).body;
  const alt = x.admin.c.signieren(KR.signText(KR.ZWECK_KONTO, [neu.id, x.admin.id], B(sk.boxPublic), B(sk.signPublic)));
  const zufall = require('node:crypto').randomBytes(24).toString('base64url');
  const idToken = await u.idToken(x.admin.sub, { nonce: bestaetigungNonce(neu.id, B(sk.boxPublic), B(sk.signPublic), zufall) });
  const r = await x.admin.api.post(`/bestaetigungen/${neu.id}`, { signatur: b64(alt), idToken, zufall });
  assert.equal(r.status, 409);
  assert.equal(r.body.fehler, 'app_zu_alt');
  await bestaetigen(x.admin, neu.id, KR.ZWECK_KONTO); // mit sub «z-neu»
  // Server ordnet das bestätigte Konto anna zu (sie hat schon einen Pin): nicht übernehmen, ALARM.
  h.get = (p, j) => {
    if (p === '/dienst/stand') for (const k of j.konten) if (k.id === neu.id) k.sub = 'z-anna';
    return j;
  };
  logs.length = 0;
  const e = await x.d.lauf();
  assert.notEqual((await zugangVon(x.t, neu.id))?.status, 'aktiv');
  assert.equal(x.d.ablage().freigegeben['z-anna'].kontoId, x.anna.id, 'Pin von anna unverändert');
  // Sechste Prüfung: Die Bindung durch authentik nennt z-neu – der Server-sub zählt gar nicht.
  assert.ok(hatAlarm(e, 'sub_abweichend'), JSON.stringify(e.alarme));
  // Einer Person ohne Pin (in der Gruppe) zugeordnet: ebenfalls nichts.
  benutzer('z-frei', ['r10']);
  h.get = (p, j) => {
    if (p === '/dienst/stand') for (const k of j.konten) if (k.id === neu.id) k.sub = 'z-frei';
    return j;
  };
  await x.d.lauf();
  assert.notEqual((await zugangVon(x.t, neu.id))?.status, 'aktiv');
  assert.equal(x.d.ablage().freigegeben['z-frei'], undefined);
});

test('zweifel-bestaetigen: fehlt mehr als die Hälfte wirklich, wechselt der Dienst nach Bestätigung am Dienst', async () => {
  const h = {};
  const x = await aufbau('q', 'r11', ['anna', 'bea', 'carl', 'dora'], h);
  ak.benutzer = ak.benutzer.filter((b) => !['q-bea', 'q-carl', 'q-dora'].includes(b.uid));
  let e = await x.d.lauf();
  assert.equal(e.status, 'authentik_zweifel');
  assert.ok(alarmZustand(e));
  const z = await x.d.zweifelListe();
  assert.deepEqual(z.fehlen.map((f) => f.sub).sort(), ['q-bea', 'q-carl', 'q-dora']);
  await assert.rejects(x.d.zweifelBestaetigen(['q-anna']), /geändert/);
  await x.d.zweifelBestaetigen(z.fehlen.map((f) => f.sub));
  e = await x.d.lauf();
  assert.equal(e.status, 'bestaetigt');
  assert.equal(e.gewechselt, 1, JSON.stringify(e));
  assert.deepEqual(Object.values(x.d.ablage().tresore[x.t].konten), ['q-anna']);
  // Kommt jemand zurück, gilt er nicht mehr als ausgetreten bestätigt.
  benutzer('q-bea', ['r11']);
  await x.d.lauf();
  assert.equal(x.d.ablage().ausgetreten['q-bea'], undefined);
});
