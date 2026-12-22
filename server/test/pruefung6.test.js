// SPDX-License-Identifier: GPL-3.0-or-later
//
// Sechste Prüfung 12/2026: PoCs der Prüfung (S1, S1b, S2) mit umgedrehter Erwartung, dazu die
// Bindung Konto → Person durch authentik (lib/bindung.js) und die «stillen Zustände».
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { umgebung, uuid, bestaetigungText, ISSUER } = require('./hilfe');
const K = require('./klient');
const KR = require('../lib/krypto');
const { dienst, speicherStand, ApiFehler, alarmZustand } = require('../lib/tresordienst');
const { bestaetigungNonce } = require('../lib/dienst');
const { bindungNonce, bindungPruefer, BindungFehler } = require('../lib/bindung');
const authentikLib = require('../lib/authentik');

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

async function person(sub, gruppen = [], opt = {}) {
  const c = await K.neuerClient();
  const api = await u.als(sub, { ...(gruppen.length ? { gruppen } : {}), ...opt });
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
    holenRoh: async (p) => (h.holenRoh ? h.holenRoh(p, () => echt.holenRoh(p)) : echt.holenRoh(p)),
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
  const d = dienst({ api, konto, kontoId, adminGruppen: ['technik'], log, lokal: speicherStand(), bindung: u.bindung,
    authentik: authentikLib.klient({ apiUrl: 'https://authentik.test', apiToken: 't', holen }) });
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
const hatAlarm = (e, art) => e.alarme.some((x) => x.startsWith(`${art}:`) || x === art);

/** Grund + Tresor mit bestätigten, freigegebenen Personen. */
async function aufbau(prefix, gruppe, namen, h) {
  const g = await grund(prefix, h);
  const leute = {};
  for (const n of namen) leute[n] = await person(`${prefix}-${n}`, [gruppe]);
  const t = await tresor(g.admin, gruppe);
  await g.d.lauf();
  for (const n of namen) await bestaetigen(g.admin, leute[n].id, KR.ZWECK_KONTO);
  await g.d.lauf();
  for (const n of namen) assert.equal((await zugangVon(t, leute[n].id))?.status, 'aktiv', n);
  return { ...g, t, ...leute };
}
async function ablageAendern(x, f) {
  const a = await x.echt.get('/konto/ablage');
  const j = KR.ablageEntschluesseln(x.konto, x.kontoId, a.version, B(a.umschlag));
  f(j);
  await x.echt.put('/konto/ablage', { basisVersion: a.version, umschlag: b64(KR.ablageVerschluesseln(x.konto, x.kontoId, a.version + 1, j)) });
}

// ───── S1: Der Server ordnet Mallorys Konto Victors sub zu ─────

test('S1 (behoben): Server lügt über den sub – Bindung zeigt Mallory, kein Zugang, kein Pin, ALARM', async () => {
  const h = {};
  const x = await aufbau('s1', 'r2', ['victor'], h);
  const mallory = await person('s1-mallory', ['r1']); // nie in r2
  const victorPin = { ...x.d.ablage().freigegeben['s1-victor'] };
  const fang = [];
  h.get = (p, j) => {
    if (p === '/dienst/stand') {
      for (const k of j.konten) if (k.id === mallory.id) k.sub = 's1-victor';
      if (h.bestaetigung) j.bestaetigungen = [...j.bestaetigungen.filter((b) => b.kontoId !== mallory.id), h.bestaetigung];
    }
    return j;
  };
  h.post = (p, b, weiter) => {
    if (p === `/dienst/tresore/${x.t}/mitglieder` && b.kontoId === mallory.id) { fang.push(b); return {}; }
    if (p === '/dienst/bestaetigungen' && b.kontoId === mallory.id) return {};
    return weiter();
  };
  let e = await x.d.lauf();
  assert.ok(hatAlarm(e, 'sub_abweichend'), JSON.stringify(e.alarme));
  assert.ok(alarmZustand(e));
  assert.equal(x.d.ablage().anfragen[mallory.id], undefined, 'für Mallorys Konto (als Victor) nicht angefragt');
  // Selbst wenn ein Admin (alte App) den sub des Servers signiert: nichts.
  const sk = (await x.admin.api.get(`/konten/${mallory.id}/schluessel`)).body;
  const sig = x.admin.c.signieren(KR.kontoBestaetigungText(mallory.id, x.admin.id, 's1-victor', B(sk.boxPublic), B(sk.signPublic)));
  h.bestaetigung = { kontoId: mallory.id, bestaetigt: new Date().toISOString(), signatur: b64(sig), vonKonto: x.admin.id, widerrufen: null };
  e = await x.d.lauf();
  assert.equal(fang.find((b) => b.zugang), undefined, 'kein Zugang für Mallory');
  assert.deepEqual(x.d.ablage().freigegeben['s1-victor'], victorPin, 'Victors Pin unverändert');
  assert.ok(hatAlarm(e, 'sub_abweichend'));
  assert.equal((await zugangVon(x.t, x.victor.id))?.status, 'aktiv', 'Victor behält seinen Zugang');
});

test('S1 (behoben): Konto ohne Bindung (alte App) – Server-sub zählt nicht, wartet nur', async () => {
  const h = {};
  const x = await aufbau('s1o', 'r9', ['victor'], h);
  const mallory = await person('s1o-mallory', ['r1'], { ohneBindung: true });
  const fang = [];
  h.get = (p, j) => {
    if (p === '/dienst/stand') {
      for (const k of j.konten) if (k.id === mallory.id) k.sub = 's1o-victor';
      if (h.bestaetigung) j.bestaetigungen = [...j.bestaetigungen.filter((b) => b.kontoId !== mallory.id), h.bestaetigung];
    }
    return j;
  };
  h.post = (p, b, weiter) => {
    if (p === `/dienst/tresore/${x.t}/mitglieder` && b.kontoId === mallory.id) { fang.push(b); return {}; }
    if (p === '/dienst/bestaetigungen' && b.kontoId === mallory.id) return {};
    return weiter();
  };
  let e = await x.d.lauf();
  assert.deepEqual(e.ohneBindung, [(await u.pool.query('SELECT name FROM konto WHERE id=$1', [mallory.id])).rows[0].name]);
  const sk = (await x.admin.api.get(`/konten/${mallory.id}/schluessel`)).body;
  const sig = x.admin.c.signieren(KR.kontoBestaetigungText(mallory.id, x.admin.id, 's1o-victor', B(sk.boxPublic), B(sk.signPublic)));
  h.bestaetigung = { kontoId: mallory.id, bestaetigt: new Date().toISOString(), signatur: b64(sig), vonKonto: x.admin.id, widerrufen: null };
  e = await x.d.lauf();
  assert.equal(fang.find((b) => b.zugang), undefined, 'kein Zugang ohne Bindung');
  assert.equal(x.d.ablage().freigegeben['s1o-victor'].kontoId, x.victor.id, 'Victors Pin unverändert');
});

test('S1b (behoben): Server lügt über den sub eines Admins – Anker bleibt, ALARM', async () => {
  const h = {};
  const g = await grund('s1b', h);
  const a2 = await person('s1b-admin2', ['technik']);
  await g.d.adminManuellVerankern(a2.id, async () => true);
  const mallory = await person('s1b-mallory', []);
  h.get = (p, j) => {
    if (p === '/dienst/stand') {
      for (const k of j.konten) if (k.id === mallory.id) k.sub = 's1b-admin2';
      if (h.bestaetigung) j.bestaetigungen = [...j.bestaetigungen.filter((b) => b.kontoId !== mallory.id), h.bestaetigung];
    }
    return j;
  };
  h.post = (p, b, weiter) => (p === '/dienst/bestaetigungen' && b.kontoId === mallory.id ? {} : weiter());
  await g.d.lauf();
  assert.equal(g.d.ablage().anfragen[mallory.id], undefined, 'nicht angefragt');
  const sk = (await g.admin.api.get(`/konten/${mallory.id}/schluessel`)).body;
  const sig = g.admin.c.signieren(KR.kontoBestaetigungText(mallory.id, g.admin.id, 's1b-admin2', B(sk.boxPublic), B(sk.signPublic)));
  h.bestaetigung = { kontoId: mallory.id, bestaetigt: new Date().toISOString(), signatur: b64(sig), vonKonto: g.admin.id, widerrufen: null };
  const e = await g.d.lauf();
  assert.equal(g.d.ablage().admins['s1b-admin2'].kontoId, a2.id, 'Anker von admin2 unverändert');
  assert.ok(hatAlarm(e, 'sub_abweichend'), JSON.stringify(e.alarme));
  // Auch am Dienst lässt sich Mallorys Konto nicht als admin2 verankern.
  await assert.rejects(g.d.adminManuellVerankern(mallory.id, async () => true, { ersetzen: true }), /anderen sub/);
});

test('Admin-Anker: zurückgesetztes Admin-Konto nur am Dienst ersetzbar, bis dahin ALARM', async () => {
  const h = {};
  const g = await grund('aa', h);
  const a2 = await person('aa-admin2', ['technik']);
  await g.d.adminManuellVerankern(a2.id, async () => true);
  // admin2 setzt das Konto zurück (frische Anmeldung, neue Schlüssel, Bindung).
  const c2 = await K.neuerClient();
  const frisch = await u.zuruecksetzenFrisch('aa-admin2');
  const r = await a2.api.post('/konto/zuruecksetzen', { ...c2.einrichtung, bestaetigung: 'ZURÜCKSETZEN', ...frisch });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  let e = await g.d.lauf();
  assert.ok(hatAlarm(e, 'admin_schluessel_abweichend'), JSON.stringify(e.alarme));
  // Ein anderer verankerter Admin bestätigt das neue Konto: ersetzt den Anker NICHT.
  const neu = { ...a2, c: c2, id: c2.kontoId };
  e = await g.d.lauf();
  assert.equal(g.d.ablage().admins['aa-admin2'].kontoId, a2.id, 'Anker nicht über Bestätigung ersetzt');
  assert.ok(hatAlarm(e, 'admin_schluessel_abweichend'), 'ALARM dauerhaft');
  // Am Dienst mit --ersetzen: geht (Bindung zeigt admin2).
  let gefragt = null;
  const v = await g.d.adminManuellVerankern(neu.id, async (a) => { gefragt = a; return true; }, { ersetzen: true });
  assert.ok(v.verankert);
  assert.equal(gefragt.ausToken, true);
  assert.equal(gefragt.benutzername, 'aa-admin2');
  e = await g.d.lauf();
  assert.ok(!hatAlarm(e, 'admin_schluessel_abweichend'), JSON.stringify(e.alarme));
});

// ───── S2: Gruppe aus dem unsignierten Tresornamen ─────

test('S2 (behoben): Übergang – Name und Server sagen r4, gemerkte Konten sind in r3: nichts übernommen', async () => {
  const h = {};
  const x = await aufbau('s2', 'r3', ['anna'], h);
  const eve = await person('s2-eve', ['r4']);
  const t4 = await tresor(x.admin, 'r4');
  await x.d.lauf();
  await bestaetigen(x.admin, eve.id, KR.ZWECK_KONTO);
  await x.d.lauf();
  assert.equal((await zugangVon(t4, eve.id))?.status, 'aktiv', 'eve hat Pin (über r4)');
  await ablageAendern(x, (j) => { delete j.tresore[x.t].gruppe; }); // Ablage von vor #34
  const za = await zugangVon(x.t, x.anna.id);
  const v = za.schluessel_version;
  const annaSchl = schlVon(x.anna, x.t, za, x.o);
  const name = b64(KR.tresornameVerschluesseln(Buffer.from(annaSchl), x.t, v, 'r4'));
  const fang = [];
  h.get = (p, j) => {
    if (p === '/dienst/stand' || p === '/tresore') for (const t of j.tresore) if (t.id === x.t) { t.adGruppe = 'r4'; if (p === '/tresore') t.name = name; }
    return j;
  };
  h.post = (p, b, weiter) => {
    if (p === `/dienst/tresore/${x.t}/mitglieder` && b.kontoId === eve.id) { fang.push(b); return {}; }
    return weiter();
  };
  const e = await x.d.lauf();
  assert.equal(x.d.ablage().tresore[x.t].gruppe, undefined, 'Gruppe nicht übernommen');
  assert.ok(hatAlarm(e, 'gruppe_unklar'), JSON.stringify(e.alarme));
  assert.equal(fang.find((b) => b.zugang), undefined, 'eve bekommt keinen Zugang zum r3-Tresor');
  assert.equal((await zugangVon(x.t, x.anna.id))?.status, 'aktiv', 'anna bleibt drin');
});

test('S2: Übernahme nur, wenn alle gemerkten Konten in der Gruppe sind – dann ALARM bis gruppe-bestaetigen', async () => {
  const h = {};
  const x = await aufbau('s2b', 'r5', ['anna'], h);
  await ablageAendern(x, (j) => { delete j.tresore[x.t].gruppe; });
  let e = await x.d.lauf();
  assert.equal(x.d.ablage().tresore[x.t].gruppe, 'r5');
  assert.ok(hatAlarm(e, 'gruppe_uebernommen'), JSON.stringify(e.alarme));
  e = await x.d.lauf();
  assert.ok(hatAlarm(e, 'gruppe_uebernommen'), 'ALARM bleibt bis quittiert');
  let gezeigt = null;
  await x.d.gruppeBestaetigen(x.t, async (f) => { gezeigt = f; return 'r5'; });
  assert.equal(gezeigt.personen.length, 1);
  assert.deepEqual(gezeigt.personen[0].gruppen, ['r5']);
  assert.equal(gezeigt.uebernommen.gruppe, 'r5');
  e = await x.d.lauf();
  assert.ok(!hatAlarm(e, 'gruppe_uebernommen'), JSON.stringify(e.alarme));
  assert.ok(!alarmZustand(e), JSON.stringify(e));
});

// ───── Stille Zustände ─────

test('Ohne Admin-Anker: Healthcheck rot', async () => {
  const x = await dienstEinrichten({});
  const admin = await person('oa-admin', ['technik']);
  await bestaetigen(admin, x.kontoId, KR.ZWECK_DIENST);
  const e = await x.d.lauf();
  assert.equal(e.ohneAnker, true);
  assert.ok(alarmZustand(e));
});

test('Pin-Ersatz (Konto zurückgesetzt): mit Bindung + Bestätigung still (0.8.6); offener Ersatz ALARM bis ersatz-quittieren', async () => {
  const h = {};
  const x = await aufbau('pe', 'r6', ['bea'], h);
  const c2 = await K.neuerClient();
  // Siebte Prüfung: still nur mit einer Bindung, die nach der alten ausgestellt ist (iat in Sekunden).
  const bindung = await u.bindungToken('pe-bea', c2.kontoId, B(c2.einrichtung.boxPublic), B(c2.einrichtung.signPublic), { iat: Math.floor(Date.now() / 1000) + 1 });
  const r = await x.bea.api.post('/konto/zuruecksetzen', { ...c2.einrichtung, bindung, bestaetigung: 'ZURÜCKSETZEN', ...(await u.zuruecksetzenFrisch('pe-bea')) });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  await x.d.lauf();
  await bestaetigen(x.admin, c2.kontoId, KR.ZWECK_KONTO);
  let e = await x.d.lauf();
  assert.equal(x.d.ablage().freigegeben['pe-bea'].kontoId, c2.kontoId);
  assert.ok(!hatAlarm(e, 'pin_ersetzt'), JSON.stringify(e.alarme));
  // Ein Ersatz ohne Bindung/Bestätigung (Ablage von 0.8.5 oder anderer Weg): ALARM bis quittiert.
  await ablageAendern(x, (j) => { j.quittieren['pin:pe-bea'] = { alt: x.bea.id, neu: c2.kontoId, zeit: new Date().toISOString() }; });
  e = await x.d.lauf();
  assert.ok(hatAlarm(e, 'pin_ersetzt'), JSON.stringify(e.alarme));
  e = await x.d.lauf();
  assert.ok(hatAlarm(e, 'pin_ersetzt'), 'ALARM bleibt');
  assert.deepEqual((await x.d.ersatzListe()).map((y) => y.sub), ['pe-bea']);
  await x.d.ersatzQuittieren(['pe-bea']);
  e = await x.d.lauf();
  assert.ok(!hatAlarm(e, 'pin_ersetzt'), JSON.stringify(e.alarme));
});

test('Anhänge, die Lauf für Lauf «nicht gefunden» sind: nach 5 Läufen ALARM', async () => {
  const h = {};
  const x = await aufbau('an', 'r7', ['carl'], h);
  const za = await zugangVon(x.t, x.carl.id);
  const schl = Buffer.from(schlVon(x.carl, x.t, za, x.o));
  const eintragId = uuid();
  const anhangId = uuid();
  const a = KR.anhangErstellen({ schl, tresorId: x.t, version: za.schluessel_version, eintragId, anhangId, name: 'a.txt', typ: 'text/plain', datei: Buffer.from('hallo') });
  h.get = (p, j) => {
    if (p === '/dienst/stand') for (const t of j.tresore) if (t.id === x.t) t.anhaengeNeuVerschluesseln = 1;
    if (p === `/tresore/${x.t}/anhaenge`) {
      return { anhaenge: [{ id: anhangId, eintragId, schluesselVersion: za.schluessel_version, kopf: b64(a.kopf), neuVerschluesseln: true }] };
    }
    return j;
  };
  h.holenRoh = () => { throw new ApiFehler(404, { fehler: 'unbekannt' }, 'anhang'); };
  let e;
  for (let i = 1; i <= 5; i++) {
    e = await x.d.lauf();
    assert.equal(hatAlarm(e, 'anhaenge_404'), i >= 5, `Lauf ${i}: ${JSON.stringify(e.alarme)}`);
  }
  h.get = null;
  h.holenRoh = null;
  e = await x.d.lauf();
  assert.ok(!hatAlarm(e, 'anhaenge_404'));
});

// ───── Bindung: Server und Prüfer ─────

test('Bindung: Server prüft beim Anlegen, legt nach, liefert sie dem Dienst und der Admin-Liste', async () => {
  const c = await K.neuerClient();
  const api = await u.als('bi-a', { ohneBindung: true });
  const box = B(c.einrichtung.boxPublic);
  const sign = B(c.einrichtung.signPublic);
  // Token einer anderen Person bzw. für andere Schlüssel: abgelehnt.
  let r = await api.post('/konto', { ...c.einrichtung, bindung: await u.bindungToken('bi-b', c.kontoId, box, sign) });
  assert.equal(r.status, 403);
  assert.equal(r.body.fehler, 'bindung_ungueltig');
  r = await api.post('/konto', { ...c.einrichtung, bindung: await u.bindungToken('bi-a', c.kontoId, sign, box) });
  assert.equal(r.status, 403);
  r = await api.post('/konto', c.einrichtung);
  assert.equal(r.status, 201);
  assert.equal((await api.get('/ich')).body.konto.bindung, false);
  r = await api.post('/konto/bindung', { idToken: await u.bindungToken('bi-b', c.kontoId, box, sign) });
  assert.equal(r.status, 403);
  const tok = await u.bindungToken('bi-a', c.kontoId, box, sign);
  r = await api.post('/konto/bindung', { idToken: tok });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal((await api.get('/ich')).body.konto.bindung, true);
  const stand = await u.dienstApi().get('/dienst/stand').catch((f) => f.body);
  if (stand.konten) assert.equal(stand.konten.find((k) => k.id === c.kontoId).bindung, tok);
});

test('Bindung: Bestätigung einer Person ohne Bindung lehnt der Server ab (409 ohne_bindung)', async () => {
  const h = {};
  const g = await grund('ob', h);
  const p = await person('ob-p', ['r8'], { ohneBindung: true });
  await tresor(g.admin, 'r8');
  await g.d.lauf();
  const sk = (await g.admin.api.get(`/konten/${p.id}/schluessel`)).body;
  const signatur = g.admin.c.signieren(await bestaetigungText(u.pool, KR.ZWECK_KONTO, p.id, g.admin.id, B(sk.boxPublic), B(sk.signPublic)));
  const zufall = require('node:crypto').randomBytes(24).toString('base64url');
  const idToken = await u.idToken(g.admin.sub, { nonce: bestaetigungNonce(p.id, B(sk.boxPublic), B(sk.signPublic), zufall) });
  const r = await g.admin.api.post(`/bestaetigungen/${p.id}`, { signatur: b64(signatur), idToken, zufall });
  assert.equal(r.status, 409);
  assert.equal(r.body.fehler, 'ohne_bindung');
  const liste = (await g.admin.api.get('/bestaetigungen')).body.bestaetigungen;
  assert.equal(liste.find((b) => b.kontoId === p.id).bindung, null);
});

test('Bindung: Prüfer – Ablauf egal, iat in der Zukunft, Client, Aussteller, nonce, Schlüssel', async () => {
  const c = await K.neuerClient();
  const box = B(c.einrichtung.boxPublic);
  const sign = B(c.einrichtung.signPublic);
  const konto = { kontoId: c.kontoId, box, sign };
  const jetzt = Math.floor(Date.now() / 1000);
  // Abgelaufen (vor einem Jahr ausgestellt): gilt (Bindung, keine Sitzung).
  const alt = await u.bindungToken('pr-a', c.kontoId, box, sign, { iat: jetzt - 365 * 86400, exp: jetzt - 365 * 86400 + 300 });
  assert.equal((await u.bindung.pruefen(alt, konto)).sub, 'pr-a');
  const nein = async (tok, grundRe) => assert.rejects(u.bindung.pruefen(tok, konto), (f) => f instanceof BindungFehler && grundRe.test(f.message));
  await nein(await u.bindungToken('pr-a', c.kontoId, box, sign, { iat: jetzt + 3600 }), /iat_zukunft/);
  await nein(await u.bindungToken('pr-a', c.kontoId, box, sign, { aud: 'anderer' }), /client/);
  await nein(await u.bindungToken('pr-a', c.kontoId, box, sign, { iss: 'https://boese.test/application/o/passwort/' }), /issuer/);
  await nein(await u.bindungToken('pr-a', c.kontoId, box, sign, { nonce: bindungNonce(KR.neueId(), box, sign) }), /nonce/);
  const { generateKeyPair } = await import('jose');
  const fremd = (await generateKeyPair('RS256')).privateKey;
  await nein(await u.bindungToken('pr-a', c.kontoId, box, sign, { schl: fremd }), /signatur/);
  await nein(await u.bindungToken('dienst:tresor', c.kontoId, box, sign), /sub/);
  // Prüfer ohne passenden Schlüssel (anderes authentik): Signatur ungültig.
  const { createLocalJWKSet, exportJWK } = await import('jose');
  const fremdJwk = { ...(await exportJWK((await generateKeyPair('RS256')).publicKey)), kid: 'test', alg: 'RS256' };
  const anders = bindungPruefer({ issuer: ISSUER, clientId: 'passwort', jwks: createLocalJWKSet({ keys: [fremdJwk] }) });
  await assert.rejects(anders.pruefen(alt, konto), (f) => f instanceof BindungFehler && /signatur/.test(f.message));
  // nonce: BLAKE2b-512 über 'rwpw1|konto-bindung|<konto>|' ‖ box ‖ sign, base64url.
  assert.equal(bindungNonce(c.kontoId, box, sign).length, 86);
});
