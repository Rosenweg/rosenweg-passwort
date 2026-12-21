// SPDX-License-Identifier: GPL-3.0-or-later
// Signale an die Geräte (Etappe 3d): Strom (SSE) mit Karte, FCM-Token und
// Zustell-Kennung am Gerät, Signale bei Einträgen, Mitgliedschaft, Freigabe
// und Bestätigung – immer ohne Inhalte.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { umgebung, uuid } = require('./hilfe');
const K = require('./klient');
const { fcmSender, tokenTot } = require('../lib/fcm');
const { mqttMelder } = require('../lib/zustellung');

let u;
test.before(async () => { u = await umgebung(); });
test.after(async () => { await u?.ende(); });

const warten = (ms) => new Promise((r) => setTimeout(r, ms));

/** Wartet, bis bedingung() etwas liefert (Signale kommen nach COMMIT und kurzem Sammeln). */
async function bis(bedingung, ms = 3000) {
  const ende = Date.now() + ms;
  for (;;) {
    const x = await bedingung();
    if (x) return x;
    if (Date.now() > ende) throw new Error('Zeit abgelaufen');
    await warten(25);
  }
}

async function person(sub, opt = {}) {
  const c = await K.neuerClient();
  const api = await u.als(sub, opt);
  const r = await api.post('/konto', c.einrichtung);
  assert.equal(r.status, 201, JSON.stringify(r.body));
  return { c, api, id: c.kontoId, geraet: c.einrichtung.geraet.id };
}

/** Strom öffnen (wie EventSource) und Ereignisse sammeln. */
async function strom(api) {
  const k = await api.post('/signale/karte');
  assert.equal(k.status, 200);
  assert.equal(k.body.gueltigSekunden, 60);
  const ab = new AbortController();
  const r = await fetch(`${u.basis}/signale?karte=${k.body.karte}`, { signal: ab.signal });
  assert.equal(r.status, 200);
  assert.match(r.headers.get('content-type'), /^text\/event-stream/);
  const ereignisse = [];
  const leser = r.body.getReader();
  let rest = '';
  (async () => {
    try {
      for (;;) {
        const { value, done } = await leser.read();
        if (done) break;
        rest += Buffer.from(value).toString('utf8');
        let i;
        while ((i = rest.indexOf('\n\n')) >= 0) {
          const block = rest.slice(0, i);
          rest = rest.slice(i + 2);
          const e = /^event: (.*)$/m.exec(block)?.[1];
          const d = /^data: (.*)$/m.exec(block)?.[1];
          if (e && d) ereignisse.push({ e, d: JSON.parse(d) });
        }
      }
    } catch {
      // abgebrochen
    }
  })();
  await bis(() => ereignisse.some((x) => x.e === 'bereit'));
  return { ereignisse, karte: k.body.karte, zu: () => ab.abort(), signale: () => ereignisse.filter((x) => x.e === 'signal').map((x) => x.d) };
}

async function eintragAnlegen(p) {
  const id = uuid();
  const r = await p.api.post(`/tresore/${p.c.tresorId}/eintraege`, { id, umschlag: p.c.eintrag(id, { titel: 'Geheimer Titel' }), schluesselVersion: 1 });
  assert.equal(r.status, 201);
  return r.body;
}

test('Strom: nur mit Karte, Karte nur einmal, Signal bei neuem Eintrag nur an Mitglieder', async () => {
  const a = await person('sig-a');
  const b = await person('sig-b');
  assert.equal((await fetch(`${u.basis}/signale`)).status, 401);
  assert.equal((await fetch(`${u.basis}/signale?karte=${'x'.repeat(43)}`)).status, 401);
  const sa = await strom(a.api);
  const sb = await strom(b.api);
  // Dieselbe Karte nochmals: abgelehnt
  assert.equal((await fetch(`${u.basis}/signale?karte=${sa.karte}`)).status, 401);
  assert.equal(sa.ereignisse.find((x) => x.e === 'bereit').d.konto, a.id);

  const e = await eintragAnlegen(a);
  const s = await bis(() => sa.signale().find((x) => x.art === 'eintraege'));
  assert.equal(s.tresor, a.c.tresorId);
  assert.equal(s.stand, e.aenderung);
  assert.equal(s.konto, a.id);
  assert.equal(s.app, 'ch.rosenweg4303.passwort');
  assert.ok(s.version > 0);
  // Keine Inhalte: nur diese Felder
  assert.deepEqual(Object.keys(s).sort(), ['app', 'art', 'konto', 'stand', 'tresor', 'version']);
  await warten(300);
  assert.equal(sb.signale().filter((x) => x.tresor === a.c.tresorId).length, 0, 'fremdes Konto bekommt nichts');
  sa.zu();
  sb.zu();
});

test('Karte nur mit eingerichtetem Konto', async () => {
  const ohne = await u.als('sig-ohne-konto');
  assert.equal((await ohne.post('/signale/karte')).status, 409);
});

test('Ändern und Papierkorb geben Signale mit steigendem Stand; viele Änderungen einer Transaktion nur eines', async () => {
  const a = await person('sig-c');
  const sa = await strom(a.api);
  const e = await eintragAnlegen(a);
  await bis(() => sa.signale().find((x) => x.stand === e.aenderung));
  const d = await a.api.del(`/tresore/${a.c.tresorId}/eintraege/${e.id}?basisVersion=1`);
  assert.equal(d.status, 200);
  await bis(() => sa.signale().find((x) => x.stand === d.body.aenderung));

  const e2 = await eintragAnlegen(a);
  await bis(() => sa.signale().find((x) => x.stand === e2.aenderung));
  const vorher = sa.signale().length;
  // Zwei Einträge in einer Transaktion (wie ein Schlüsselwechsel): ein Signal.
  const c = await u.pool.connect();
  await c.query('BEGIN');
  await c.query("UPDATE eintrag SET aenderung = nextval('aenderung_seq') WHERE tresor_id = $1", [a.c.tresorId]);
  await c.query('COMMIT');
  c.release();
  await bis(() => sa.signale().length > vorher);
  await warten(300);
  assert.equal(sa.signale().length, vorher + 1);
  sa.zu();
});

test('Zustellung: FCM-Token und Thema an das eigene App-Gerät, sonst 400/404', async () => {
  const a = await person('sig-d');
  const b = await person('sig-e');
  const token = 'fcm-token-' + 'a'.repeat(40);
  const thema = 'zustellung/42/ch.rosenweg4303.passwort';
  assert.equal((await a.api.put(`/geraete/${a.geraet}/zustellung`, { fcmToken: 'kurz', thema: null })).status, 400);
  assert.equal((await a.api.put(`/geraete/${a.geraet}/zustellung`, { fcmToken: null, thema: 'zustellung/42/ch.rosenweg4303.clock' })).status, 400);
  assert.equal((await a.api.put(`/geraete/${a.geraet}/zustellung`, { fcmToken: null, thema: 'zustellung/#' })).status, 400);
  assert.equal((await b.api.put(`/geraete/${a.geraet}/zustellung`, { fcmToken: token, thema })).status, 404, 'fremdes Gerät');
  assert.equal((await a.api.put(`/geraete/${uuid()}/zustellung`, { fcmToken: token, thema })).status, 404);
  const r = await a.api.put(`/geraete/${a.geraet}/zustellung`, { fcmToken: token, thema });
  assert.equal(r.status, 200);
  assert.deepEqual(r.body, { ok: true, fcm: true, mqtt: true });

  const fcmVorher = u.gesendet.fcm.length;
  const mqttVorher = u.gesendet.mqtt.length;
  const e = await eintragAnlegen(a);
  const f = await bis(() => u.gesendet.fcm.slice(fcmVorher).find((x) => x.token === token && x.daten.art === 'eintraege' && x.daten.stand === e.aenderung));
  assert.equal(f.daten.art, 'eintraege');
  assert.equal(f.daten.konto, a.id);
  assert.equal(f.dringend, false);
  const m = await bis(() => u.gesendet.mqtt.slice(mqttVorher).find((x) => x.thema === thema && x.daten.art === 'eintraege' && x.daten.stand === e.aenderung));
  assert.equal(m.daten.tresor, a.c.tresorId);

  // Dasselbe Token an einem anderen Gerät: wandert dorthin (eine Installation)
  const { rows } = await u.pool.query('SELECT fcm_token, zustell_thema FROM geraet WHERE id = $1', [a.geraet]);
  assert.equal(rows[0].fcm_token, token);
  assert.equal(rows[0].zustell_thema, thema);

  // Totes Token: vergessen
  u.fcm.tote.add(token);
  await eintragAnlegen(a);
  await bis(async () => (await u.pool.query('SELECT fcm_token FROM geraet WHERE id = $1', [a.geraet])).rows[0].fcm_token === null);
  u.fcm.tote.delete(token);

  // Abmelden der Zustellung
  assert.equal((await a.api.put(`/geraete/${a.geraet}/zustellung`, { fcmToken: null, thema: null })).status, 200);
  // Gerät entfernen nimmt Token und Thema mit
  await a.api.put(`/geraete/${a.geraet}/zustellung`, { fcmToken: token, thema });
  assert.equal((await a.api.del(`/geraete/${a.geraet}`)).status, 200);
  assert.equal((await u.pool.query('SELECT count(*)::int AS n FROM geraet WHERE fcm_token = $1', [token])).rows[0].n, 0);
});

test('Freigabe-Anfrage eines neuen Geräts: «Freigabe wartet» (dringend), danach offen 0', async () => {
  const a = await person('sig-f');
  const token = 'fcm-token-' + 'f'.repeat(40);
  await a.api.put(`/geraete/${a.geraet}/zustellung`, { fcmToken: token, thema: null });
  const sa = await strom(a.api);
  const id = uuid();
  assert.equal((await a.api.post('/freigaben', { id, kommitment: a.c.b64(Buffer.alloc(32, 7)), name: 'Neuer Laptop' })).status, 201);
  const s = await bis(() => sa.signale().find((x) => x.art === 'freigabe' && x.offen === 1));
  assert.deepEqual(Object.keys(s).sort(), ['app', 'art', 'konto', 'offen', 'version']);
  const f = await bis(() => u.gesendet.fcm.find((x) => x.token === token && x.daten.art === 'freigabe' && x.daten.offen === 1));
  assert.equal(f.dringend, true);
  assert.equal((await a.api.del(`/freigaben/${id}`)).status, 200);
  await bis(() => sa.signale().find((x) => x.art === 'freigabe' && x.offen === 0));
  sa.zu();
});

test('Mitgliedschaft: Hinzufügen meldet allen, Entfernen dem Entfernten «tresore»', async () => {
  const admin = await person('sig-admin', { gruppen: ['technik'] });
  const b = await person('sig-g');
  const tId = uuid();
  const schl = admin.c.s.randombytes_buf(32);
  const z = admin.c.zugang(tId, 1, schl, admin.c.ich);
  assert.equal((await admin.api.post('/tresore', { id: tId, art: 'eigen', name: admin.c.name(tId, 1, schl, 'Gruppe'), zugang: { versiegelt: z.versiegelt, signatur: z.signatur } })).status, 201);
  const sb = await strom(b.api);
  const sa = await strom(admin.api);
  assert.equal((await admin.api.post(`/tresore/${tId}/mitglieder`, { kontoId: b.id, rolle: 'bearbeiten' })).status, 201);
  await bis(() => sb.signale().find((x) => x.art === 'tresor' && x.tresor === tId));
  await bis(() => sa.signale().find((x) => x.art === 'tresor' && x.tresor === tId));
  // Wartende bekommen keine Eintrags-Signale
  const id = uuid();
  assert.equal((await admin.api.post(`/tresore/${tId}/eintraege`, { id, umschlag: admin.c.eintragMit(tId, schl, 1, id, { titel: 'x' }), schluesselVersion: 1 })).status, 201);
  await bis(() => sa.signale().find((x) => x.art === 'eintraege' && x.tresor === tId));
  assert.equal(sb.signale().filter((x) => x.art === 'eintraege').length, 0);
  assert.equal((await admin.api.del(`/tresore/${tId}/mitglieder/${b.id}`)).status, 200);
  await bis(() => sb.signale().find((x) => x.art === 'tresore'));
  sa.zu();
  sb.zu();
});

test('Bestätigung: Admins bekommen den Zähler offener Bestätigungen', async () => {
  const admin = await person('sig-admin2', { gruppen: ['technik'] });
  const jemand = await person('sig-h');
  // /ich merkt sich, wer Admin ist
  assert.equal((await admin.api.get('/ich')).body.nutzer.admin, true);
  assert.equal((await jemand.api.get('/ich')).body.nutzer.admin, false);
  const sa = await strom(admin.api);
  const sj = await strom(jemand.api);
  await u.pool.query("INSERT INTO bestaetigung (konto_id, zweck, grund) VALUES ($1, 'konto', 'test')", [jemand.id]);
  const s = await bis(() => sa.signale().find((x) => x.art === 'bestaetigung' && x.offen >= 1));
  assert.ok(s.offen >= 1);
  // Das betroffene Konto erfährt nur, dass sich etwas getan hat (ohne Zähler)
  const j = await bis(() => sj.signale().find((x) => x.art === 'bestaetigung'));
  assert.equal(j.offen, undefined);
  sa.zu();
  sj.zu();
});

test('Konfiguration nennt die Wege; Ströme je Konto begrenzt', async () => {
  const j = await (await fetch(`${u.basis}/konfiguration`)).json();
  assert.deepEqual(j.signale, { strom: true, fcm: true, mqtt: true });
  const a = await person('sig-i');
  const vorher = u.signale.stroeme;
  const liste = [];
  for (let i = 0; i < 12; i++) liste.push(await strom(a.api));
  await warten(100);
  assert.equal(u.signale.stroeme - vorher, 10);
  for (const s of liste) s.zu();
});

test('FCM: ohne Schlüssel aus; sendet HTTP v1 mit Datennachricht; tote Tokens', async () => {
  assert.equal(fcmSender({ datei: '' }).aktiv, false);
  assert.equal(fcmSender({ datei: '/gibt/es/nicht.json' }).aktiv, false);
  const os = require('node:os');
  const fs = require('node:fs');
  const path = require('node:path');
  const { generateKeyPairSync } = require('node:crypto');
  const { privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const datei = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'pw-fcm-')), 'k.json');
  fs.writeFileSync(datei, JSON.stringify({
    project_id: 'rosenweg-4303', client_email: 'x@rosenweg-4303.iam.gserviceaccount.com',
    private_key: privateKey.export({ type: 'pkcs8', format: 'pem' }), token_uri: 'https://oauth2.test/token',
  }));
  const aufrufe = [];
  const holen = async (url, opt) => {
    aufrufe.push({ url, opt });
    if (url === 'https://oauth2.test/token') return { ok: true, status: 200, json: async () => ({ access_token: 'zugang', expires_in: 3600 }) };
    const m = JSON.parse(opt.body).message;
    if (m.token === 'tot') return { ok: false, status: 404, json: async () => ({ error: { status: 'NOT_FOUND', details: [{ errorCode: 'UNREGISTERED' }] } }) };
    return { ok: true, status: 200, json: async () => ({ name: 'x' }) };
  };
  const f = fcmSender({ datei, holen, log: { warn() {} } });
  assert.equal(f.aktiv, true);
  assert.deepEqual(await f.senden('gut', { art: 'freigabe', offen: 1 }, { dringend: true }), { ok: true, tot: false });
  const send = aufrufe.find((a) => a.url.includes('/messages:send'));
  assert.equal(send.url, 'https://fcm.googleapis.com/v1/projects/rosenweg-4303/messages:send');
  assert.equal(send.opt.headers.Authorization, 'Bearer zugang');
  const msg = JSON.parse(send.opt.body).message;
  assert.deepEqual(msg.data, { art: 'freigabe', offen: '1' });
  assert.equal(msg.android.priority, 'high');
  assert.equal(msg.notification, undefined, 'nur Datennachricht');
  assert.deepEqual(await f.senden('tot', { art: 'eintraege' }), { ok: false, tot: true });
  // Token für OAuth nur einmal geholt
  assert.equal(aufrufe.filter((a) => a.url === 'https://oauth2.test/token').length, 1);
  assert.equal(tokenTot(400, { error: { status: 'INVALID_ARGUMENT' } }), true);
  assert.equal(tokenTot(500, {}), false);
});

test('MQTT: ohne Adresse aus; meldet retained QoS 1 nur an gültige Themen', async () => {
  assert.equal(mqttMelder({ url: '' }).aktiv, false);
  const gesendet = [];
  let optionen;
  const attrappe = (url, o) => {
    optionen = { url, ...o };
    return {
      on() {},
      publish: (t, p, o2, cb) => { gesendet.push({ t, p: JSON.parse(p), o2 }); cb?.(); },
      end: (_a, _b, cb) => cb(),
    };
  };
  const m = mqttMelder({ url: 'mqtts://broker.test:8883', benutzer: 'passwort', passwort: 'geheim', verbinden: attrappe, log: { log() {}, warn() {} } });
  assert.equal(m.aktiv, true);
  assert.equal(optionen.username, 'passwort');
  assert.equal(m.melden('zustellung/7/ch.rosenweg4303.passwort', { art: 'tresor' }), true);
  assert.equal(m.melden('zustellung/7/ch.rosenweg4303.clock', { art: 'tresor' }), false);
  assert.equal(m.melden('zustellung/+/ch.rosenweg4303.passwort', { art: 'tresor' }), false);
  assert.deepEqual(gesendet, [{ t: 'zustellung/7/ch.rosenweg4303.passwort', p: { art: 'tresor' }, o2: { qos: 1, retain: true } }]);
  await m.stoppen();
});
