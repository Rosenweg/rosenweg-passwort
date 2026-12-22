// SPDX-License-Identifier: GPL-3.0-or-later
// Regressionstests der Nachprüfung (12/2026, zweite Runde) zum Tresor-Dienst:
// N4 (Admin-Schlüssel nie vom Server übernehmen), N5 (leere/zurückgerollte
// Ablage → Alarm), N7 (fremde Zugänge nur von gemerkten Konten). Die Angriffe
// sind die PoCs der Nachprüfung; vor dem Fix gelangen sie, jetzt scheitern sie.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { umgebung, uuid, DIENST_TOKEN, bestaetigungText } = require('./hilfe');
const K = require('./klient');
const KR = require('../lib/krypto');
const { dienst, speicherStand } = require('../lib/tresordienst');
const { bestaetigungNonce } = require('../lib/dienst');
const authentikLib = require('../lib/authentik');

const B = (x) => Buffer.from(x, 'base64');
const b64 = (b) => Buffer.from(b).toString('base64');

// authentik-Attrappe (eigenes Token des Dienstes)
const ak = { gruppen: ['technik', 'Präsident', 'verwaltung', 'stweg1-ausschuss', 'k1-gruppe', 'h2-gruppe', 'n-gruppe', 'n5-gruppe', 'n5r-gruppe', 'n7-gruppe', 'n4b-gruppe'], benutzer: [] };
async function holen(url) {
  const u = new URL(url);
  const json = (d) => ({ ok: true, status: 200, json: async () => d });
  if (u.pathname === '/api/v3/core/groups/') return json({ pagination: { next: 0 }, results: ak.gruppen.map((name, i) => ({ pk: `g${i}`, name })) });
  if (u.pathname === '/api/v3/core/users/') {
    return json({ pagination: { next: 0 }, results: ak.benutzer.map((b) => ({
      pk: b.uid, uid: b.uid, username: b.uid, name: b.uid, is_active: b.aktiv !== false, groups_obj: b.gruppen.map((g) => ({ name: g })),
    })) });
  }
  return { ok: false, status: 404, json: async () => ({}) };
}
const benutzer = (sub, gruppen) => {
  const b = ak.benutzer.find((x) => x.uid === sub);
  if (b) b.gruppen = gruppen;
  else ak.benutzer.push({ uid: sub, gruppen });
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

/** Wie «tresor-dienst einrichten», mit kleinen Argon2-Parametern. */
async function dienstEinrichten(api = u.dienstApi()) {
  const kontoId = KR.neueId();
  const geheimnis = Buffer.from(require('node:crypto').randomBytes(32));
  const konto = KR.kontoschluesselAus(geheimnis);
  const codeBytes = Buffer.from(require('node:crypto').randomBytes(16));
  const w = KR.wiederherstellungErstellen(konto, kontoId, codeBytes, { ops: 1, mem: 8 * 1024 * 1024 });
  const o = KR.oeffentlich(konto, kontoId);
  const r = await api.post('/dienst/konto', {
    id: kontoId, boxPublic: b64(o.box), signPublic: b64(o.sign), signatur: b64(o.signatur),
    wiederherstellung: { salz: b64(w.salz), ops: w.ops, mem: w.mem, umschlag: b64(w.umschlag) },
  });
  const log = { log() {}, warn() {}, error: (m) => process.env.DIENST_LOG && console.error(m) };
  const d = dienst({
    api, konto, kontoId, adminGruppen: ['technik', 'präsident'], log, lokal: speicherStand(),
    bindung: u.bindung, authentik: authentikLib.klient({ apiUrl: 'https://authentik.test', apiToken: 't', holen }),
  });
  return { d, kontoId, konto, o, code: KR.codeAus(codeBytes), r };
}

/** Admin bestätigt Schlüssel (wie die App): frisches ID-Token mit nonce, Signatur mit dem Kontoschlüssel. */
async function bestaetigen(admin, kontoId, { authTime, nonce, zweck = KR.ZWECK_DIENST } = {}) {
  const sk = (await admin.api.get(`/konten/${kontoId}/schluessel`)).body;
  const o = { kontoId, box: B(sk.boxPublic), sign: B(sk.signPublic), signatur: B(sk.signatur) };
  const signatur = admin.c.signieren(await bestaetigungText(u.pool, zweck, kontoId, admin.id, o.box, o.sign));
  const zufall = require('node:crypto').randomBytes(24).toString('base64url');
  const idToken = await u.idToken(admin.sub, { nonce: nonce ?? bestaetigungNonce(kontoId, o.box, o.sign, zufall), authTime });
  return admin.api.post(`/bestaetigungen/${kontoId}`, { signatur: b64(signatur), idToken, zufall });
}

/** Admin bestätigt die Kontoschlüssel von Mitgliedern (H2: ohne das kein Zugang vom Dienst). */
async function mitgliederBestaetigen(admin, ...personen) {
  for (const p of personen) {
    const r = await bestaetigen(admin, p.id, { zweck: KR.ZWECK_KONTO });
    assert.equal(r.status, 200, JSON.stringify(r.body));
  }
}

/** Neuer, bestätigter Dienst und ein verwalteter Tresor für [gruppe]. */
async function frischerDienst(admin, gruppe) {
  const { d, kontoId: dId } = await dienstEinrichten();
  assert.equal((await bestaetigen(admin, dId)).status, 200);
  // Dritte Prüfung (N4): kein Vertrauen beim ersten Mal – den ersten Admin am Dienst verankern.
  await d.adminManuellVerankern(admin.id, async () => true);
  const tId = uuid();
  assert.equal((await admin.api.post('/tresore', { id: tId, art: 'verwaltet', adGruppe: gruppe })).status, 201);
  return { d, dId, tId };
}

const mitglied = async (tId, kontoId) => (await u.pool.query('SELECT status FROM mitglied WHERE tresor_id=$1 AND konto_id=$2', [tId, kontoId])).rows[0];

test('N4: Server tauscht den Schlüssel eines zweiten Admins – Dienst übernimmt ihn nicht, untergeschobenes Konto bekommt keinen Zugang', async () => {
  const admin = await person('n-admin', ['technik']);
  const admin2 = await person('n-admin2', ['technik']);
  const anna = await person('n-anna', ['n-gruppe']);
  benutzer('n-dora', ['n-gruppe']);
  const { d, tId } = await frischerDienst(admin, 'n-gruppe');
  let e = await d.lauf();
  // Erster Lauf: nur der am Dienst verankerte Admin; admin2 wartet auf Bestätigung.
  assert.equal(d.ablage().admins['n-admin'].quelle, 'manuell', 'Admin per admin-verankern verankert');
  assert.equal(d.ablage().admins['n-admin2'], undefined, 'zweiter Admin nicht still übernommen');
  // admin bestätigt admin2 (Prüfcode verglichen) → admin2 verankert
  assert.equal((await bestaetigen(admin, admin2.id, { zweck: KR.ZWECK_KONTO })).status, 200);
  await mitgliederBestaetigen(admin, anna);
  e = await d.lauf();
  assert.equal(e.freigegeben, 1);
  const echt = d.ablage().admins['n-admin2'];
  assert.ok(echt, 'admin2 nach Bestätigung durch einen verankerten Admin verankert');

  // Angriff (PoC N4): Server tauscht admin2s Schlüssel und legt ein Konto für dora an
  const fake = KR.kontoschluesselAus(Buffer.from(require('node:crypto').randomBytes(32)));
  const fo = KR.oeffentlich(fake, admin2.id);
  await u.pool.query('UPDATE konto SET box_public=$2, sign_public=$3, schluessel_signatur=$4 WHERE id=$1', [admin2.id, fo.box, fo.sign, fo.signatur]);
  const dora = KR.kontoschluesselAus(Buffer.from(require('node:crypto').randomBytes(32)));
  const doraId = KR.neueId();
  const dO = KR.oeffentlich(dora, doraId);
  await u.pool.query(
    `INSERT INTO konto (id, authentik_sub, name, box_public, sign_public, schluessel_signatur, wh_salz, wh_ops, wh_mem, wh_umschlag)
     VALUES ($1,'n-dora','Dora',$2,$3,$4,$5,3,67108864,$6)`,
    [doraId, dO.box, dO.sign, dO.signatur, Buffer.alloc(16), Buffer.alloc(80)]);
  e = await d.lauf();
  assert.deepEqual([e.wartet, e.ohneBindung], [[], ['Dora']]);
  assert.deepEqual(d.ablage().admins['n-admin2'], echt, 'verankerter Admin-Schlüssel nie überschrieben');
  assert.equal(d.ablage().admins['n-admin2'].sign === fo.sign.toString('hex'), false);
  // Sechste Prüfung: Einen verankerten Admin-Schlüssel ersetzt nur «admin-verankern --ersetzen» am
  // Dienst – keine Anfrage, sondern ALARM, solange der Server einen anderen liefert.
  assert.ok(e.alarme.includes('admin_schluessel_abweichend:n-admin2'), JSON.stringify(e.alarme));
  // Server «bestätigt» doras Schlüssel mit dem gefälschten admin2-Schlüssel (und fälscht «angefragt»)
  const sig = KR.schluesselBestaetigen(fake, admin2.id, dO, KR.ZWECK_KONTO);
  await u.pool.query('UPDATE bestaetigung SET bestaetigt = now(), bestaetigt_von = $2, signatur = $3, angefragt = now() WHERE konto_id = $1', [doraId, admin2.id, sig]);
  e = await d.lauf();
  assert.notEqual((await mitglied(tId, doraId))?.status, 'aktiv', 'kein Zugang für das untergeschobene Konto');
  // … und die gefälschte Bestätigung wurde zurückgesetzt (neu angefragt)
  const { rows: [bd] } = await u.pool.query('SELECT bestaetigt FROM bestaetigung WHERE konto_id = $1', [doraId]);
  assert.equal(bd.bestaetigt, null);
});

test('N4: Bestätigung ohne eigene Anfrage des Dienstes und von nicht verankertem Admin zählt nicht', async () => {
  const admin = await person('n4b-admin', ['technik']);
  const neu = await person('n4b-neu', ['technik']);
  const eva = await person('n4b-eva', ['n4b-gruppe']);
  const { d, tId } = await frischerDienst(admin, 'n4b-gruppe');
  await d.lauf();
  // neu (Admin laut authentik, aber nicht verankert) bestätigt eva: zählt nicht
  assert.equal((await bestaetigen(neu, eva.id, { zweck: KR.ZWECK_KONTO })).status, 200);
  let e = await d.lauf();
  assert.notEqual((await mitglied(tId, eva.id))?.status, 'aktiv');
  assert.deepEqual(e.wartet, ['Person n4b-eva']);
  // Der verankerte Admin bestätigt: jetzt gilt es
  await mitgliederBestaetigen(admin, eva);
  e = await d.lauf();
  assert.equal((await mitglied(tId, eva.id)).status, 'aktiv');
});

test('N5: leere Dienst-Ablage – Alarm, nichts neu gelernt, keine Zugänge; erst «ablage-annehmen» löst ihn', async () => {
  const admin = await person('n5-admin', ['technik']);
  const anna = await person('n5-anna', ['n5-gruppe']);
  const bert = await person('n5-bert', ['n5-gruppe']);
  const { d, tId } = await frischerDienst(admin, 'n5-gruppe');
  await d.lauf();
  await mitgliederBestaetigen(admin, anna);
  await d.lauf();
  const vorher = JSON.stringify(d.ablage().freigegeben);
  assert.ok(Object.keys(d.ablage().freigegeben).length > 0);
  const { rows: [k] } = await u.pool.query("SELECT id, ablage_version FROM konto WHERE art='dienst' AND ersetzt_durch IS NULL ORDER BY erstellt DESC LIMIT 1");
  await u.pool.query('UPDATE konto SET ablage_umschlag = NULL WHERE id = $1', [k.id]);
  await mitgliederBestaetigen(admin, bert);
  let e = await d.lauf();
  assert.equal(e.status, 'ablage_alarm');
  assert.equal(d.alarm(), 'leer');
  assert.equal(JSON.stringify(d.ablage().freigegeben), vorher, 'nichts vergessen');
  assert.notEqual((await mitglied(tId, bert.id))?.status, 'aktiv', 'keine Zugänge während des Alarms');
  const { rows: [nachher] } = await u.pool.query('SELECT ablage_umschlag FROM konto WHERE id = $1', [k.id]);
  assert.equal(nachher.ablage_umschlag, null, 'kein stilles Neuanlegen');
  e = await d.lauf();
  assert.equal(e.status, 'ablage_alarm', 'bleibt angehalten');
  // Bewusst annehmen (am Dienst): danach läuft er wieder, lernt aber neu (Bestätigung nötig)
  await d.ablageAnnehmen();
  e = await d.lauf();
  assert.equal(e.status, 'bestaetigt');
});

test('N5: ältere Dienst-Ablage (Rollback) – Alarm', async () => {
  const admin = await person('n5r-admin', ['technik']);
  const anna = await person('n5r-anna', ['n5r-gruppe']);
  const { d } = await frischerDienst(admin, 'n5r-gruppe');
  await d.lauf();
  const { rows: [k] } = await u.pool.query("SELECT id, ablage_version, ablage_umschlag FROM konto WHERE art='dienst' AND ersetzt_durch IS NULL ORDER BY erstellt DESC LIMIT 1");
  await mitgliederBestaetigen(admin, anna);
  await d.lauf();
  const { rows: [k2] } = await u.pool.query('SELECT ablage_version FROM konto WHERE id = $1', [k.id]);
  assert.ok(k2.ablage_version > k.ablage_version);
  await u.pool.query('UPDATE konto SET ablage_version = $2, ablage_umschlag = $3 WHERE id = $1', [k.id, k.ablage_version, k.ablage_umschlag]);
  const e = await d.lauf();
  assert.deepEqual([e.status, d.alarm()], ['ablage_alarm', 'zurueck']);
});

test('N7: Zugang des Dienstes von einem Konto, dem er nie Zugang gab, wird nicht angenommen', async () => {
  const admin = await person('n7-admin', ['technik']);
  const eve = await person('n7-eve', ['n7-gruppe']); // in der AD-Gruppe, vom Dienst nie freigegeben
  const { d, dId, tId } = await frischerDienst(admin, 'n7-gruppe');
  await d.lauf();
  const { rows: [t0] } = await u.pool.query('SELECT schluessel_version FROM tresor WHERE id = $1', [tId]);
  // Server: eigener Tresorschlüssel, «von eve» an den Dienst versiegelt (eve mit Server-Schlüssel)
  const sk = (await admin.api.get(`/konten/${dId}/schluessel`)).body;
  const dOeff = { kontoId: dId, box: B(sk.boxPublic), sign: B(sk.signPublic), signatur: B(sk.signatur) };
  const z = KR.zugangErstellen({ tresorId: tId, version: t0.schluessel_version, schluessel: KR.neuerSchluessel(), fuer: dOeff, von: eve.c.konto });
  await u.pool.query('UPDATE mitglied SET zugang_versiegelt=$3, zugang_signatur=$4, zugang_von=$5, zugang_bindung=$6 WHERE tresor_id=$1 AND konto_id=$2',
    [tId, dId, z.versiegelt, z.signatur, eve.id, z.bindung]);
  const e2 = await d.lauf();
  assert.ok(e2.ohneZugang.includes('n7-gruppe'), 'Zugang von eve nicht angenommen');
  assert.equal(e2.gewechselt, 0);
  const { rows: [t1] } = await u.pool.query('SELECT schluessel_version FROM tresor WHERE id = $1', [tId]);
  assert.equal(t1.schluessel_version, t0.schluessel_version);
});
