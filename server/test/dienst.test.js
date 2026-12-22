// SPDX-License-Identifier: GPL-3.0-or-later
// Tresor-Dienst: verwaltete AD-Tresore, Bestätigung durch Admins (frische
// Anmeldung), automatische Freigabe, Austritt mit Schlüsselwechsel, geänderte
// Schlüssel nur mit Bestätigung, Widerruf, neuer Dienstschlüssel – jeweils
// auch mit Rechteverletzungen.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { umgebung, uuid, DIENST_TOKEN, bestaetigungText, widerrufen } = require('./hilfe');
const { signalWecker, sseLeser } = require('../lib/dienstsignale');
const K = require('./klient');
const KR = require('../lib/krypto');
const { dienst } = require('../lib/tresordienst');
const { bestaetigungNonce } = require('../lib/dienst');
const authentikLib = require('../lib/authentik');

const B = (x) => Buffer.from(x, 'base64');
const b64 = (b) => Buffer.from(b).toString('base64');

// authentik-Attrappe (eigenes Token des Dienstes)
const ak = { gruppen: ['technik', 'Präsident', 'verwaltung', 'stweg1-ausschuss', 'k1-gruppe', 'h2-gruppe'], benutzer: [] };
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
const geteilt = {};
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
    api, konto, kontoId, adminGruppen: ['technik', 'präsident'], log,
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

const tresorVon = async (p, id) => (await p.api.get('/tresore')).body.tresore.find((t) => t.id === id);

/** Zugang eines Mitglieds öffnen und die Kette prüfen: Admin-Schlüssel → Bestätigung → Dienstschlüssel → Zugang. */
async function oeffnen(p, tId) {
  const t = await tresorVon(p, tId);
  assert.equal(t.status, 'aktiv');
  const sk = (await p.api.get(`/konten/${t.zugang.vonKonto}/schluessel`)).body;
  assert.equal(sk.art, 'dienst');
  assert.ok(sk.bestaetigung?.bestaetigt && !sk.bestaetigung.widerrufen);
  const admin = (await p.api.get(`/konten/${sk.bestaetigung.vonKonto}/schluessel`)).body;
  const dOeff = { kontoId: sk.id, box: B(sk.boxPublic), sign: B(sk.signPublic), signatur: B(sk.signatur) };
  assert.ok(KR.bestaetigungPruefen({ kontoId: admin.id, sign: B(admin.signPublic) }, dOeff, B(sk.bestaetigung.signatur)), 'Kette');
  return { schl: p.c.zugangOeffnen(tId, t.zugang, sk.signPublic), version: t.zugang.version };
}

test('Anmeldung des Dienstes: eigenes Geheimnis, wenige Endpunkte, «dienst:» nicht über authentik', async () => {
  const falsch = u.dienstApi('falsches-geheimnis-falsches-geheimnis-0000');
  await assert.rejects(falsch.get('/dienst/konto'), (e) => e.status === 401);
  const api = u.dienstApi();
  await assert.rejects(api.get('/dienst/konto'), (e) => e.status === 404);
  await assert.rejects(api.post('/konto', {}), (e) => e.status === 403 && e.body.fehler === 'nicht_fuer_dienst');
  await assert.rejects(api.get('/protokoll'), (e) => e.status === 403);
  await assert.rejects(api.post(`/tresore/${uuid()}/eintraege`, {}), (e) => e.status === 403);
  const vortaeuschen = await u.als('dienst:tresor');
  assert.equal((await vortaeuschen.get('/ich')).status, 401, 'authentik-sub «dienst:…» ist gesperrt');
  const p = await person('dienst-normal');
  assert.equal((await p.api.get('/dienst/stand')).body.fehler, 'nur_dienst');
  assert.equal((await p.api.post('/dienst/konto', {})).status, 403);
});

test('Verwalteter Tresor: Bestätigen, automatische Freigabe, Rechte, Austritt mit Schlüsselwechsel', async () => {
  const admin = await person('v-admin', ['technik']);
  const anna = await person('v-anna', ['verwaltung']);
  const bert = await person('v-bert', ['verwaltung']);
  const clara = await person('v-clara', ['stweg1-ausschuss']);

  // Anlegen nur als Admin, eine AD-Gruppe nur einmal
  assert.equal((await anna.api.post('/tresore', { id: uuid(), art: 'verwaltet', adGruppe: 'verwaltung' })).status, 403);
  const tId = uuid();
  let r = await admin.api.post('/tresore', { id: tId, art: 'verwaltet', adGruppe: 'verwaltung' });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  assert.equal(r.body.dienst, false, 'noch kein Dienst');
  assert.equal((await admin.api.post('/tresore', { id: uuid(), art: 'verwaltet', adGruppe: 'Verwaltung' })).body.fehler, 'gruppe_vergeben');
  assert.equal(await tresorVon(admin, tId), undefined, 'der Admin wird nicht Mitglied');

  const { d, kontoId: dId, o: dOeff } = await dienstEinrichten();
  // Noch nicht bestätigt: der Dienst tut nichts
  let e = await d.lauf();
  assert.equal(e.status, 'wartet');
  await assert.rejects(u.dienstApi().post(`/dienst/tresore/${tId}/einrichten`, { name: 'x' }), (f) => f.body.fehler === 'dienst_nicht_bestaetigt');

  // Bestätigen: Admin offen sichtbar, nur frisch, nur mit passender nonce, nur Admins
  assert.equal((await admin.api.get('/ich')).body.nutzer.offeneBestaetigungen, 1);
  const liste = (await admin.api.get('/bestaetigungen')).body.bestaetigungen;
  assert.deepEqual(liste.map((b) => [b.kontoId, b.zweck]), [[dId, 'dienst']]);
  assert.equal(KR.pruefcode(B(liste[0].schluessel.boxPublic), B(liste[0].schluessel.signPublic)), d.pruefcode(), 'Prüfcode zum Vergleichen');
  assert.equal((await anna.api.get('/bestaetigungen')).status, 403);
  r = await bestaetigen(anna, dId);
  assert.equal(r.status, 403);
  r = await bestaetigen(admin, dId, { authTime: Math.floor(Date.now() / 1000) - 3600 });
  assert.deepEqual([r.status, r.body.grund], [403, 'nicht_frisch']);
  r = await bestaetigen(admin, dId, { nonce: 'andere-nonce' });
  assert.deepEqual([r.status, r.body.grund], [403, 'nonce']);
  r = await bestaetigen(admin, dId, { zweck: KR.ZWECK_KONTO });
  assert.equal(r.body.feld, 'signatur', 'falscher Zweck');
  r = await bestaetigen(admin, dId);
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal((await bestaetigen(admin, dId)).body.fehler, 'schon_bestaetigt');
  // Ohne verankerten Admin (dritte Prüfung, N4): kein Vertrauen beim ersten Mal, erst «admin-verankern».
  e = await d.lauf();
  assert.equal(e.ohneAnker, true);
  assert.equal(d.ablage().admins['v-admin'], undefined, 'bestätigender Admin nicht still verankert');
  const { rows: [{ n: anfragen }] } = await u.pool.query("SELECT count(*)::int AS n FROM bestaetigung WHERE zweck = 'konto' AND konto_id = ANY($1::uuid[])", [[anna.id, bert.id]]);
  assert.equal(anfragen, 0, 'ohne Anker fragt der Dienst nicht an');
  assert.deepEqual(await d.adminManuellVerankern(admin.id, async (x) => x.pruefcode === KR.pruefcode(B(admin.c.einrichtung.boxPublic), B(admin.c.einrichtung.signPublic))), { verankert: true });

  // Lauf: einrichten; AD-Mitglieder mit Konto warten auf die Bestätigung ihres Schlüssels (H2)
  e = await d.lauf();
  assert.equal(e.status, 'bestaetigt');
  assert.equal(e.eingerichtet, 0, 'schon im Lauf ohne Anker eingerichtet');
  assert.equal(e.freigegeben, 0);
  assert.deepEqual(e.wartet.sort(), ['Person v-anna', 'Person v-bert']);
  assert.equal((await tresorVon(anna, tId)).wartetAuf, 'admin');
  const offen = (await admin.api.get('/bestaetigungen')).body.bestaetigungen.filter((x) => !x.bestaetigt);
  assert.deepEqual(offen.map((x) => [x.kontoId, x.zweck, x.grund]).sort(), [[anna.id, 'konto', 'neues_mitglied'], [bert.id, 'konto', 'neues_mitglied']].sort());
  assert.equal((await admin.api.get('/ich')).body.nutzer.offeneBestaetigungen, 2);
  await mitgliederBestaetigen(admin, anna, bert);
  e = await d.lauf();
  assert.equal(e.freigegeben, 2);
  const a = await oeffnen(anna, tId);
  const b = await oeffnen(bert, tId);
  assert.ok(a.schl.equals(b.schl));
  assert.equal(await tresorVon(clara, tId), undefined);
  assert.equal(await tresorVon(admin, tId), undefined);
  const ta = await tresorVon(anna, tId);
  assert.deepEqual([ta.art, ta.adGruppe, ta.rolle], ['verwaltet', 'verwaltung', 'bearbeiten']);
  assert.equal(K.entschluesseln(await K.sodium(), a.schl, B(ta.name), K.zusatzdaten('tresorname', [tId, 1])).subarray(0, 10).toString(), 'verwaltung');
  r = await anna.api.get(`/tresore/${tId}/protokoll`);
  const auto = r.body.protokoll.filter((p) => p.aktion === 'automatisch_freigegeben');
  assert.deepEqual(auto.map((p) => p.details.konto).sort(), [anna.id, bert.id].sort());
  assert.ok(auto.every((p) => p.kontoId === dId), 'Freigabe durch den Dienst im Protokoll');
  assert.equal((await d.lauf()).freigegeben, 0, 'nichts doppelt');

  // Mitglieder arbeiten normal mit Einträgen, aber verwalten nichts
  const eId = uuid();
  r = await anna.api.post(`/tresore/${tId}/eintraege`, { id: eId, umschlag: anna.c.eintragMit(tId, a.schl, 1, eId, { titel: 'Kopierer' }), schluesselVersion: 1 });
  assert.equal(r.status, 201);
  // Anhang (Etappe 4b): beim Schlüsselwechsel des Dienstes wird nur sein Kopf neu verschlüsselt
  const aId = uuid();
  const anh = KR.anhangErstellen({ schl: Buffer.from(a.schl), tresorId: tId, version: 1, eintragId: eId, anhangId: aId, name: 'plan.pdf', typ: 'application/pdf', datei: Buffer.from('Kopierer-Code') });
  const kl = Buffer.alloc(4);
  kl.writeUInt32BE(anh.kopf.length);
  r = await fetch(`${u.basis}/tresore/${tId}/eintraege/${eId}/anhaenge/${aId}?schluesselVersion=1`, {
    method: 'POST', headers: { authorization: `Bearer ${await u.token(anna.sub)}` }, body: Buffer.concat([kl, anh.kopf, anh.inhalt]),
  });
  assert.equal(r.status, 201);
  for (const [m, p, body] of [
    ['post', `/tresore/${tId}/mitglieder`, { kontoId: clara.id }],
    ['put', `/tresore/${tId}/mitglieder/${bert.id}`, { rolle: 'lesen' }],
    ['del', `/tresore/${tId}/mitglieder/${bert.id}`],
    ['del', `/tresore/${tId}/mitglieder/${anna.id}`],
    ['put', `/tresore/${tId}/name`, { schluesselVersion: 1, name: anna.c.name(tId, 1, a.schl, 'x') }],
    ['put', `/tresore/${tId}/ad-gruppe`, { adGruppe: null }],
    ['post', `/tresore/${tId}/schluesselwechsel`, { basisVersion: 1, name: anna.c.name(tId, 2, a.schl, 'x'), zugaenge: [], eintraege: [] }],
    ['post', `/tresore/${tId}/freischalten`, { schluesselVersion: 1, zugaenge: [anna.c.zugang(tId, 1, a.schl, clara.c.ich)] }],
  ]) {
    r = await anna.api[m](p, body);
    assert.ok([403, 409].includes(r.status), `${m} ${p}: ${r.status}`);
  }
  // Der Dienst darf nicht in fremde Tresore wechseln
  await assert.rejects(u.dienstApi().post(`/tresore/${anna.c.tresorId}/schluesselwechsel`, { basisVersion: 1 }), (f) => f.status === 404);

  // bert verlässt die AD-Gruppe → entfernt, Schlüsselwechsel, Hinweis an anna
  benutzer(bert.sub, []);
  e = await d.lauf();
  assert.deepEqual([e.entfernt, e.gewechselt, e.neuVerschluesselt], [1, 1, 1]);
  assert.equal(await tresorVon(bert, tId), undefined);
  const a2 = await oeffnen(anna, tId);
  assert.equal(a2.version, 2);
  const { body: { eintraege } } = await anna.api.get(`/tresore/${tId}/eintraege`);
  assert.equal(anna.c.eintragLesenMit(tId, a2.schl, 2, eId, eintraege[0].umschlag).titel, 'Kopierer');
  const { body: { anhaenge } } = await anna.api.get(`/tresore/${tId}/anhaenge`);
  // Nach dem Entfernen hat der Dienst den Anhang gleich mit neuem Dateischlüssel ersetzt.
  assert.equal(anhaenge.length, 1);
  assert.notEqual(anhaenge[0].id, aId, 'neuer Anhang');
  assert.equal(anhaenge[0].neuVerschluesseln, false);
  const kopf2 = KR.anhangKopfOeffnen({ schl: Buffer.from(a2.schl), tresorId: tId, version: 2, eintragId: eId, anhangId: anhaenge[0].id, kopf: B(anhaenge[0].kopf) });
  assert.deepEqual([anhaenge[0].schluesselVersion, kopf2.name], [2, 'plan.pdf']);
  assert.ok(!kopf2.schluessel.equals(anh.dateiSchluessel), 'neuer Dateischlüssel');
  r = await fetch(`${u.basis}/tresore/${tId}/anhaenge/${anhaenge[0].id}`, { headers: { authorization: `Bearer ${await u.token(anna.sub)}` } });
  const inhalt2 = Buffer.from(await r.arrayBuffer());
  assert.equal(KR.anhangInhaltOeffnen({ dateiSchluessel: kopf2.schluessel, tresorId: tId, eintragId: eId, anhangId: anhaenge[0].id, inhalt: inhalt2 }).toString(), 'Kopierer-Code');
  r = await fetch(`${u.basis}/tresore/${tId}/anhaenge/${aId}`, { headers: { authorization: `Bearer ${await u.token(anna.sub)}` } });
  assert.equal(r.status, 404, 'altes Chiffrat beim Server gelöscht');
  const h = (await anna.api.get('/hinweise')).body.hinweise;
  assert.equal(h.length, 1);
  assert.deepEqual([h[0].art, h[0].tresorId, h[0].details.eintraege, h[0].details.entfernt], ['passwoerter_aendern', tId, [eId], ['Person v-bert']]);
  assert.equal((await bert.api.del(`/hinweise/${h[0].id}`)).status, 404, 'fremde Hinweise nicht');
  assert.equal((await anna.api.del(`/hinweise/${h[0].id}`)).status, 200);
  assert.deepEqual((await anna.api.get('/hinweise')).body.hinweise, []);
  e = await d.lauf();
  assert.deepEqual([e.gewechselt, e.neuVerschluesselt], [0, 0]);

  // Geänderter Schlüssel: bert kommt mit zurückgesetztem Konto zurück → wartet auf Admin
  benutzer(bert.sub, ['verwaltung']);
  e = await d.lauf();
  assert.equal(e.freigegeben, 1, 'bert ist mit seinem bekannten Schlüssel wieder dabei');
  const bertNeu = await K.neuerClient();
  r = await bert.api.post('/konto/zuruecksetzen', { ...bertNeu.einrichtung, bestaetigung: 'ZURÜCKSETZEN', ...await u.zuruecksetzenFrisch(bert.sub) });
  assert.equal(r.status, 201);
  const bert2 = { c: bertNeu, api: bert.api, sub: bert.sub, id: bertNeu.kontoId };
  e = await d.lauf();
  assert.deepEqual(e.wartet, ['Person v-bert']);
  assert.equal(e.freigegeben, 0);
  assert.equal(e.gewechselt, 1, 'altes Konto weg → Schlüsselwechsel');
  assert.deepEqual([(await tresorVon(bert2, tId)).status, (await tresorVon(bert2, tId)).wartetAuf], ['ausstehend', 'admin']);
  assert.equal((await admin.api.get('/ich')).body.nutzer.offeneBestaetigungen, 1);
  // Betroffene Person (auch wenn sie Admin wäre) darf nicht selbst bestätigen
  const bertAlsAdmin = { ...bert2, api: await u.als(bert.sub, { gruppen: ['technik'] }) };
  assert.equal((await bestaetigen(bertAlsAdmin, bert2.id, { zweck: KR.ZWECK_KONTO })).body.fehler, 'selbst');

  // Ein Admin, dessen Schlüssel der Dienst erst nach der Anfrage kennt, zählt nicht
  const neuAdmin = await person('v-neu-admin', ['technik']);
  await d.lauf();
  r = await bestaetigen(neuAdmin, bert2.id, { zweck: KR.ZWECK_KONTO });
  assert.equal(r.status, 200);
  e = await d.lauf();
  assert.deepEqual(e.wartet, ['Person v-bert'], 'Admin-Schlüssel zu neu → neu anfragen');
  assert.equal((await tresorVon(bert2, tId)).wartetAuf, 'admin');
  // Der bekannte Admin bestätigt → freigegeben
  r = await bestaetigen(admin, bert2.id, { zweck: KR.ZWECK_KONTO });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  e = await d.lauf();
  assert.equal(e.freigegeben, 1);
  await oeffnen(bert2, tId);
  r = await anna.api.get(`/tresore/${tId}/protokoll`);
  assert.equal(r.body.protokoll.find((p) => p.aktion === 'automatisch_freigegeben' && p.details.konto === bert2.id).details.grund, 'bestaetigt');
  assert.ok(r.body.protokoll.some((p) => p.aktion === 'schluessel_bestaetigt' && p.details.konto === bert2.id));

  // Neue Person in der Gruppe (noch nie freigegeben) → erst nach der Bestätigung
  const dora = await person('v-dora', ['verwaltung']);
  e = await d.lauf();
  assert.deepEqual([e.freigegeben, e.wartet], [0, ['Person v-dora']]);
  await mitgliederBestaetigen(admin, dora);
  e = await d.lauf();
  assert.equal(e.freigegeben, 1);
  await oeffnen(dora, tId);
  void dOeff;
  Object.assign(geteilt, { anna, tId });
});

test('Widerruf und neuer Dienstschlüssel: Mitglieder schalten den neuen Dienst frei', async () => {
  const admin = await person('w-admin', ['technik']);
  const eva = await person('w-eva', ['stweg1-ausschuss']);
  // Der Dienst aus dem vorigen Test läuft weiter: Schlüssel aus der Ablage
  const tId = uuid();
  assert.equal((await admin.api.post('/tresore', { id: tId, art: 'verwaltet', adGruppe: 'stweg1-ausschuss' })).body.dienst, true);
  // neuer Dienst (Schlüssel verloren): ersetzt den alten
  const alt = (await u.dienstApi().get('/dienst/konto')).kontoId;
  const { d, kontoId: neu } = await dienstEinrichten();
  assert.notEqual(neu, alt);
  const altSk = (await admin.api.get(`/konten/${alt}/schluessel`)).body;
  assert.ok(altSk.ersetzt && altSk.bestaetigung.widerrufen, 'alter Dienst ersetzt und widerrufen');
  // Der alte Dienst ist aus allen verwalteten Tresoren entfernt, der neue wartet
  const { rows } = await u.pool.query(
    "SELECT m.konto_id, m.status FROM mitglied m JOIN tresor t ON t.id = m.tresor_id WHERE t.art = 'verwaltet' AND m.quelle = 'dienst'");
  assert.ok(rows.every((x) => x.konto_id === neu && x.status === 'ausstehend'));
  assert.equal((await d.lauf()).status, 'wartet');
  assert.equal((await bestaetigen(admin, neu)).status, 200);
  await d.adminManuellVerankern(admin.id, async () => true);

  // Neuer Tresor: der neue Dienst richtet ein; eva wartet auf die Bestätigung
  let e = await d.lauf();
  assert.equal(e.eingerichtet, 1);
  assert.ok(e.ohneZugang.includes('verwaltung'), 'im alten Tresor wartet der Dienst auf ein Mitglied');
  assert.deepEqual(e.wartet.sort(), ['Person v-clara', 'Person w-eva'], 'clara aus dem vorigen Test ist auch in der Gruppe');
  await mitgliederBestaetigen(admin, eva);
  e = await d.lauf();
  assert.equal(e.freigegeben, 1);
  await oeffnen(eva, tId);

  // In «verwaltung» schaltet ein Mitglied (anna) den bestätigten neuen Dienst frei (die App macht das automatisch).
  const { anna, tId: tV } = geteilt;
  const t = await tresorVon(anna, tV);
  assert.equal(t.wechselNoetig, true, 'der alte Dienstschlüssel muss raus');
  const schl = anna.c.zugangOeffnen(tV, t.zugang, altSk.signPublic);
  const st = (await anna.api.get('/dienst/status')).body.dienst;
  assert.equal(st.kontoId, neu);
  // «signatur» ist die Selbstsignatur (wirft sonst), nicht die des Admins
  KR.oeffentlichePruefen({ kontoId: neu, box: B(st.boxPublic), sign: B(st.signPublic), signatur: B(st.signatur) });
  let r = await anna.api.post(`/tresore/${tV}/freischalten`, {
    schluesselVersion: t.zugang.version, zugaenge: [anna.c.zugang(tV, t.zugang.version, schl, { kontoId: neu, boxPublic: st.boxPublic })],
  });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  // N7: Den Zugang von anna nimmt der neue Dienst erst an, wenn ein verankerter Admin annas
  // Schlüssel bestätigt hat (er kennt sie noch nicht); bis dahin fragt er an.
  e = await d.lauf();
  assert.equal(e.gewechselt, 0, 'Zugang von einem unbekannten Mitglied nicht angenommen');
  assert.ok(e.ohneZugang.includes('verwaltung'), JSON.stringify(e));
  const offenAnna = (await admin.api.get('/bestaetigungen')).body.bestaetigungen.find((x) => x.kontoId === anna.id && !x.bestaetigt);
  assert.ok(offenAnna, 'der Dienst bittet um die Bestätigung von annas Schlüssel');
  await mitgliederBestaetigen(admin, anna);
  e = await d.lauf();
  assert.equal(e.gewechselt, 1, 'Zugang von einem bestätigten Mitglied → sofort neuer Schlüssel vom Dienst');
  assert.ok(e.freigegeben >= 1);
  const a3 = await oeffnen(anna, tV);
  assert.equal(a3.version, t.zugang.version + 1);
  assert.equal((await tresorVon(anna, tV)).zugang.vonKonto, neu);

  // Widerruf: danach tut der Dienst nichts mehr
  assert.equal((await eva.api.post(`/bestaetigungen/${neu}/widerrufen`)).status, 403, 'nur Admins');
  // Achte Prüfung (A1): nur mit frischer Anmeldung und Signatur
  assert.equal((await admin.api.post(`/bestaetigungen/${neu}/widerrufen`)).status, 409, 'ältere App');
  const w = await widerrufen(u, admin, neu);
  assert.equal(w.status, 200, JSON.stringify(w.body));
  e = await d.lauf();
  assert.equal(e.status, 'widerrufen');
  assert.ok((await admin.api.get(`/konten/${neu}/schluessel`)).body.bestaetigung.widerrufen);
  await assert.rejects(u.dienstApi().post(`/dienst/tresore/${tId}/mitglieder`, { kontoId: admin.id }), (f) => f.body.fehler === 'dienst_nicht_bestaetigt');
  void r;
});

test('Wiederherstellen mit dem Code vom Papier ergibt dieselben Schlüssel', async () => {
  const api = u.dienstApi();
  await KR.laden();
  const kontoId = KR.neueId();
  const konto = KR.kontoschluesselAus(Buffer.alloc(32, 7));
  const codeBytes = Buffer.alloc(16, 9);
  const w = KR.wiederherstellungErstellen(konto, kontoId, codeBytes, { ops: 1, mem: 8 * 1024 * 1024 });
  const o = KR.oeffentlich(konto, kontoId);
  await api.post('/dienst/konto', {
    id: kontoId, boxPublic: b64(o.box), signPublic: b64(o.sign), signatur: b64(o.signatur),
    wiederherstellung: { salz: b64(w.salz), ops: w.ops, mem: w.mem, umschlag: b64(w.umschlag) },
  });
  const d = await api.get('/dienst/konto');
  const wh = d.wiederherstellung;
  // schnelle Parameter (ops 1, 8 MiB): Untergrenze der achten Prüfung nur hier absenken
  KR.argon2MindestFuerTests({ ops: 1, mem: 8 * 1024 * 1024 });
  try {
    const zurueck = KR.wiederherstellen({ salz: B(wh.salz), ops: wh.ops, mem: wh.mem, umschlag: B(wh.umschlag) }, d.kontoId, KR.codeAus(codeBytes));
    assert.equal(b64(zurueck.box.publicKey), d.boxPublic);
    assert.throws(() => KR.wiederherstellen({ salz: B(wh.salz), ops: wh.ops, mem: wh.mem, umschlag: B(wh.umschlag) }, d.kontoId, KR.codeAus(Buffer.alloc(16, 1))));
  } finally {
    KR.argon2MindestFuerTests(null);
  }
  // ohne Absenken: der Dienst rechnet nicht mit den schwachen Werten vom Server
  assert.throws(() => KR.wiederherstellen({ salz: B(wh.salz), ops: wh.ops, mem: wh.mem, umschlag: B(wh.umschlag) }, d.kontoId, KR.codeAus(codeBytes)), /zu schwach/);
  // gleiche ID, andere Schlüssel → abgelehnt; gleiche Schlüssel → nichts Neues
  const r = await api.post('/dienst/konto', {
    id: kontoId, boxPublic: b64(o.box), signPublic: b64(o.sign), signatur: b64(o.signatur),
    wiederherstellung: { salz: b64(w.salz), ops: w.ops, mem: w.mem, umschlag: b64(w.umschlag) },
  });
  assert.equal(r.neu, false);
});

test('Signale wecken den Dienst: neue Konten, verwaltete Tresore, Bestätigungen; nicht Einträge', async () => {
  // Leser: Ereignisse über Stückgrenzen hinweg, Kommentare, mehrzeilige Daten
  const aus = [];
  const l = sseLeser((e, d) => aus.push([e, d]));
  l(': ping\n\nevent: sig');
  l('nal\ndata: {"a":\r\ndata: 1}\n\n');
  assert.deepEqual(aus, [['signal', '{"a":\n1}']]);

  const { kontoId } = await dienstEinrichten();
  let geweckt = 0;
  const w = signalWecker({ basis: u.basis, token: DIENST_TOKEN, wecken: () => geweckt++, log: { warn() {} } });
  w.starten();
  const bis = async (f, ms = 3000) => {
    const ende = Date.now() + ms;
    while (!f()) {
      if (Date.now() > ende) throw new Error('Zeit um');
      await new Promise((r) => setTimeout(r, 20));
    }
  };
  try {
    await bis(() => w.live);
    // Signale vom Einrichten des Dienstes (Ersatz, Bestätigung) abwarten
    await new Promise((r) => setTimeout(r, 400));
    geweckt = 0;
    // Neues Konto: der Dienst kann die Person freigeben
    const p = await person('signal-person', ['verwaltung']);
    await bis(() => geweckt >= 1);
    assert.ok(u.signale.verlauf.some((v) => v.daten.art === 'dienst' && v.konten.includes(kontoId)));
    // Einträge im eigenen Tresor einer Person wecken nicht
    const vorher = geweckt;
    const id = uuid();
    const r = await p.api.post(`/tresore/${p.c.tresorId}/eintraege`, { id, umschlag: p.c.eintrag(id, { titel: 'x' }), schluesselVersion: 1 });
    assert.equal(r.status, 201);
    await new Promise((r) => setTimeout(r, 400));
    assert.equal(geweckt, vorher);
  } finally {
    w.stoppen();
  }
});

/** Neuer, bestätigter Dienst und ein verwalteter Tresor für [gruppe] (nach den Tests oben). */
async function frischerDienst(admin, gruppe) {
  const { d, kontoId: dId } = await dienstEinrichten();
  assert.equal((await bestaetigen(admin, dId)).status, 200);
  await d.adminManuellVerankern(admin.id, async () => true);
  const tId = uuid();
  assert.equal((await admin.api.post('/tresore', { id: tId, art: 'verwaltet', adGruppe: gruppe })).status, 201);
  return { d, dId, tId };
}

test('PoC K1 (Dienst): Server tauscht den Schlüssel eines Mitglieds und verlangt einen Wechsel – der Dienst versiegelt nicht daran', async () => {
  const admin = await person('k1-admin', ['technik']);
  const anna = await person('k1-anna', ['k1-gruppe']);
  const bert = await person('k1-bert', ['k1-gruppe']);
  const { d, tId } = await frischerDienst(admin, 'k1-gruppe');
  let e = await d.lauf();
  await mitgliederBestaetigen(admin, anna, bert);
  e = await d.lauf();
  assert.equal(e.freigegeben, 2, JSON.stringify(e));
  await oeffnen(anna, tId);

  // «Server»: annas Schlüssel in der Datenbank gegen einen eigenen tauschen (gleiche Konto-ID,
  // gültige Selbstsignatur) …
  const fremd = KR.kontoschluesselAus(Buffer.from(require('node:crypto').randomBytes(32)));
  const fo = KR.oeffentlich(fremd, anna.id);
  await u.pool.query('UPDATE konto SET box_public = $2, sign_public = $3, schluessel_signatur = $4 WHERE id = $1', [anna.id, fo.box, fo.sign, fo.signatur]);
  // … und einen Wechsel auslösen (bert verlässt die Gruppe).
  benutzer(bert.sub, []);
  e = await d.lauf();
  assert.deepEqual([e.entfernt, e.gewechselt], [1, 1], JSON.stringify(e));
  const { rows: [m] } = await u.pool.query('SELECT status, zugang_versiegelt FROM mitglied WHERE tresor_id = $1 AND konto_id = $2', [tId, anna.id]);
  assert.deepEqual([m.status, m.zugang_versiegelt], ['ausstehend', null], 'kein neuer Zugang für den untergeschobenen Schlüssel');
  // Nächster Lauf: Schlüssel weicht vom gemerkten ab → nur mit Bestätigung eines Admins
  e = await d.lauf();
  assert.deepEqual(e.wartet, ['Person k1-anna']);
  assert.equal(e.freigegeben, 0);
});

// H2: Zuordnung Konto ↔ authentik-sub beim Tresor-Dienst. Früher gab der Dienst einem Konto
// mit dem sub eines AD-Mitglieds beim ersten Mal ohne Rückfrage Zugang – ein Server, der direkt
// in der Datenbank ein Konto anlegt, kam so in den Tresor. Jetzt nur mit Bestätigung eines Admins.
test('PoC H2: Server schiebt dem Dienst ein Konto für ein AD-Mitglied ohne Konto unter', async () => {
  const admin = await person('h2-admin', ['technik']);
  const anna = await person('h2-anna', ['h2-gruppe']);
  benutzer('h2-dora', ['h2-gruppe']);
  const { d, tId } = await frischerDienst(admin, 'h2-gruppe');
  let e = await d.lauf();
  // Auch das erste Mitglied eines neuen Tresors wartet
  assert.deepEqual([e.eingerichtet, e.freigegeben, e.wartet], [1, 0, ['Person h2-anna']]);
  assert.equal((await tresorVon(anna, tId)).wartetAuf, 'admin');
  await mitgliederBestaetigen(admin, anna);
  e = await d.lauf();
  assert.equal(e.freigegeben, 1);
  await oeffnen(anna, tId);

  const fake = await K.neuerClient();
  const f = fake.einrichtung;
  await u.pool.query(
    `INSERT INTO konto (id, authentik_sub, name, box_public, sign_public, schluessel_signatur, wh_salz, wh_ops, wh_mem, wh_umschlag)
     VALUES ($1,'h2-dora','Dora',$2,$3,$4,$5,3,67108864,$6)`,
    [f.id, B(f.boxPublic), B(f.signPublic), B(f.signatur), B(f.wiederherstellung.salz), B(f.wiederherstellung.umschlag)]);
  const zugangVon = async (kontoId) =>
    (await u.pool.query('SELECT zugang_versiegelt FROM mitglied WHERE tresor_id = $1 AND konto_id = $2', [tId, kontoId])).rows[0];
  e = await d.lauf();
  assert.ok(!(await zugangVon(f.id))?.zugang_versiegelt, 'Dienst darf einem untergeschobenen Konto keinen Zugang geben');
  // Sechste Prüfung: ohne Bindung durch authentik wartet es (sub vom Server zählt nicht).
  assert.deepEqual([e.wartet, e.ohneBindung], [[], ['Dora']]);
  // Der Server «bestätigt» selbst (gefälschte Signatur des Admins): der Dienst prüft die Kette selbst.
  await u.pool.query(
    'UPDATE bestaetigung SET bestaetigt = now(), bestaetigt_von = $2, signatur = $3 WHERE konto_id = $1',
    [f.id, admin.id, require('node:crypto').randomBytes(64)]);
  e = await d.lauf();
  assert.ok(!(await zugangVon(f.id))?.zugang_versiegelt, 'gefälschte Bestätigung zählt nicht');
  // Eine echte Bestätigung von annas Schlüssel, vom Server auf Doras Konto umgehängt: zählt auch nicht.
  const echt = (await u.pool.query('SELECT signatur FROM bestaetigung WHERE konto_id = $1', [anna.id])).rows[0].signatur;
  await u.pool.query('UPDATE bestaetigung SET bestaetigt = now(), bestaetigt_von = $2, signatur = $3, widerrufen = NULL WHERE konto_id = $1',
    [f.id, admin.id, echt]);
  e = await d.lauf();
  assert.ok(!(await zugangVon(f.id))?.zugang_versiegelt, 'Bestätigung eines anderen Schlüssels zählt nicht');

  // Der Admin, der den Dienst bestätigt hat, braucht keine weitere Bestätigung (seine Signatur über
  // die Dienstschlüssel zeigt, dass sein Schlüssel echt ist) – ein anderer Admin schon.
  const admin2 = await person('h2-admin2', ['technik', 'h2-gruppe']);
  benutzer(admin.sub, ['technik', 'h2-gruppe']);
  e = await d.lauf();
  assert.ok(e.wartet.includes('Person h2-admin2'));
  assert.ok(!e.wartet.includes('Person h2-admin'));
  await oeffnen(admin, tId);
  assert.ok(!(await zugangVon(admin2.id))?.zugang_versiegelt);
});
