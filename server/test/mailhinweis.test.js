// SPDX-License-Identifier: GPL-3.0-or-later
// Mail-Hinweis bei offenen Bestätigungen (0.8.8, Migration 013): wer bekommt eine Mail, wann
// (beim Entstehen, Erinnerungen nach 24 h und alle 3 Tage, höchstens 3), was steht drin
// (nur Art und Name, E-Mail aus authentik), Abmelden, erledigt → keine Mail, Fehler.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { umgebung } = require('./hilfe');
const K = require('./klient');
const M = require('../lib/mailhinweis');

// authentik-API als Attrappe: Benutzer mit E-Mail, aktiv und Gruppen.
const ak = { gruppen: ['technik', 'präsident', 'bewohner'], benutzer: [] };
async function authentikAttrappe(url) {
  const u = new URL(url);
  const json = (d) => ({ ok: true, status: 200, json: async () => d });
  if (u.pathname === '/api/v3/core/groups/') return json({ pagination: { next: 0 }, results: ak.gruppen.map((name, i) => ({ pk: `g${i}`, name })) });
  if (u.pathname === '/api/v3/core/users/') {
    return json({ pagination: { next: 0 }, results: ak.benutzer.map((b) => ({
      pk: b.uid, uid: b.uid, username: b.uid, name: b.uid, email: b.email, is_active: b.aktiv !== false,
      groups_obj: b.gruppen.map((g) => ({ name: g })),
    })) });
  }
  return { ok: false, status: 404, json: async () => ({}) };
}

let u;
test.before(async () => { u = await umgebung({ authentik: authentikAttrappe }); });
test.after(async () => { await u?.ende(); });

const URL_ = 'https://www.example.ch/api/intern/passwort/mail-hinweis';
const TOKEN = 'mail-token-fuer-tests-0123456789abcdef';
const T0 = Date.parse('2026-12-22T08:00:00Z');
const H = 3600_000;

/** Hinweiser mit Uhr und Attrappe der Haupt-API. */
function hinweiser({ antwort = () => 200, url = URL_, token = TOKEN, abgleich = u.abgleich } = {}) {
  const z = { jetzt: T0, mails: [], logs: [] };
  const holen = async (ziel, opt) => {
    assert.equal(ziel, URL_);
    assert.equal(opt.method, 'POST');
    assert.equal(opt.headers.authorization, `Bearer ${TOKEN}`);
    const body = JSON.parse(opt.body);
    const status = antwort(body);
    if (status === 200) z.mails.push(body);
    return { ok: status === 200, status };
  };
  const log = { log: (m) => z.logs.push(m), warn: (m) => z.logs.push(m), error: (m) => z.logs.push(m) };
  z.h = M.mailHinweiser({ pool: u.pool, abgleich, url, token, adminGruppen: ['technik', 'präsident'], holen, uhr: () => z.jetzt, log });
  return z;
}

async function person(sub, { email, gruppen = ['bewohner'], aktiv = true } = {}) {
  ak.benutzer = ak.benutzer.filter((b) => b.uid !== sub);
  ak.benutzer.push({ uid: sub, email, gruppen, aktiv });
  const c = await K.neuerClient();
  const api = await u.als(sub, { gruppen });
  const r = await api.post('/konto', c.einrichtung);
  assert.equal(r.status, 201, JSON.stringify(r.body));
  // /ich merkt sich, wer Admin ist (konto.admin), wie die App beim Start.
  assert.equal((await api.get('/ich')).status, 200);
  return { api, id: c.kontoId, sub };
}

const anfragen = (kontoId, grund = 'neues_mitglied', zweck = 'konto') =>
  u.pool.query('INSERT INTO bestaetigung (konto_id, zweck, grund) VALUES ($1, $2, $3)', [kontoId, zweck, grund]);
const aufraeumen = () => u.pool.query('DELETE FROM bestaetigung');

let admin; let praesi; let bewohner;
test('Vorbereitung: zwei Admins, eine Person', async () => {
  admin = await person('mh-admin', { email: 'admin@beispiel.ch', gruppen: ['technik'] });
  praesi = await person('mh-praesi', { email: 'praesi@beispiel.ch', gruppen: ['präsident'] });
  bewohner = await person('mh-bewohner', { email: 'bewohner@beispiel.ch' });
  const { rows } = await u.pool.query('SELECT authentik_sub, admin, mail_hinweis FROM konto WHERE authentik_sub LIKE $1 ORDER BY 1', ['mh-%']);
  assert.deepEqual(rows.map((r) => [r.authentik_sub, r.admin, r.mail_hinweis]),
    [['mh-admin', true, true], ['mh-bewohner', false, true], ['mh-praesi', true, true]]);
});

test('aus ohne URL/Token, mit http: oder ohne authentik-API – einmal geloggt', () => {
  for (const [opt, muster] of [
    [{ url: '' }, /PASSWORT_MAIL_URL/],
    [{ token: '' }, /PASSWORT_MAIL_TOKEN/],
    [{ url: 'http://www.example.ch/x' }, /https/],
    [{ abgleich: { an: false } }, /authentik/],
  ]) {
    const z = hinweiser(opt);
    assert.equal(z.h.aktiv, false);
    z.h.starten(60);
    assert.equal(z.logs.length, 1);
    assert.match(z.logs[0], /^Mail-Hinweis: aus \(/);
    assert.match(z.logs[0], muster);
  }
});

test('beim Entstehen: eine Mail je Admin, nur Art und Name, E-Mail aus authentik', async () => {
  await aufraeumen();
  const z = hinweiser();
  await anfragen(bewohner.id, 'neues_mitglied');
  const e = await z.h.laufen();
  assert.equal(e.faellig, 1);
  assert.deepEqual(z.mails.map((m) => m.an).sort(), ['admin@beispiel.ch', 'praesi@beispiel.ch']);
  for (const m of z.mails) {
    assert.deepEqual(Object.keys(m).sort(), ['an', 'erinnerung', 'hinweise']);
    assert.deepEqual(m.hinweise, [{ art: 'neues_mitglied', person: 'Person mh-bewohner' }]);
    assert.equal(m.erinnerung, false);
  }
  // nochmals: nichts Neues
  z.mails.length = 0;
  await z.h.laufen();
  assert.equal(z.mails.length, 0);
});

test('Erinnerungen nach 24 h, dann alle 3 Tage, höchstens 3', async () => {
  await aufraeumen();
  const z = hinweiser();
  await anfragen(bewohner.id, 'schluessel_geaendert');
  await z.h.laufen();
  assert.equal(z.mails.length, 2);
  const runde = async (ms) => {
    z.jetzt += ms;
    z.mails.length = 0;
    await z.h.laufen();
    return z.mails;
  };
  assert.equal((await runde(23 * H)).length, 0, 'vor 24 h nichts');
  let m = await runde(1 * H);
  assert.equal(m.length, 2);
  assert.ok(m.every((x) => x.erinnerung === true && x.hinweise[0].art === 'schluessel_geaendert'));
  assert.equal((await runde(71 * H)).length, 0, 'vor 3 Tagen nichts');
  assert.equal((await runde(1 * H)).length, 2, 'zweite Erinnerung');
  assert.equal((await runde(72 * H)).length, 2, 'dritte Erinnerung');
  assert.equal((await runde(72 * H)).length, 0, 'keine vierte');
  assert.equal((await runde(30 * 24 * H)).length, 0);
  const { rows: [s] } = await u.pool.query('SELECT erinnerungen FROM mail_hinweis_stand WHERE konto_id = $1', [bewohner.id]);
  assert.equal(s.erinnerungen, 3);
});

test('erledigt → keine Mail mehr; neue Anfrage danach meldet von vorn', async () => {
  await aufraeumen();
  const z = hinweiser();
  await anfragen(bewohner.id);
  await z.h.laufen();
  assert.equal(z.mails.length, 2);
  await u.pool.query('UPDATE bestaetigung SET widerrufen = now() WHERE konto_id = $1', [bewohner.id]);
  const { rows } = await u.pool.query('SELECT 1 FROM mail_hinweis_stand WHERE konto_id = $1', [bewohner.id]);
  assert.equal(rows.length, 0, 'Trigger räumt auf');
  z.jetzt += 25 * H;
  z.mails.length = 0;
  await z.h.laufen();
  assert.equal(z.mails.length, 0, 'keine Erinnerung für Erledigtes');
  // wie der Tresor-Dienst: neu anfragen nach Widerruf
  await u.pool.query('UPDATE bestaetigung SET widerrufen = NULL, widerrufen_von = NULL WHERE konto_id = $1', [bewohner.id]);
  await z.h.laufen();
  assert.equal(z.mails.length, 2);
  assert.ok(z.mails.every((x) => x.erinnerung === false));
});

test('Tresor-Dienst: Art dienst_neu / dienst_ersetzt', () => {
  assert.equal(M.artVon({ zweck: 'dienst', grund: 'neu' }), 'dienst_neu');
  assert.equal(M.artVon({ zweck: 'dienst', grund: 'ersetzt' }), 'dienst_ersetzt');
  assert.equal(M.artVon({ zweck: 'konto', grund: 'neues_mitglied' }), 'neues_mitglied');
  assert.equal(M.artVon({ zweck: 'konto', grund: 'schluessel_geaendert' }), 'schluessel_geaendert');
  assert.equal(M.artVon({ zweck: 'konto', grund: 'irgendwas' }), 'bestaetigung');
});

test('nie über die eigene Bestätigung; mehrere offene in einer Mail', async () => {
  await aufraeumen();
  const z = hinweiser();
  await anfragen(admin.id, 'schluessel_geaendert');
  await anfragen(bewohner.id, 'neues_mitglied');
  await z.h.laufen();
  const an = Object.fromEntries(z.mails.map((m) => [m.an, m.hinweise.map((h) => h.person).sort()]));
  assert.deepEqual(an['admin@beispiel.ch'], ['Person mh-bewohner'], 'Admin nicht über sich selbst');
  assert.deepEqual(an['praesi@beispiel.ch'], ['Person mh-admin', 'Person mh-bewohner']);
});

test('abmelden in den Einstellungen; /ich zeigt den Stand; nur boolean', async () => {
  await aufraeumen();
  let ich = await praesi.api.get('/ich');
  assert.deepEqual(ich.body.nutzer.mailHinweis, { an: true, eingerichtet: false });
  assert.equal((await praesi.api.put('/konto/mail-hinweis', { an: 'nein' })).status, 400);
  const r = await praesi.api.put('/konto/mail-hinweis', { an: false });
  assert.equal(r.status, 200);
  ich = await praesi.api.get('/ich');
  assert.equal(ich.body.nutzer.mailHinweis.an, false);
  assert.equal((await bewohner.api.get('/ich')).body.nutzer.mailHinweis, undefined, 'nur für Admins');
  const z = hinweiser();
  await anfragen(bewohner.id);
  await z.h.laufen();
  assert.deepEqual(z.mails.map((m) => m.an), ['admin@beispiel.ch']);
  const { rows: [p] } = await u.pool.query("SELECT details FROM protokoll WHERE aktion = 'mail_hinweis' ORDER BY id DESC LIMIT 1");
  assert.deepEqual(p.details, { an: false });
  assert.equal((await praesi.api.put('/konto/mail-hinweis', { an: true })).status, 200);
});

test('nur aktive Admins mit E-Mail in authentik (nicht die E-Mail aus dem Token)', async () => {
  await aufraeumen();
  const alt = ak.benutzer.map((b) => ({ ...b }));
  try {
    ak.benutzer.find((b) => b.uid === 'mh-praesi').aktiv = false;
    ak.benutzer.find((b) => b.uid === 'mh-admin').email = '';
    // Stand neu holen (sonst gilt der zwischengespeicherte):
    await u.abgleich.aktuellerStand({ hoechstensMs: -1 });
    const z = hinweiser();
    await anfragen(bewohner.id);
    await z.h.laufen();
    assert.equal(z.mails.length, 0);
    // trotzdem als gemeldet vermerkt (niemand erreichbar), also keine Flut beim nächsten Lauf
    const { rows } = await u.pool.query('SELECT 1 FROM mail_hinweis_stand WHERE konto_id = $1', [bewohner.id]);
    assert.equal(rows.length, 1);
  } finally {
    ak.benutzer = alt;
    await u.abgleich.aktuellerStand({ hoechstensMs: -1 });
  }
});

test('Fehler der Haupt-API: nichts gemerkt, Pause, dann nochmals; 403 gilt als erledigt', async () => {
  await aufraeumen();
  let status = 502;
  const z = hinweiser({ antwort: () => status });
  await anfragen(bewohner.id);
  let e = await z.h.laufen();
  assert.equal(e.fehler, 2);
  assert.equal((await u.pool.query('SELECT 1 FROM mail_hinweis_stand')).rows.length, 0);
  status = 200;
  z.jetzt += 60_000;
  e = await z.h.laufen();
  assert.equal(e.mails, 0, 'in der Pause nichts');
  z.jetzt += M.PAUSE_MS;
  await z.h.laufen();
  assert.equal(z.mails.length, 2);

  await aufraeumen();
  status = 403;
  await anfragen(bewohner.id);
  e = await z.h.laufen();
  assert.equal(e.abgewiesen, 2);
  assert.equal((await u.pool.query('SELECT 1 FROM mail_hinweis_stand')).rows.length, 1, 'kein Endlos-Versuch');
});

test('ersetztes Konto: keine Mail', async () => {
  await aufraeumen();
  const z = hinweiser();
  await anfragen(bewohner.id);
  await u.pool.query('UPDATE konto SET ersetzt_durch = id, ersetzt_am = now() WHERE id = $1', [bewohner.id]);
  try {
    await z.h.laufen();
    assert.equal(z.mails.length, 0);
  } finally {
    await u.pool.query('UPDATE konto SET ersetzt_durch = NULL, ersetzt_am = NULL WHERE id = $1', [bewohner.id]);
  }
});
