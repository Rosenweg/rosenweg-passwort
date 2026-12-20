// SPDX-License-Identifier: GPL-3.0-or-later
//
// End-to-End-Test: echter Server + PostgreSQL + OIDC-Attrappe + Flutter-Web-Build
// in Chromium (Playwright) mit virtuellem Passkey (WebAuthn PRF).
//
//   cd app && flutter build web --release --no-web-resources-cdn
//   cd server && node test/e2e/lauf.js
//
// Prüft: Anmeldung (PKCE), Einrichtung mit Code, Passkey, Eintrag anlegen,
// suchen, sperren, mit Passkey und mit Code entsperren, ändern, Papierkorb,
// Gruppentresor mit zwei Konten (anlegen, hinzufügen, Prüfcode, freischalten,
// entfernen mit Schlüsselwechsel), keine CSP-Verstösse, kein Klartext in der
// Datenbank.
'use strict';
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const assert = require('node:assert/strict');
const { chromium } = (() => { try { return require('playwright'); } catch { return require('playwright-core'); } })();
const attrappe = require('./oidc-attrappe');

const WEB = path.resolve(__dirname, '..', '..', '..', 'app', 'build', 'web');
const BILDER = process.env.E2E_BILDER || path.join(os.tmpdir(), 'pw-e2e');

async function main() {
  if (!fs.existsSync(path.join(WEB, 'index.html'))) throw new Error(`Web-Build fehlt: ${WEB}`);
  fs.mkdirSync(BILDER, { recursive: true });
  const { default: EmbeddedPostgres } = await import('embedded-postgres');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pw-e2e-pg-'));
  const pgPort = 20000 + Math.floor(Math.random() * 20000);
  const pg = new EmbeddedPostgres({ databaseDir: dir, user: 'postgres', password: 'test', port: pgPort, persistent: false, onLog: () => {} });
  await pg.initialise();
  await pg.start();
  await pg.createDatabase('passwort');
  // Erika ist in der Gruppe technik (Admin des Passwortmanagers).
  const oidc = await attrappe.starten({ gruppen: ['technik'] });

  const db = require('../../lib/db');
  const config = require('../../lib/config').lesen({
    DATABASE_URL: `postgres://postgres:test@localhost:${pgPort}/passwort`,
    OIDC_ISSUER: oidc.issuer,
    OIDC_CLIENT_ID: 'passwort',
    WEB_VERZEICHNIS: WEB,
  });
  const pool = db.pool(config.datenbank);
  await db.migrieren(pool);
  const { erstellen } = require('../../lib/app');
  const { pruefer } = require('../../lib/auth');
  const app = erstellen({ pool, config, pruefen: pruefer(config.oidc) });
  const server = await new Promise((r) => { const s = app.listen(0, () => r(s)); });
  const adresse = `http://localhost:${server.address().port}`;

  const browser = await chromium.launch();
  const kontext = await browser.newContext({ viewport: { width: 1100, height: 800 } });
  const seite = await kontext.newPage();
  const verstoesse = [];
  const konsole = [];
  await kontext.addInitScript(() => {
    document.addEventListener('securitypolicyviolation', (e) => {
      (window.__csp ||= []).push(`${e.violatedDirective} ${e.blockedURI}`);
    });
  });
  seite.on('console', (m) => {
    konsole.push(`${m.type()}: ${m.text()}`);
    if (/Content.Security.Policy|Refused to/i.test(m.text())) verstoesse.push(m.text());
  });
  seite.on('pageerror', (e) => konsole.push(`pageerror: ${e.message}`));
  const anfragen = [];
  seite.on('request', (r) => anfragen.push(r.url()));

  const cdp = await kontext.newCDPSession(seite);
  await cdp.send('WebAuthn.enable');
  await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true,
      isUserVerified: true, hasPrf: true, automaticPresenceSimulation: true,
    },
  });

  let nr = 0;
  const bild = async (name) => seite.screenshot({ path: path.join(BILDER, `${String(++nr).padStart(2, '0')}-${name}.png`) });
  const knopf = (name) => seite.getByRole('button', { name, exact: false });
  // Flutter Web verliert unter Last gelegentlich Tastenanschläge: Wert prüfen, sonst nochmals.
  const tippenIn = (p) => async (name, text) => {
    const f = p.getByRole('textbox', { name }).first();
    for (let versuch = 0; ; versuch++) {
      await f.click();
      await p.keyboard.press('Control+A');
      await p.keyboard.type(text, { delay: 20 });
      if ((await f.inputValue().catch(() => text)) === text || versuch === 2) return;
    }
  };
  const tippen = tippenIn(seite);
  let sbFehler = null;
  // Flutter legt Text als Textknoten oder (bei zusammengefassten Zeilen) als aria-label ab.
  const textIn = (p) => (t) => p.getByText(t).or(p.getByLabel(t));
  const text = textIn(seite);
  const sichtbar = (loc, timeout = 20000) => loc.first().waitFor({ state: 'visible', timeout });
  const PW = 'Geheim-E2E-Passwort-4303!';

  try {
    // 1. Anmelden
    await seite.goto(adresse);
    await sichtbar(knopf('Mit Rosenweg-Konto anmelden'), 60000);
    await bild('anmelden');
    await knopf('Mit Rosenweg-Konto anmelden').click();

    // 2. Einrichtung
    await sichtbar(knopf('Tresor einrichten'), 30000);
    assert.ok(!seite.url().includes('code='), 'Code bleibt nicht in der Adresse');
    await bild('willkommen');
    await knopf('Tresor einrichten').click();
    await sichtbar(knopf('Ich habe den Code aufbewahrt'), 30000);
    // Code aus den Bedienungshilfen (Text oder aria-label) lesen
    const code = await seite.evaluate(() => {
      const muster = /([0-9A-Z]{4}-){6}[0-9A-Z]{4}/;
      const texte = [document.body.innerText, document.body.textContent, ...[...document.querySelectorAll('[aria-label]')].map((e) => e.getAttribute('aria-label'))];
      for (const t of texte) { const m = muster.exec(t || ''); if (m) return m[0]; }
      return null;
    });
    assert.ok(code, 'Code in den Bedienungshilfen sichtbar');
    await bild('code');
    await knopf('Ich habe den Code aufbewahrt').click();
    const gruppen = code.split('-');
    await tippen('Gruppe 2', 'XXXX');
    await tippen('Gruppe 6', gruppen[5]);
    await knopf('Fertig').click();
    await sichtbar(text('Das passt nicht zum Code'));
    await tippen('Gruppe 2', gruppen[1].toLowerCase());
    await knopf('Fertig').click();
    await sichtbar(text('Noch keine Einträge'), 30000);
    await bild('tresor-leer');

    // 3. Passkey einrichten (virtueller Authenticator mit PRF)
    await knopf('Einrichten').click();
    await sichtbar(text('Passkey eingerichtet'), 30000);

    // 4. Eintrag anlegen
    await knopf('Neuer Eintrag').click();
    await tippen('Titel', 'Rosenweg Bank');
    await tippen('Benutzername', 'erika');
    await tippen('Passwort', PW);
    await tippen('Adresse(n)', 'https://bank.example');
    await bild('eintrag-neu');
    await knopf('Speichern').click();
    await sichtbar(text('Rosenweg Bank'));
    await knopf('Neuer Eintrag').click();
    await tippen('Titel', 'WLAN Haus');
    await tippen('Passwort', 'wlan-passwort');
    await knopf('Speichern').click();
    await sichtbar(text('WLAN Haus'));
    await bild('tresor-zwei');

    // Suche im Client
    await tippen('Suchen (Titel, Benutzer, Adresse, Notiz)', 'bank');
    await seite.waitForTimeout(500);
    assert.equal(await text('WLAN Haus').count(), 0, 'Suche filtert');
    await sichtbar(text('Rosenweg Bank'));

    // 5. Sperren und mit Passkey entsperren
    await knopf('Sperren').click();
    await sichtbar(knopf('Mit Passkey entsperren'));
    await bild('gesperrt');
    await knopf('Mit Passkey entsperren').click();
    await sichtbar(text('Rosenweg Bank'), 30000);

    // 6. Neu laden: Schlüssel weg, wieder anmelden, mit Code entsperren
    await seite.reload();
    await sichtbar(knopf('Mit Rosenweg-Konto anmelden'), 60000);
    await knopf('Mit Rosenweg-Konto anmelden').click();
    await sichtbar(knopf('Wiederherstellungscode verwenden'), 30000);
    await knopf('Wiederherstellungscode verwenden').click();
    await tippen('Wiederherstellungscode', code.replace(/-/g, ' ').toLowerCase().replace(/^./, 'X'));
    await knopf('Entsperren').click();
    await sichtbar(text(/Tippfehler|passt nicht/), 30000);
    await tippen('Wiederherstellungscode', code);
    await knopf('Entsperren').click();
    await sichtbar(text('Rosenweg Bank'), 30000);

    // 6b. Konflikt: zweites Fenster ändert denselben Eintrag gleichzeitig
    const seite2 = await kontext.newPage();
    const text2 = textIn(seite2);
    seite2.on('console', (m) => { if (/Content.Security.Policy|Refused to/i.test(m.text())) verstoesse.push(m.text()); });
    await seite2.goto(adresse);
    await seite2.getByRole('button', { name: 'Mit Rosenweg-Konto anmelden' }).first().waitFor({ timeout: 60000 });
    await seite2.getByRole('button', { name: 'Mit Rosenweg-Konto anmelden' }).click();
    await seite2.getByRole('button', { name: 'Wiederherstellungscode verwenden' }).first().waitFor({ timeout: 30000 });
    await seite2.getByRole('button', { name: 'Wiederherstellungscode verwenden' }).click();
    await seite2.getByRole('textbox', { name: 'Wiederherstellungscode' }).click();
    await seite2.keyboard.type(code, { delay: 20 });
    await seite2.getByRole('button', { name: 'Entsperren' }).click();
    await text2('WLAN Haus').first().waitFor({ timeout: 30000 });
    await text2('WLAN Haus').first().click();          // Fenster 2 öffnet (Version 1)
    await seite.bringToFront();
    await text('WLAN Haus').first().click();           // Fenster 1 ändert → Version 2
    await tippen('Notiz', 'aus Fenster 1');
    await knopf('Speichern').click();
    await sichtbar(text('Gespeichert'));
    await seite2.bringToFront();
    await seite2.getByRole('textbox', { name: 'Notiz' }).click();
    await seite2.keyboard.type('aus Fenster 2');
    await seite2.getByRole('button', { name: 'Speichern' }).click();
    await text2('Gleichzeitig geändert').first().waitFor({ timeout: 20000 });
    await seite2.screenshot({ path: path.join(BILDER, 'konflikt.png') });
    await seite2.getByRole('button', { name: 'Verstanden' }).click();
    await text2('WLAN Haus (Konflikt-Kopie)').first().waitFor({ timeout: 20000 });
    await seite2.close();
    await seite.bringToFront();
    await knopf('Aktualisieren').click();
    await sichtbar(text('WLAN Haus (Konflikt-Kopie)'));

    // 7. Ändern (Passwort-Verlauf) und Papierkorb
    await text('Rosenweg Bank').first().click();
    await tippen('Passwort', 'Neues-Passwort-2');
    await knopf('Speichern').click();
    await sichtbar(text('Gespeichert'));
    await text('Rosenweg Bank').first().click();
    await sichtbar(text('Frühere Passwörter (1)'));
    await bild('eintrag-verlauf');
    await knopf('In den Papierkorb').first().click();
    await seite.getByRole('button', { name: 'In den Papierkorb' }).last().click();
    await seite.waitForTimeout(800);
    assert.equal(await text('Rosenweg Bank').count(), 0, 'im Papierkorb');
    await knopf('Papierkorb').click();
    await sichtbar(text('Rosenweg Bank'));
    await bild('papierkorb');
    await knopf('Wiederherstellen').click();
    await knopf('Zurück zum Tresor').click();
    await sichtbar(text('Rosenweg Bank'));

    // 8. Server-Seite: kein Klartext, Versionen
    for (const t of ['konto', 'geraet', 'tresor', 'mitglied', 'eintrag', 'protokoll']) {
      const { rows } = await pool.query(`SELECT * FROM ${t}`);
      const alles = JSON.stringify(rows, (k, v) => (v && v.type === 'Buffer' ? Buffer.from(v.data).toString('latin1') : v));
      for (const w of [PW, 'Neues-Passwort-2', 'Rosenweg Bank', 'bank.example', 'wlan-passwort', code]) {
        assert.ok(!alles.includes(w), `Klartext «${w}» in ${t}`);
      }
    }
    const { rows: [e] } = await pool.query("SELECT max(version) AS v, count(*) AS n FROM eintrag");
    assert.equal(e.v, 4, 'angelegt, geändert, gelöscht, wiederhergestellt');
    assert.equal(Number(e.n), 3, 'zwei Einträge und eine Konflikt-Kopie');
    const { rows: g } = await pool.query("SELECT art FROM geraet");
    assert.deepEqual(g.map((x) => x.art), ['passkey']);

    // 9. Gruppentresor mit zwei Konten: Bruno richtet sich in einem eigenen Browser ein
    const kontextB = await browser.newContext({ viewport: { width: 1100, height: 800 } });
    await kontextB.addInitScript(() => {
      document.addEventListener('securitypolicyviolation', (e) => { (window.__csp ||= []).push(`${e.violatedDirective} ${e.blockedURI}`); });
    });
    const sb = await kontextB.newPage();
    sb.on('console', (m) => { if (/Content.Security.Policy|Refused to/i.test(m.text())) verstoesse.push(m.text()); });
    sb.on('request', (r) => anfragen.push(r.url()));
    const knopfB = (name) => sb.getByRole('button', { name, exact: false });
    const textB = textIn(sb);
    const tippenB = tippenIn(sb);
    sbFehler = () => sb.screenshot({ path: path.join(BILDER, 'bruno-fehler.png') });
    oidc.benutzerSetzen('e2e-bruno', { name: 'Bruno Test' });
    await sb.goto(adresse);
    await sichtbar(knopfB('Mit Rosenweg-Konto anmelden'), 60000);
    await knopfB('Mit Rosenweg-Konto anmelden').click();
    await sichtbar(knopfB('Tresor einrichten'), 30000);
    await knopfB('Tresor einrichten').click();
    await sichtbar(knopfB('Ich habe den Code aufbewahrt'), 30000);
    const codeB = await sb.evaluate(() => {
      const muster = /([0-9A-Z]{4}-){6}[0-9A-Z]{4}/;
      for (const e of document.querySelectorAll('[aria-label]')) { const m = muster.exec(e.getAttribute('aria-label') || ''); if (m) return m[0]; }
      return muster.exec(document.body.innerText)?.[0];
    });
    await knopfB('Ich habe den Code aufbewahrt').click();
    await tippenB('Gruppe 2', codeB.split('-')[1]);
    await tippenB('Gruppe 6', codeB.split('-')[5]);
    await knopfB('Fertig').click();
    await sichtbar(textB('Noch keine Einträge'), 30000);
    await sb.getByRole('button', { name: 'Gruppentresor anlegen' }).count().then((n) => assert.equal(n, 0, 'Bruno ist kein Admin'));

    // Erika legt einen Gruppentresor an und einen Eintrag darin
    await seite.bringToFront();
    await knopf('Navigationsmenü').click();
    await sichtbar(text('Gruppentresor anlegen'));
    await bild('schublade');
    await text('Gruppentresor anlegen').first().click();
    await tippen('Name des Tresors', 'Team E2E');
    await knopf('Anlegen').click();
    await sichtbar(text('Noch keine Einträge'), 30000);
    await sichtbar(text('Team E2E'));
    await sichtbar(text('nur einen aktiven Verwalter'));
    await knopf('Neuer Eintrag').click();
    await tippen('Titel', 'Gruppen-WLAN');
    await tippen('Passwort', 'Gruppen-Passwort-E2E');
    await knopf('Speichern').click();
    await sichtbar(text('Gruppen-WLAN'));

    // Bruno hinzufügen; der Freischalt-Dialog zeigt seinen Prüfcode
    await knopf('Mitglieder').click();
    await sichtbar(knopf('Person hinzufügen'));
    await knopf('Person hinzufügen').click();
    await tippen('Name suchen', 'Bruno');
    await sichtbar(text('Bruno Test'));
    await knopf('Hinzufügen').last().click();
    await sichtbar(knopf('Prüfcode stimmt – freischalten'), 30000);
    await bild('freischalten');
    const pruefcode = (p) => p.evaluate(() => {
      // Flutter legt das Semantics-Label als aria-label oder als Textknoten ab.
      const texte = [document.body.innerText, document.body.textContent, ...[...document.querySelectorAll('[aria-label]')].map((e) => e.getAttribute('aria-label'))];
      for (const t of texte) {
        const m = /Prüfcode:\s*((\d{5} ){5}\d{5})/.exec(t || '');
        if (m) return m[1];
      }
      return null;
    });
    const codeBeiErika = await pruefcode(seite);
    assert.ok(codeBeiErika, 'Prüfcode im Dialog');

    // Bruno: wartet auf Freischaltung; sein Prüfcode in den Einstellungen ist derselbe
    await sb.bringToFront();
    await knopfB('Aktualisieren').click();
    await sichtbar(textB(/wartet auf Freischaltung/), 20000);
    await sb.screenshot({ path: path.join(BILDER, 'bruno-wartet.png') });
    await knopfB('Menü anzeigen').click();
    await textB('Einstellungen').first().click();
    await sichtbar(textB('Mein Prüfcode'));
    assert.equal(await pruefcode(sb), codeBeiErika, 'gleicher Prüfcode auf beiden Seiten');
    await knopfB('Zurück').first().click();

    // Erika bestätigt; Bruno sieht danach den Tresor und den Eintrag
    await seite.bringToFront();
    await knopf('Prüfcode stimmt – freischalten').click();
    await sichtbar(text('ist freigeschaltet'), 20000);
    await sb.bringToFront();
    await sichtbar(knopfB('Aktualisieren'));
    await knopfB('Aktualisieren').click();
    await sb.getByRole('button', { name: 'Navigationsmenü' }).click();
    await sichtbar(textB('Team E2E'), 20000);
    await textB('Team E2E').first().click();
    await sichtbar(textB('Gruppen-WLAN'), 20000);
    await sb.screenshot({ path: path.join(BILDER, 'bruno-gruppe.png') });

    // Erika entfernt Bruno: Schlüsselwechsel und Liste «diese Passwörter ändern»
    await seite.bringToFront();
    await seite.getByRole('button', { name: 'Mitglied bearbeiten' }).first().click(); // Bruno steht vor Erika
    await text('Bruno Test entfernen').first().click();
    await seite.getByRole('button', { name: 'Entfernen', exact: true }).last().click();
    await sichtbar(text('Diese Passwörter ändern'), 30000);
    await sichtbar(text('Gruppen-WLAN'));
    await bild('passwoerter-aendern');
    await knopf('Verstanden').click();

    const { rows: [gt] } = await pool.query("SELECT id, schluessel_version FROM tresor WHERE art = 'eigen'");
    assert.equal(gt.schluessel_version, 2, 'Schlüssel gewechselt');
    const { rows: ge } = await pool.query('SELECT schluessel_version FROM eintrag WHERE tresor_id = $1', [gt.id]);
    assert.deepEqual(ge.map((x) => x.schluessel_version), [2]);
    const { rows: gm } = await pool.query('SELECT k.name FROM mitglied m JOIN konto k ON k.id = m.konto_id WHERE m.tresor_id = $1', [gt.id]);
    assert.deepEqual(gm.map((x) => x.name), ['Erika Test']);
    for (const t of ['tresor', 'eintrag', 'protokoll', 'konto']) {
      const { rows } = await pool.query(`SELECT * FROM ${t}`);
      const alles = JSON.stringify(rows, (k, v) => (v && v.type === 'Buffer' ? Buffer.from(v.data).toString('latin1') : v));
      for (const w of ['Team E2E', 'Gruppen-WLAN', 'Gruppen-Passwort-E2E', codeB]) assert.ok(!alles.includes(w), `Klartext «${w}» in ${t}`);
    }
    // Bruno: Tresor weg
    await sb.bringToFront();
    await knopfB('Aktualisieren').click();
    await sb.waitForTimeout(1500);
    assert.equal(await textB('Gruppen-WLAN').count(), 0, 'Bruno sieht nichts mehr');
    verstoesse.push(...(await sb.evaluate(() => window.__csp || [])));
    await kontextB.close();

    // 9. Nur eigene Quellen, keine CSP-Verstösse
    const fremd = anfragen.filter((u) => !u.startsWith(adresse) && !u.startsWith(oidc.basis) && !u.startsWith('data:') && !u.startsWith('blob:'));
    assert.deepEqual(fremd, [], 'keine fremden Anfragen');
    const csp = await seite.evaluate(() => window.__csp || []);
    assert.deepEqual([...csp, ...verstoesse], [], 'keine CSP-Verstösse');
    console.log(`E2E bestanden. Bilder: ${BILDER}`);
  } catch (e) {
    await bild('fehler').catch(() => {});
    if (sbFehler) await sbFehler().catch(() => {});
    console.error(konsole.slice(-40).join('\n'));
    throw e;
  } finally {
    await browser.close();
    await new Promise((r) => server.close(r));
    await pool.end();
    await oidc.ende();
    await pg.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
