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
// keine CSP-Verstösse, kein Klartext in der Datenbank.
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
  const oidc = await attrappe.starten();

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
  const feld = (name) => seite.getByRole('textbox', { name });
  async function tippen(name, text) {
    await feld(name).click();
    await seite.keyboard.press('Control+A');
    await seite.keyboard.type(text);
  }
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
      const texte = [document.body.innerText, ...[...document.querySelectorAll('[aria-label]')].map((e) => e.getAttribute('aria-label'))];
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
    await seite2.keyboard.type(code);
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

    // 9. Nur eigene Quellen, keine CSP-Verstösse
    const fremd = anfragen.filter((u) => !u.startsWith(adresse) && !u.startsWith(oidc.basis) && !u.startsWith('data:') && !u.startsWith('blob:'));
    assert.deepEqual(fremd, [], 'keine fremden Anfragen');
    const csp = await seite.evaluate(() => window.__csp || []);
    assert.deepEqual([...csp, ...verstoesse], [], 'keine CSP-Verstösse');
    console.log(`E2E bestanden. Bilder: ${BILDER}`);
  } catch (e) {
    await bild('fehler').catch(() => {});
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
