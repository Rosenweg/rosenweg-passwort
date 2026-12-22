// SPDX-License-Identifier: GPL-3.0-or-later
//
// Tresor-Dienst für verwaltete AD-Tresore (eigener Container, eigener LXC).
//
//   node tresor-dienst.js einrichten [--ersetzen]   neues Dienst-Konto, zeigt den Wiederherstellungscode
//   node tresor-dienst.js wiederherstellen          Schlüssel mit dem Code vom Papier zurückholen
//   node tresor-dienst.js pruefcode                 Prüfcode, öffentlicher Schlüssel (für den Pin in der App) und Stand
//   node tresor-dienst.js admins                    verankerte Admin-Schlüssel zeigen (die App prüft das selbst, Seite Tresor-Dienst)
//   node tresor-dienst.js admin-verankern <konto-id|sub> [--ersetzen]
//                                                   Admin-Schlüssel nach Vergleich des Prüfcodes verankern
//   node tresor-dienst.js ablage-annehmen           nach einem Ablage-Alarm den Stand des Servers bewusst annehmen
//   node tresor-dienst.js gesund                    für den Healthcheck
//   node tresor-dienst.js                           laufen (Standard)
//
// Einstellungen: siehe README («Tresor-Dienst») und betrieb/AUSROLLEN.md.
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const readline = require('node:readline/promises');
const K = require('./lib/krypto');
const authentik = require('./lib/authentik');
const { dienst, apiKlient, ApiFehler, lokalerStand } = require('./lib/tresordienst');
const { signalWecker } = require('./lib/dienstsignale');

const env = process.env;
const DATEN = env.DIENST_DATEN || '/daten';
const SCHLUESSEL = path.join(DATEN, 'dienst-schluessel.json');
// Version und Hash der zuletzt gesehenen Ablage (Rollback-Schutz, N5): im selben Volume.
const ABLAGE_STAND = path.join(DATEN, 'ablage-stand.json');
const LEBT = path.join(env.DIENST_LEBT_VERZEICHNIS || '/tmp', 'tresor-dienst.lebt');
// Rückfall: so oft läuft der Dienst auch ohne Signal (AD-Änderungen in authentik, Strom weg).
const SEKUNDEN = Number(env.DIENST_SEKUNDEN || 600);
// Nach einem Signal kurz sammeln (ein AD-Abgleich meldet vieles nacheinander).
const SAMMELN_MS = 2000;
const b64 = (b) => Buffer.from(b).toString('base64');

function api() {
  const basis = (env.PASSWORT_API_URL || '').replace(/\/$/, '');
  const token = env.TRESOR_DIENST_TOKEN || '';
  if (!basis || !token) throw new Error('PASSWORT_API_URL und TRESOR_DIENST_TOKEN fehlen.');
  return apiKlient({ basis, token });
}

function schluesselLesen() {
  if (!fs.existsSync(SCHLUESSEL)) {
    throw new Error(`${SCHLUESSEL} fehlt. Erst «einrichten» oder «wiederherstellen» (betrieb/AUSROLLEN.md, Tresor-Dienst).`);
  }
  const st = fs.statSync(SCHLUESSEL);
  if (st.mode & 0o077) throw new Error(`${SCHLUESSEL} ist für andere lesbar (Modus ${(st.mode & 0o777).toString(8)}); erwartet 600.`);
  const j = JSON.parse(fs.readFileSync(SCHLUESSEL, 'utf8'));
  if (j.v !== 1 || !/^[0-9a-f]{64}$/.test(j.geheimnis)) throw new Error(`${SCHLUESSEL}: unbekanntes Format`);
  return { kontoId: j.kontoId, konto: K.kontoschluesselAus(Buffer.from(j.geheimnis, 'hex')) };
}

function schluesselSchreiben(kontoId, geheimnis) {
  fs.mkdirSync(DATEN, { recursive: true, mode: 0o700 });
  const neu = `${SCHLUESSEL}.neu`;
  fs.writeFileSync(neu, `${JSON.stringify({ v: 1, kontoId, geheimnis: Buffer.from(geheimnis).toString('hex') })}\n`, { mode: 0o600, flag: 'wx' });
  fs.renameSync(neu, SCHLUESSEL);
}

async function einrichten(ersetzen) {
  if (fs.existsSync(SCHLUESSEL)) throw new Error(`${SCHLUESSEL} gibt es schon – nichts geändert.`);
  const a = api();
  try {
    const vorhanden = await a.get('/dienst/konto');
    if (!ersetzen) {
      throw new Error(`Beim Server gibt es schon ein Dienst-Konto (${vorhanden.kontoId}). Mit dem Code vom Papier «wiederherstellen» – `
        + 'oder bewusst «einrichten --ersetzen» (dann sind die bisherigen Zugänge des Dienstes weg und ein Admin muss neu bestätigen).');
    }
  } catch (e) {
    if (!(e instanceof ApiFehler && e.status === 404)) throw e;
  }
  const kontoId = K.neueId();
  const geheimnis = Buffer.from(require('node:crypto').randomBytes(32));
  const konto = K.kontoschluesselAus(geheimnis);
  const codeBytes = Buffer.from(require('node:crypto').randomBytes(16));
  const w = K.wiederherstellungErstellen(konto, kontoId, codeBytes);
  const o = K.oeffentlich(konto, kontoId);
  await a.post('/dienst/konto', {
    id: kontoId, boxPublic: b64(o.box), signPublic: b64(o.sign), signatur: b64(o.signatur),
    wiederherstellung: { salz: b64(w.salz), ops: w.ops, mem: w.mem, umschlag: b64(w.umschlag) },
  });
  schluesselSchreiben(kontoId, geheimnis);
  console.log([
    '',
    'Tresor-Dienst eingerichtet.',
    '',
    '  Wiederherstellungscode (auf Papier notieren, sicher aufbewahren – wird nie mehr angezeigt):',
    '',
    `      ${K.codeAus(codeBytes)}`,
    '',
    `  Prüfcode des Tresor-Dienstes: ${K.pruefcode(o.box, o.sign)}`,
    '',
    'Jetzt in Rosenweg Passwort als Admin (technik/Präsident): Menü → Tresor-Dienst → Bestätigen,',
    'und dort den Prüfcode des Tresor-Dienstes mit diesem hier vergleichen (nicht deinen eigenen Prüfcode).',
    '',
  ].join('\n'));
}

async function wiederherstellen() {
  if (fs.existsSync(SCHLUESSEL)) throw new Error(`${SCHLUESSEL} gibt es schon – nichts geändert.`);
  const a = api();
  const d = await a.get('/dienst/konto');
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  const code = await rl.question('Wiederherstellungscode: ');
  rl.close();
  const w = d.wiederherstellung;
  const konto = K.wiederherstellen({ salz: Buffer.from(w.salz, 'base64'), ops: w.ops, mem: w.mem, umschlag: Buffer.from(w.umschlag, 'base64') }, d.kontoId, code);
  const o = K.oeffentlich(konto, d.kontoId);
  if (b64(o.box) !== d.boxPublic || b64(o.sign) !== d.signPublic) throw new Error('Die Schlüssel passen nicht zum Dienst-Konto beim Server.');
  schluesselSchreiben(d.kontoId, konto.geheimnis);
  console.log(`Schlüssel wiederhergestellt. Prüfcode des Tresor-Dienstes: ${K.pruefcode(o.box, o.sign)}`);
}

async function pruefcode() {
  const { kontoId, konto } = schluesselLesen();
  const o = K.oeffentlich(konto, kontoId);
  console.log(`Konto: ${kontoId}\nPrüfcode des Tresor-Dienstes: ${K.pruefcode(o.box, o.sign)}`);
  // Öffentlich, kein Geheimnis: fest in der App (app/lib/dienste/dienst_pin.dart, DIENST_SCHLUESSEL).
  console.log(`Öffentlicher Schlüssel (box ‖ sign, hex): ${Buffer.concat([o.box, o.sign]).toString('hex')}`);
  try {
    const d = await api().get('/dienst/konto');
    const stand = d.kontoId !== kontoId ? 'anderes Konto beim Server!' : d.widerrufen ? 'widerrufen' : d.bestaetigt ? `bestätigt (${d.bestaetigt})` : 'wartet auf Bestätigung';
    console.log(`Stand: ${stand}`);
  } catch (e) {
    console.log(`Stand: Server nicht erreichbar (${e.message})`);
  }
}

function gesund() {
  try {
    const alter = (Date.now() - fs.statSync(LEBT).mtimeMs) / 1000;
    process.exit(alter < Math.max(3 * SEKUNDEN, 180) ? 0 : 1);
  } catch {
    process.exit(1);
  }
}

function dienstBauen() {
  const { kontoId, konto } = schluesselLesen();
  const a = api();
  const { apiUrl, apiToken } = { apiUrl: env.AUTHENTIK_API_URL || '', apiToken: env.AUTHENTIK_API_TOKEN || '' };
  if (!apiUrl || !apiToken) throw new Error('AUTHENTIK_API_URL und AUTHENTIK_API_TOKEN fehlen (nur lesendes Token, siehe AUSROLLEN.md).');
  const adminGruppen = (env.ADMIN_GRUPPEN || 'technik,präsident,praesident').split(',').map((x) => x.trim().toLowerCase()).filter(Boolean);
  const d = dienst({ api: a, authentik: authentik.klient({ apiUrl, apiToken }), konto, kontoId, adminGruppen, lokal: lokalerStand(ABLAGE_STAND) });
  return { d, a, kontoId };
}

async function frage(text) {
  const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
  try {
    return (await rl.question(text)).trim().toLowerCase();
  } finally {
    rl.close();
  }
}

async function admins() {
  const { d } = dienstBauen();
  const liste = await d.admins();
  if (!liste.length) console.log('Noch kein Admin verankert (beim ersten Lauf nach der Bestätigung: der bestätigende Admin).');
  for (const x of liste) console.log(`${x.sub}  Konto ${x.kontoId}  eigener Prüfcode des Admins ${x.pruefcode}  seit ${x.seit} (${x.quelle})`);
  console.log('\nPrüfen geht einfacher in der App: Jeder Admin sieht auf der Seite «Tresor-Dienst» unter «Dein Admin-Schlüssel»');
  console.log('ein grünes Häkchen, wenn sein Schlüssel hier richtig hinterlegt ist. Von Hand: jeden Code oben mit dem eigenen');
  console.log('Prüfcode dieses Admins vergleichen (seine App: Einstellungen → Mein Prüfcode) – nicht mit dem Prüfcode des Tresor-Dienstes.');
}

async function adminVerankern(wer, ersetzen) {
  if (!wer) throw new Error('admin-verankern <konto-id|sub> [--ersetzen]');
  const { d } = dienstBauen();
  const r = await d.adminManuellVerankern(wer, async (a) => {
    console.log(`\n${a.ersetzt ? 'ERSETZEN – ' : ''}Admin ${a.name} (${a.sub}, Konto ${a.kontoId})\n  eigener Prüfcode des Admins laut Server: ${a.pruefcode}\n`);
    console.log('Vergleiche ihn mit dem eigenen Prüfcode dieser Person: in ihrer App unter Einstellungen → «Mein Prüfcode»');
    console.log('(persönlich oder am Telefon). NICHT mit dem Prüfcode des Tresor-Dienstes (39069 …) vergleichen.');
    return (await frage('Stimmt er genau überein? (ja/nein) ')) === 'ja';
  }, { ersetzen });
  console.log(r.schon ? 'Schon verankert.' : r.verankert ? 'Verankert.' : 'Nichts geändert.');
}

async function ablageAnnehmen() {
  const { d } = dienstBauen();
  console.log('Nach einem Ablage-Alarm den Stand des Servers annehmen. Nur, wenn klar ist, warum er sich geändert hat');
  console.log('(z. B. Datenbank aus einer Sicherung zurückgeholt). Bei einer leeren Ablage lernt der Dienst alle Personen neu');
  console.log('(jede braucht wieder die Bestätigung eines Admins).');
  if ((await frage('Stand des Servers annehmen? (ja/nein) ')) !== 'ja') return console.log('Nichts geändert.');
  const r = await d.ablageAnnehmen();
  console.log(`Angenommen: Version ${r.version}${r.leer ? ' (leer)' : ''}.`);
}

async function laufen() {
  const { d, a, kontoId } = dienstBauen();
  // Gehört der Schlüssel zum Dienst-Konto beim Server?
  const server = await a.get('/dienst/konto');
  if (server.kontoId !== kontoId || server.boxPublic !== b64(d.ich.box)) {
    throw new Error('Der Schlüssel in /daten gehört nicht zum Dienst-Konto beim Server. Nichts tun.');
  }
  console.log(`Tresor-Dienst läuft (bei Signalen, sonst alle ${SEKUNDEN} s). Prüfcode des Tresor-Dienstes: ${d.pruefcode()}`);
  let weiter = true;
  let geweckt = false;
  let aufwecken = null;
  const wecken = () => {
    geweckt = true;
    aufwecken?.();
  };
  const signale = signalWecker({ basis: (env.PASSWORT_API_URL || '').replace(/\/$/, ''), token: env.TRESOR_DIENST_TOKEN || '', wecken });
  signale.starten();
  const halt = () => {
    weiter = false;
    signale.stoppen();
    aufwecken?.();
  };
  process.on('SIGTERM', halt);
  process.on('SIGINT', halt);
  while (weiter) {
    try {
      const e = await d.lauf();
      // Bei Ablage-Alarm oder Zweifel an authentik nicht «gesund» melden: der Healthcheck schlägt an.
      if (e.status !== 'ablage_alarm' && e.status !== 'authentik_zweifel') fs.writeFileSync(LEBT, new Date().toISOString());
      if (e.eingerichtet || e.freigegeben || e.entfernt || e.gewechselt || e.wartet.length) {
        console.log(`Tresor-Dienst: ${e.tresore} Tresore, ${e.eingerichtet} eingerichtet, ${e.freigegeben} freigegeben, `
          + `${e.entfernt} entfernt, ${e.gewechselt} Schlüsselwechsel${e.wartet.length ? `, warten auf Admin: ${e.wartet.join(', ')}` : ''}`);
      }
    } catch (f) {
      console.error(`Tresor-Dienst: Lauf fehlgeschlagen: ${f.message}`);
    }
    // Warten auf ein Signal oder den Rückfall; nach einem Signal kurz sammeln.
    if (!geweckt && weiter) {
      await new Promise((r) => {
        const t = setTimeout(r, SEKUNDEN * 1000);
        aufwecken = () => { clearTimeout(t); r(); };
      });
      aufwecken = null;
    }
    if (geweckt && weiter) await new Promise((r) => setTimeout(r, SAMMELN_MS));
    geweckt = false;
  }
}

async function main() {
  await K.laden();
  const [befehl = 'laufen', ...rest] = process.argv.slice(2);
  switch (befehl) {
    case 'einrichten': return einrichten(rest.includes('--ersetzen'));
    case 'wiederherstellen': return wiederherstellen();
    case 'pruefcode': return pruefcode();
    case 'admins': return admins();
    case 'admin-verankern': return adminVerankern(rest.find((x) => !x.startsWith('--')), rest.includes('--ersetzen'));
    case 'ablage-annehmen': return ablageAnnehmen();
    case 'gesund': return gesund();
    case 'laufen': return laufen();
    default: throw new Error(`Unbekannter Befehl «${befehl}»`);
  }
}

main().catch((e) => {
  console.error(e.message);
  process.exit(1);
});
