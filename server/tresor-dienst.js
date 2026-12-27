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
//   node tresor-dienst.js gruppen                   gemerkte Tresore mit AD-Gruppe, Version und Konten (neben dem Server)
//   node tresor-dienst.js gruppe-bestaetigen <tresor-id>
//                                                   AD-Gruppe eines gemerkten Tresors festlegen (nach «Gruppe nicht eindeutig»)
//   node tresor-dienst.js zweifel-bestaetigen       in authentik fehlende gemerkte Personen als ausgetreten bestätigen
//   node tresor-dienst.js ersatz-quittieren         ersetzte Schlüssel (Konto zurückgesetzt) nach Prüfung quittieren
//   node tresor-dienst.js bindungen [--quittieren]  gemerkte Konten mit Bindungsstand; abweichende Bindungen quittieren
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
const { bindungPruefer } = require('./lib/bindung');
const { dienst, apiKlient, ApiFehler, lokalerStand, alarmZustand } = require('./lib/tresordienst');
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
    'und dort den Prüfcode des Tresor-Dienstes mit diesem hier vergleichen (nicht Ihren eigenen Prüfcode).',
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

/**
 * Bindung Konto → Person (sechste Prüfung): ID-Tokens selbst prüfen. Aussteller und Client sind
 * fest im Dienst (wie in der App), nicht vom Server. Die Schlüssel (JWKS) holt der Dienst auf
 * demselben Weg wie die authentik-API (AUTHENTIK_API_URL, intern), sonst OIDC_JWKS_URL.
 */
function bindungBauen(apiUrl) {
  const issuer = (env.OIDC_ISSUER || 'https://authentik.rosenweg4303.ch/application/o/passwort/').replace(/\/?$/, '/');
  const clientId = env.OIDC_CLIENT_ID || 'passwort';
  const jwksUrl = env.OIDC_JWKS_URL || new URL(`${new URL(issuer).pathname}jwks/`, apiUrl).toString();
  return { bindung: bindungPruefer({ issuer, clientId, jwksUrl }), jwksUrl };
}

function dienstBauen() {
  const { kontoId, konto } = schluesselLesen();
  const a = api();
  const { apiUrl, apiToken } = { apiUrl: env.AUTHENTIK_API_URL || '', apiToken: env.AUTHENTIK_API_TOKEN || '' };
  if (!apiUrl || !apiToken) throw new Error('AUTHENTIK_API_URL und AUTHENTIK_API_TOKEN fehlen (nur lesendes Token, siehe AUSROLLEN.md).');
  const adminGruppen = (env.ADMIN_GRUPPEN || 'technik,präsident,praesident').split(',').map((x) => x.trim().toLowerCase()).filter(Boolean);
  const { bindung, jwksUrl } = bindungBauen(apiUrl);
  // Siebte Prüfung (P7-2): authentik nur über https: (normale TLS-Prüfung). http: nur mit
  // AUTHENTIK_UNSICHER=1, dann dauerhaft ALARM «authentik_http» (Healthcheck rot).
  const unsicher = env.AUTHENTIK_UNSICHER === '1';
  const http = [['AUTHENTIK_API_URL', apiUrl], [env.OIDC_JWKS_URL ? 'OIDC_JWKS_URL' : 'JWKS-URL (aus AUTHENTIK_API_URL)', jwksUrl]]
    .filter(([name, url]) => authentik.transportPruefen(name, url, { unsicher }));
  const d = dienst({
    api: a, authentik: authentik.klient({ apiUrl, apiToken }), bindung, konto, kontoId, adminGruppen, lokal: lokalerStand(ABLAGE_STAND),
    dauerAlarme: http.length ? [`authentik_http:${http.map(([name]) => name.split(' ')[0]).join(',')}`] : [],
  });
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
  console.log('\nPrüfen geht einfacher in der App: Jeder Admin sieht auf der Seite «Tresor-Dienst» unter «Ihr Admin-Schlüssel»');
  console.log('ein grünes Häkchen, wenn sein Schlüssel hier richtig hinterlegt ist. Von Hand: jeden Code oben mit dem eigenen');
  console.log('Prüfcode dieses Admins vergleichen (seine App: Einstellungen → Mein Prüfcode) – nicht mit dem Prüfcode des Tresor-Dienstes.');
}

async function adminVerankern(wer, ersetzen) {
  if (!wer) throw new Error('admin-verankern <konto-id|sub> [--ersetzen]');
  const { d } = dienstBauen();
  const r = await d.adminManuellVerankern(wer, async (a) => {
    console.log(`\n${a.ersetzt ? 'ERSETZEN – ' : ''}Admin ${a.name}${a.benutzername ? ` (${a.benutzername})` : ''}${a.email ? ` <${a.email}>` : ''}`);
    console.log(`  ${a.ausToken ? 'laut authentik (Bindung geprüft)' : 'laut Ablage des Dienstes'}: sub ${a.sub}, Konto ${a.kontoId}`);
    console.log(`  eigener Prüfcode des Admins laut Server: ${a.pruefcode}\n`);
    console.log('Vergleichen Sie ihn mit dem eigenen Prüfcode dieser Person: in ihrer App unter Einstellungen → «Mein Prüfcode»');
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
  console.log('Danach prüfen: «node tresor-dienst.js gruppen» (stimmen Gruppen und Konten?) und «admins».');
}

async function gruppen() {
  const { d } = dienstBauen();
  const liste = await d.gruppen();
  if (!liste.length) console.log('Keine Tresore gemerkt.');
  for (const x of liste) {
    const warn = x.unbekannt ? '  (dem Dienst unbekannt)'
      : !x.gruppe ? '  ← Gruppe nicht gemerkt'
        : x.server === null ? '  ← fehlt beim Server!'
          : x.server.toLowerCase() !== x.gruppe ? '  ← Server meldet eine andere Gruppe!' : '';
    console.log(`${x.id}  gemerkt «${x.gruppe ?? '–'}» v${x.version ?? '–'}, ${x.konten} Konten | Server «${x.server ?? '–'}» v${x.serverVersion ?? '–'}${warn}`);
  }
}

async function gruppeBestaetigen(tresorId) {
  if (!tresorId) throw new Error('gruppe-bestaetigen <tresor-id>');
  const { d } = dienstBauen();
  const r = await d.gruppeBestaetigen(tresorId, async (x) => {
    console.log(`\nTresor ${x.tresorId} (Version ${x.version})`);
    console.log(`  gemerkt:                  ${x.gemerkt ?? '(keine)'}`);
    console.log(`  verschlüsselter Name:     ${x.name ?? '(nicht lesbar)'}`);
    console.log(`  laut Server (unsicher):   ${x.server ?? '(fehlt)'}`);
    if (x.uebernommen) console.log(`  aus dem Namen übernommen: «${x.uebernommen.gruppe}» am ${x.uebernommen.zeit} (ALARM bis hier bestätigt)`);
    console.log(`\nGemerkte Personen dieses Tresors (Gruppen laut authentik):`);
    if (!x.personen.length) console.log('  (keine)');
    for (const p of x.personen) {
      console.log(`  ${p.name ?? '(fehlt in authentik)'}  sub ${p.sub}  Konto ${p.kontoId}${p.aktiv ? '' : '  (nicht aktiv)'}`
        + `  Gruppen: ${p.gruppen ? p.gruppen.join(', ') || '–' : '–'}`);
    }
    console.log('');
    console.log('Welche AD-Gruppe gehört zu diesem Tresor? Nur eintippen, wenn das sicher ist (z. B. mit den');
    console.log('Mitgliedern oder der Einrichtung abgeklärt). Leer = abbrechen.');
    return (await frage('AD-Gruppe: ')) || null;
  });
  console.log(r.abgebrochen ? 'Nichts geändert.' : `Gemerkt: «${r.gruppe}».`);
}

async function zweifelBestaetigen() {
  const { d } = dienstBauen();
  const z = await d.zweifelListe();
  if (!z.fehlen.length) return console.log(`Alle ${z.gemerkt} gemerkten Personen sind in authentik – nichts zu bestätigen.`);
  console.log(`${z.fehlen.length} von ${z.gemerkt} gemerkten Personen fehlen in authentik:\n`);
  for (const x of z.fehlen) console.log(`  ${x.sub}  Konto ${x.konto ?? '–'}  in: ${x.tresore.join(', ') || '–'}`);
  console.log('\nNur bestätigen, wenn diese Personen wirklich nicht mehr dabei sind (in authentik nachsehen!).');
  console.log('Fehlen sie nur wegen eines Fehlers (falsches Token, sub-Modus geändert), NICHT bestätigen.');
  console.log('Danach gelten sie als ausgetreten: der nächste Lauf wechselt die Schlüssel ihrer Tresore.');
  if ((await frage('Alle als ausgetreten bestätigen? (ja/nein) ')) !== 'ja') return console.log('Nichts geändert.');
  const r = await d.zweifelBestaetigen(z.fehlen.map((x) => x.sub));
  console.log(`Bestätigt: ${r.bestaetigt}.`);
}

async function ersatzQuittieren() {
  const { d } = dienstBauen();
  const liste = await d.ersatzListe();
  if (!liste.length) return console.log('Keine ersetzten Schlüssel offen.');
  const ersetzt = liste.filter((x) => x.art === 'pin');
  const zurueck = liste.filter((x) => x.art === 'zurueck');
  if (ersetzt.length) {
    console.log('Ersetzte Schlüssel (Konto zurückgesetzt, ohne Bindung+Bestätigung oder mit einer nicht neueren Bindung):\n');
    for (const x of ersetzt) console.log(`  ${x.sub}  Konto ${x.alt} → ${x.neu}  am ${x.zeit}`);
    console.log('\nNur quittieren, wenn die Person ihr Konto wirklich selbst zurückgesetzt hat (bei ihr nachfragen).');
    console.log('Sonst: das neue Konto in der App ablehnen und die authentik-Anmeldung der Person prüfen (Passwort, Sitzungen).\n');
  }
  if (zurueck.length) {
    console.log('Wieder aufgetauchte ERSETZTE Konten (ALARM pin_zurueck – der Server liefert ein altes Konto/einen alten Schlüssel):\n');
    for (const x of zurueck) console.log(`  ${x.sub}  Konto ${x.konto} (ersetzt war ${x.alt})  seit ${x.zeit}`);
    console.log('\nDas alte Konto bekommt so oder so nie wieder Zugang. Quittieren nimmt nur den ALARM weg. Vorher klären,');
    console.log('warum der Server es liefert (DB-Rücksicherung? Angriff?) – wer den alten Schlüssel hat, könnte es versuchen.\n');
  }
  if ((await frage('Alle quittieren? (ja/nein) ')) !== 'ja') return console.log('Nichts geändert.');
  const r = await d.ersatzQuittieren(liste.map((x) => x.sub));
  console.log(`Quittiert: ${r.quittiert}.`);
}

async function bindungen(quittieren) {
  const { d } = dienstBauen();
  const liste = await d.bindungenListe();
  if (!liste.length) return console.log('Keine Konten gemerkt.');
  let ohne = 0;
  for (const x of liste) {
    const rolle = [x.admin ? 'Admin-Anker' : '', x.pin ? 'Pin' : '', x.tresore ? `${x.tresore} Tresore` : ''].filter(Boolean).join(', ') || '–';
    const stand = x.abweichend ? `ABWEICHEND: Token nennt sub ${x.abweichend.laut} (${x.abweichend.benutzername ?? x.abweichend.name ?? '?'}) seit ${x.abweichend.zeit}`
      : x.bestaetigt ? `Bindung bestätigt seit ${x.seit}`
        : !x.server ? 'Konto beim Server nicht mehr vorhanden'
          : x.bindungBeimServer ? 'Bindung nachgereicht, wird beim nächsten Lauf geprüft' : 'ohne Bindung (App 0.8.6 fragt nach)';
    if (x.server && !x.bestaetigt && !x.abweichend) ohne++;
    console.log(`${x.sub ?? '(widersprüchlich)'}  Konto ${x.kontoId}  ${x.name ?? ''}  [${rolle}]  ${stand}`);
  }
  console.log(`\n${ohne} gemerkte Konten beim Server noch ohne Bindung.`);
  const offen = liste.filter((x) => x.abweichend);
  if (!quittieren) {
    if (offen.length) console.log(`${offen.length} ABWEICHEND (ALARM sub_abweichend) – prüfen, dann «bindungen --quittieren».`);
    return;
  }
  if (!offen.length) return console.log('Keine abweichenden Bindungen offen.');
  console.log('\nAbweichend heisst: Für dieses Konto hat sich bei authentik eine andere Person angemeldet (nonce über die');
  console.log('öffentlichen Schlüssel des Kontos). Das kann ein Angriffsversuch sein (jemand kennt die öffentlichen Schlüssel)');
  console.log('oder die Zuordnung von vor 0.8.5 war falsch (sie kam damals vom Server).');
  console.log('Mit der gemerkten Person klären: Ist es ihr Konto (Prüfcode vergleichen)? Ja: quittieren – das Konto bleibt bei');
  console.log('ihr. Nein: Konto in der App widerrufen und die Person aus dem Tresor nehmen (AD-Gruppe), Server prüfen.');
  if ((await frage('Alle abweichenden quittieren (Konto bleibt bei der gemerkten Person)? (ja/nein) ')) !== 'ja') return console.log('Nichts geändert.');
  const r = await d.bindungQuittieren(offen.map((x) => x.kontoId));
  console.log(`Quittiert: ${r.quittiert}.`);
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
      // Bei jedem ALARM nicht «gesund» melden: der Healthcheck schlägt an (README, «ALARM-Meldungen»).
      if (!alarmZustand(e)) fs.writeFileSync(LEBT, new Date().toISOString());
      else if (e.alarme?.length) console.error(`Tresor-Dienst: ${e.alarme.length} ALARM-Zustände in diesem Lauf: ${[...new Set(e.alarme.map((x) => x.split(':')[0]))].join(', ')}`);
      if (e.eingerichtet || e.freigegeben || e.entfernt || e.gewechselt || e.wartet.length || e.ohneBindung?.length) {
        console.log(`Tresor-Dienst: ${e.tresore} Tresore, ${e.eingerichtet} eingerichtet, ${e.freigegeben} freigegeben, `
          + `${e.entfernt} entfernt, ${e.gewechselt} Schlüsselwechsel${e.wartet.length ? `, warten auf Admin: ${e.wartet.join(', ')}` : ''}`
          + `${e.ohneBindung?.length ? `, warten auf neue App/Anmeldung: ${e.ohneBindung.join(', ')}` : ''}`);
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
    case 'gruppen': return gruppen();
    case 'gruppe-bestaetigen': return gruppeBestaetigen(rest[0]);
    case 'zweifel-bestaetigen': return zweifelBestaetigen();
    case 'ersatz-quittieren': return ersatzQuittieren();
    case 'bindungen': return bindungen(rest.includes('--quittieren'));
    case 'gesund': return gesund();
    case 'laufen': return laufen();
    default: throw new Error(`Unbekannter Befehl «${befehl}»`);
  }
}

main().catch((e) => {
  console.error(e.message);
  process.exit(1);
});
