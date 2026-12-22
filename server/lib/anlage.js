// SPDX-License-Identifier: GPL-3.0-or-later
//
// Anmeldung auf GETEILTEN Telefonen (Etappe 3e): Anlage-Token statt authentik.
//
// Auf einem geteilten Rosenweg-Telefon meldet sich die Person nur in Rosenweg
// Gerät an (Karte, QR-Code oder Rosenweg-Konto). Die Passwort-App fragt Rosenweg
// Gerät (AnlageProvider, call "passwort_token"), Gerät fragt die PBX-API auf
// CT 220 (POST /api/telefon/passwort-token, mit dem Gerätezugang), und die PBX-API
// stellt für die gerade angemeldete Person ein kurzes Token aus:
//
//   HS256, Schlüssel PASSWORT_ANLAGE_SECRET (nur hier und auf CT 220; ein anderer
//   als PORTAL_ANLAGE_SECRET der Haupt-API)
//   iss "rosenweg-anlage", aud "rosenweg-passwort"
//   email, name, ext (Nebenstelle = Kennung des Telefons), sitzung (Marke der
//   Anmeldung am Telefon), paket "ch.rosenweg4303.passwort", optional sub
//   (authentik-uid der Person)
//   iat, exp (höchstens 600 s), jti
//
// Wer die Person ist, sagt die Sitzung der Anlage. Den authentik-`sub` (das
// Konto hier hängt daran) nimmt der Server aus dem Feld `sub`, wenn die Anlage
// es mitschickt (T5, empfohlen: die E-Mail kann eine Person in authentik
// selbst ändern); die E-Mail muss dann zum selben Benutzer passen. Ohne `sub`
// sucht er wie bisher über die E-Mail im Stand des AD-Abgleichs (authentik-API,
// nur lesend): genau ein Benutzer mit dieser E-Mail, und er muss aktiv sein.
//
// Was so ein Token darf, ist enger als bei authentik: siehe erlaubtAmTelefon.
// Allein öffnet es nichts; dafür braucht es die PIN (Serverhälfte) und den
// Keystore des Telefons (docs/krypto.md, «Geteilte Telefone»).
'use strict';
const crypto = require('node:crypto');
const { AnmeldeFehler } = require('./auth');

const ISS = 'rosenweg-anlage';
const AUD = 'rosenweg-passwort';
const PAKET = 'ch.rosenweg4303.passwort';
const MAX_LEBEN_S = 600;
const UHR_TOLERANZ_S = 30;
const EXT = /^[0-9A-Za-z_-]{1,32}$/;

function b64urlJson(s) {
  try {
    return JSON.parse(Buffer.from(String(s), 'base64url').toString('utf8'));
  } catch {
    return null;
  }
}

/** Sieht aus wie ein Anlage-Token für uns (ohne Signaturprüfung, nur zum Vorsortieren). */
function istAnlageToken(token) {
  const t = String(token || '').split('.');
  if (t.length !== 3 || token.length > 4096) return false;
  const kopf = b64urlJson(t[0]);
  const inhalt = b64urlJson(t[1]);
  return Boolean(kopf && inhalt && kopf.alg === 'HS256' && inhalt.iss === ISS);
}

/**
 * Inhalt prüfen (Signatur, Aussteller, Empfänger, Frist, Felder). Wirft AnmeldeFehler.
 * @returns {{email: string, name: string, ext: string, sitzung: string}}
 */
function tokenPruefen(geheimnis, token, jetztMs = Date.now()) {
  if (!geheimnis) throw new AnmeldeFehler('anlage_aus');
  if (!istAnlageToken(token)) throw new AnmeldeFehler('anlage_token');
  const [kopf, inhalt, sig] = token.split('.');
  const soll = crypto.createHmac('sha256', geheimnis).update(`${kopf}.${inhalt}`).digest();
  const ist = Buffer.from(sig, 'base64url');
  if (ist.length !== soll.length || !crypto.timingSafeEqual(ist, soll)) throw new AnmeldeFehler('anlage_signatur');
  const p = b64urlJson(inhalt);
  const jetzt = Math.floor(jetztMs / 1000);
  if (p.aud !== AUD) throw new AnmeldeFehler('anlage_empfaenger');
  if (typeof p.exp !== 'number' || typeof p.iat !== 'number') throw new AnmeldeFehler('anlage_frist');
  if (p.exp <= jetzt) throw new AnmeldeFehler('anlage_abgelaufen');
  if (p.iat > jetzt + UHR_TOLERANZ_S || p.exp - p.iat > MAX_LEBEN_S) throw new AnmeldeFehler('anlage_frist');
  if (p.paket !== PAKET) throw new AnmeldeFehler('anlage_paket');
  if (typeof p.email !== 'string' || !p.email.includes('@') || p.email.length > 320) throw new AnmeldeFehler('anlage_email');
  if (typeof p.ext !== 'string' || !EXT.test(p.ext)) throw new AnmeldeFehler('anlage_telefon');
  if (p.sub !== undefined && (typeof p.sub !== 'string' || !p.sub || p.sub.length > 255)) throw new AnmeldeFehler('anlage_sub');
  return {
    sub: p.sub ?? null,
    email: p.email.trim().toLowerCase(),
    name: typeof p.name === 'string' ? p.name.slice(0, 200) : '',
    ext: p.ext,
    sitzung: typeof p.sitzung === 'string' ? p.sitzung.slice(0, 64) : '',
  };
}

/**
 * Person im Stand des AD-Abgleichs: mit [sub] genau dieser Benutzer, und seine
 * E-Mail muss passen (sonst niemand); ohne [sub] genau ein Benutzer mit dieser
 * E-Mail (Gross/Klein egal). Ist sie nicht (eindeutig) darin, einmal frisch holen
 * – höchstens einmal je Minute.
 */
function personSucher(abgleich, { frischMs = 60_000 } = {}) {
  let zuletztFrisch = 0;
  const suchen = (stand, email, sub) => {
    if (sub) {
      const b = stand.benutzer.find((x) => x.uid === sub);
      return b && b.email && b.email.toLowerCase() === email ? b : null;
    }
    const treffer = stand.benutzer.filter((b) => b.email && b.email.toLowerCase() === email);
    return treffer.length === 1 ? treffer[0] : null;
  };
  return async (email, sub = null) => {
    if (!abgleich?.an) throw new AnmeldeFehler('anlage_ohne_authentik');
    let stand = await abgleich.aktuellerStand({ hoechstensMs: 15 * 60_000 });
    let p = suchen(stand, email, sub);
    if (!p && Date.now() - zuletztFrisch > frischMs) {
      zuletztFrisch = Date.now();
      stand = await abgleich.aktuellerStand({ hoechstensMs: 0 });
      p = suchen(stand, email, sub);
    }
    return p;
  };
}

/**
 * Prüfer für die Middleware: Anlage-Token → req.nutzer mit `geteilt` (Telefon und Sitzung).
 * @param {object} o
 * @param {string} o.geheimnis  PASSWORT_ANLAGE_SECRET
 * @param {Function} o.personFinden  (email, sub) → {uid, name, aktiv} | null
 */
function anlagePruefer({ geheimnis, personFinden }) {
  const pruefen = async (token) => {
    const t = tokenPruefen(geheimnis, token);
    let p;
    try {
      p = await personFinden(t.email, t.sub);
    } catch (e) {
      if (e instanceof AnmeldeFehler) throw e;
      throw new AnmeldeFehler('anlage_authentik_weg');
    }
    if (!p) throw new AnmeldeFehler('anlage_person_unbekannt');
    if (!p.aktiv) throw new AnmeldeFehler('anlage_konto_inaktiv');
    return {
      sub: p.uid,
      name: p.name || t.name,
      email: t.email,
      gruppen: [],
      geteilt: { telefon: t.ext, sitzung: t.sitzung },
    };
  };
  pruefen.ist = istAnlageToken;
  return pruefen;
}

/**
 * Was ein Anlage-Token darf (Methode, Pfad unter /api/v1): eine ERLAUBNISLISTE,
 * genau das, was die App auf einem geteilten Telefon braucht. Alles andere
 * (Konto anlegen oder zurücksetzen, Ablage überschreiben, neuer Code, Tresore
 * und Mitglieder verwalten, Namen ändern, austreten, freischalten, Schlüssel
 * wechseln, Freigaben beantworten, Push, Bestätigungen, Tresor-Dienst, Abgleich)
 * geht nur mit authentik. Admin ist man so nie (istAdmin).
 *
 * - Lesen: Konto, Geräte, Tresore, Einträge (auch frühere Fassungen),
 *   Mitglieder, Protokolle, Schlüssel anderer, Ablage, Hinweise, Freigaben.
 * - PIN: Serverhälfte gegen den Nachweis, Sperre mit frischer Anmeldung lösen.
 * - Geräte: nur Art «geteilt» anmelden bzw. entfernen (app.js, geraetLesen und
 *   DELETE prüfen die Art), «zuletzt gesehen».
 * - Freigabe ANFRAGEN (dieses Telefon ist das neue Gerät): anfragen, eigenen
 *   Schlüssel zeigen, abholen/abbrechen. Beantworten nur auf eigenen Geräten.
 * - Einträge anlegen, ändern, in den Papierkorb und zurück; Anhänge ebenso
 *   (hochladen, herunterladen, Papierkorb). Endgültig löschen und neu
 *   verschlüsseln nur mit authentik.
 * - Signal-Strom (Karte), Hinweis als gesehen markieren.
 */
const UUID = '[0-9a-fA-F-]{36}';
const ERLAUBT = [
  ['GET', /^\/ich$/],
  ['GET', /^\/konto\/ablage$/],
  ['GET', new RegExp(`^/konten/${UUID}/schluessel$`)],
  ['GET', /^\/geraete$/],
  ['GET', /^\/tresore$/],
  ['GET', new RegExp(`^/tresore/${UUID}/(eintraege|mitglieder|protokoll)$`)],
  ['GET', new RegExp(`^/tresore/${UUID}/eintraege/${UUID}/verlauf$`)],
  ['GET', /^\/protokoll$/],
  ['GET', /^\/hinweise$/],
  ['DELETE', /^\/hinweise\/\d+$/],
  ['GET', /^\/freigaben$/],
  ['GET', new RegExp(`^/freigaben/${UUID}$`)],
  ['POST', /^\/freigaben$/],
  ['POST', new RegExp(`^/freigaben/${UUID}/schluessel$`)],
  ['DELETE', new RegExp(`^/freigaben/${UUID}$`)],
  ['POST', /^\/geraete$/],
  ['DELETE', new RegExp(`^/geraete/${UUID}$`)],
  ['POST', new RegExp(`^/geraete/${UUID}/(gesehen|pin|pin/freigeben)$`)],
  ['POST', new RegExp(`^/tresore/${UUID}/eintraege$`)],
  ['PUT', new RegExp(`^/tresore/${UUID}/eintraege/${UUID}$`)],
  ['DELETE', new RegExp(`^/tresore/${UUID}/eintraege/${UUID}$`)],
  ['POST', new RegExp(`^/tresore/${UUID}/eintraege/${UUID}/wiederherstellen$`)],
  // Anhänge (Etappe 4b) mit denselben Rechten wie Einträge; neu verschlüsseln nicht (nur am eigenen Gerät).
  ['GET', new RegExp(`^/tresore/${UUID}/anhaenge$`)],
  ['GET', new RegExp(`^/tresore/${UUID}/anhaenge/${UUID}$`)],
  ['POST', new RegExp(`^/tresore/${UUID}/eintraege/${UUID}/anhaenge/${UUID}$`)],
  ['DELETE', new RegExp(`^/tresore/${UUID}/anhaenge/${UUID}$`)],
  ['POST', new RegExp(`^/tresore/${UUID}/anhaenge/${UUID}/wiederherstellen$`)],
  ['POST', /^\/signale\/karte$/],
];

function erlaubtAmTelefon(methode, pfad) {
  return ERLAUBT.some(([m, r]) => m === methode && r.test(pfad));
}

/** Token wie die PBX-API (für Tests und zum Ausprobieren). */
function tokenAusstellen(geheimnis, daten, { jetzt = Math.floor(Date.now() / 1000), leben = 300 } = {}) {
  const kopf = Buffer.from(JSON.stringify({ alg: 'HS256', typ: 'JWT' })).toString('base64url');
  const inhalt = Buffer.from(JSON.stringify({
    iss: ISS, aud: AUD, paket: PAKET, iat: jetzt, exp: jetzt + leben, jti: crypto.randomBytes(16).toString('hex'), ...daten,
  })).toString('base64url');
  const sig = crypto.createHmac('sha256', geheimnis).update(`${kopf}.${inhalt}`).digest('base64url');
  return `${kopf}.${inhalt}.${sig}`;
}

module.exports = { istAnlageToken, tokenPruefen, anlagePruefer, personSucher, erlaubtAmTelefon, tokenAusstellen, PAKET, AUD };
