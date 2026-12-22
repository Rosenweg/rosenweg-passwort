// SPDX-License-Identifier: GPL-3.0-or-later
//
// Anmeldung: nur authentik (OIDC). Der Client schickt das Access-Token als
// Bearer; der Server prüft Signatur (JWKS), Aussteller, Empfänger (Client-ID)
// und Ablauf selbst – ohne Rundreise zu authentik pro Anfrage.
//
// authentik allein öffnet keine Daten: alles Gespeicherte ist mit Schlüsseln
// verschlüsselt, die nur auf den Geräten liegen.
'use strict';

/** jose ist ein ES-Modul; einmal laden. */
let josePromise;
const jose = () => (josePromise ||= import('jose'));

class AnmeldeFehler extends Error {}

const crypto = require('node:crypto');
const { bindungPruefer, BindungFehler } = require('./bindung');

const DIENST_PRAEFIX = 'dienst:';
const DIENST_SUB = 'dienst:tresor';

/**
 * @param {object} oidc  config.oidc
 * @param {object} [opt] { jwks } – für Tests ein lokales Schlüsselset
 */
function pruefer(oidc, opt = {}) {
  let jwks = opt.jwks || null;
  const clients = new Set([oidc.clientId, ...oidc.weitereClients]);

  async function schluessel() {
    if (jwks) return jwks;
    const { createRemoteJWKSet } = await jose();
    const basis = oidc.internerIssuer || oidc.issuer;
    jwks = createRemoteJWKSet(new URL('jwks/', basis), { cooldownDuration: 30_000, timeoutDuration: 5_000 });
    return jwks;
  }

  /**
   * ID-Token einer frischen Anmeldung prüfen (Bestätigungen durch Admins,
   * Entsperren mit dem Rosenweg-Konto):
   * Signatur, Aussteller, Empfänger = unser Client, Ablauf, auth_time und nonce.
   */
  async function idToken(token, { sub, nonce, hoechstensSekunden }) {
    const { jwtVerify, errors } = await jose();
    let payload;
    try {
      ({ payload } = await jwtVerify(token, await schluessel(), {
        issuer: oidc.issuer,
        audience: [...clients],
        algorithms: ['RS256', 'ES256', 'ES384', 'RS384', 'RS512', 'ES512', 'EdDSA'],
        clockTolerance: 30,
      }));
    } catch (e) {
      if (e instanceof errors.JOSEError) throw new AnmeldeFehler(e.code || 'id_token_ungueltig');
      throw e;
    }
    if (payload.sub !== sub) throw new AnmeldeFehler('andere_person');
    if (payload.nonce !== nonce) throw new AnmeldeFehler('nonce');
    const authTime = payload.auth_time == null ? NaN : Number(payload.auth_time);
    if (!Number.isFinite(authTime)) throw new AnmeldeFehler('ohne_auth_time');
    if (Date.now() / 1000 - authTime > hoechstensSekunden) throw new AnmeldeFehler('nicht_frisch');
    return { authTime };
  }

  const pruefen = async function pruefen(token) {
    const { jwtVerify, errors } = await jose();
    let payload;
    try {
      ({ payload } = await jwtVerify(token, await schluessel(), {
        issuer: oidc.issuer,
        algorithms: ['RS256', 'ES256', 'ES384', 'RS384', 'RS512', 'ES512', 'EdDSA'],
        clockTolerance: 30,
      }));
    } catch (e) {
      if (e instanceof errors.JOSEError) throw new AnmeldeFehler(e.code || 'token_ungueltig');
      throw e;
    }
    const aud = [].concat(payload.aud || []);
    const azp = payload.azp;
    if (!aud.some((a) => clients.has(a)) && !(azp && clients.has(azp))) throw new AnmeldeFehler('fremder_client');
    if (typeof payload.sub !== 'string' || !payload.sub) throw new AnmeldeFehler('ohne_sub');
    // «dienst:…» ist für den Tresor-Dienst reserviert (authentik vergibt Hashes).
    if (payload.sub.startsWith(DIENST_PRAEFIX)) throw new AnmeldeFehler('sub_reserviert');
    // Achte Prüfung (A2): Ein ID-Token ist kein Zugangstoken. authentik setzt in Access-Tokens
    // immer azp (= Client); ein Token mit nonce, aber ohne azp ist ein ID-Token (Bindung,
    // frische Anmeldung) – das sehen auch Admins und der Tresor-Dienst (Bindung), nie als Bearer.
    if (payload.nonce != null && payload.azp == null) throw new AnmeldeFehler('id_token');
    return {
      sub: payload.sub,
      name: String(payload.name || payload.preferred_username || payload.email || ''),
      email: typeof payload.email === 'string' ? payload.email : null,
      gruppen: Array.isArray(payload.groups) ? payload.groups.filter((g) => typeof g === 'string') : [],
      // Für die Middleware: Tokens mit nonce gegen gespeicherte Bindungen prüfen (bindungGesperrt).
      mitNonce: payload.nonce != null,
    };
  };
  pruefen.idToken = idToken;

  // Bindung Konto → Person (sechste Prüfung): Der Server prüft nur zur Plausibilität (kein Müll,
  // nur für die angemeldete Person) und speichert das Token; Dienst und Admin-Apps prüfen selbst.
  let bindung = null;
  pruefen.bindung = async (token, { sub, kontoId, box, sign }) => {
    bindung ||= bindungPruefer({ issuer: oidc.issuer, clientId: oidc.clientId, jwks: await schluessel() });
    const info = await bindung.pruefen(token, { kontoId, box, sign });
    if (info.sub !== sub) throw new BindungFehler('andere_person');
    return info;
  };
  return pruefen;
}

/** Anmeldung des Tresor-Dienstes: «Authorization: Dienst <geheimnis>», verglichen über SHA-256. */
function dienstPruefen(sha256hex, geheimnis) {
  if (!sha256hex || !/^[0-9a-f]{64}$/.test(sha256hex)) return false;
  const ist = crypto.createHash('sha256').update(geheimnis, 'utf8').digest();
  return crypto.timingSafeEqual(ist, Buffer.from(sha256hex, 'hex'));
}

/**
 * Express-Middleware: setzt req.nutzer oder antwortet 401.
 * [anlage] (lib/anlage.js, anlagePruefer): Anlage-Token geteilter Telefone; ohne
 * ihn gilt nur authentik.
 * [bindungGesperrt] (token, nutzer) → true: dieses Token ist als Bindung eines Kontos
 * gespeichert (achte Prüfung, A2) und gilt darum nie als Bearer – Admins und der
 * Tresor-Dienst bekommen es zu sehen.
 */
function middleware(pruefen, { dienstTokenSha256 = '', anlage = null, bindungGesperrt = null } = {}) {
  return async (req, res, next) => {
    const h = req.get('authorization') || '';
    const d = /^Dienst ([A-Za-z0-9._~+/=-]{32,200})$/.exec(h);
    if (d) {
      if (!dienstPruefen(dienstTokenSha256, d[1])) return res.status(401).json({ fehler: 'nicht_angemeldet', grund: 'dienst' });
      req.nutzer = { sub: DIENST_SUB, name: 'Rosenweg Tresor-Dienst', email: null, gruppen: [], dienst: true };
      return next();
    }
    const m = /^Bearer ([A-Za-z0-9._~+/=-]+)$/.exec(h);
    if (!m) return res.status(401).json({ fehler: 'nicht_angemeldet' });
    try {
      if (anlage && anlage.ist(m[1])) {
        req.nutzer = await anlage(m[1]);
      } else {
        const { mitNonce, ...nutzer } = await pruefen(m[1]);
        if (mitNonce && bindungGesperrt && await bindungGesperrt(m[1], nutzer)) throw new AnmeldeFehler('bindung');
        req.nutzer = nutzer;
      }
      next();
    } catch (e) {
      if (e instanceof AnmeldeFehler) return res.status(401).json({ fehler: 'nicht_angemeldet', grund: e.message });
      next(e);
    }
  };
}

module.exports = { pruefer, middleware, AnmeldeFehler, dienstPruefen, DIENST_SUB };
