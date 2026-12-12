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

  return async function pruefen(token) {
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
    return {
      sub: payload.sub,
      name: String(payload.name || payload.preferred_username || payload.email || ''),
      email: typeof payload.email === 'string' ? payload.email : null,
      gruppen: Array.isArray(payload.groups) ? payload.groups.filter((g) => typeof g === 'string') : [],
    };
  };
}

/** Express-Middleware: setzt req.nutzer oder antwortet 401. */
function middleware(pruefen) {
  return async (req, res, next) => {
    const h = req.get('authorization') || '';
    const m = /^Bearer ([A-Za-z0-9._~+/=-]+)$/.exec(h);
    if (!m) return res.status(401).json({ fehler: 'nicht_angemeldet' });
    try {
      req.nutzer = await pruefen(m[1]);
      next();
    } catch (e) {
      if (e instanceof AnmeldeFehler) return res.status(401).json({ fehler: 'nicht_angemeldet', grund: e.message });
      next(e);
    }
  };
}

module.exports = { pruefer, middleware, AnmeldeFehler };
