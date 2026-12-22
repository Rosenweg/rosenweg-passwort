// SPDX-License-Identifier: GPL-3.0-or-later
//
// Bindung Konto → Person durch authentik (sechste Prüfung 12/2026).
//
// Beim Anlegen oder Zurücksetzen eines Kontos holt die App ein ID-Token von
// authentik, dessen nonce genau dieses Konto und diese Schlüssel nennt:
//
//   nonce = base64url( BLAKE2b-512( 'rwpw1|konto-bindung|<kontoId>|' ‖ box (32) ‖ sign (32) ) )
//
// Der Server speichert das Token nur (konto.bindung_token). Wer wissen will, wem ein
// Konto gehört (Tresor-Dienst, App eines bestätigenden Admins), prüft das Token selbst:
// Signatur gegen die JWKS von authentik (selbst geholt), Aussteller und Client fest
// eingebaut, nonce passt zu genau diesem Konto. Den sub nimmt er nur daraus – nie aus
// der Kontoliste des Servers. Ablauf (exp) darf überschritten sein (das Token bindet,
// es meldet nicht an), die Ausstellung (iat) aber nicht in der Zukunft liegen.
//
// Gleich in Dart: app/lib/dienste/bindung.dart (Prüfung) und konto.dart (nonce).
'use strict';
const crypto = require('node:crypto');

/** jose ist ein ES-Modul; einmal laden. */
let josePromise;
const jose = () => (josePromise ||= import('jose'));

const ALGORITHMEN = ['RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'ES512', 'EdDSA'];
/** So weit darf iat in der Zukunft liegen (Uhren). */
const UHR_SPIELRAUM_S = 120;

class BindungFehler extends Error {}

/** Signierter Text wie Krypto.signText: 'rwpw1|konto-bindung|<kontoId>' ‖ '|' … */
function bindungText(kontoId, box, sign) {
  return Buffer.concat([Buffer.from(`rwpw1|konto-bindung|${kontoId}|`, 'utf8'), Buffer.from(box), Buffer.from(sign)]);
}

/** nonce der Bindung (base64url ohne Auffüllung, 86 Zeichen). */
function bindungNonce(kontoId, box, sign) {
  if (Buffer.from(box).length !== 32 || Buffer.from(sign).length !== 32) throw new BindungFehler('schluessel');
  return crypto.createHash('blake2b512').update(bindungText(kontoId, box, sign)).digest('base64url');
}

/**
 * @param {object} o
 * @param {string} o.issuer      fest (nicht vom Server), mit «/» am Ende
 * @param {string} o.clientId    fest (Client «passwort»)
 * @param {Function|object} [o.jwks]  jose-Schlüsselquelle (Tests: createLocalJWKSet)
 * @param {string} [o.jwksUrl]   sonst: von hier holen (createRemoteJWKSet, mit Cache)
 * @param {Function} [o.holen]   fetch-Ersatz für die JWKS (Tests)
 */
function bindungPruefer({ issuer, clientId, jwks = null, jwksUrl = null, holen = fetch, jetzt = () => Date.now() }) {
  if (!issuer || !clientId) throw new Error('Bindung: issuer und clientId fehlen');
  let quelle = jwks;
  // Siebte Prüfung: «netz» (JWKS nicht abrufbar) heisst nur noch, dass das Holen der JWKS selbst
  // gescheitert ist (Verbindung, Zeit, kein 200, kein JWKS-JSON) – gezählt hier. Alles andere
  // (auch ERR_JOSE_GENERIC oder fremde Fehler beim Prüfen eines Tokens) ist ein ungültiges Token.
  let jwksFehler = 0;
  async function jwksHolen(url, opt) {
    let r;
    try {
      r = await holen(url, opt);
    } catch (e) {
      jwksFehler++;
      throw e;
    }
    if (r.status !== 200) {
      jwksFehler++;
      return r;
    }
    let text;
    try {
      text = await r.text();
      const j = JSON.parse(text);
      if (!j || !Array.isArray(j.keys)) jwksFehler++;
    } catch (e) {
      jwksFehler++;
      if (text === undefined) throw e;
    }
    return new Response(text, { status: 200, headers: { 'content-type': 'application/json' } });
  }
  async function schluessel() {
    if (quelle) return quelle;
    const { createRemoteJWKSet, customFetch } = await jose();
    quelle = createRemoteJWKSet(new URL(jwksUrl || new URL('jwks/', issuer).toString()), {
      cooldownDuration: 30_000, timeoutDuration: 10_000, [customFetch]: jwksHolen,
    });
    return quelle;
  }
  // Geprüfte Tokens merken (Signaturprüfung kostet, die Antwort ändert sich nicht).
  const gemerkt = new Map();

  /**
   * Token prüfen. Liefert { sub, name, benutzername, email, iat } oder wirft BindungFehler.
   * [konto]: { kontoId, box, sign } (Buffer) – das Konto, an das es gebunden sein muss.
   */
  async function pruefen(token, { kontoId, box, sign }) {
    if (typeof token !== 'string' || !token || token.length > 16384) throw new BindungFehler('fehlt');
    const nonce = bindungNonce(kontoId, box, sign);
    const merk = `${nonce}|${token}`;
    if (gemerkt.has(merk)) return gemerkt.get(merk);
    const { compactVerify } = await jose();
    let roh;
    const fehlerVorher = jwksFehler;
    try {
      ({ payload: roh } = await compactVerify(token, await schluessel(), { algorithms: ALGORITHMEN }));
    } catch (e) {
      // JWKS nicht erreichbar (Netz, Zeitüberschreitung, keine gültige Antwort): nicht prüfbar –
      // kein Zeichen für ein falsches Token (netz = true). Nur wenn das Holen selbst scheiterte.
      if (jwksFehler !== fehlerVorher || e?.code === 'ERR_JWKS_TIMEOUT') {
        throw Object.assign(new BindungFehler(`jwks:${e?.code || e?.message || 'fehler'}`), { netz: true });
      }
      throw new BindungFehler(`signatur:${e?.code || e?.name || 'ungueltig'}`);
    }
    let p;
    try {
      p = JSON.parse(Buffer.from(roh).toString('utf8'));
    } catch {
      throw new BindungFehler('format');
    }
    if (!p || typeof p !== 'object') throw new BindungFehler('format');
    if (p.iss !== issuer) throw new BindungFehler('issuer');
    const aud = [].concat(p.aud ?? []);
    if (!aud.includes(clientId)) throw new BindungFehler('client');
    if (aud.length > 1 && p.azp !== clientId) throw new BindungFehler('client');
    if (p.nonce !== nonce) throw new BindungFehler('nonce');
    if (typeof p.sub !== 'string' || !p.sub || p.sub.startsWith('dienst:')) throw new BindungFehler('sub');
    // Siebte Prüfung: iat ordnet Bindungen (stilles Ersetzen nur mit neuerer) – nur sinnvolle Werte.
    if (typeof p.iat !== 'number' || !Number.isFinite(p.iat) || p.iat < 0) throw new BindungFehler('iat');
    if (p.iat > jetzt() / 1000 + UHR_SPIELRAUM_S) throw new BindungFehler('iat_zukunft');
    const s = (x) => (typeof x === 'string' ? x : null);
    const info = {
      sub: p.sub, name: s(p.name), benutzername: s(p.preferred_username), email: s(p.email), iat: p.iat,
    };
    if (gemerkt.size > 2000) gemerkt.clear();
    gemerkt.set(merk, info);
    return info;
  }
  return { pruefen };
}

module.exports = { bindungNonce, bindungText, bindungPruefer, BindungFehler };
