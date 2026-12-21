// SPDX-License-Identifier: GPL-3.0-or-later
//
// Firebase Cloud Messaging (HTTP v1) ohne Firebase-SDK, wie die Haupt-API
// (Website api/lib/fcm.js, Entscheid 08.12.2026): gemeinsames Firebase-Projekt
// rosenweg-4303 «Rosenweg», Dienstkonto-Schlüssel als Datei (FCM_SCHLUESSEL,
// im Container nur lesend eingebunden), nie im Repo. Neue oder getauschte
// Schlüssel liest der Server ohne Neustart. Ohne Datei ist FCM aus.
//
// Gesendet werden nur Datennachrichten ohne Inhalt («Tresor X hat Stand Y»,
// «Freigabe wartet»); das Gerät holt die Daten selbst verschlüsselt ab.
'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');

const SCOPE = 'https://www.googleapis.com/auth/firebase.messaging';

function b64url(x) {
  return Buffer.from(x).toString('base64url');
}

/** Signiertes JWT für den OAuth-Token-Austausch (RFC 7523). */
function zusicherung(konto, jetztS) {
  const kopf = b64url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const inhalt = b64url(JSON.stringify({
    iss: konto.client_email, scope: SCOPE, aud: konto.token_uri || 'https://oauth2.googleapis.com/token',
    iat: jetztS, exp: jetztS + 3600,
  }));
  const sig = crypto.createSign('RSA-SHA256').update(`${kopf}.${inhalt}`).sign(konto.private_key);
  return `${kopf}.${inhalt}.${b64url(sig)}`;
}

/** Fehler, nach denen ein Geräte-Token nie mehr gilt (beim Aufrufer vergessen). */
function tokenTot(status, json) {
  const code = json?.error?.details?.find?.((d) => d.errorCode)?.errorCode || json?.error?.status;
  return status === 404 || code === 'UNREGISTERED' || (status === 400 && code === 'INVALID_ARGUMENT');
}

/**
 * @param {object} o
 * @param {string} o.datei  Pfad zum Dienstkonto-Schlüssel (leer = FCM aus)
 */
function fcmSender({ datei = '', holen = fetch, uhr = Date.now, log = console } = {}) {
  let gelesen = null; // { konto, mtime } | null
  let zugang = null; // { token, bis }

  function konto() {
    if (!datei) return null;
    let st;
    try {
      st = fs.statSync(datei);
    } catch {
      gelesen = null;
      return null;
    }
    if (gelesen && gelesen.mtime === st.mtimeMs) return gelesen.konto;
    try {
      const k = JSON.parse(fs.readFileSync(datei, 'utf8'));
      if (!k.project_id || !k.client_email || !k.private_key) throw new Error('Felder fehlen');
      gelesen = { konto: k, mtime: st.mtimeMs };
      zugang = null;
      return k;
    } catch (e) {
      log.warn(`[fcm] Schlüssel unlesbar: ${e.message}`);
      gelesen = { konto: null, mtime: st.mtimeMs };
      return null;
    }
  }

  async function zugangsToken(k) {
    if (zugang && zugang.bis > uhr() + 60_000) return zugang.token;
    const r = await holen(k.token_uri || 'https://oauth2.googleapis.com/token', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer',
        assertion: zusicherung(k, Math.floor(uhr() / 1000)),
      }).toString(),
      signal: AbortSignal.timeout(15_000),
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok || !j.access_token) throw new Error(`OAuth ${r.status} ${j.error || ''}`.trim());
    zugang = { token: j.access_token, bis: uhr() + (Number(j.expires_in) || 3600) * 1000 };
    return zugang.token;
  }

  /**
   * Datennachricht an ein Geräte-Token. daten: flache Map (Werte werden Text).
   * dringend: Freigabe/Bestätigung (Android weckt das Gerät sofort).
   * -> { ok, tot } (tot: Token ungültig, beim Aufrufer löschen). Wirft nie.
   */
  async function senden(token, daten, { dringend = false } = {}) {
    const k = konto();
    if (!k) return { ok: false, tot: false, aus: true };
    try {
      const message = {
        token,
        data: Object.fromEntries(Object.entries(daten).map(([a, b]) => [a, String(b)])),
        // Gleiche Art ersetzt die ältere, solange das Gerät schläft; nach 10 min wertlos.
        android: { priority: dringend ? 'high' : 'normal', ttl: '600s', collapse_key: `passwort-${daten.art}` },
      };
      const r = await holen(`https://fcm.googleapis.com/v1/projects/${encodeURIComponent(k.project_id)}/messages:send`, {
        method: 'POST',
        headers: { Authorization: `Bearer ${await zugangsToken(k)}`, 'Content-Type': 'application/json' },
        body: JSON.stringify({ message }),
        signal: AbortSignal.timeout(15_000),
      });
      if (r.ok) return { ok: true, tot: false };
      const j = await r.json().catch(() => ({}));
      if (r.status === 401) zugang = null;
      const tot = tokenTot(r.status, j);
      if (!tot) log.warn(`[fcm] HTTP ${r.status} ${j?.error?.message || ''}`.trim());
      return { ok: false, tot };
    } catch (e) {
      log.warn(`[fcm] senden: ${e.message}`);
      return { ok: false, tot: false };
    }
  }

  return { get aktiv() { return konto() !== null; }, senden };
}

module.exports = { fcmSender, zusicherung, tokenTot };
