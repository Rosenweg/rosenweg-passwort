// SPDX-License-Identifier: GPL-3.0-or-later
// Kleine OIDC-Attrappe für den End-to-End-Test: verhält sich für den PKCE-Ablauf
// wie authentik (Discovery, authorize, token mit PKCE, refresh, JWKS, ID-Token
// mit nonce und auth_time; prompt=login/max_age=0 = Passwort nochmals eingeben,
// max_age=N: nur wenn die Anmeldung älter als N Sekunden ist).
'use strict';
const http = require('node:http');
const crypto = require('node:crypto');

async function starten({ clientId = 'passwort', benutzer = 'e2e-person', name = 'Erika Test', gruppen = [] } = {}) {
  const { generateKeyPair, exportJWK, SignJWT } = await import('jose');
  const { privateKey, publicKey } = await generateKeyPair('RS256');
  const jwk = { ...(await exportJWK(publicKey)), kid: 'e2e', alg: 'RS256', use: 'sig' };
  const codes = new Map();
  const refreshs = new Map();
  let basis;
  const issuer = () => `${basis}/application/o/passwort/`;
  const zaehler = { authorize: 0, token: 0, frisch: 0 };
  // Zeitpunkt der letzten echten Anmeldung (Passwort) je Person, wie auth_time bei authentik.
  const angemeldet = new Map();
  // Mehrere Personen: «aktuell» meldet sich beim nächsten authorize an (wie ein anderer Browser).
  const personen = new Map([[benutzer, { name, gruppen }]]);
  let aktuell = benutzer;
  function benutzerSetzen(sub, angaben = {}) {
    personen.set(sub, { name: sub, gruppen: [], ...personen.get(sub), ...angaben });
    aktuell = sub;
  }

  const access = (sub) => new SignJWT({
    name: personen.get(sub)?.name ?? sub,
    email: `${sub}@rosenweg.test`,
    azp: clientId,
    ...(personen.get(sub)?.gruppen?.length ? { groups: personen.get(sub).gruppen } : {}),
  })
    .setProtectedHeader({ alg: 'RS256', kid: 'e2e' }).setIssuer(issuer()).setAudience(clientId)
    .setSubject(sub).setIssuedAt().setExpirationTime('10m').sign(privateKey);

  const idToken = (sub, nonce) => new SignJWT({
    ...(nonce ? { nonce } : {}),
    auth_time: angemeldet.get(sub),
    name: personen.get(sub)?.name ?? sub,
  })
    .setProtectedHeader({ alg: 'RS256', kid: 'e2e' }).setIssuer(issuer()).setAudience(clientId)
    .setSubject(sub).setIssuedAt().setExpirationTime('10m').sign(privateKey);

  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, basis);
    const cors = { 'access-control-allow-origin': req.headers.origin || '*', 'access-control-allow-headers': 'content-type' };
    const json = (code, body) => { res.writeHead(code, { 'content-type': 'application/json', ...cors }); res.end(JSON.stringify(body)); };
    if (req.method === 'OPTIONS') { res.writeHead(204, cors); return res.end(); }
    const p = url.pathname;
    if (p === '/application/o/passwort/.well-known/openid-configuration') {
      return json(200, {
        issuer: issuer(),
        authorization_endpoint: `${basis}/application/o/authorize/`,
        token_endpoint: `${basis}/application/o/token/`,
        jwks_uri: `${issuer()}jwks/`,
      });
    }
    if (p === '/application/o/passwort/jwks/') return json(200, { keys: [jwk] });
    if (p === '/application/o/authorize/') {
      zaehler.authorize++;
      const q = url.searchParams;
      if (q.get('client_id') !== clientId || q.get('code_challenge_method') !== 'S256') return json(400, { error: 'invalid_request' });
      const code = crypto.randomBytes(16).toString('hex');
      // Erste Anmeldung oder ausdrücklich frisch verlangt: «Passwort eingegeben» jetzt.
      // max_age wie authentik: ist die Anmeldung älter, nochmals anmelden.
      const zuAlt = q.has('max_age') && angemeldet.has(aktuell) && Date.now() / 1000 - angemeldet.get(aktuell) > Number(q.get('max_age'));
      const frisch = q.get('prompt') === 'login' || q.get('max_age') === '0' || zuAlt;
      if (frisch) zaehler.frisch++;
      if (frisch || !angemeldet.has(aktuell)) angemeldet.set(aktuell, Math.floor(Date.now() / 1000));
      codes.set(code, { challenge: q.get('code_challenge'), redirect: q.get('redirect_uri'), sub: aktuell, nonce: q.get('nonce') });
      const ziel = new URL(q.get('redirect_uri'));
      ziel.searchParams.set('code', code);
      ziel.searchParams.set('state', q.get('state'));
      res.writeHead(302, { location: ziel.toString() });
      return res.end();
    }
    if (p === '/application/o/token/' && req.method === 'POST') {
      zaehler.token++;
      let body = '';
      for await (const c of req) body += c;
      const f = new URLSearchParams(body);
      if (f.get('client_id') !== clientId) return json(400, { error: 'invalid_client' });
      let sub;
      let nonce;
      if (f.get('grant_type') === 'authorization_code') {
        const c = codes.get(f.get('code'));
        codes.delete(f.get('code'));
        const challenge = crypto.createHash('sha256').update(f.get('code_verifier') || '').digest('base64url');
        if (!c || c.challenge !== challenge || c.redirect !== f.get('redirect_uri')) return json(400, { error: 'invalid_grant' });
        sub = c.sub;
        nonce = c.nonce;
      } else if (f.get('grant_type') === 'refresh_token') {
        sub = refreshs.get(f.get('refresh_token'));
        if (!sub) return json(400, { error: 'invalid_grant' });
      } else return json(400, { error: 'unsupported_grant_type' });
      const refresh = crypto.randomBytes(16).toString('hex');
      refreshs.set(refresh, sub);
      return json(200, {
        access_token: await access(sub), id_token: await idToken(sub, nonce), token_type: 'Bearer', expires_in: 600, refresh_token: refresh,
      });
    }
    json(404, { error: 'not_found' });
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  basis = `http://127.0.0.1:${server.address().port}`;
  return { issuer: issuer(), basis, zaehler, benutzerSetzen, ende: () => new Promise((r) => server.close(r)) };
}

module.exports = { starten };
