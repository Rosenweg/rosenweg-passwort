// SPDX-License-Identifier: GPL-3.0-or-later
// Testumgebung: echte PostgreSQL (embedded-postgres), eigenes OIDC-Schlüsselpaar,
// App auf zufälligem Port.
'use strict';
const os = require('node:os');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const ISSUER = 'https://authentik.test/application/o/passwort/';

const DIENST_TOKEN = 'dienst-geheimnis-fuer-tests-0123456789abcdef';
const ANLAGE_GEHEIMNIS = 'anlage-geheimnis-fuer-tests-0123456789abcdef';

async function umgebung({ authentik = null, env = {} } = {}) {
  const { default: EmbeddedPostgres } = await import('embedded-postgres');
  const { generateKeyPair, exportJWK, createLocalJWKSet, SignJWT } = await import('jose');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pw-pg-'));
  const port = 20000 + Math.floor(Math.random() * 20000);
  const pg = new EmbeddedPostgres({ databaseDir: dir, user: 'postgres', password: 'test', port, persistent: false, onLog: () => {} });
  await pg.initialise();
  await pg.start();
  await pg.createDatabase('passwort');

  const db = require('../lib/db');
  const config = require('../lib/config').lesen({
    DATABASE_URL: `postgres://postgres:test@localhost:${port}/passwort`,
    OIDC_ISSUER: ISSUER,
    OIDC_CLIENT_ID: 'passwort',
    WEB_VERZEICHNIS: '',
    TRESOR_DIENST_TOKEN_SHA256: crypto.createHash('sha256').update(DIENST_TOKEN).digest('hex'),
    PASSWORT_ANLAGE_SECRET: ANLAGE_GEHEIMNIS,
    PASSWORT_MIN_APP_GRUPPEN: '',
    ...env,
  });
  const pool = db.pool(config.datenbank);
  await db.migrieren(pool);

  const { privateKey, publicKey } = await generateKeyPair('RS256');
  const jwk = { ...(await exportJWK(publicKey)), kid: 'test', alg: 'RS256' };
  const { pruefer } = require('../lib/auth');
  const pruefen = pruefer(config.oidc, { jwks: createLocalJWKSet({ keys: [jwk] }) });

  // nonce: wie authentik ein Access-Token nach einer Anmeldung mit nonce ausstellt (azp bleibt).
  async function token(sub, { aud = 'passwort', iss = ISSUER, ablauf = '5m', name = `Person ${sub}`, gruppen, nonce } = {}) {
    return new SignJWT({ name, email: `${sub}@test`, azp: aud, ...(gruppen ? { groups: gruppen } : {}), ...(nonce ? { nonce } : {}) })
      .setProtectedHeader({ alg: 'RS256', kid: 'test' })
      .setIssuer(iss).setAudience(aud).setSubject(sub).setIssuedAt().setExpirationTime(ablauf)
      .sign(privateKey);
  }

  /** ID-Token einer (frischen) Anmeldung, wie authentik es mit nonce und auth_time ausstellt. */
  async function idToken(sub, { nonce, authTime = Math.floor(Date.now() / 1000), aud = 'passwort' } = {}) {
    return new SignJWT({ nonce, auth_time: authTime })
      .setProtectedHeader({ alg: 'RS256', kid: 'test' })
      .setIssuer(ISSUER).setAudience(aud).setSubject(sub).setIssuedAt().setExpirationTime('5m')
      .sign(privateKey);
  }

  /**
   * Bindung Konto → Person (sechste Prüfung): ID-Token mit nonce über Konto und Schlüssel, wie die
   * App es beim Anlegen/Zurücksetzen von authentik holt. [opt]: andere Angaben im Token (Tests).
   */
  async function bindungToken(sub, kontoId, box, sign, { iat, exp = '5m', aud = 'passwort', iss = ISSUER, nonce, name = `Person ${sub}`, schl = privateKey, azp } = {}) {
    const { bindungNonce } = require('../lib/bindung');
    const j = new SignJWT({ nonce: nonce ?? bindungNonce(kontoId, box, sign), name, preferred_username: sub, email: `${sub}@test`, auth_time: Math.floor(Date.now() / 1000), ...(azp ? { azp } : {}) })
      .setProtectedHeader({ alg: 'RS256', kid: 'test' })
      .setIssuer(iss).setAudience(aud).setSubject(sub);
    if (iat !== undefined) j.setIssuedAt(iat); else j.setIssuedAt();
    return j.setExpirationTime(exp).sign(schl);
  }
  /** Prüfer, wie ihn der Tresor-Dienst hat (Schlüssel von «authentik» = Testschlüssel). */
  const bindung = require('../lib/bindung').bindungPruefer({ issuer: ISSUER, clientId: 'passwort', jwks: createLocalJWKSet({ keys: [jwk] }) });

  /** Frische Anmeldung vor «Konto zurücksetzen»: { idToken, zufall } für den Body. */
  async function zuruecksetzenFrisch(sub, opt = {}) {
    const zufall = crypto.randomBytes(24).toString('base64url');
    const nonce = require('../lib/konto').zuruecksetzenNonce(zufall);
    return { idToken: await idToken(sub, { nonce, ...opt }), zufall };
  }

  // AD-Abgleich: authentik-API als Attrappe (holen-Funktion), sonst aus.
  const { abgleicher } = require('../lib/abgleich');
  const klient = authentik ? require('../lib/authentik').klient({ apiUrl: 'https://authentik.test', apiToken: 't', holen: authentik }) : null;
  const abgleich = abgleicher({ pool, klient, protokoll: db.protokollieren, log: { warn() {}, error: (m) => process.env.ABGLEICH_LOG && console.error(m), log() {} } });

  // Signale: FCM und MQTT als Attrappen, die aufschreiben, was gesendet würde.
  const gesendet = { fcm: [], mqtt: [] };
  const fcm = {
    aktiv: true,
    tote: new Set(),
    async senden(token, daten, opt) {
      gesendet.fcm.push({ token, daten, dringend: Boolean(opt?.dringend) });
      return { ok: !fcm.tote.has(token), tot: fcm.tote.has(token) };
    },
  };
  const mqtt = { aktiv: true, melden: (thema, daten) => gesendet.mqtt.push({ thema, daten }) };
  const { signalZentrale } = require('../lib/signale');
  const signale = signalZentrale({ pool, fcm, mqtt, log: { warn: (m) => console.error(m), log() {} } });
  await signale.starten();

  // Geteilte Telefone: Anlage-Token (E-Mail → sub über den AD-Abgleich, also nur mit authentik-Attrappe).
  const anlageMod = require('../lib/anlage');
  const anlage = anlageMod.anlagePruefer({ geheimnis: config.anlageGeheimnis, personFinden: anlageMod.personSucher(abgleich, { frischMs: 0 }) });
  const { erstellen } = require('../lib/app');
  const app = erstellen({ pool, config, pruefen, anlage, abgleich, signale, protokollFehler: (e) => console.error(e) });
  const server = await new Promise((r) => { const s = app.listen(0, () => r(s)); });
  const basis = `http://127.0.0.1:${server.address().port}/api/v1`;

  /** Anlage-Token wie die PBX-API (geteiltes Telefon [ext], Person über die E-Mail). */
  const anlageToken = (email, { ext = '201', geheimnis = ANLAGE_GEHEIMNIS, ...rest } = {}) =>
    anlageMod.tokenAusstellen(geheimnis, { email, name: 'Am Telefon', ext, sitzung: 'marke', ...rest });

  /** Kleiner Client für eine angemeldete Person ([opt.anlage]: Anlage-Token statt authentik). */
  async function als(sub, opt = {}) {
    const t = opt.anlage ? anlageToken(opt.anlage.email, opt.anlage) : await token(sub, opt);
    const anfrage = async (methode, pfad, body) => {
      // Wie die App ab 0.8.5: beim Anlegen/Zurücksetzen die Bindung mitschicken (opt.ohneBindung: wie ältere Apps).
      if (methode === 'POST' && (pfad === '/konto' || pfad === '/konto/zuruecksetzen') && body && !opt.ohneBindung && !opt.anlage
        && body.bindung === undefined && typeof body.id === 'string' && body.boxPublic && body.signPublic) {
        body = { ...body, bindung: await bindungToken(sub, body.id, Buffer.from(body.boxPublic, 'base64'), Buffer.from(body.signPublic, 'base64')) };
      }
      const r = await fetch(basis + pfad, {
        method: methode,
        headers: { authorization: `Bearer ${t}`, ...(opt.kopf || {}), ...(body ? { 'content-type': 'application/json' } : {}) },
        body: body ? JSON.stringify(body) : undefined,
      });
      const text = await r.text();
      return { status: r.status, body: text ? JSON.parse(text) : null, headers: r.headers };
    };
    return {
      get: (p) => anfrage('GET', p),
      post: (p, b) => anfrage('POST', p, b ?? {}),
      put: (p, b) => anfrage('PUT', p, b),
      del: (p) => anfrage('DELETE', p),
    };
  }

  async function ende() {
    await signale.stoppen();
    await new Promise((r) => server.close(r));
    await pool.end();
    await pg.stop();
    fs.rmSync(dir, { recursive: true, force: true });
  }

  /** Client des Tresor-Dienstes (eigenes Geheimnis statt authentik). */
  const dienstApi = (geheimnis = DIENST_TOKEN) => require('../lib/tresordienst').apiKlient({ basis, token: geheimnis });

  return {
    basis, pool, token, idToken, zuruecksetzenFrisch, anlageToken, als, dienstApi, ende, config, abgleich, signale, gesendet, fcm, bindungToken, bindung,
  };
}

const uuid = () => crypto.randomUUID();

/**
 * Text, den ein Admin für eine Bestätigung signiert: Personen seit der fünften Prüfung mit sub
 * (kontoschluessel-bestaetigt2, sub aus der Datenbank), der Dienst wie bisher.
 */
async function bestaetigungText(pool, zweck, kontoId, adminId, box, sign) {
  const KR = require('../lib/krypto');
  if (zweck !== KR.ZWECK_KONTO) return KR.signText(zweck, [kontoId, adminId], box, sign);
  const { rows: [k] } = await pool.query('SELECT authentik_sub FROM konto WHERE id = $1', [kontoId]);
  return KR.kontoBestaetigungText(kontoId, adminId, k.authentik_sub, box, sign);
}

/**
 * Achte Prüfung (A1): Ein Admin widerruft eine Bestätigung bzw. nimmt einen Widerruf zurück wie die
 * App – frisches ID-Token (nonce über Konto, Schlüssel und Zufall) und Signatur über Konto, Admin,
 * Zeit und Schlüssel. [admin]: { api, c, id, sub } wie in den Tests; [u]: Testumgebung.
 */
async function widerrufen(u, admin, kontoId, { zurueck = false, zeit = new Date().toISOString(), authTime, signatur, ohneToken = false } = {}) {
  const KR = require('../lib/krypto');
  const { widerrufNonce } = require('../lib/dienst');
  const sk = (await admin.api.get(`/konten/${kontoId}/schluessel`)).body;
  const box = Buffer.from(sk.boxPublic, 'base64');
  const sign = Buffer.from(sk.signPublic, 'base64');
  const zufall = crypto.randomBytes(24).toString('base64url');
  const nonce = widerrufNonce(zurueck ? 'widerruf-zuruecknehmen' : 'widerrufen', kontoId, box, sign, zufall);
  const idToken = ohneToken ? undefined : await u.idToken(admin.sub, { nonce, authTime });
  const zweck = zurueck ? KR.ZWECK_WIDERRUF_ZURUECK : KR.ZWECK_WIDERRUF;
  const sig = signatur ?? admin.c.signieren(KR.widerrufText(zweck, kontoId, admin.id, zeit, box, sign));
  return admin.api.post(`/bestaetigungen/${kontoId}/${zurueck ? 'widerruf-zuruecknehmen' : 'widerrufen'}`, {
    signatur: Buffer.from(sig).toString('base64'), idToken, zufall, zeit,
  });
}

module.exports = { umgebung, uuid, ISSUER, DIENST_TOKEN, ANLAGE_GEHEIMNIS, bestaetigungText, widerrufen };
