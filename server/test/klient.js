// SPDX-License-Identifier: GPL-3.0-or-later
// Nachbau der Dart-Krypto-Schicht mit libsodium.js – nur für Tests:
// prüft die Testvektoren unabhängig und spielt in den API-Tests den Client.
'use strict';

let _s;
async function sodium() {
  if (_s) return _s;
  const m = require('libsodium-wrappers-sumo');
  await m.ready;
  _s = m;
  return m;
}

const zusatzdaten = (zweck, teile) => Buffer.from(['rwpw1', zweck, ...teile.map(String)].join('|'), 'utf8');
const verbinden = (...t) => Buffer.concat(t.map((x) => Buffer.from(x)));
const u32 = (v) => { const b = Buffer.alloc(4); b.writeUInt32BE(v); return b; };
const uuidBytes = (u) => Buffer.from(u.replace(/-/g, ''), 'hex');

function kontoschluesselAus(s, geheimnis) {
  const boxSeed = s.crypto_kdf_derive_from_key(32, 1, 'rwkonto1', geheimnis);
  const signSeed = s.crypto_kdf_derive_from_key(32, 2, 'rwkonto1', geheimnis);
  return { geheimnis, box: s.crypto_box_seed_keypair(boxSeed), sign: s.crypto_sign_seed_keypair(signSeed) };
}

function verschluesseln(s, schluessel, klartext, aad, nonce = s.randombytes_buf(24)) {
  const c = s.crypto_aead_xchacha20poly1305_ietf_encrypt(klartext, aad, null, nonce, schluessel);
  return verbinden([1], nonce, c);
}

function entschluesseln(s, schluessel, umschlag, aad) {
  if (umschlag[0] !== 1) throw new Error('Version');
  return Buffer.from(s.crypto_aead_xchacha20poly1305_ietf_decrypt(null, umschlag.subarray(25), aad, umschlag.subarray(1, 25), schluessel));
}

const signieren = (s, konto, nachricht) => Buffer.from(s.crypto_sign_detached(nachricht, konto.sign.privateKey));

/** Ein vollständiger Test-Client: Konto mit persönlichem Tresor. */
async function neuerClient() {
  const s = await sodium();
  const kontoId = require('node:crypto').randomUUID();
  const konto = kontoschluesselAus(s, s.randombytes_buf(32));
  const tresorId = require('node:crypto').randomUUID();
  const tresorSchl = s.randombytes_buf(32);
  const b64 = (b) => Buffer.from(b).toString('base64');
  const name = verschluesseln(s, tresorSchl, s.pad(Buffer.from('Persönlich'), 64), zusatzdaten('tresorname', [tresorId, 1]));
  const inhalt = verbinden([1], uuidBytes(tresorId), u32(1), uuidBytes(kontoId), tresorSchl);
  const versiegelt = s.crypto_box_seal(inhalt, konto.box.publicKey);
  const whSchl = s.randombytes_buf(32); // Test: ohne Argon2
  const geraetSchl = s.randombytes_buf(32);
  const geraetId = require('node:crypto').randomUUID();
  const geraetUmschlag = verschluesseln(s, geraetSchl, konto.geheimnis, zusatzdaten('geraet', [kontoId, geraetId]));

  const einrichtung = {
    id: kontoId,
    boxPublic: b64(konto.box.publicKey),
    signPublic: b64(konto.sign.publicKey),
    signatur: b64(signieren(s, konto, verbinden(zusatzdaten('kontoschluessel', [kontoId]), konto.box.publicKey, konto.sign.publicKey))),
    wiederherstellung: {
      salz: b64(s.randombytes_buf(16)), ops: 3, mem: 64 * 1024 * 1024,
      umschlag: b64(verschluesseln(s, whSchl, konto.geheimnis, zusatzdaten('wiederherstellung', [kontoId]))),
    },
    tresor: {
      id: tresorId,
      name: b64(name),
      zugang: { versiegelt: b64(versiegelt), signatur: b64(signieren(s, konto, verbinden(zusatzdaten('tresorzugang', [tresorId, 1, kontoId]), versiegelt))) },
    },
    geraet: {
      id: geraetId, art: 'app', name: 'Testgerät', umschlag: b64(geraetUmschlag),
      signatur: b64(signieren(s, konto, verbinden(zusatzdaten('geraet-anmelden', [kontoId, geraetId, 'app']), geraetUmschlag, Buffer.alloc(0)))),
    },
  };

  const eintrag = (eintragId, daten, version = 1) => b64(verschluesseln(
    s, tresorSchl, s.pad(Buffer.from(JSON.stringify(daten)), 256), zusatzdaten('eintrag', [tresorId, eintragId, version])));
  const eintragLesen = (eintragId, umschlag, version = 1) => JSON.parse(Buffer.from(s.unpad(
    entschluesseln(s, tresorSchl, Buffer.from(umschlag, 'base64'), zusatzdaten('eintrag', [tresorId, eintragId, version])), 256)).toString());

  /** Zugang zu einem Tresorschlüssel für ein anderes (oder das eigene) Konto, von mir signiert. */
  const zugang = (tId, version, schl, fuer) => {
    const box = Buffer.from(fuer.boxPublic, 'base64');
    const v = s.crypto_box_seal(verbinden([1], uuidBytes(tId), u32(version), uuidBytes(fuer.kontoId), schl), box);
    return { kontoId: fuer.kontoId, versiegelt: b64(v), signatur: b64(signieren(s, konto, verbinden(zusatzdaten('tresorzugang', [tId, version, fuer.kontoId]), v))) };
  };
  /** Eigenen Zugang öffnen und alles prüfen (wie zugangOeffnen in Dart). */
  const zugangOeffnen = (tId, z, signPublicVon) => {
    const v = Buffer.from(z.versiegelt, 'base64');
    const ok = s.crypto_sign_verify_detached(Buffer.from(z.signatur, 'base64'),
      verbinden(zusatzdaten('tresorzugang', [tId, z.version, kontoId]), v), Buffer.from(signPublicVon, 'base64'));
    if (!ok) throw new Error('Signatur');
    const inhalt = Buffer.from(s.crypto_box_seal_open(v, konto.box.publicKey, konto.box.privateKey));
    const kopf = verbinden([1], uuidBytes(tId), u32(z.version), uuidBytes(kontoId));
    if (!inhalt.subarray(0, kopf.length).equals(kopf)) throw new Error('Kopf');
    return inhalt.subarray(kopf.length);
  };
  const nameUmschlag = (tId, version, schl, text) => b64(verschluesseln(s, schl, s.pad(Buffer.from(text), 64), zusatzdaten('tresorname', [tId, version])));
  const eintragMit = (tId, schl, version, eintragId, daten) => b64(verschluesseln(
    s, schl, s.pad(Buffer.from(JSON.stringify(daten)), 256), zusatzdaten('eintrag', [tId, eintragId, version])));
  const eintragLesenMit = (tId, schl, version, eintragId, umschlag) => JSON.parse(Buffer.from(s.unpad(
    entschluesseln(s, schl, Buffer.from(umschlag, 'base64'), zusatzdaten('eintrag', [tId, eintragId, version])), 256)).toString());
  const ich = { kontoId, boxPublic: b64(konto.box.publicKey), signPublic: b64(konto.sign.publicKey) };

  return {
    s, kontoId, konto, tresorId, tresorSchl, einrichtung, eintrag, eintragLesen, signieren: (m) => signieren(s, konto, m), b64,
    zugang, zugangOeffnen, name: nameUmschlag, eintragMit, eintragLesenMit, ich,
  };
}

module.exports = { sodium, zusatzdaten, verbinden, u32, uuidBytes, kontoschluesselAus, verschluesseln, entschluesseln, neuerClient };
