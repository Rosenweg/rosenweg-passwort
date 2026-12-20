// SPDX-License-Identifier: GPL-3.0-or-later
// Prüft die Testvektoren der Dart-Krypto-Schicht unabhängig mit libsodium.js.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const path = require('node:path');
const fs = require('node:fs');
const K = require('./klient');

const v = JSON.parse(fs.readFileSync(path.join(__dirname, '..', '..', 'krypto', 'test', 'testvektoren.json'), 'utf8'));
const h = (x) => Buffer.from(x, 'hex');
const hex = (b) => Buffer.from(b).toString('hex');

test('Kontoschlüssel, Selbstsignatur und Prüfcode', async () => {
  const s = await K.sodium();
  const k = K.kontoschluesselAus(s, h(v.konto.geheimnis));
  assert.equal(hex(k.box.publicKey), v.konto.boxPublic);
  assert.equal(hex(k.sign.publicKey), v.konto.signPublic);
  const msg = K.verbinden(K.zusatzdaten('kontoschluessel', [v.konto.kontoId]), k.box.publicKey, k.sign.publicKey);
  assert.equal(hex(s.crypto_sign_detached(msg, k.sign.privateKey)), v.konto.signatur);
  const ph = s.crypto_generichash(30, K.verbinden(K.zusatzdaten('pruefcode', []), k.box.publicKey, k.sign.publicKey));
  const gruppen = [];
  for (let i = 0; i < 30; i += 5) {
    let n = 0n;
    for (let j = 0; j < 5; j++) n = n * 256n + BigInt(ph[i + j]);
    gruppen.push(String(n % 100000n).padStart(5, '0'));
  }
  assert.equal(gruppen.join(' '), v.konto.pruefcode);
});

test('Wiederherstellung: Argon2id und Umschlag', async () => {
  const s = await K.sodium();
  const w = v.wiederherstellung;
  const schl = s.crypto_pwhash(32, h(w.codeBytes), h(w.salz), w.ops, w.mem, s.crypto_pwhash_ALG_ARGON2ID13);
  assert.equal(hex(schl), w.schluessel);
  assert.equal(w.aad, `rwpw1|wiederherstellung|${v.konto.kontoId}`);
  const u = K.verschluesseln(s, schl, h(v.konto.geheimnis), Buffer.from(w.aad), h(w.nonce));
  assert.equal(hex(u), w.umschlag);
  // Code-Text: Crockford-Base32 + 2 Prüfzeichen
  const alphabet = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
  const bytes = h(w.codeBytes);
  let bits = '';
  for (const b of bytes) bits += b.toString(2).padStart(8, '0');
  bits += '00';
  let text = '';
  for (let i = 0; i < bits.length; i += 5) text += alphabet[parseInt(bits.slice(i, i + 5), 2)];
  const ch = s.crypto_generichash(16, K.verbinden(K.zusatzdaten('code', []), bytes));
  text += alphabet[ch[0] >> 3] + alphabet[((ch[0] & 7) << 2) | (ch[1] >> 6)];
  assert.equal(text.match(/.{4}/g).join('-'), w.code);
});

test('Geräteschlüssel und Passkey-PRF', async () => {
  const s = await K.sodium();
  const g = v.geraet;
  assert.equal(hex(K.verschluesseln(s, h(g.schluessel), h(v.konto.geheimnis), Buffer.from(g.aad), h(g.nonce))), g.umschlag);
  const p = v.passkey;
  assert.equal(hex(s.crypto_generichash(32, K.zusatzdaten('passkey-prf', []))), p.prfSalz);
  assert.equal(hex(s.crypto_kdf_derive_from_key(32, 1, 'rwpasky1', h(p.prfAusgabe))), p.schluessel);
});

test('Tresorname und Eintrag (aufgefüllt)', async () => {
  const s = await K.sodium();
  const t = v.tresor;
  const name = K.verschluesseln(s, h(t.schluessel), s.pad(Buffer.from(t.name), 64), Buffer.from(t.nameAad), h(t.nameNonce));
  assert.equal(hex(name), t.nameUmschlag);
  const e = K.verschluesseln(s, h(t.schluessel), s.pad(Buffer.from(t.eintragKlartext), 256), Buffer.from(t.eintragAad), h(t.eintragNonce));
  assert.equal(hex(e), t.eintragUmschlag);
  assert.equal(t.eintragAad, `rwpw1|eintrag|${t.tresorId}|${t.eintragId}|${t.version}`);
});

test('Tresorzugang: Signatur prüfen und Siegel öffnen', async () => {
  const s = await K.sodium();
  const k = K.kontoschluesselAus(s, h(v.konto.geheimnis));
  const z = v.zugang;
  assert.equal(hex(K.verbinden(K.zusatzdaten('tresorzugang', [v.tresor.tresorId, v.tresor.version, v.konto.kontoId]), h(z.versiegelt))), z.signText);
  assert.ok(s.crypto_sign_verify_detached(h(z.signatur), h(z.signText), k.sign.publicKey));
  const inhalt = s.crypto_box_seal_open(h(z.versiegelt), k.box.publicKey, k.box.privateKey);
  assert.equal(hex(inhalt), z.inhalt);
});

test('Etappe 2: Ablage der bekannten Schlüssel', async () => {
  const s = await K.sodium();
  const k = K.kontoschluesselAus(s, h(v.konto.geheimnis));
  const a = v.ablage;
  const schl = s.crypto_kdf_derive_from_key(32, 3, 'rwkonto1', k.geheimnis);
  assert.equal(hex(schl), a.schluessel);
  assert.equal(a.aad, `rwpw1|ablage|${v.konto.kontoId}|${a.version}`);
  const u = K.verschluesseln(s, schl, s.pad(Buffer.from(a.klartext), 1024), Buffer.from(a.aad), h(a.nonce));
  assert.equal(hex(u), a.umschlag);
});

test('Etappe 2: Schlüsselwechsel (Eintrag umschlüsseln, Name, Zugang Version 2)', async () => {
  const s = await K.sodium();
  const k = K.kontoschluesselAus(s, h(v.konto.geheimnis));
  const t = v.tresor;
  const w = v.wechsel;
  // alter Umschlag → aufgefüllter Klartext → neuer Umschlag mit Version 2 in der AAD
  const roh = K.entschluesseln(s, h(t.schluessel), h(t.eintragUmschlag), Buffer.from(t.eintragAad));
  assert.equal(w.eintragAad, `rwpw1|eintrag|${t.tresorId}|${t.eintragId}|2`);
  assert.equal(hex(K.verschluesseln(s, h(w.neuerSchluessel), roh, Buffer.from(w.eintragAad), h(w.eintragNonce))), w.eintragUmschlag);
  assert.equal(Buffer.from(s.unpad(K.entschluesseln(s, h(w.neuerSchluessel), h(w.eintragUmschlag), Buffer.from(w.eintragAad)), 256)).toString(), t.eintragKlartext);
  const name = K.verschluesseln(s, h(w.neuerSchluessel), s.pad(Buffer.from(w.name), 64), Buffer.from(w.nameAad), h(w.nameNonce));
  assert.equal(hex(name), w.nameUmschlag);
  assert.equal(hex(K.verbinden(K.zusatzdaten('tresorzugang', [t.tresorId, 2, v.konto.kontoId]), h(w.zugangVersiegelt))), w.zugangSignText);
  assert.ok(s.crypto_sign_verify_detached(h(w.zugangSignatur), h(w.zugangSignText), k.sign.publicKey));
  assert.equal(hex(s.crypto_box_seal_open(h(w.zugangVersiegelt), k.box.publicKey, k.box.privateKey)), w.zugangInhalt);
});
