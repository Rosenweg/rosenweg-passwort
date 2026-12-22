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
  // Format 2: Empfängerbindung ‖ box ‖ sign des Empfängers
  assert.equal(hex(K.verbinden(K.zusatzdaten('tresorzugang2', [v.tresor.tresorId, v.tresor.version, v.konto.kontoId]),
    k.box.publicKey, k.sign.publicKey, h(z.versiegelt))), z.bindungText);
  assert.ok(s.crypto_sign_verify_detached(h(z.bindung), h(z.bindungText), k.sign.publicKey));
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
  assert.ok(s.crypto_sign_verify_detached(h(w.zugangBindung), h(w.zugangBindungText), k.sign.publicKey));
  assert.equal(hex(s.crypto_box_seal_open(h(w.zugangVersiegelt), k.box.publicKey, k.box.privateKey)), w.zugangInhalt);
});

// ───── Produktive JS-Krypto des Tresor-Dienstes (lib/krypto.js) gegen dieselben Vektoren ─────
const KR = require('../lib/krypto');

test('Konto-Hülle (innere Schicht mit der Serverhälfte)', async () => {
  const s = await K.sodium();
  const hv = v.kontoHuelle;
  assert.equal(hv.aad, `rwpw1|konto-huelle|${v.konto.kontoId}|${hv.geraetId}`);
  assert.equal(hv.geraetAad, `rwpw1|konto-huelle-geraet|${v.konto.kontoId}|${hv.geraetId}`);
  assert.equal(hex(K.verschluesseln(s, h(hv.serverHaelfte), h(v.konto.geheimnis), Buffer.from(hv.aad), h(hv.nonce))), hv.innen);
  assert.equal(hex(K.entschluesseln(s, h(hv.serverHaelfte), h(hv.innen), Buffer.from(hv.aad))), v.konto.geheimnis);
});

test('Freigabe: Kommitment, Prüfcode, Siegel', async () => {
  const s = await K.sodium();
  const f = v.freigabe;
  const paar = s.crypto_box_seed_keypair(h(f.seed));
  assert.equal(hex(paar.publicKey), f.boxPublic);
  assert.equal(hex(s.crypto_generichash(32, K.verbinden(K.zusatzdaten('freigabe-kommitment', [f.freigabeId]), paar.publicKey))), f.kommitment);
  const c = s.crypto_generichash(16, K.verbinden(K.zusatzdaten('freigabe-code', [f.freigabeId]), paar.publicKey, h(f.zufall)));
  let n = 0n;
  for (let j = 0; j < 5; j++) n = n * 256n + BigInt(c[j]);
  const z = String(n % 1000000n).padStart(6, '0');
  assert.equal(`${z.slice(0, 3)} ${z.slice(3)}`, f.code);
  const inhalt = s.crypto_box_seal_open(h(f.versiegelt), paar.publicKey, paar.privateKey);
  assert.equal(hex(inhalt), f.inhalt);
  assert.equal(hex(K.verbinden([1], K.uuidBytes(f.freigabeId), K.uuidBytes(v.konto.kontoId), h(v.konto.geheimnis))), f.inhalt);
});

test('lib/krypto.js: Konto, Prüfcode, Code, Wiederherstellung', async () => {
  await KR.laden();
  const k = KR.kontoschluesselAus(h(v.konto.geheimnis));
  const o = KR.oeffentlich(k, v.konto.kontoId);
  assert.equal(hex(o.box), v.konto.boxPublic);
  assert.equal(hex(o.signatur), v.konto.signatur);
  KR.oeffentlichePruefen(o);
  assert.equal(KR.pruefcode(o.box, o.sign), v.konto.pruefcode);
  const w = v.wiederherstellung;
  assert.equal(KR.codeAus(h(w.codeBytes)), w.code);
  assert.equal(hex(KR.codeLesen(w.code.toLowerCase().replace(/-/g, ' '))), w.codeBytes);
  assert.throws(() => KR.codeLesen(w.code.replace(/.$/, (c) => (c === '0' ? '1' : '0'))), KR.KryptoFehler);
  assert.equal(hex(KR.codeSchluessel(h(w.codeBytes), h(w.salz), w)), w.schluessel);
  // Testvektor mit schnellen Parametern (ops 2, 16 MiB): Untergrenze nur hier absenken.
  KR.argon2MindestFuerTests({ ops: 1, mem: 8 * 1024 * 1024 });
  try {
    const zurueck = KR.wiederherstellen({ salz: h(w.salz), ops: w.ops, mem: w.mem, umschlag: h(w.umschlag) }, v.konto.kontoId, w.code);
    assert.equal(hex(zurueck.geheimnis), v.konto.geheimnis);
    assert.throws(() => KR.wiederherstellen({ salz: h(w.salz), ops: w.ops, mem: w.mem, umschlag: h(w.umschlag) }, v.tresor.tresorId, w.code), /passt nicht/);
  } finally {
    KR.argon2MindestFuerTests(null);
  }
});

test('lib/krypto.js: Zugang, Name, Umschlüsseln, Ablage, Dienst-Bestätigung', async () => {
  await KR.laden();
  const k = KR.kontoschluesselAus(h(v.konto.geheimnis));
  const o = KR.oeffentlich(k, v.konto.kontoId);
  const t = v.tresor;
  const schl = KR.zugangOeffnen({ versiegelt: h(v.zugang.versiegelt), signatur: h(v.zugang.signatur), tresorId: t.tresorId, version: 1, ich: k, meinKonto: v.konto.kontoId, signierer: o });
  assert.equal(hex(schl), t.schluessel);
  assert.throws(() => KR.zugangOeffnen({ versiegelt: h(v.zugang.versiegelt), signatur: h(v.zugang.signatur), tresorId: t.tresorId, version: 2, ich: k, meinKonto: v.konto.kontoId, signierer: o }), KR.KryptoFehler);
  assert.equal(KR.tresornameEntschluesseln(h(t.schluessel), t.tresorId, 1, h(t.nameUmschlag)), t.name);
  const w = v.wechsel;
  const um = KR.eintragUmschluesseln({ tresorId: t.tresorId, eintragId: t.eintragId, alt: h(t.schluessel), altVersion: 1, neu: h(w.neuerSchluessel), neuVersion: 2, umschlag: h(t.eintragUmschlag) });
  const roh = KR.entschluesseln(h(w.neuerSchluessel), um, Buffer.from(w.eintragAad));
  const s = await K.sodium();
  assert.equal(Buffer.from(s.unpad(roh, 256)).toString(), t.eintragKlartext);
  // eigener Zugang mit neuer Version und Rundreise
  const z = KR.zugangErstellen({ tresorId: t.tresorId, version: 2, schluessel: h(w.neuerSchluessel), fuer: o, von: k });
  assert.equal(hex(KR.zugangOeffnen({ ...z, tresorId: t.tresorId, version: 2, ich: k, meinKonto: v.konto.kontoId, signierer: o })), w.neuerSchluessel);
  // Format 2: gemeinsamer Vektor mit der Dart-Schicht, Bindung an die Empfängerschlüssel
  assert.equal(hex(KR.zugangBindungText(t.tresorId, 1, v.konto.kontoId, o.box, o.sign, h(v.zugang.versiegelt))), v.zugang.bindungText);
  const zv = { versiegelt: h(v.zugang.versiegelt), bindung: h(v.zugang.bindung), tresorId: t.tresorId, version: 1 };
  assert.ok(KR.zugangBindungPruefen({ ...zv, empfaenger: o, signierer: o }));
  const fremd = KR.oeffentlich(KR.kontoschluesselAus(h(v.dienst.geheimnis)), v.konto.kontoId);
  assert.ok(!KR.zugangBindungPruefen({ ...zv, empfaenger: fremd, signierer: o }), 'andere Empfängerschlüssel');
  assert.ok(KR.zugangBindungPruefen({ ...z, tresorId: t.tresorId, version: 2, empfaenger: o, signierer: o }));
  assert.equal(hex(KR.zugangOeffnen({ ...zv, signatur: h(v.zugang.signatur), ich: k, meinKonto: v.konto.kontoId, signierer: o })), t.schluessel);
  assert.throws(() => KR.zugangOeffnen({ ...zv, bindung: Buffer.alloc(64), signatur: h(v.zugang.signatur), ich: k, meinKonto: v.konto.kontoId, signierer: o }), /Empfängerbindung/);
  const a = v.ablage;
  assert.equal(hex(KR.ablageSchluessel(k)), a.schluessel);
  assert.equal(JSON.stringify(KR.ablageEntschluesseln(k, v.konto.kontoId, 1, h(a.umschlag))), a.klartext);
  const neu = KR.ablageVerschluesseln(k, v.konto.kontoId, 5, { a: 1 });
  assert.deepEqual(KR.ablageEntschluesseln(k, v.konto.kontoId, 5, neu), { a: 1 });
  assert.throws(() => KR.ablageEntschluesseln(k, v.konto.kontoId, 4, neu), KR.KryptoFehler);
  const d = v.dienst;
  const dk = KR.kontoschluesselAus(h(d.geheimnis));
  const dOeff = KR.oeffentlich(dk, d.kontoId);
  assert.equal(hex(dOeff.signatur), d.signatur);
  assert.equal(hex(KR.schluesselBestaetigen(k, v.konto.kontoId, dOeff)), d.bestaetigung);
  assert.ok(KR.bestaetigungPruefen(o, dOeff, h(d.bestaetigung)));
  assert.ok(!KR.bestaetigungPruefen(o, dOeff, h(d.bestaetigung), KR.ZWECK_KONTO));
  assert.ok(!KR.bestaetigungPruefen({ ...o, kontoId: d.kontoId }, dOeff, h(d.bestaetigung)));
  // Fünfte Prüfung: Bestätigung mit sub
  const ks = d.kontoSub;
  assert.equal(hex(KR.kontoBestaetigungText(d.kontoId, v.konto.kontoId, ks.sub, dOeff.box, dOeff.sign)), ks.signText);
  assert.equal(hex(KR.kontoBestaetigen(k, v.konto.kontoId, dOeff, ks.sub)), ks.bestaetigung);
  assert.ok(KR.kontoBestaetigungPruefen(o, dOeff, ks.sub, h(ks.bestaetigung)));
  assert.ok(!KR.kontoBestaetigungPruefen(o, dOeff, `${ks.sub}x`, h(ks.bestaetigung)), 'anderer sub');
  assert.ok(!KR.kontoBestaetigungPruefen(o, dOeff, '', h(ks.bestaetigung)), 'ohne sub');
  assert.ok(!KR.bestaetigungPruefen(o, dOeff, h(ks.bestaetigung), KR.ZWECK_KONTO), 'neue Form gilt nicht als alte');
  // Achte Prüfung: Widerruf und Rücknahme
  for (const [w, zweck] of [[d.widerruf, KR.ZWECK_WIDERRUF], [d.widerrufZurueck, KR.ZWECK_WIDERRUF_ZURUECK]]) {
    assert.equal(hex(KR.widerrufText(zweck, d.kontoId, v.konto.kontoId, w.zeit, dOeff.box, dOeff.sign)), w.signText);
    assert.equal(hex(KR.widerrufSignieren(k, v.konto.kontoId, dOeff, w.zeit, zweck)), w.signatur);
    assert.ok(KR.widerrufPruefen(o, dOeff, w.zeit, h(w.signatur), zweck));
    assert.ok(!KR.widerrufPruefen(o, dOeff, `${w.zeit}x`, h(w.signatur), zweck), 'andere Zeit');
    assert.ok(!KR.widerrufPruefen({ ...o, kontoId: d.kontoId }, dOeff, w.zeit, h(w.signatur), zweck), 'anderes Admin-Konto');
  }
  assert.ok(!KR.widerrufPruefen(o, dOeff, d.widerruf.zeit, h(d.widerruf.signatur), KR.ZWECK_WIDERRUF_ZURUECK), 'Widerruf ist keine Rücknahme');
  assert.ok(!KR.bestaetigungPruefen(o, dOeff, h(d.widerruf.signatur)), 'Widerruf ist keine Bestätigung');
});

test('Einladung in einen Gruppentresor (achte Prüfung, G1)', async () => {
  await KR.laden();
  const k = KR.kontoschluesselAus(h(v.konto.geheimnis));
  const o = KR.oeffentlich(k, v.konto.kontoId);
  const e = v.einladung;
  const dOeff = KR.oeffentlich(KR.kontoschluesselAus(h(v.dienst.geheimnis)), v.dienst.kontoId);
  assert.equal(hex(KR.einladungText(e.tresorId, dOeff.kontoId, e.rolle, e.zeit, dOeff.box, dOeff.sign)), e.signText);
  assert.equal(hex(KR.einladungSignieren(k, e.tresorId, dOeff, e.rolle, e.zeit)), e.signatur);
  assert.ok(KR.einladungPruefen(o, e.tresorId, dOeff, e.rolle, e.zeit, h(e.signatur)));
  assert.ok(!KR.einladungPruefen(o, e.tresorId, dOeff, 'verwalten', e.zeit, h(e.signatur)), 'andere Rolle');
  assert.ok(!KR.einladungPruefen(o, e.tresorId, dOeff, e.rolle, e.zeit + 1, h(e.signatur)), 'andere Zeit');
  assert.ok(!KR.einladungPruefen(dOeff, e.tresorId, dOeff, e.rolle, e.zeit, h(e.signatur)), 'anderer Aussteller');
});
