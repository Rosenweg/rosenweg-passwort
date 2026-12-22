// SPDX-License-Identifier: GPL-3.0-or-later
//
// Krypto des Tresor-Dienstes: dieselben Bausteine und Formate wie die
// Dart-Schicht (krypto/, docs/krypto.md), mit libsodium.js. Geprüft gegen
// krypto/test/testvektoren.json (test/krypto-vektoren.test.js).
//
// Der Passwort-Server selbst braucht das nicht (er prüft nur Signaturen mit
// node:crypto); nur der Tresor-Dienst hält Schlüssel.
'use strict';

const FORMAT = 1;
const KDF_KONTO = 'rwkonto1';
const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const ZWECK_DIENST = 'dienstschluessel';
const ZWECK_KONTO = 'kontoschluessel-bestaetigt';
// Seit der fünften Prüfung: Bestätigung eines Personen-Schlüssels mit authentik-sub.
const ZWECK_KONTO_SUB = 'kontoschluessel-bestaetigt2';
const ABLAGE_BLOCK = 1024;

let _s;
/** libsodium laden (einmal). */
async function laden() {
  if (_s) return _s;
  const m = require('libsodium-wrappers-sumo');
  await m.ready;
  _s = m;
  return m;
}
function s() {
  if (!_s) throw new Error('krypto: erst laden() aufrufen');
  return _s;
}

class KryptoFehler extends Error {}

const buf = (x) => Buffer.from(x);
const verbinden = (...t) => Buffer.concat(t.map(buf));
const u32 = (v) => { const b = Buffer.alloc(4); b.writeUInt32BE(v); return b; };
const uuidBytes = (u) => {
  if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(u)) throw new KryptoFehler(`keine UUID: ${u}`);
  return Buffer.from(u.replace(/-/g, ''), 'hex');
};
const zusatzdaten = (zweck, teile) => Buffer.from(['rwpw1', zweck, ...teile.map(String)].join('|'), 'utf8');
const signText = (zweck, teile, ...anhang) => verbinden(zusatzdaten(zweck, teile), ...anhang);

function neueId() {
  return require('node:crypto').randomUUID();
}

// ───── Umschlag: Version | Nonce (24) | Chiffrat mit Tag ─────
function verschluesseln(schluessel, klartext, aad, nonce = s().randombytes_buf(24)) {
  const c = s().crypto_aead_xchacha20poly1305_ietf_encrypt(klartext, aad, null, nonce, schluessel);
  return verbinden([FORMAT], nonce, c);
}

function entschluesseln(schluessel, umschlag, aad) {
  const u = buf(umschlag);
  if (u.length < 1 + 24 + 16 || u[0] !== FORMAT) throw new KryptoFehler('Umschlag ungültig');
  try {
    return buf(s().crypto_aead_xchacha20poly1305_ietf_decrypt(null, u.subarray(25), aad, u.subarray(1, 25), schluessel));
  } catch {
    throw new KryptoFehler('Entschlüsseln fehlgeschlagen');
  }
}

function ungepolstert(b, block) {
  try {
    return buf(s().unpad(b, block));
  } catch {
    throw new KryptoFehler('Auffüllung ungültig');
  }
}

// ───── Kontoschlüssel ─────
function kontoschluesselAus(geheimnis) {
  if (geheimnis.length !== 32) throw new KryptoFehler('Kontogeheimnis braucht 32 Bytes');
  const boxSeed = s().crypto_kdf_derive_from_key(32, 1, KDF_KONTO, geheimnis);
  const signSeed = s().crypto_kdf_derive_from_key(32, 2, KDF_KONTO, geheimnis);
  return { geheimnis: buf(geheimnis), box: s().crypto_box_seed_keypair(boxSeed), sign: s().crypto_sign_seed_keypair(signSeed) };
}

const signieren = (k, nachricht) => buf(s().crypto_sign_detached(nachricht, k.sign.privateKey));

/** Öffentliche Schlüssel mit Selbstsignatur (wie Krypto.oeffentlich). */
function oeffentlich(k, kontoId) {
  const box = buf(k.box.publicKey);
  const sign = buf(k.sign.publicKey);
  return { kontoId, box, sign, signatur: signieren(k, signText('kontoschluessel', [kontoId], box, sign)) };
}

function signaturOk(signPublic, nachricht, signatur) {
  try {
    return signatur.length === 64 && signPublic.length === 32 && s().crypto_sign_verify_detached(signatur, nachricht, signPublic);
  } catch {
    return false;
  }
}

function oeffentlichePruefen(o) {
  if (o.box?.length !== 32 || o.sign?.length !== 32) throw new KryptoFehler('Schlüssel ungültig');
  if (!signaturOk(o.sign, signText('kontoschluessel', [o.kontoId], o.box, o.sign), o.signatur)) {
    throw new KryptoFehler('Signatur der Kontoschlüssel ungültig');
  }
}

/** Prüfcode: 6 × 5 Ziffern aus BLAKE2b(30) der öffentlichen Schlüssel. */
function pruefcode(box, sign) {
  const h = s().crypto_generichash(30, verbinden(zusatzdaten('pruefcode', []), box, sign));
  const gruppen = [];
  for (let i = 0; i < 30; i += 5) {
    let v = 0;
    for (let j = 0; j < 5; j++) v = v * 256 + h[i + j];
    gruppen.push(String(v % 100000).padStart(5, '0'));
  }
  return gruppen.join(' ');
}

const gleich = (a, b) => a.length === b.length && s().memcmp(a, b);

// ───── Wiederherstellungscode (28 Zeichen Crockford, 2 Prüfzeichen) ─────
function base32(daten) {
  let out = '';
  let puffer = 0;
  let bits = 0;
  for (const b of daten) {
    puffer = (puffer << 8) | b;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += CROCKFORD[(puffer >> bits) & 31];
    }
    puffer &= (1 << bits) - 1;
  }
  if (bits > 0) out += CROCKFORD[(puffer << (5 - bits)) & 31];
  return out;
}

function base32Wert(c) {
  const t = c.toUpperCase().replace(/O/g, '0').replace(/[IL]/g, '1');
  const i = CROCKFORD.indexOf(t);
  if (i < 0) throw new KryptoFehler('Der Code enthält ein ungültiges Zeichen.');
  return i;
}

function ausBase32(text, laenge) {
  const out = Buffer.alloc(laenge);
  let puffer = 0;
  let bits = 0;
  let i = 0;
  for (const c of text) {
    puffer = (puffer << 5) | base32Wert(c);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      if (i >= laenge) throw new KryptoFehler('Code zu lang');
      out[i++] = (puffer >> bits) & 0xff;
    }
    puffer &= (1 << bits) - 1;
  }
  if (i !== laenge) throw new KryptoFehler('Code zu kurz');
  if (puffer !== 0) throw new KryptoFehler('Der Code enthält einen Tippfehler.');
  return out;
}

function codeAus(bytes16) {
  if (bytes16.length !== 16) throw new KryptoFehler('Code braucht 16 Bytes');
  const h = s().crypto_generichash(16, verbinden(zusatzdaten('code', []), bytes16));
  const alle = base32(bytes16) + CROCKFORD[h[0] >> 3] + CROCKFORD[((h[0] & 7) << 2) | (h[1] >> 6)];
  return alle.match(/.{4}/g).join('-');
}

function codeLesen(eingabe) {
  const t = String(eingabe).replace(/[\s-]/g, '').toUpperCase();
  if (t.length !== 28) throw new KryptoFehler('Der Code hat 28 Zeichen.');
  const bytes = ausBase32(t.slice(0, 26), 16);
  const normal = codeAus(bytes).replace(/-/g, '');
  if (base32Wert(t[26]) !== base32Wert(normal[26]) || base32Wert(t[27]) !== base32Wert(normal[27])) {
    throw new KryptoFehler('Der Code enthält einen Tippfehler.');
  }
  return bytes;
}

function codeSchluessel(codeBytes, salz, { ops, mem }) {
  return buf(s().crypto_pwhash(32, codeBytes, salz, ops, mem, s().crypto_pwhash_ALG_ARGON2ID13));
}

function wiederherstellungErstellen(k, kontoId, codeBytes, parameter = { ops: 3, mem: 64 * 1024 * 1024 }) {
  const salz = buf(s().randombytes_buf(16));
  const schl = codeSchluessel(codeBytes, salz, parameter);
  try {
    return { salz, ops: parameter.ops, mem: parameter.mem, umschlag: verschluesseln(schl, k.geheimnis, zusatzdaten('wiederherstellung', [kontoId])) };
  } finally {
    s().memzero(schl);
  }
}

// Achte Prüfung P1: Argon2-Parameter, die vom Server kommen (Wiederherstellungsumschlag des
// Dienstes), nur ab ops 3 / 64 MiB und bis zu den Grenzen des Servers (ops 20, 1 GiB) – wie
// die App. Tiefer nur in Tests (argon2MindestFuerTests), nie über Daten vom Server.
const ARGON2_STANDARD = Object.freeze({ ops: 3, mem: 64 * 1024 * 1024 });
let argon2Mindest = ARGON2_STANDARD;
function argon2MindestFuerTests(p) {
  argon2Mindest = p ? Object.freeze({ ops: p.ops, mem: p.mem }) : ARGON2_STANDARD;
}
function argon2Pruefen({ ops, mem }) {
  if (!Number.isInteger(ops) || !Number.isInteger(mem)) throw new KryptoFehler('Argon2-Parameter ungültig');
  if (ops < argon2Mindest.ops || mem < argon2Mindest.mem) {
    throw new KryptoFehler(`Argon2-Parameter zu schwach (ops ${ops}, mem ${mem}; mindestens ops ${argon2Mindest.ops}, mem ${argon2Mindest.mem})`);
  }
  if (ops > 20 || mem > 1024 * 1024 * 1024) throw new KryptoFehler(`Argon2-Parameter ungültig (ops ${ops}, mem ${mem})`);
}

function wiederherstellen(w, kontoId, code) {
  argon2Pruefen(w);
  const schl = codeSchluessel(codeLesen(code), w.salz, w);
  try {
    return kontoschluesselAus(entschluesseln(schl, w.umschlag, zusatzdaten('wiederherstellung', [kontoId])));
  } catch (e) {
    if (e instanceof KryptoFehler) throw new KryptoFehler('Der Wiederherstellungscode passt nicht zu diesem Konto.');
    throw e;
  } finally {
    s().memzero(schl);
  }
}

// ───── Tresore ─────
const zugangInhalt = (tresorId, version, fuerKonto, schl) => verbinden([FORMAT], uuidBytes(tresorId), u32(version), uuidBytes(fuerKonto), schl);
const zugangSignText = (tresorId, version, fuerKonto, versiegelt) => signText('tresorzugang', [tresorId, version, fuerKonto], versiegelt);

/**
 * Format 2 (Empfängerbindung, App 0.6.2): 'rwpw1|tresorzugang2|<tresor>|<version>|<konto>'
 * ‖ box ‖ sign des Empfängers ‖ versiegelt. Nur damit kann ein Dritter prüfen, dass
 * der Aussteller genau diesen Schlüsseln Zugang gab (docs/krypto.md).
 */
const zugangBindungText = (tresorId, version, fuerKonto, box, sign, versiegelt) =>
  signText('tresorzugang2', [tresorId, version, fuerKonto], box, sign, versiegelt);

/** Hat [signierer] den Zugang [versiegelt] genau an [empfaenger] (box, sign) ausgestellt? Ohne Bindung false. */
function zugangBindungPruefen({ tresorId, version, empfaenger, versiegelt, bindung, signierer }) {
  if (!bindung || buf(bindung).length !== 64) return false;
  return signaturOk(signierer.sign, zugangBindungText(tresorId, version, empfaenger.kontoId, empfaenger.box, empfaenger.sign, versiegelt), buf(bindung));
}

/** Tresorschlüssel für [fuer] versiegeln und mit [von] signieren (Format 1 und Bindung, Format 2). */
function zugangErstellen({ tresorId, version, schluessel, fuer, von }) {
  oeffentlichePruefen(fuer);
  const versiegelt = buf(s().crypto_box_seal(zugangInhalt(tresorId, version, fuer.kontoId, schluessel), fuer.box));
  return {
    kontoId: fuer.kontoId,
    versiegelt,
    signatur: signieren(von, zugangSignText(tresorId, version, fuer.kontoId, versiegelt)),
    bindung: signieren(von, zugangBindungText(tresorId, version, fuer.kontoId, fuer.box, fuer.sign, versiegelt)),
  };
}

/** Eigenen Zugang öffnen; prüft Signatur des Ausstellers, Tresor, Version und Empfänger (und die Bindung, falls da). */
function zugangOeffnen({ versiegelt, signatur, bindung, tresorId, version, ich, meinKonto, signierer }) {
  if (!signaturOk(signierer.sign, zugangSignText(tresorId, version, meinKonto, versiegelt), signatur)) {
    throw new KryptoFehler('Signatur des Tresorzugangs ungültig');
  }
  if (bindung && !zugangBindungPruefen({
    tresorId, version, versiegelt, bindung, signierer,
    empfaenger: { kontoId: meinKonto, box: buf(ich.box.publicKey), sign: buf(ich.sign.publicKey) },
  })) {
    throw new KryptoFehler('Empfängerbindung des Tresorzugangs ungültig');
  }
  let inhalt;
  try {
    inhalt = buf(s().crypto_box_seal_open(versiegelt, ich.box.publicKey, ich.box.privateKey));
  } catch {
    throw new KryptoFehler('Tresorzugang lässt sich nicht öffnen');
  }
  const kopf = zugangInhalt(tresorId, version, meinKonto, Buffer.alloc(0));
  if (inhalt.length !== kopf.length + 32 || !gleich(inhalt.subarray(0, kopf.length), kopf)) {
    throw new KryptoFehler('Tresorzugang gehört nicht zu diesem Tresor');
  }
  return inhalt.subarray(kopf.length);
}

const neuerSchluessel = () => buf(s().randombytes_buf(32));

function tresornameVerschluesseln(schl, tresorId, version, name) {
  return verschluesseln(schl, s().pad(Buffer.from(name, 'utf8'), 64), zusatzdaten('tresorname', [tresorId, version]));
}

function tresornameEntschluesseln(schl, tresorId, version, umschlag) {
  return ungepolstert(entschluesseln(schl, umschlag, zusatzdaten('tresorname', [tresorId, version])), 64).toString('utf8');
}

/** Eintrag auf die neue Version umschlüsseln (Klartext bleibt Byte für Byte gleich). */
function eintragUmschluesseln({ tresorId, eintragId, alt, altVersion, neu, neuVersion, umschlag }) {
  if (neuVersion <= altVersion) throw new KryptoFehler('Schlüsselwechsel nur vorwärts');
  const roh = entschluesseln(alt, umschlag, zusatzdaten('eintrag', [tresorId, eintragId, altVersion]));
  try {
    return verschluesseln(neu, roh, zusatzdaten('eintrag', [tresorId, eintragId, neuVersion]));
  } finally {
    s().memzero(roh);
  }
}

/** Eintrag verschlüsseln (JSON, pad 256, AAD eintrag|tresor|eintrag|version) – für Platzhalter (P4-4). */
function eintragVerschluesseln(schl, tresorId, version, eintragId, daten) {
  return verschluesseln(schl, s().pad(Buffer.from(JSON.stringify({ v: 1, ...daten }), 'utf8'), 256), zusatzdaten('eintrag', [tresorId, eintragId, version]));
}

// ───── Anhänge (Etappe 4b, docs/krypto.md «Anhänge») ─────
// Kopf = Umschlag(T, pad(JSON {v, schluessel, name, typ, groesse, kv, inhalt}, 256), AAD anhang|tresor|eintrag|anhang|version)
// Inhalt = Umschlag(F, pad(Datei, 4096), AAD anhang-datei|tresor|eintrag|anhang)
// Kopf v2 (dritte Prüfung, A1): «inhalt» = BLAKE2b-256 des Inhalt-Umschlags (bindet die
// Datei an den Kopf), «kv» = Schlüsselversion beim Erstellen, «ersetzen» = beim Wechsel
// mit Entfernten gesetzt (neu verschlüsseln). Köpfe v1 (ohne «inhalt») öffnen weiter.
const ANHANG_KOPF_BLOCK = 256;
const ANHANG_BLOCK = 4096;
const anhangKopfAad = (tresorId, eintragId, anhangId, version) => zusatzdaten('anhang', [tresorId, eintragId, anhangId, version]);
const anhangInhaltAad = (tresorId, eintragId, anhangId) => zusatzdaten('anhang-datei', [tresorId, eintragId, anhangId]);
/** BLAKE2b-256 des Inhalt-Umschlags (Base64), wie im Kopf v2. */
const anhangInhaltHash = (inhalt) => buf(s().crypto_generichash(32, inhalt, null)).toString('base64');

/** Neuer Anhang: eigener Dateischlüssel F; [zufall] nur für Testvektoren ({schluessel, nonceKopf, nonceInhalt}). */
function anhangErstellen({ schl, tresorId, version, eintragId, anhangId, name, typ, datei, zufall = {} }) {
  const f = zufall.schluessel ? buf(zufall.schluessel) : buf(s().randombytes_buf(32));
  const inhalt = verschluesseln(f, s().pad(buf(datei), ANHANG_BLOCK), anhangInhaltAad(tresorId, eintragId, anhangId), zufall.nonceInhalt);
  const daten = { v: 2, schluessel: f.toString('base64'), name, typ, groesse: datei.length, kv: version, inhalt: anhangInhaltHash(inhalt) };
  const kopf = verschluesseln(schl, s().pad(Buffer.from(JSON.stringify(daten), 'utf8'), ANHANG_KOPF_BLOCK),
    anhangKopfAad(tresorId, eintragId, anhangId, version), zufall.nonceKopf);
  return { kopf, inhalt, dateiSchluessel: f };
}

function anhangKopfOeffnen({ schl, tresorId, version, eintragId, anhangId, kopf }) {
  const j = JSON.parse(ungepolstert(entschluesseln(schl, kopf, anhangKopfAad(tresorId, eintragId, anhangId, version)), ANHANG_KOPF_BLOCK).toString('utf8'));
  const f = Buffer.from(String(j.schluessel || ''), 'base64');
  if (f.length !== 32) throw new KryptoFehler('Dateischlüssel ungültig');
  if (j.inhalt !== undefined && (typeof j.inhalt !== 'string' || Buffer.from(j.inhalt, 'base64').length !== 32)) throw new KryptoFehler('Inhalt-Hash ungültig');
  return { ...j, schluessel: f, ersetzen: j.ersetzen === true };
}

/** Inhalt öffnen; mit [inhaltHash] (Kopf v2) muss der Umschlag genau dazu passen. */
function anhangInhaltOeffnen({ dateiSchluessel, tresorId, eintragId, anhangId, inhalt, inhaltHash }) {
  if (inhaltHash !== undefined && inhaltHash !== null && !gleich(Buffer.from(anhangInhaltHash(inhalt), 'base64'), Buffer.from(inhaltHash, 'base64'))) {
    throw new KryptoFehler('Inhalt passt nicht zum Kopf');
  }
  return ungepolstert(entschluesseln(dateiSchluessel, inhalt, anhangInhaltAad(tresorId, eintragId, anhangId)), ANHANG_BLOCK);
}

/**
 * Kopf auf die neue Schlüsselversion umschlüsseln (Inhalt bleibt). Ohne [ersetzen] bleibt
 * der aufgefüllte Klartext Byte für Byte gleich; mit [ersetzen] (Wechsel mit Entfernten)
 * bekommt er «ersetzen: true».
 */
function anhangKopfUmschluesseln({ tresorId, eintragId, anhangId, alt, altVersion, neu, neuVersion, kopf, ersetzen = false }) {
  if (neuVersion <= altVersion) throw new KryptoFehler('Schlüsselwechsel nur vorwärts');
  let roh = entschluesseln(alt, kopf, anhangKopfAad(tresorId, eintragId, anhangId, altVersion));
  try {
    if (ersetzen) {
      let j = null;
      try {
        j = JSON.parse(ungepolstert(roh, ANHANG_KOPF_BLOCK).toString('utf8'));
      } catch {
        // unlesbar: unverändert mitnehmen (die App zeigt ihn als «unlesbar»)
      }
      if (j && typeof j === 'object') {
        s().memzero(roh);
        roh = s().pad(Buffer.from(JSON.stringify({ ...j, ersetzen: true }), 'utf8'), ANHANG_KOPF_BLOCK);
      }
    }
    return verschluesseln(neu, roh, anhangKopfAad(tresorId, eintragId, anhangId, neuVersion));
  } finally {
    s().memzero(roh);
  }
}

// ───── Ablage (eigene kleine Datenablage beim Server, wie in der App) ─────
const ablageSchluessel = (k) => buf(s().crypto_kdf_derive_from_key(32, 3, KDF_KONTO, k.geheimnis));

function ablageVerschluesseln(k, kontoId, version, daten) {
  return verschluesseln(ablageSchluessel(k), s().pad(Buffer.from(JSON.stringify(daten), 'utf8'), ABLAGE_BLOCK), zusatzdaten('ablage', [kontoId, version]));
}

function ablageEntschluesseln(k, kontoId, version, umschlag) {
  const roh = entschluesseln(ablageSchluessel(k), umschlag, zusatzdaten('ablage', [kontoId, version]));
  return JSON.parse(ungepolstert(roh, ABLAGE_BLOCK).toString('utf8'));
}

// ───── Bestätigungen durch Admins ─────
function bestaetigungText(zweck, konto, adminKonto, box, sign) {
  if (zweck !== ZWECK_DIENST && zweck !== ZWECK_KONTO) throw new KryptoFehler('Unbekannter Zweck');
  return signText(zweck, [konto, adminKonto], box, sign);
}

function bestaetigungPruefen(admin, o, signatur, zweck = ZWECK_DIENST) {
  return signaturOk(admin.sign, bestaetigungText(zweck, o.kontoId, admin.kontoId, o.box, o.sign), signatur);
}

/**
 * Bestätigung eines Personen-Schlüssels mit sub (fünfte Prüfung):
 * 'rwpw1|kontoschluessel-bestaetigt2|<Konto>|<Admin-Konto>|<sub>' ‖ box ‖ sign.
 */
function kontoBestaetigungText(konto, adminKonto, sub, box, sign) {
  if (typeof sub !== 'string' || !sub) throw new KryptoFehler('sub fehlt');
  return signText(ZWECK_KONTO_SUB, [konto, adminKonto, sub], box, sign);
}

function kontoBestaetigungPruefen(admin, o, sub, signatur) {
  try {
    return signaturOk(admin.sign, kontoBestaetigungText(o.kontoId, admin.kontoId, sub, o.box, o.sign), signatur);
  } catch {
    return false;
  }
}

/** Nur für Tests: Bestätigung mit sub erzeugen (das macht sonst die App eines Admins). */
function kontoBestaetigen(admin, adminKonto, o, sub) {
  return signieren(admin, kontoBestaetigungText(o.kontoId, adminKonto, sub, o.box, o.sign));
}

/** Nur für Tests: Bestätigung erzeugen (das macht sonst die App eines Admins). */
function schluesselBestaetigen(admin, adminKonto, o, zweck = ZWECK_DIENST) {
  return signieren(admin, bestaetigungText(zweck, o.kontoId, adminKonto, o.box, o.sign));
}

// ───── Einladung in einen Gruppentresor (achte Prüfung, G1) ─────
// 'rwpw1|einladung|<tresor>|<konto>|<rolle>|<zeit>' ‖ box ‖ sign der eingeladenen Person.
function einladungText(tresorId, kontoId, rolle, zeit, box, sign) {
  if (typeof rolle !== 'string' || !rolle || rolle.includes('|')) throw new KryptoFehler('Ungültige Rolle');
  if (!Number.isSafeInteger(zeit) || zeit < 0) throw new KryptoFehler('Ungültige Zeit');
  return signText('einladung', [tresorId, kontoId, rolle, zeit], box, sign);
}

function einladungPruefen(aussteller, tresorId, o, rolle, zeit, signatur) {
  try {
    return signaturOk(aussteller.sign, einladungText(tresorId, o.kontoId, rolle, zeit, o.box, o.sign), signatur);
  } catch {
    return false;
  }
}

// ───── Widerruf einer Bestätigung (achte Prüfung) ─────
// 'rwpw1|bestaetigung-widerruf|<Konto>|<Admin-Konto>|<zeit>' ‖ box ‖ sign, Rücknahme mit
// 'bestaetigung-widerruf-zurueck'. Der Tresor-Dienst prüft sie gegen seine verankerten Admins.
const ZWECK_WIDERRUF = 'bestaetigung-widerruf';
const ZWECK_WIDERRUF_ZURUECK = 'bestaetigung-widerruf-zurueck';

function widerrufText(zweck, konto, adminKonto, zeit, box, sign) {
  if (zweck !== ZWECK_WIDERRUF && zweck !== ZWECK_WIDERRUF_ZURUECK) throw new KryptoFehler('Unbekannter Zweck');
  if (typeof zeit !== 'string' || !zeit || zeit.includes('|')) throw new KryptoFehler('Widerruf ohne gültige Zeit');
  return signText(zweck, [konto, adminKonto, zeit], box, sign);
}

/** Stimmt der Widerruf bzw. die Rücknahme ([zweck]) dieser Schlüssel [o] durch [admin]? */
function widerrufPruefen(admin, o, zeit, signatur, zweck = ZWECK_WIDERRUF) {
  try {
    return signaturOk(admin.sign, widerrufText(zweck, o.kontoId, admin.kontoId, zeit, o.box, o.sign), buf(signatur));
  } catch {
    return false;
  }
}

/** Nur für Tests: Einladung erzeugen (das macht sonst die App eines Verwalters). */
const einladungSignieren = (k, tresorId, o, rolle, zeit) => signieren(k, einladungText(tresorId, o.kontoId, rolle, zeit, o.box, o.sign));

/** Nur für Tests: Widerruf bzw. Rücknahme signieren (das macht sonst die App eines Admins). */
function widerrufSignieren(admin, adminKonto, o, zeit, zweck = ZWECK_WIDERRUF) {
  return signieren(admin, widerrufText(zweck, o.kontoId, adminKonto, zeit, o.box, o.sign));
}

// ───── Admin-Liste (verankerte Admin-Schlüssel, für die Apps) ─────
// Text wie lib/pruefen.js adminListeText (der Server prüft dieselbe Signatur).
const { adminListeText } = require('./pruefen');

/** Liste {dienstKonto, version, zeit, admins: [{sub, kontoId, box, sign}]} mit dem Dienstschlüssel signieren. */
const adminListeSignieren = (k, liste) => signieren(k, adminListeText(liste));

/** Stimmt die Signatur der Liste mit [signPublic] (Dienst)? Ungültige Liste = false. */
function adminListePruefen(signPublic, liste, signatur) {
  try {
    return signaturOk(buf(signPublic), adminListeText(liste), buf(signatur));
  } catch {
    return false;
  }
}

module.exports = {
  laden, KryptoFehler, ZWECK_DIENST, ZWECK_KONTO, ZWECK_KONTO_SUB, ZWECK_WIDERRUF, ZWECK_WIDERRUF_ZURUECK,
  verbinden, u32, uuidBytes, zusatzdaten, signText, neueId,
  verschluesseln, entschluesseln,
  kontoschluesselAus, signieren, oeffentlich, oeffentlichePruefen, signaturOk, pruefcode, gleich,
  codeAus, codeLesen, codeSchluessel, wiederherstellungErstellen, wiederherstellen, argon2Pruefen, argon2MindestFuerTests,
  zugangErstellen, zugangOeffnen, zugangBindungText, zugangBindungPruefen, neuerSchluessel, tresornameVerschluesseln, tresornameEntschluesseln, eintragUmschluesseln, eintragVerschluesseln,
  anhangErstellen, anhangKopfOeffnen, anhangInhaltOeffnen, anhangKopfUmschluesseln, anhangInhaltHash,
  ablageSchluessel, ablageVerschluesseln, ablageEntschluesseln,
  bestaetigungPruefen, schluesselBestaetigen, kontoBestaetigungText, kontoBestaetigungPruefen, kontoBestaetigen,
  widerrufText, widerrufPruefen, widerrufSignieren,
  adminListeText, adminListeSignieren, adminListePruefen,
  einladungText, einladungPruefen, einladungSignieren,
};
