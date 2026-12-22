// SPDX-License-Identifier: GPL-3.0-or-later
// Eingaben prüfen und Signaturen der Clients kontrollieren.
//
// Der Server prüft Signaturen nur als Plausibilitätskontrolle (kein Müll in
// der Datenbank, nur wer das Kontogeheimnis hat, kann Geräte anmelden). Die
// eigentliche Sicherheit liegt in den Clients: sie prüfen alles selbst.
'use strict';
const crypto = require('node:crypto');

class EingabeFehler extends Error {
  constructor(feld, grund = 'ungueltig') {
    super(`${feld}: ${grund}`);
    this.feld = feld;
    this.grund = grund;
  }
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

function uuid(wert, feld) {
  if (typeof wert !== 'string' || !UUID.test(wert)) throw new EingabeFehler(feld, 'keine_uuid');
  return wert;
}

/** Base64 → Buffer mit Längengrenzen. */
function bytes(wert, feld, { min = 1, max = 64 * 1024, genau } = {}) {
  if (typeof wert !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(wert)) throw new EingabeFehler(feld, 'kein_base64');
  const b = Buffer.from(wert, 'base64');
  if (b.toString('base64') !== wert) throw new EingabeFehler(feld, 'kein_base64');
  if (genau !== undefined && b.length !== genau) throw new EingabeFehler(feld, `laenge_${genau}`);
  if (b.length < min || b.length > max) throw new EingabeFehler(feld, 'laenge');
  return b;
}

function ganzzahl(wert, feld, { min = 0, max = 2 ** 31 - 1 } = {}) {
  if (!Number.isInteger(wert) || wert < min || wert > max) throw new EingabeFehler(feld, 'keine_zahl');
  return wert;
}

function text(wert, feld, { max = 200, leer = true } = {}) {
  if (typeof wert !== 'string' || wert.length > max || (!leer && !wert.trim())) throw new EingabeFehler(feld, 'kein_text');
  return wert.trim();
}

/** Umschlag: Version 1 | 24 Byte Nonce | Chiffrat ≥ 16 Byte Tag. */
function umschlag(wert, feld, max = 64 * 1024) {
  const b = bytes(wert, feld, { min: 1 + 24 + 16, max });
  if (b[0] !== 1) throw new EingabeFehler(feld, 'formatversion');
  return b;
}

/** Wie Krypto.zusatzdaten in Dart: 'rwpw1|zweck|teil|teil…' (UTF-8). */
function zusatzdaten(zweck, teile) {
  return Buffer.from(['rwpw1', zweck, ...teile.map(String)].join('|'), 'utf8');
}

function ed25519Schluessel(raw) {
  return crypto.createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(raw).toString('base64url') }, format: 'jwk' });
}

function signaturOk(signPublic, nachricht, signatur) {
  try {
    return crypto.verify(null, nachricht, ed25519Schluessel(signPublic), signatur);
  } catch {
    return false;
  }
}

/** Signierter Text wie Krypto.signText in Dart. */
function signText(zweck, teile, ...anhang) {
  return Buffer.concat([zusatzdaten(zweck, teile), ...anhang.map((b) => Buffer.from(b))]);
}

/**
 * Signierter Text der Admin-Liste des Tresor-Dienstes (docs/krypto.md, «Admin-Liste»):
 *   'rwpw1|dienst-admins|<dienstKonto>|<version>|<zeit>|<anzahl>'
 *   ‖ je Admin (in der Reihenfolge der Liste): u32 Länge(sub) ‖ sub (UTF-8) ‖ Konto-ID (16 Byte) ‖ box (32) ‖ sign (32)
 * [admins]: {sub, kontoId, box, sign} mit box/sign als Buffer. Gleich in Dart (app/lib/dienste/admin_liste.dart).
 */
function adminListeText({ dienstKonto, version, zeit, admins }) {
  uuid(dienstKonto, 'dienstKonto');
  ganzzahl(version, 'version', { min: 1 });
  if (typeof zeit !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,6})?Z$/.test(zeit)) throw new EingabeFehler('zeit', 'keine_zeit');
  const teile = [];
  for (const a of admins) {
    const sub = Buffer.from(String(a.sub), 'utf8');
    const laenge = Buffer.alloc(4);
    laenge.writeUInt32BE(sub.length);
    const box = Buffer.from(a.box);
    const sign = Buffer.from(a.sign);
    if (box.length !== 32 || sign.length !== 32) throw new EingabeFehler('admins', 'schluessel');
    teile.push(laenge, sub, Buffer.from(uuid(a.kontoId, 'admins.kontoId').replace(/-/g, ''), 'hex'), box, sign);
  }
  return signText('dienst-admins', [dienstKonto, version, zeit, admins.length], ...teile);
}

module.exports = { EingabeFehler, uuid, bytes, ganzzahl, text, umschlag, zusatzdaten, signaturOk, signText, adminListeText };
