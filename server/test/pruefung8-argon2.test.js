// SPDX-License-Identifier: GPL-3.0-or-later
// Achte Prüfung P1: Der Tresor-Dienst öffnet seinen Wiederherstellungsumschlag nur mit
// Argon2-Parametern ab ops 3 / 64 MiB (sie kommen vom Server, GET /dienst/konto).
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const KR = require('../lib/krypto');

test('P1: schwache oder unsinnige Argon2-Parameter vom Server werden abgelehnt, bevor gerechnet wird', async () => {
  await KR.laden();
  const salz = Buffer.alloc(16, 3);
  const code = KR.codeAus(Buffer.alloc(16, 9));
  const w = (ops, mem) => ({ salz, ops, mem, umschlag: Buffer.alloc(80) });
  for (const [ops, mem] of [[1, 8 * 1024 * 1024], [2, 64 * 1024 * 1024], [3, 64 * 1024 * 1024 - 1], [3, 8192], [21, 64 * 1024 * 1024], [3, 2 * 1024 * 1024 * 1024], ['3', 64 * 1024 * 1024]]) {
    assert.throws(() => KR.wiederherstellen(w(ops, mem), KR.neueId(), code), KR.KryptoFehler, `ops ${ops}, mem ${mem}`);
  }
  assert.doesNotThrow(() => KR.argon2Pruefen({ ops: 3, mem: 64 * 1024 * 1024 }));
  assert.doesNotThrow(() => KR.argon2Pruefen({ ops: 20, mem: 1024 * 1024 * 1024 }));
  // Standardwerte beim Anlegen erfüllen die Grenze
  const konto = KR.kontoschluesselAus(Buffer.alloc(32, 7));
  const kontoId = KR.neueId();
  const wh = KR.wiederherstellungErstellen(konto, kontoId, Buffer.alloc(16, 9));
  assert.deepEqual([wh.ops, wh.mem], [3, 64 * 1024 * 1024]);
  const zurueck = KR.wiederherstellen(wh, kontoId, code);
  assert.equal(Buffer.compare(zurueck.geheimnis, konto.geheimnis), 0);
});
