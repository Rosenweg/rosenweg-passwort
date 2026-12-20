// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const fs = require('node:fs');
const path = require('node:path');
const { Pool } = require('pg');

function pool(url) {
  return new Pool({ connectionString: url, max: 10 });
}

/** Wendet alle noch fehlenden migrationen/NNN_*.sql in einer Transaktion je Datei an. */
async function migrieren(p) {
  const c = await p.connect();
  try {
    await c.query('SELECT pg_advisory_lock(4303)');
    await c.query('CREATE TABLE IF NOT EXISTS schema_version (nummer integer PRIMARY KEY, name text NOT NULL, zeit timestamptz NOT NULL DEFAULT now())');
    const { rows } = await c.query('SELECT nummer FROM schema_version');
    const vorhanden = new Set(rows.map((r) => r.nummer));
    const ordner = path.join(__dirname, '..', 'migrationen');
    const dateien = fs.readdirSync(ordner).filter((f) => /^\d{3}_.*\.sql$/.test(f)).sort();
    for (const f of dateien) {
      const nummer = Number(f.slice(0, 3));
      if (vorhanden.has(nummer)) continue;
      await c.query('BEGIN');
      try {
        await c.query(fs.readFileSync(path.join(ordner, f), 'utf8'));
        await c.query('INSERT INTO schema_version (nummer, name) VALUES ($1, $2)', [nummer, f]);
        await c.query('COMMIT');
      } catch (e) {
        await c.query('ROLLBACK');
        throw new Error(`Migration ${f} fehlgeschlagen: ${e.message}`);
      }
    }
  } finally {
    await c.query('SELECT pg_advisory_unlock(4303)').catch(() => {});
    c.release();
  }
}

/** Führt fn(client) in einer Transaktion aus. */
async function transaktion(p, fn) {
  const c = await p.connect();
  try {
    await c.query('BEGIN');
    const r = await fn(c);
    await c.query('COMMIT');
    return r;
  } catch (e) {
    await c.query('ROLLBACK').catch(() => {});
    throw e;
  } finally {
    c.release();
  }
}

/** Protokolleintrag: wer (NULL = AD-Abgleich), was, welcher Tresor/Eintrag/Gerät – nie Inhalte. */
async function protokollieren(db, kontoId, aktion, ids = {}, details = {}) {
  await db.query(
    'INSERT INTO protokoll (konto_id, aktion, tresor_id, eintrag_id, geraet_id, details) VALUES ($1,$2,$3,$4,$5,$6)',
    [kontoId, aktion, ids.tresor || null, ids.eintrag || null, ids.geraet || null, details],
  );
}

module.exports = { pool, migrieren, transaktion, protokollieren };
