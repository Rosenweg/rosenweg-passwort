// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
const config = require('./lib/config').lesen();
const db = require('./lib/db');
const { pruefer } = require('./lib/auth');
const { erstellen } = require('./lib/app');

async function start() {
  const pool = db.pool(config.datenbank);
  for (let versuch = 1; ; versuch++) {
    try {
      await db.migrieren(pool);
      break;
    } catch (e) {
      if (versuch >= 30) throw e;
      console.error(`Datenbank noch nicht bereit (${e.message}), neuer Versuch in 2 s`);
      await new Promise((r) => setTimeout(r, 2000));
    }
  }
  const app = erstellen({ pool, config, pruefen: pruefer(config.oidc) });
  const server = app.listen(config.port, () => console.log(`rosenweg-passwort hört auf :${config.port}`));
  const ende = () => server.close(() => pool.end().then(() => process.exit(0)));
  process.on('SIGTERM', ende);
  process.on('SIGINT', ende);
}

start().catch((e) => {
  console.error(e);
  process.exit(1);
});
