// SPDX-License-Identifier: GPL-3.0-or-later
'use strict';
let config;
try {
  config = require('./lib/config').lesen();
} catch (e) {
  // z. B. authentik über http: ohne AUTHENTIK_UNSICHER=1 (achte Prüfung): klare Meldung statt Stapel
  console.error(`rosenweg-passwort startet nicht: ${e.message}`);
  process.exit(1);
}
const db = require('./lib/db');
const { pruefer } = require('./lib/auth');
const { erstellen } = require('./lib/app');
const authentik = require('./lib/authentik');
const { abgleicher } = require('./lib/abgleich');
const { signalZentrale } = require('./lib/signale');
const { fcmSender } = require('./lib/fcm');
const { mqttMelder } = require('./lib/zustellung');
const { anlagePruefer, personSucher } = require('./lib/anlage');
const anhaenge = require('./lib/anhaenge');
const { mailHinweiser } = require('./lib/mailhinweis');

/** Achte Prüfung (P8-H2): authentik über http: nur mit AUTHENTIK_UNSICHER=1 – dann laut und wiederholt warnen. */
function unsicherWarnen() {
  if (!config.authentikHttp.length) return;
  const w = () => console.error(`WARNUNG – authentik wird über http: angesprochen (${config.authentikHttp.join(', ')}, AUTHENTIK_UNSICHER=1). `
    + 'JWKS (Prüfung aller Anmeldungen), Benutzer, Gruppen und das API-Token laufen im Klartext – auf https://authentik.rosenweg4303.ch '
    + 'umstellen und AUTHENTIK_UNSICHER entfernen (betrieb/AUSROLLEN.md).');
  w();
  setInterval(w, 60 * 60 * 1000).unref();
}

async function start() {
  unsicherWarnen();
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
  const { apiUrl, apiToken } = config.authentik;
  const klient = apiUrl && apiToken ? authentik.klient({ apiUrl, apiToken }) : null;
  const abgleich = abgleicher({ pool, klient, protokoll: db.protokollieren });
  abgleich.starten(config.abgleichMinuten);
  // Signale an die Geräte: Strom immer, FCM und MQTT nur, wenn eingerichtet (beim Start geloggt).
  const fcm = fcmSender({ datei: config.fcmSchluessel });
  const mqtt = mqttMelder(config.zustellung);
  console.log(`Signale: Strom an, FCM ${fcm.aktiv ? 'an' : 'aus (FCM_SCHLUESSEL)'}, MQTT ${mqtt.aktiv ? 'an' : 'aus (ZUSTELLUNG_MQTT_URL)'}`);
  const signale = signalZentrale({ pool, fcm, mqtt, jeKonto: config.signaleJeKonto });
  await signale.starten();
  // Geteilte Telefone (Etappe 3e): Anlage-Token der PBX-API; braucht den authentik-Klienten
  // (E-Mail → sub). Ohne PASSWORT_ANLAGE_SECRET aus.
  const anlage = config.anlageGeheimnis ? anlagePruefer({ geheimnis: config.anlageGeheimnis, personFinden: personSucher(abgleich) }) : null;
  console.log(`Geteilte Telefone: ${anlage ? (abgleich.an ? 'an' : 'an, aber ohne authentik-API (AUTHENTIK_API_TOKEN) geht keine Anmeldung') : 'aus (PASSWORT_ANLAGE_SECRET)'}`);
  // Mail-Hinweis bei offenen Bestätigungen: über die Haupt-API (PASSWORT_MAIL_URL/_TOKEN), sonst aus.
  const mailHinweis = mailHinweiser({ pool, abgleich, ...config.mailHinweis, adminGruppen: config.adminGruppen });
  mailHinweis.starten(config.mailHinweis.sekunden);
  const app = erstellen({ pool, config, pruefen: pruefer(config.oidc), anlage, abgleich, signale, mailHinweis });
  // Papierkorb der Anhänge: stündlich endgültig löschen, was älter als ANHANG_PAPIERKORB_TAGE ist.
  const anhangAufraeumer = anhaenge.aufraeumer({ pool, protokoll: db.protokollieren, tage: config.anhangPapierkorbTage });
  anhangAufraeumer.starten();
  const server = app.listen(config.port, () => console.log(`rosenweg-passwort hört auf :${config.port}`));
  const ende = async () => {
    abgleich.stoppen();
    anhangAufraeumer.stoppen();
    await mailHinweis.stoppen().catch(() => {});
    // Offene Ströme zuerst schliessen, sonst wartet server.close() auf sie.
    await signale.stoppen();
    await mqtt.stoppen();
    server.close(() => pool.end().then(() => process.exit(0)));
  };
  process.on('SIGTERM', ende);
  process.on('SIGINT', ende);
}

start().catch((e) => {
  console.error(e);
  process.exit(1);
});
