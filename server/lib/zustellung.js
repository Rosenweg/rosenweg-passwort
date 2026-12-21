// SPDX-License-Identifier: GPL-3.0-or-later
//
// Zustellung ohne FCM: Rückfall der Android-App über ihre eigene MQTT-Verbindung
// zum Rosenweg-Broker (Entscheid 09.12.2026, commons-rosenweg Modul zustellung,
// Website api/lib/zustellung.js). Die App holt ihren Lesezugang wie alle
// Rosenweg-Apps bei der Haupt-API (POST /api/me/zustellung) und meldet hier
// ihr Thema zustellung/<user_id>/ch.rosenweg4303.passwort (geraet.zustell_thema).
// Der Passwort-Server schreibt dorthin mit einem eigenen Broker-Dienstkonto
// (mqtt_service_users, nur Schreiben auf zustellung/+/ch.rosenweg4303.passwort).
//
// Inhalt wie die FCM-Datennachricht, QoS 1, retained: wer sich später
// verbindet, sieht den letzten Stand sofort; «version» (Zeitstempel, streng
// steigend) lässt die App alte Stände erkennen.
'use strict';

const THEMA = /^zustellung\/[1-9][0-9]{0,9}\/ch\.rosenweg4303\.passwort$/;

/**
 * @param {object} o
 * @param {string} o.url        z. B. mqtts://mqtt.rosenweg4303.ch:8883 (leer = aus)
 * @param {Function} [o.verbinden] mqtt.connect (Tests: Attrappe)
 */
function mqttMelder({ url = '', benutzer = '', passwort = '', verbinden = null, log = console } = {}) {
  if (!url) return { aktiv: false, melden: () => false, stoppen: async () => {} };
  const connect = verbinden || require('mqtt').connect;
  const c = connect(url, {
    username: benutzer || undefined,
    password: passwort || undefined,
    clientId: `rosenweg-passwort-${process.pid}-${Math.random().toString(36).slice(2, 8)}`,
    protocolVersion: 4,
    clean: true,
    reconnectPeriod: 10_000,
    connectTimeout: 15_000,
    keepalive: 60,
  });
  let gemeldet = false;
  c.on('connect', () => {
    gemeldet = false;
    log.log('[zustellung] mit dem Broker verbunden');
  });
  c.on('error', (e) => {
    // Nur einmal je Verbindungsversuch-Serie ins Log (Passwort falsch, Broker weg).
    if (!gemeldet) log.warn(`[zustellung] Broker: ${e.message}`);
    gemeldet = true;
  });

  /** Signal an ein Thema (ohne await; Fehler nur ins Log). -> false bei ungültigem Thema. */
  function melden(thema, daten) {
    if (!THEMA.test(String(thema || ''))) return false;
    // Offline puffert mqtt.js QoS-1-Nachrichten bis zur nächsten Verbindung.
    c.publish(thema, JSON.stringify(daten), { qos: 1, retain: true }, (e) => {
      if (e) log.warn(`[zustellung] senden: ${e.message}`);
    });
    return true;
  }

  return {
    aktiv: true,
    melden,
    stoppen: () => new Promise((r) => c.end(false, {}, () => r())),
  };
}

module.exports = { mqttMelder, THEMA };
