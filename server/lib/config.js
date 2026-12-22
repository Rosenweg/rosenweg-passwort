// SPDX-License-Identifier: GPL-3.0-or-later
// Einstellungen nur aus Umgebungsvariablen (siehe README, «Betrieb»).
'use strict';
const { transportPruefen } = require('./authentik');

/**
 * SHA-256 des Rosenweg-Signierzertifikats (alle Rosenweg-Android-Apps, auch
 * Rosenweg Passwort; öffentlich, z. B. pwa.rosenweg4303.ch/.well-known/assetlinks.json).
 */
const ROSENWEG_ZERTIFIKAT = '7B:3B:AC:26:E8:2B:61:03:54:6B:96:86:1D:CF:1B:B8:9B:32:39:42:4F:F1:1F:DF:68:49:75:CF:78:C5:A5:AE';

/**
 * Achte Prüfung (P8-H2): authentik nur über https: (normale TLS-Prüfung von Node), wie der
 * Tresor-Dienst seit der siebten Prüfung. Über diese Adressen holt der Server die JWKS (prüft
 * damit jedes Token) und Benutzer/Gruppen (AD-Abgleich, mit API-Token). http: nur mit
 * AUTHENTIK_UNSICHER=1 – dann nennt die Liste die Variablen (server.js warnt deutlich).
 * NODE_TLS_REJECT_UNAUTHORIZED=0 verweigert der Server. Wirft AuthentikFehler.
 */
function transportListe(env, adressen) {
  const unsicher = env.AUTHENTIK_UNSICHER === '1';
  return adressen.filter(([, url]) => url)
    .filter(([name, url]) => transportPruefen(name, url, { unsicher, env, wer: 'der Passwort-Server' }))
    .map(([name]) => name);
}

function lesen(env = process.env) {
  const issuer = (env.OIDC_ISSUER || 'https://authentik.rosenweg4303.ch/application/o/passwort/').replace(/\/?$/, '/');
  const authentikHttp = transportListe(env, [
    ['OIDC_ISSUER', issuer], ['OIDC_ISSUER_INTERN', env.OIDC_ISSUER_INTERN || ''], ['AUTHENTIK_API_URL', env.AUTHENTIK_API_URL || ''],
  ]);
  return {
    // Variablen, über die authentik mit http: angesprochen wird (nur mit AUTHENTIK_UNSICHER=1).
    authentikHttp,
    port: Number(env.PORT || 3000),
    datenbank: env.DATABASE_URL || 'postgres://passwort@localhost:5432/passwort',
    oidc: {
      issuer,
      // Client der Anwendung «Passwort» in authentik (öffentlich, PKCE).
      clientId: env.OIDC_CLIENT_ID || 'passwort',
      // Weitere Clients, deren Tokens gelten (z. B. rosenweg-apps für die Android-App), kommagetrennt.
      weitereClients: (env.OIDC_WEITERE_CLIENTS || '').split(',').map((s) => s.trim()).filter(Boolean),
      scopes: env.OIDC_SCOPES || 'openid email profile offline_access',
      // Interne Adresse für JWKS/Userinfo, falls der Container die öffentliche nicht erreicht.
      internerIssuer: env.OIDC_ISSUER_INTERN ? env.OIDC_ISSUER_INTERN.replace(/\/?$/, '/') : null,
    },
    // Verzeichnis mit dem Flutter-Web-Build (leer = keine Web-Oberfläche ausliefern).
    web: env.WEB_VERZEICHNIS === undefined ? '/app/web' : env.WEB_VERZEICHNIS,
    // Öffentliche Adresse; für CSP und Passkeys (rpId).
    adresse: env.OEFFENTLICHE_ADRESSE || 'https://passwort.rosenweg4303.ch',
    vertrauteProxies: env.TRUST_PROXY || 'loopback, uniquelocal',
    // Admins des Passwortmanagers (Tresore anlegen, AD-Gruppen verknüpfen): authentik-Gruppen,
    // ohne Gross/Klein verglichen.
    adminGruppen: (env.ADMIN_GRUPPEN || 'technik,präsident,praesident').split(',').map((s) => s.trim().toLowerCase()).filter(Boolean),
    // AD-Abgleich über die authentik-API (nur lesend). Ohne URL und Token aus.
    authentik: {
      apiUrl: env.AUTHENTIK_API_URL || '',
      apiToken: env.AUTHENTIK_API_TOKEN || '',
    },
    abgleichMinuten: env.ABGLEICH_MINUTEN === undefined ? 15 : Number(env.ABGLEICH_MINUTEN),
    // Tresor-Dienst (verwaltete AD-Tresore): SHA-256 (hex) seines Anmeldegeheimnisses.
    // Leer = kein Dienst; verwaltete Tresore lassen sich trotzdem anlegen und warten.
    dienstTokenSha256: (env.TRESOR_DIENST_TOKEN_SHA256 || '').trim().toLowerCase(),
    // Bestätigungen durch Admins: so frisch muss die authentik-Anmeldung sein (Sekunden).
    frischeSekunden: env.BESTAETIGUNG_FRISCH_S === undefined ? 600 : Number(env.BESTAETIGUNG_FRISCH_S),
    // Entsperren mit dem Rosenweg-Konto: so frisch muss die authentik-Anmeldung sein (Sekunden).
    kontoFrischSekunden: env.KONTO_FRISCH_S === undefined ? 600 : Number(env.KONTO_FRISCH_S),
    // Freigabe eines neuen Geräts durch ein offenes Gerät: so lange gilt eine Anfrage (Sekunden).
    freigabeSekunden: env.FREIGABE_ABLAUF_S === undefined ? 600 : Number(env.FREIGABE_ABLAUF_S),
    // Signale an die Geräte (Etappe 3d). FCM: Dienstkonto-Schlüssel des gemeinsamen
    // Firebase-Projekts (Datei, leer = aus). MQTT: Broker-Dienstkonto für den Rückfall
    // der Android-App ohne FCM (leer = aus). Der Strom (SSE) braucht nichts.
    fcmSchluessel: env.FCM_SCHLUESSEL || '',
    zustellung: {
      url: env.ZUSTELLUNG_MQTT_URL || '',
      benutzer: env.ZUSTELLUNG_MQTT_BENUTZER || '',
      passwort: env.ZUSTELLUNG_MQTT_PASSWORT || '',
    },
    // Geteilte Telefone (Etappe 3e): Schlüssel der Anlage-Tokens (HS256, gleicher Wert wie
    // PASSWORT_ANLAGE_SECRET der PBX-API auf CT 220). Leer = aus (nur authentik).
    anlageGeheimnis: env.PASSWORT_ANLAGE_SECRET || '',
    // So viele falsche PINs nacheinander, dann braucht es eine frische authentik-Anmeldung.
    pinVersuche: env.PIN_VERSUCHE === undefined ? 5 : Number(env.PIN_VERSUCHE),
    // Geteilte Telefone: so lange (Sekunden ohne Benutzung) gilt die Sitzung nach dem
    // PIN-Nachweis, mit der das Token der Anlage Einträge schreiben darf (höchstens 12 h).
    pinSitzungSekunden: env.PIN_SITZUNG_S === undefined ? 1800 : Number(env.PIN_SITZUNG_S),
    signaleJeKonto: env.SIGNALE_JE_KONTO === undefined ? 10 : Number(env.SIGNALE_JE_KONTO),
    // Android-Rücksprung von authentik als verifizierter App-Link (RFC 8252 §8.6), z. B.
    // https://passwort.rosenweg4303.ch/app-anmeldung. Leer = die App nimmt ihr eigenes Schema.
    // Erst setzen, wenn die Redirect-URI beim authentik-Provider eingetragen ist.
    appRuecksprung: (env.OIDC_APP_RUECKSPRUNG || '').trim(),
    // Signierzertifikate der Android-App für /.well-known/assetlinks.json (SHA-256, kommagetrennt).
    androidZertifikate: (env.ANDROID_ZERTIFIKAT_SHA256 || ROSENWEG_ZERTIFIKAT).split(',').map((s) => s.trim().toUpperCase()).filter(Boolean),
    // Anhänge (Etappe 4b): höchstens so gross je Datei und so viel je Tresor (MB, ganze Zahl).
    anhangMaxBytes: (env.ANHANG_MAX_MB === undefined ? 10 : Number(env.ANHANG_MAX_MB)) * 1024 * 1024,
    anhangQuoteBytes: (env.ANHANG_QUOTE_MB === undefined ? 100 : Number(env.ANHANG_QUOTE_MB)) * 1024 * 1024,
    // So lange liegen gelöschte Anhänge im Papierkorb, dann löscht der Server sie endgültig.
    // Mail-Hinweis bei offenen Bestätigungen (Migration 013): interne Route der Haupt-API
    // (https://…/api/intern/passwort/mail-hinweis) und ihr Dienst-Token. Leer = aus.
    mailHinweis: {
      url: (env.PASSWORT_MAIL_URL || '').trim(),
      token: (env.PASSWORT_MAIL_TOKEN || '').trim(),
      sekunden: env.MAIL_HINWEIS_S === undefined ? 60 : Number(env.MAIL_HINWEIS_S),
    },
    // Neunte Prüfung: Mindestversion der App (Header x-rosenweg-app) für Schreibaktionen in
    // Gruppentresoren (Mitglied hinzufügen, Rolle, Freischalten, Schlüsselwechsel). Nur eine
    // Bremse gegen alte Apps im selben Tresor, nicht sicherheitstragend (ein böser Server
    // prüft nichts). Leer oder 0 = aus. Der Tresor-Dienst ist ausgenommen.
    minAppGruppen: (env.PASSWORT_MIN_APP_GRUPPEN === undefined ? '0.9.1' : env.PASSWORT_MIN_APP_GRUPPEN).trim(),
    anhangPapierkorbTage: env.ANHANG_PAPIERKORB_TAGE === undefined ? 30 : Number(env.ANHANG_PAPIERKORB_TAGE),
  };
}

module.exports = { lesen, ROSENWEG_ZERTIFIKAT };
