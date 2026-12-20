// SPDX-License-Identifier: GPL-3.0-or-later
// Einstellungen nur aus Umgebungsvariablen (siehe README, «Betrieb»).
'use strict';

function lesen(env = process.env) {
  const issuer = (env.OIDC_ISSUER || 'https://authentik.rosenweg4303.ch/application/o/passwort/').replace(/\/?$/, '/');
  return {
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
  };
}

module.exports = { lesen };
