// SPDX-License-Identifier: GPL-3.0-or-later
//
// Nur lesender Zugriff auf die authentik-API (Gruppen und Benutzer) für den
// AD-Abgleich. Token aus AUTHENTIK_API_TOKEN; es braucht nur Leserechte auf
// «core/users» und «core/groups».
'use strict';

class AuthentikFehler extends Error {}

/**
 * @param {object} o
 * @param {string} o.apiUrl    z. B. https://authentik.rosenweg4303.ch (ohne /api/v3)
 * @param {string} o.apiToken
 * @param {Function} [o.holen] fetch-Ersatz (Tests)
 */
function klient({ apiUrl, apiToken, holen = fetch, maxSeiten = 50 }) {
  const basis = apiUrl.replace(/\/+$/, '').replace(/\/api\/v3$/, '') + '/api/v3';

  async function get(pfad) {
    let r;
    try {
      r = await holen(basis + pfad, {
        headers: { authorization: `Bearer ${apiToken}`, accept: 'application/json' },
        signal: AbortSignal.timeout(20_000),
      });
    } catch (e) {
      throw new AuthentikFehler(`authentik nicht erreichbar: ${e.message}`);
    }
    if (!r.ok) throw new AuthentikFehler(`authentik ${pfad.split('?')[0]}: HTTP ${r.status}`);
    return r.json();
  }

  /** Alle Seiten einer Liste; wirft, wenn sie nicht vollständig gelesen werden kann. */
  async function alle(pfad) {
    const liste = [];
    for (let seite = 1; seite <= maxSeiten; seite++) {
      const trenner = pfad.includes('?') ? '&' : '?';
      const d = await get(`${pfad}${trenner}page_size=500&page=${seite}`);
      if (!Array.isArray(d.results)) throw new AuthentikFehler(`authentik ${pfad}: unerwartete Antwort`);
      liste.push(...d.results);
      if (!d.pagination?.next) return liste;
    }
    throw new AuthentikFehler(`authentik ${pfad}: mehr als ${maxSeiten} Seiten`);
  }

  /**
   * Aktueller Stand: Gruppen (nach Namen klein geschrieben) und Benutzer mit
   * uid (= `sub` beim Modus hashed_user_id), E-Mail, aktiv und Gruppennamen.
   */
  async function stand() {
    const gruppen = await alle('/core/groups/?include_users=false');
    const nachPk = new Map(gruppen.map((g) => [String(g.pk), g.name]));
    const benutzer = await alle('/core/users/?include_groups=true');
    if (!benutzer.length) throw new AuthentikFehler('authentik liefert keine Benutzer');
    return {
      zeit: Date.now(),
      gruppen: new Map(gruppen.map((g) => [String(g.name).toLowerCase(), String(g.name)])),
      benutzer: benutzer
        .filter((b) => typeof b.uid === 'string' && b.uid)
        .map((b) => {
          const namen = Array.isArray(b.groups_obj) && b.groups_obj.length
            ? b.groups_obj.map((g) => g.name)
            : (b.groups || []).map((pk) => nachPk.get(String(pk))).filter(Boolean);
          return {
            uid: b.uid,
            // für die Anmeldung über Rosenweg Gerät (geteilte Telefone, lib/anlage.js)
            email: typeof b.email === 'string' ? b.email.trim().toLowerCase() : '',
            name: String(b.name || b.username || ''),
            aktiv: b.is_active === true,
            gruppen: new Set(namen.map((n) => String(n).toLowerCase())),
          };
        }),
    };
  }

  return { stand };
}

module.exports = { klient, AuthentikFehler };
