// SPDX-License-Identifier: GPL-3.0-or-later
//
// Mail-Hinweis bei offenen Bestätigungen (0.8.8, Migration 013).
//
// Wartet eine Bestätigung auf einen Admin (Tresor-Dienst neu, neues Mitglied, geänderter
// Schlüssel), bekommen die Admins eine kurze Mail «Im Passwort-Manager wartet eine
// Bestätigung». Der Server hat keine SMTP-Zugangsdaten: Er ruft die Haupt-API auf
// (PASSWORT_MAIL_URL, Dienst-Token PASSWORT_MAIL_TOKEN; website api/routes/passwort-mail.js),
// die den festen Text schreibt und sendet. Mit geht nur:
//   an        E-Mail des Admins – aus dem authentik-Abgleich (sub → E-Mail), nie vom Client
//   hinweise  [{art, person}]: Art (feste Liste) und Name der Person, die bestätigt werden soll
//   erinnerung
// Nie Prüfcode, Schlüssel, Tresornamen oder Gruppen.
//
// Entprellen je offener Bestätigung (Tabelle mail_hinweis_stand): eine Mail beim Entstehen,
// Erinnerungen nach 24 h, dann alle 3 Tage, höchstens 3. Erledigt (bestätigt, widerrufen,
// Konto ersetzt) → keine Mail mehr, die Zeile geht weg (Trigger und Aufräumen hier).
// Empfänger: Konten mit admin und mail_hinweis (abmelden in der App), in authentik aktiv,
// mit E-Mail und in einer Admin-Gruppe; nie über die eigene Bestätigung.
'use strict';
const { transaktion } = require('./db');

const STUNDE = 3600_000;
const ERSTE_ERINNERUNG_MS = 24 * STUNDE;
const ERINNERUNG_MS = 72 * STUNDE;
const MAX_ERINNERUNGEN = 3;
// So alt darf der authentik-Stand (E-Mail, aktiv, Gruppen) sein.
const STAND_MS = 30 * 60_000;
// Nach einem Fehlschlag (API nicht erreichbar, 429 …) so lange warten.
const PAUSE_MS = 15 * 60_000;

/** Art für die Mail: feste Liste (gleich in website api/routes/passwort-mail.js). */
function artVon(b) {
  if (b.zweck === 'dienst') return b.grund === 'ersetzt' ? 'dienst_ersetzt' : 'dienst_neu';
  if (b.grund === 'neues_mitglied' || b.grund === 'schluessel_geaendert') return b.grund;
  return 'bestaetigung';
}

/** Was ist für diese offene Bestätigung fällig? 'neu', 'erinnerung' oder null. */
function faellig(stand, jetzt) {
  if (!stand) return 'neu';
  if (stand.erinnerungen >= MAX_ERINNERUNGEN) return null;
  const abstand = stand.erinnerungen === 0 ? ERSTE_ERINNERUNG_MS : ERINNERUNG_MS;
  return jetzt - new Date(stand.letzte).getTime() >= abstand ? 'erinnerung' : null;
}

/**
 * @param {object} o
 * @param {import('pg').Pool} o.pool
 * @param {{an:boolean, aktuellerStand:Function}|null} o.abgleich  authentik-Abgleich (E-Mail je sub)
 * @param {string} o.url     PASSWORT_MAIL_URL (leer = aus)
 * @param {string} o.token   PASSWORT_MAIL_TOKEN (leer = aus)
 * @param {string[]} o.adminGruppen  klein geschrieben
 */
function mailHinweiser({ pool, abgleich, url = '', token = '', adminGruppen = [], holen = fetch, uhr = Date.now, log = console }) {
  let grund = null;
  if (!url || !token) grund = 'PASSWORT_MAIL_URL/PASSWORT_MAIL_TOKEN fehlen';
  else if (!/^https:\/\//i.test(url)) grund = 'PASSWORT_MAIL_URL muss mit https:// beginnen';
  else if (!abgleich?.an) grund = 'ohne authentik-API (AUTHENTIK_API_TOKEN) keine E-Mail-Adressen';
  const aktiv = !grund;
  let timer = null;
  let laeuft = null;
  let pauseBis = 0;

  async function senden(an, hinweise, erinnerung) {
    const r = await holen(url, {
      method: 'POST',
      headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' },
      body: JSON.stringify({ an, hinweise, erinnerung }),
      signal: AbortSignal.timeout(20_000),
      redirect: 'error',
    });
    if (!r.ok) throw Object.assign(new Error(`HTTP ${r.status}`), { status: r.status });
  }

  /** Admins mit E-Mail aus dem authentik-Stand. */
  async function empfaenger() {
    const { rows } = await pool.query(
      "SELECT id, authentik_sub FROM konto WHERE admin AND mail_hinweis AND ersetzt_durch IS NULL AND art = 'person'");
    if (!rows.length) return [];
    const s = await abgleich.aktuellerStand({ hoechstensMs: STAND_MS });
    const nachUid = new Map(s.benutzer.map((b) => [b.uid, b]));
    const liste = [];
    for (const k of rows) {
      const b = nachUid.get(k.authentik_sub);
      if (!b || !b.aktiv || !b.email) continue;
      if (adminGruppen.length && ![...b.gruppen].some((g) => adminGruppen.includes(g))) continue;
      liste.push({ id: k.id, sub: k.authentik_sub, email: b.email });
    }
    return liste;
  }

  async function laufenIntern() {
    const ergebnis = { faellig: 0, mails: 0, fehler: 0, abgewiesen: 0 };
    if (!aktiv || uhr() < pauseBis) return ergebnis;
    await transaktion(pool, async (db) => {
      // Höchstens ein Lauf zugleich (auch bei mehreren Server-Prozessen).
      const { rows: [l] } = await db.query("SELECT pg_try_advisory_xact_lock(hashtext('mail_hinweis')) AS ok");
      if (!l.ok) return;
      // Erledigt oder Konto ersetzt: nichts mehr melden.
      await db.query(
        `DELETE FROM mail_hinweis_stand h WHERE NOT EXISTS (
           SELECT 1 FROM bestaetigung b JOIN konto k ON k.id = b.konto_id
            WHERE b.konto_id = h.konto_id AND b.bestaetigt IS NULL AND b.widerrufen IS NULL AND k.ersetzt_durch IS NULL)`);
      const { rows: offen } = await db.query(
        `SELECT b.konto_id, b.zweck, b.grund, k.name, k.authentik_sub, h.letzte, h.erinnerungen
           FROM bestaetigung b JOIN konto k ON k.id = b.konto_id
           LEFT JOIN mail_hinweis_stand h ON h.konto_id = b.konto_id
          WHERE b.bestaetigt IS NULL AND b.widerrufen IS NULL AND k.ersetzt_durch IS NULL
          ORDER BY b.angefragt`);
      const jetzt = uhr();
      const zuMelden = offen
        .map((b) => ({ ...b, was: faellig(b.letzte ? { letzte: b.letzte, erinnerungen: b.erinnerungen } : null, jetzt) }))
        .filter((b) => b.was);
      ergebnis.faellig = zuMelden.length;
      if (!zuMelden.length) return;

      const admins = await empfaenger();
      for (const a of admins) {
        // Nie über die eigene Bestätigung (Admin ≠ Betroffener).
        const seine = zuMelden.filter((b) => b.konto_id !== a.id && b.authentik_sub !== a.sub);
        if (!seine.length) continue;
        try {
          await senden(a.email, seine.map((b) => ({ art: artVon(b), person: b.name || '' })), seine.every((b) => b.was === 'erinnerung'));
          ergebnis.mails++;
        } catch (e) {
          // 403: Die Haupt-API kennt die Adresse nicht als aktive Admin-Person – kein
          // Grund, es immer wieder zu versuchen. Alles andere: später nochmals.
          if (e.status === 403) ergebnis.abgewiesen++;
          else ergebnis.fehler++;
          log.warn?.(`Mail-Hinweis: Versand an Konto ${a.id} ${e.status === 403 ? 'abgewiesen (Haupt-API kennt die Adresse nicht als Admin)' : `fehlgeschlagen (${e.message})`}`);
        }
      }
      // Nichts zugestellt, aber Fehler: nichts merken, nach einer Pause neu versuchen. Sonst
      // (auch ohne Empfänger, z. B. alle abgemeldet) gilt der Schritt als erledigt.
      if (ergebnis.fehler > 0 && ergebnis.mails === 0) {
        pauseBis = uhr() + PAUSE_MS;
        return;
      }
      const zeit = new Date(jetzt);
      for (const b of zuMelden) {
        if (b.was === 'neu') {
          await db.query(
            `INSERT INTO mail_hinweis_stand (konto_id, erste, letzte, erinnerungen) VALUES ($1, $2, $2, 0)
             ON CONFLICT (konto_id) DO NOTHING`, [b.konto_id, zeit]);
        } else {
          await db.query('UPDATE mail_hinweis_stand SET letzte = $2, erinnerungen = erinnerungen + 1 WHERE konto_id = $1', [b.konto_id, zeit]);
        }
      }
      if (ergebnis.mails) log.log?.(`Mail-Hinweis: ${ergebnis.mails} Mail(s) zu ${zuMelden.length} offenen Bestätigung(en)`);
    });
    return ergebnis;
  }

  /** Ein Lauf; läuft nie doppelt. */
  function laufen() {
    laeuft ||= laufenIntern().finally(() => { laeuft = null; });
    return laeuft;
  }

  function starten(sekunden = 60) {
    if (!aktiv) {
      log.log?.(`Mail-Hinweis: aus (${grund})`);
      return;
    }
    log.log?.('Mail-Hinweis: an');
    const einmal = () => laufen().catch((e) => log.error?.(`Mail-Hinweis: ${e.message}`));
    setTimeout(einmal, 20_000).unref?.();
    timer = setInterval(einmal, Math.max(10, sekunden) * 1000);
    timer.unref?.();
  }

  function stoppen() {
    if (timer) clearInterval(timer);
    timer = null;
    return laeuft || Promise.resolve();
  }

  return { aktiv, grund, laufen, starten, stoppen };
}

module.exports = { mailHinweiser, artVon, faellig, ERSTE_ERINNERUNG_MS, ERINNERUNG_MS, MAX_ERINNERUNGEN, PAUSE_MS };
