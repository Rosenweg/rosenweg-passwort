// SPDX-License-Identifier: GPL-3.0-or-later
//
// AD-Abgleich: liest Gruppen und Benutzer über die authentik-API und gleicht
// die Mitglieder der AD-Tresore ab.
//
// - neu in der Gruppe (und mit eingerichtetem Konto) → Mitglied «ausstehend»,
//   Rolle «bearbeiten». Freischalten muss ein Mitglied mit Zugriff (App).
// - nicht mehr in der Gruppe → AD-Mitgliedschaft entfernt (Schlüsselwechsel nötig).
// - authentik-Konto deaktiviert oder gelöscht → alle Gruppen-Mitgliedschaften weg.
//
// Schutz vor Fehlkonfiguration: unvollständige Listen brechen ab, eine
// verknüpfte Gruppe, die es in authentik nicht gibt, wird übersprungen, und
// wenn die meisten Konten in authentik nicht gefunden werden (falscher
// `sub`-Modus?), entfernt der Abgleich nichts.
'use strict';
const { transaktion } = require('./db');
const { mitgliedEntfernen, tresorSperren, aktiveVerwalter } = require('./gruppen');

/**
 * @param {object} o
 * @param {import('pg').Pool} o.pool
 * @param {{stand: Function}|null} o.klient  authentik-Klient (null = aus)
 * @param {Function} o.protokoll  (db, kontoId, aktion, ids, details)
 * @param {object} [o.log]
 */
function abgleicher({ pool, klient, protokoll, log = console }) {
  let stand = null;
  let laeuft = null;
  let timer = null;

  async function aktuellerStand({ hoechstensMs = 0 } = {}) {
    if (!klient) throw new Error('abgleich_aus');
    if (stand && Date.now() - stand.zeit <= hoechstensMs) return stand;
    stand = await klient.stand();
    return stand;
  }

  /** Gruppen (klein geschrieben) einer Person aus dem letzten Stand, falls frisch genug. */
  function gruppenVon(sub, hoechstensMs = 30 * 60_000) {
    if (!stand || Date.now() - stand.zeit > hoechstensMs) return null;
    const b = stand.benutzer.find((x) => x.uid === sub);
    return b && b.aktiv ? [...b.gruppen] : [];
  }

  async function kontenUndBenutzer(s) {
    const { rows: konten } = await pool.query('SELECT id, authentik_sub, name FROM konto WHERE ersetzt_durch IS NULL');
    const nachUid = new Map(s.benutzer.map((b) => [b.uid, b]));
    const fehlen = konten.filter((k) => !nachUid.has(k.authentik_sub));
    const vertrauen = !(konten.length >= 3 && fehlen.length * 2 > konten.length);
    return { konten, nachUid, vertrauen, fehlen: fehlen.length };
  }

  /** Einen AD-Tresor abgleichen (eigene Transaktion). */
  async function tresorAbgleich(tresorId, s, ctx, ergebnis) {
    await transaktion(pool, async (db) => {
      const t = await tresorSperren(db, tresorId);
      if (!t || t.art !== 'ad') return;
      const gruppe = t.ad_gruppe.toLowerCase();
      if (!s.gruppen.has(gruppe)) {
        log.warn?.(`AD-Abgleich: Gruppe «${t.ad_gruppe}» (Tresor ${t.id}) gibt es in authentik nicht – übersprungen`);
        ergebnis.uebersprungen.push(t.ad_gruppe);
        return;
      }
      const soll = new Set(ctx.konten
        .filter((k) => { const b = ctx.nachUid.get(k.authentik_sub); return b && b.aktiv && b.gruppen.has(gruppe); })
        .map((k) => k.id));
      const { rows: ist } = await db.query('SELECT konto_id, quelle FROM mitglied WHERE tresor_id = $1', [t.id]);
      const vorhanden = new Set(ist.map((m) => m.konto_id));
      for (const id of soll) {
        if (vorhanden.has(id)) continue;
        await db.query(
          `INSERT INTO mitglied (tresor_id, konto_id, rolle, status, quelle) VALUES ($1,$2,'bearbeiten','ausstehend','ad')`, [t.id, id]);
        await protokoll(db, null, 'mitglied_hinzugefuegt', { tresor: t.id }, { konto: id, rolle: 'bearbeiten', quelle: 'ad' });
        ergebnis.hinzu++;
      }
      if (!ctx.vertrauen) return;
      for (const m of ist) {
        if (m.quelle !== 'ad' || soll.has(m.konto_id)) continue;
        const b = ctx.nachUid.get(ctx.konten.find((k) => k.id === m.konto_id)?.authentik_sub);
        if (await abgleichEntfernen(db, t, m.konto_id, b && b.aktiv ? 'ad_gruppe' : 'ad_konto', ergebnis)) ergebnis.entfernt++;
      }
    });
  }

  /**
   * Entfernen durch den Abgleich – aber nie den letzten aktiven Verwalter:
   * sonst könnte niemand mehr Mitglieder pflegen. Er bleibt drin, das
   * Protokoll hält es fest (höchstens einmal am Tag je Person und Tresor)
   * und das Log warnt bei jedem Lauf.
   */
  async function abgleichEntfernen(db, t, kontoId, grund, ergebnis) {
    const { rows: [m] } = await db.query(
      'SELECT rolle, status FROM mitglied WHERE tresor_id = $1 AND konto_id = $2', [t.id, kontoId]);
    if (!m) return false;
    if (m.rolle === 'verwalten' && m.status === 'aktiv' && (await aktiveVerwalter(db, t.id)) <= 1) {
      log.warn?.(`AD-Abgleich: Konto ${kontoId} ist letzter Verwalter von Tresor ${t.id} – bleibt drin (${grund}). Bitte einen weiteren Verwalter bestimmen.`);
      ergebnis.behalten.push({ tresor: t.id, konto: kontoId });
      const { rows: [schon] } = await db.query(
        `SELECT 1 FROM protokoll WHERE tresor_id = $1 AND aktion = 'letzter_verwalter_behalten'
            AND details->>'konto' = $2 AND zeit > now() - interval '1 day' LIMIT 1`, [t.id, kontoId]);
      if (!schon) await protokoll(db, null, 'letzter_verwalter_behalten', { tresor: t.id }, { konto: kontoId, grund });
      return false;
    }
    return Boolean(await mitgliedEntfernen(db, protokoll, { tresor: t, kontoId, grund }));
  }

  /** Deaktivierte oder gelöschte authentik-Konten: alle Gruppen-Mitgliedschaften entfernen. */
  async function ausgetreteneEntfernen(ctx, ergebnis) {
    if (!ctx.vertrauen) return;
    const weg = ctx.konten.filter((k) => { const b = ctx.nachUid.get(k.authentik_sub); return !b || !b.aktiv; }).map((k) => k.id);
    if (!weg.length) return;
    const { rows } = await pool.query(
      `SELECT m.tresor_id, m.konto_id FROM mitglied m JOIN tresor t ON t.id = m.tresor_id
        WHERE t.art NOT IN ('persoenlich', 'verwaltet') AND m.konto_id = ANY($1::uuid[])`, [weg]); // verwaltete: Tresor-Dienst
    for (const r of rows) {
      await transaktion(pool, async (db) => {
        const t = await tresorSperren(db, r.tresor_id);
        if (t && (await abgleichEntfernen(db, t, r.konto_id, 'ad_konto', ergebnis))) ergebnis.entfernt++;
      });
    }
  }

  async function laufenIntern(nurTresor) {
    const ergebnis = { hinzu: 0, entfernt: 0, tresore: 0, uebersprungen: [], behalten: [], gewarnt: null };
    const s = await aktuellerStand();
    const ctx = await kontenUndBenutzer(s);
    if (!ctx.vertrauen) {
      ergebnis.gewarnt = `${ctx.fehlen} von ${ctx.konten.length} Konten fehlen in authentik – nichts entfernt (sub-Modus prüfen)`;
      log.error?.(`AD-Abgleich: ${ergebnis.gewarnt}`);
    }
    const { rows } = await pool.query(
      "SELECT id FROM tresor WHERE art = 'ad'" + (nurTresor ? ' AND id = $1' : ''), nurTresor ? [nurTresor] : []);
    for (const r of rows) {
      await tresorAbgleich(r.id, s, ctx, ergebnis);
      ergebnis.tresore++;
    }
    if (!nurTresor) await ausgetreteneEntfernen(ctx, ergebnis);
    return ergebnis;
  }

  /** Ganzer Abgleich; läuft nie doppelt. */
  function laufen() {
    if (!klient) return Promise.reject(new Error('abgleich_aus'));
    laeuft ||= laufenIntern(null).finally(() => { laeuft = null; });
    return laeuft;
  }

  /** Nur einen Tresor (nach Anlegen oder Verknüpfen); holt einen frischen Stand. */
  async function tresorAbgleichen(tresorId) {
    if (!klient) return null;
    try {
      stand = null;
      return await laufenIntern(tresorId);
    } catch (e) {
      log.error?.(`AD-Abgleich (Tresor ${tresorId}): ${e.message}`);
      throw e;
    }
  }

  function starten(minuten) {
    if (!klient) {
      log.warn?.('AD-Abgleich aus: AUTHENTIK_API_URL und AUTHENTIK_API_TOKEN fehlen. Gruppentresore aus AD-Gruppen werden nicht abgeglichen.');
      return;
    }
    if (!(minuten > 0)) {
      log.warn?.('AD-Abgleich aus: ABGLEICH_MINUTEN = 0');
      return;
    }
    const einmal = () => laufen()
      .then((e) => log.log?.(`AD-Abgleich: ${e.tresore} Tresore, ${e.hinzu} hinzugefügt, ${e.entfernt} entfernt`
        + (e.uebersprungen.length ? `, übersprungen: ${e.uebersprungen.join(', ')}` : '')
        + (e.behalten.length ? `, ${e.behalten.length} letzte Verwalter behalten` : '')))
      .catch((e) => log.error?.(`AD-Abgleich fehlgeschlagen: ${e.message}`));
    setTimeout(einmal, 10_000).unref?.();
    timer = setInterval(einmal, minuten * 60_000);
    timer.unref?.();
  }

  function stoppen() {
    if (timer) clearInterval(timer);
    timer = null;
  }

  return { an: Boolean(klient), laufen, tresorAbgleichen, aktuellerStand, gruppenVon, starten, stoppen };
}

module.exports = { abgleicher };
