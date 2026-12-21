// SPDX-License-Identifier: GPL-3.0-or-later
//
// Tresor-Dienst: Signale des Passwort-Servers (Etappe 3d) statt Abfrage alle
// 60 s. Derselbe Strom wie in den Apps (Server-Sent Events mit Karte):
//
//   POST /signale/karte  (Authorization: Dienst …)  → { karte }
//   GET  /signale?karte=…                           → event: bereit | signal
//
// Jedes Signal, das den Dienst angeht (neue Konten, verwaltete Tresore,
// Mitglieder, Bestätigungen), weckt den nächsten Lauf. Bricht der Strom ab,
// verbindet er neu (1 s bis 60 s) und weckt einmal (verpasste Signale). Die
// seltene Abfrage (DIENST_SEKUNDEN) bleibt als Rückfall.
'use strict';

/** Signale, nach denen der Dienst einen Lauf braucht. «eintraege» nicht (er liest keine). */
const WECKEN = new Set(['dienst', 'tresor', 'tresore', 'bestaetigung']);

/** Zeilenweise SSE lesen (event, data, Kommentare). */
function sseLeser(ereignis) {
  let art = 'message';
  let daten = [];
  let rest = '';
  function zeile(z) {
    if (z === '') {
      if (daten.length) ereignis(art, daten.join('\n'));
      art = 'message';
      daten = [];
    } else if (z.startsWith(':')) {
      // Kommentar (Ping)
    } else {
      const i = z.indexOf(':');
      const feld = i < 0 ? z : z.slice(0, i);
      let wert = i < 0 ? '' : z.slice(i + 1);
      if (wert.startsWith(' ')) wert = wert.slice(1);
      if (feld === 'event') art = wert;
      else if (feld === 'data') daten.push(wert);
    }
  }
  return (text) => {
    rest += text;
    let i;
    while ((i = rest.indexOf('\n')) >= 0) {
      zeile(rest.slice(0, i).replace(/\r$/, ''));
      rest = rest.slice(i + 1);
    }
  };
}

/**
 * @param {object} o
 * @param {string} o.basis   …/api/v1
 * @param {string} o.token   Geheimnis des Dienstes
 * @param {() => void} o.wecken
 */
function signalWecker({ basis, token, wecken, holen = fetch, log = console, hoechstePauseMs = 60_000, stilleMs = 70_000 }) {
  let gestoppt = false;
  let live = false;
  let abbruch = null;
  let warten = null;
  let ersteVerbindung = true;

  async function einmal() {
    abbruch = new AbortController();
    const r = await holen(`${basis}/signale/karte`, {
      method: 'POST',
      headers: { authorization: `Dienst ${token}` },
      signal: AbortSignal.any([abbruch.signal, AbortSignal.timeout(30_000)]),
    });
    if (r.status === 404 || r.status === 403) {
      const e = new Error(`Server ohne Signale für den Dienst (${r.status})`);
      e.ohneSignale = true;
      throw e;
    }
    if (!r.ok) throw new Error(`Karte: HTTP ${r.status}`);
    const { karte } = await r.json();
    const s = await holen(`${basis}/signale?karte=${encodeURIComponent(karte)}`, {
      headers: { accept: 'text/event-stream' },
      signal: abbruch.signal,
    });
    if (!s.ok || !s.body) throw new Error(`Strom: HTTP ${s.status}`);
    const lesen = sseLeser((art, daten) => {
      if (art === 'bereit') {
        live = true;
        if (!ersteVerbindung) wecken();   // nach einem Abbruch: Verpasstes nachholen
        ersteVerbindung = false;
        return;
      }
      if (art !== 'signal') return;
      try {
        if (WECKEN.has(JSON.parse(daten).art)) wecken();
      } catch {
        // unlesbar: nichts
      }
    });
    const dekoder = new TextDecoder();
    // Ping alle 25 s; bleibt alles still, ist die Verbindung tot.
    let still = setTimeout(() => abbruch.abort(), stilleMs);
    try {
      for await (const stueck of s.body) {
        clearTimeout(still);
        still = setTimeout(() => abbruch.abort(), stilleMs);
        lesen(dekoder.decode(stueck, { stream: true }));
      }
    } finally {
      clearTimeout(still);
    }
  }

  async function laufen() {
    let pause = 1000;
    while (!gestoppt) {
      try {
        await einmal();
        pause = 1000;   // sauber beendet (30 min um): gleich neu
      } catch (e) {
        if (gestoppt) break;
        if (live || pause >= hoechstePauseMs) log.warn?.(`Tresor-Dienst: Signale unterbrochen: ${e.message}`);
        pause = e.ohneSignale ? 10 * 60_000 : Math.min(pause * 2, hoechstePauseMs);
      }
      live = false;
      if (gestoppt) break;
      await new Promise((r) => { warten = setTimeout(r, pause); });
    }
  }

  return {
    starten() {
      laufen();
    },
    stoppen() {
      gestoppt = true;
      live = false;
      clearTimeout(warten);
      abbruch?.abort();
    },
    get live() { return live; },
  };
}

module.exports = { signalWecker, sseLeser, WECKEN };
