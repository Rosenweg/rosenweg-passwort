// SPDX-License-Identifier: GPL-3.0-or-later
//
// Tresor-Dienst: hält die Schlüssel der verwalteten AD-Tresore.
//
// Ein Lauf (alle DIENST_SEKUNDEN):
//   1. Eigenes Konto beim Passwort-Server: bestätigt und nicht widerrufen?
//      Sonst nichts tun (Prüfcode im Log, damit ein Admin vergleichen kann).
//   2. Benutzer und Gruppen direkt aus authentik (eigenes, nur lesendes Token).
//   3. Neue Tresore einrichten (Schlüssel erzeugen), AD-Mitglieder mit Konto
//      freigeben, Ausgetretene entfernen, danach Schlüssel wechseln.
//
// Einem Konto gibt der Dienst nur Zugang, wenn ein Admin dessen Schlüssel
// bestätigt hat (Prüfcode verglichen, frische Anmeldung, Signatur mit dem
// Kontoschlüssel des Admins) – auch dem ersten Mitglied eines neuen Tresors.
// Die Signatur prüft der Dienst selbst (Kette Admin → Konto-Schlüssel). Nur
// der Admin, der den Dienst selbst bestätigt hat, gilt ohne weitere
// Bestätigung: seine Signatur über die Dienstschlüssel zeigt, dass sein
// Schlüssel echt ist.
//
// Wem der Dienst einmal Zugang gab, dessen Schlüssel merkt er sich (Ablage
// beim Server, mit dem eigenen Kontogeheimnis verschlüsselt). Ändert sich der
// Schlüssel dieser Person (Konto zurückgesetzt), braucht es wieder eine
// Bestätigung – nie durch die Person selbst. Ein Konto, das der Dienst schon
// einer anderen Person (authentik-sub) zugeordnet hat, bekommt nie Zugang.
'use strict';
const crypto = require('node:crypto');
const K = require('./krypto');

const B = (x) => Buffer.from(x, 'base64');
const b64 = (b) => Buffer.from(b).toString('base64');
const hex = (b) => Buffer.from(b).toString('hex');

class ApiFehler extends Error {
  constructor(status, body, pfad) {
    super(`${pfad}: ${status} ${JSON.stringify(body)}`);
    this.status = status;
    this.body = body;
  }
}

/** HTTP-Client zum Passwort-Server mit dem Geheimnis des Dienstes. */
function apiKlient({ basis, token, holen = fetch }) {
  async function anfrage(methode, pfad, body) {
    const r = await holen(basis + pfad, {
      method: methode,
      headers: { authorization: `Dienst ${token}`, ...(body ? { 'content-type': 'application/json' } : {}) },
      body: body ? JSON.stringify(body) : undefined,
      signal: AbortSignal.timeout(60_000),
    });
    const text = await r.text();
    const j = text ? JSON.parse(text) : {};
    if (r.status >= 400) throw new ApiFehler(r.status, j, pfad);
    return j;
  }
  /** Rohdaten (Anhänge): GET liefert einen Buffer, POST sendet einen. */
  async function roh(methode, pfad, body) {
    const r = await holen(basis + pfad, {
      method: methode,
      headers: { authorization: `Dienst ${token}`, ...(body ? { 'content-type': 'application/octet-stream' } : {}) },
      body,
      signal: AbortSignal.timeout(300_000),
    });
    const buf = Buffer.from(await r.arrayBuffer());
    if (r.status >= 400) {
      let j = {};
      try { j = JSON.parse(buf.toString()); } catch { /* kein JSON */ }
      throw new ApiFehler(r.status, j, pfad);
    }
    return buf;
  }
  return {
    get: (p) => anfrage('GET', p),
    post: (p, b) => anfrage('POST', p, b ?? {}),
    put: (p, b) => anfrage('PUT', p, b),
    del: (p, b) => anfrage('DELETE', p, b),
    holenRoh: (p) => roh('GET', p),
    sendenRoh: async (p, b) => JSON.parse((await roh('POST', p, b)).toString()),
  };
}

const oeffentlichAus = (k) => ({ kontoId: k.id ?? k.kontoId, box: B(k.boxPublic), sign: B(k.signPublic), signatur: B(k.signatur) });

/**
 * @param {object} o
 * @param {ReturnType<apiKlient>} o.api
 * @param {{stand: Function}|null} o.authentik  lib/authentik.js klient
 * @param {object} o.konto  Kontoschlüssel (krypto.kontoschluesselAus)
 * @param {string} o.kontoId
 * @param {string[]} o.adminGruppen  klein geschrieben
 */
function dienst({ api, authentik, konto, kontoId, adminGruppen, log = console }) {
  const ich = K.oeffentlich(konto, kontoId);
  let ablage = null;
  let ablageVersion = 0;
  let letzterStatus = '';

  async function ablageLaden() {
    const a = await api.get('/konto/ablage');
    ablageVersion = a.version;
    ablage = { v: 1, freigegeben: {}, admins: {} };
    if (a.umschlag) {
      // Unlesbar = verändert: dann lieber nichts tun, als Schlüssel neu zu lernen.
      const j = K.ablageEntschluesseln(konto, kontoId, a.version, B(a.umschlag));
      ablage = { v: 1, freigegeben: j.freigegeben || {}, admins: j.admins || {} };
    }
  }

  async function ablageSpeichern() {
    const u = K.ablageVerschluesseln(konto, kontoId, ablageVersion + 1, ablage);
    const r = await api.put('/konto/ablage', { basisVersion: ablageVersion, umschlag: b64(u) });
    ablageVersion = r.version;
  }

  const pin = (k) => ({ kontoId: k.kontoId, box: hex(k.box), sign: hex(k.sign) });
  const gleicherPin = (p, k) => p.kontoId === k.kontoId && p.box === hex(k.box) && p.sign === hex(k.sign);

  /**
   * Bestätigung eines Kontoschlüssels durch einen Admin, den der Dienst kennt:
   * dessen Schlüssel war vor der Anfrage gemerkt, oder er hat den Dienst selbst
   * bestätigt (Signatur geprüft).
   */
  function bestaetigungGueltig(b, k, person, ctx) {
    if (!b?.bestaetigt || b.widerrufen || !b.signatur || !b.vonKonto) return 'keine';
    const admin = ctx.konten.find((x) => x.id === b.vonKonto);
    if (!admin) return 'admin_unbekannt';
    if (admin.sub === person.sub) return 'selbst';
    const a = ctx.nachUid.get(admin.sub);
    if (!a?.aktiv || ![...a.gruppen].some((g) => adminGruppen.includes(g))) return 'kein_admin';
    const p = ablage.admins[admin.sub];
    const ao = oeffentlichAus(admin);
    // Der Admin-Schlüssel muss dem Dienst schon vor der Anfrage bekannt gewesen sein.
    const dienstAdmin = ctx.dienstAdmin === admin.id && p && gleicherPin(p, ao);
    if (!dienstAdmin && (!p || !gleicherPin(p, ao) || !(new Date(p.seit) < new Date(b.angefragt)))) return 'admin_schluessel_neu';
    if (!K.bestaetigungPruefen(ao, k, B(b.signatur), K.ZWECK_KONTO)) return 'signatur';
    return null;
  }

  /**
   * Darf [k] (mit den öffentlichen Schlüsseln [o]) Zugang bekommen? null = ja,
   * sonst der Grund. Ohne Rückfrage nur: derselbe Schlüssel wie bei der letzten
   * Freigabe, oder der Admin, der den Dienst bestätigt hat.
   */
  function zugangErlaubt(k, o, ctx) {
    // Konto ↔ Person: Ein Konto, das schon für eine andere Person freigegeben war, nie.
    for (const [sub, p] of Object.entries(ablage.freigegeben)) {
      if (sub !== k.sub && p.kontoId === k.id) return { warum: 'andere_person' };
    }
    const p = ablage.freigegeben[k.sub];
    if (p && gleicherPin(p, o)) return null;
    if (ctx.dienstAdmin === k.id) {
      const a = ctx.nachUid.get(k.sub);
      const ap = ablage.admins[k.sub];
      if (a?.aktiv && [...a.gruppen].some((g) => adminGruppen.includes(g)) && ap && gleicherPin(ap, o)) return null;
    }
    const b = ctx.bestaetigungen.find((x) => x.kontoId === k.id);
    const warum = bestaetigungGueltig(b, o, k, ctx);
    if (!warum) return null;
    return { warum, b, grund: p ? 'schluessel_geaendert' : 'neues_mitglied' };
  }

  /** Tresorschlüssel aus meinen Zugängen (GET /tresore) öffnen. */
  async function meineSchluessel(ctx) {
    const schl = new Map();
    for (const t of (await api.get('/tresore')).tresore) {
      if (t.art !== 'verwaltet' || t.status !== 'aktiv' || !t.zugang) continue;
      const z = t.zugang;
      let signierer = ich;
      let fremd = false;
      if (z.vonKonto !== kontoId) {
        // Nach einem neuen Dienstschlüssel hat mich ein Mitglied freigeschaltet. Annehmen, wenn ich
        // diesem Mitglied schon Zugang gab oder es laut authentik in der AD-Gruppe ist – und dann
        // sofort den Schlüssel wechseln: Ein untergeschobener Schlüssel passt nicht zu den
        // Einträgen (Wechsel scheitert), und der neue Schlüssel stammt in jedem Fall vom Dienst.
        const v = ctx.konten.find((x) => x.id === z.vonKonto);
        const p = v && ablage.freigegeben[v.sub];
        const a = v && ctx.nachUid.get(v.sub);
        const inGruppe = a?.aktiv && t.adGruppe && a.gruppen.has(t.adGruppe.toLowerCase());
        if (!v || !((p && gleicherPin(p, oeffentlichAus(v))) || (!p && inGruppe))) {
          log.error(`Tresor-Dienst: Zugang zu ${t.id} von unbekanntem Konto ${z.vonKonto} – nicht angenommen`);
          continue;
        }
        signierer = oeffentlichAus(v);
        fremd = true;
      }
      try {
        schl.set(t.id, { version: z.version, fremd, schluessel: K.zugangOeffnen({
          versiegelt: B(z.versiegelt), signatur: B(z.signatur), tresorId: t.id, version: z.version, ich: konto, meinKonto: kontoId, signierer,
        }) });
      } catch (e) {
        log.error(`Tresor-Dienst: Zugang zu ${t.id} ungültig (${e.message})`);
      }
    }
    return schl;
  }

  async function einrichten(t) {
    const s = K.neuerSchluessel();
    const z = K.zugangErstellen({ tresorId: t.id, version: 1, schluessel: s, fuer: ich, von: konto });
    await api.post(`/dienst/tresore/${t.id}/einrichten`, {
      name: b64(K.tresornameVerschluesseln(s, t.id, 1, t.adGruppe)),
      zugang: { versiegelt: b64(z.versiegelt), signatur: b64(z.signatur) },
    });
    log.log(`Tresor-Dienst: Tresor für AD-Gruppe «${t.adGruppe}» eingerichtet`);
    return { version: 1, schluessel: s };
  }

  async function schluesselWechseln(t, alt, ctx) {
    const { tresore } = await api.get('/dienst/stand');
    const aktuell = tresore.find((x) => x.id === t.id);
    if (!aktuell || aktuell.schluesselVersion !== alt.version) return null;
    const neuV = alt.version + 1;
    const neu = K.neuerSchluessel();
    const { eintraege } = await api.get(`/tresore/${t.id}/eintraege?seit=0`);
    const umgeschluesselt = eintraege.map((e) => {
      if (e.schluesselVersion !== alt.version) throw new Error(`Eintrag ${e.id} mit fremder Schlüsselversion`);
      return {
        id: e.id, basisVersion: e.version,
        umschlag: b64(K.eintragUmschluesseln({
          tresorId: t.id, eintragId: e.id, alt: alt.schluessel, altVersion: alt.version, neu, neuVersion: neuV, umschlag: B(e.umschlag),
        })),
      };
    });
    // Anhänge (Etappe 4b): nur den Kopf mit dem Dateischlüssel neu verschlüsseln, die Dateien bleiben.
    const { anhaenge } = await api.get(`/tresore/${t.id}/anhaenge`);
    const koepfe = anhaenge.map((a) => {
      if (a.schluesselVersion !== alt.version) throw new Error(`Anhang ${a.id} mit fremder Schlüsselversion`);
      return {
        id: a.id,
        kopf: b64(K.anhangKopfUmschluesseln({
          tresorId: t.id, eintragId: a.eintragId, anhangId: a.id, alt: alt.schluessel, altVersion: alt.version, neu, neuVersion: neuV, kopf: B(a.kopf),
        })),
      };
    });
    // Den neuen Schlüssel bekommen nur der Dienst selbst und Konten aus seiner
    // Freigabeliste mit genau dem Schlüssel, dem er Zugang gab. Wen der Server
    // sonst als aktiv meldet, lässt er aus: Diese Mitglieder warten danach wieder
    // (und bekommen beim Abgleich Zugang wie jedes neue Mitglied, wenn sie in der
    // AD-Gruppe sind).
    const zugaenge = [];
    const ausgelassen = [];
    for (const m of aktuell.mitglieder.filter((x) => x.status === 'aktiv')) {
      let o = null;
      if (m.kontoId === kontoId) {
        o = ich;
      } else {
        const k = ctx.konten.find((x) => x.id === m.kontoId);
        const p = k && ablage.freigegeben[k.sub];
        if (p && gleicherPin(p, oeffentlichAus(k))) o = oeffentlichAus(k);
      }
      if (!o) {
        log.warn(`Tresor-Dienst: Mitglied ${m.kontoId} in «${t.adGruppe}» nicht aus der Freigabeliste – kein neuer Zugang`);
        ausgelassen.push(m.kontoId);
        continue;
      }
      const z = K.zugangErstellen({ tresorId: t.id, version: neuV, schluessel: neu, fuer: o, von: konto });
      zugaenge.push({ kontoId: z.kontoId, versiegelt: b64(z.versiegelt), signatur: b64(z.signatur) });
    }
    const r = await api.post(`/tresore/${t.id}/schluesselwechsel`, {
      basisVersion: alt.version,
      name: b64(K.tresornameVerschluesseln(neu, t.id, neuV, t.adGruppe)),
      zugaenge,
      ausgelassen,
      eintraege: umgeschluesselt,
      anhaenge: koepfe,
    });
    log.log(`Tresor-Dienst: Schlüssel von «${t.adGruppe}» gewechselt (Version ${neuV}, ${r.zuAendern.length} Passwörter zu ändern)`);
    // Die Ausgelassenen warten jetzt (für den Rest dieses Laufs).
    for (const m of t.mitglieder) if (ausgelassen.includes(m.kontoId)) m.status = 'ausstehend';
    return { version: neuV, schluessel: neu, ausgelassen };
  }

  /**
   * Anhänge, die der Server nach dem Entfernen eines Mitglieds markiert hat, mit neuem
   * Dateischlüssel ersetzen (auch im Papierkorb). Läuft bei jedem Lauf, setzt also
   * nach einer Unterbrechung fort. Liefert die Zahl der ersetzten.
   */
  async function anhaengeNeuVerschluesseln(t, s) {
    const { anhaenge } = await api.get(`/tresore/${t.id}/anhaenge`);
    let n = 0;
    for (const a of anhaenge.filter((x) => x.neuVerschluesseln && x.schluesselVersion === s.version)) {
      let k;
      try {
        k = K.anhangKopfOeffnen({ schl: s.schluessel, tresorId: t.id, version: s.version, eintragId: a.eintragId, anhangId: a.id, kopf: B(a.kopf) });
      } catch {
        log.warn(`Tresor-Dienst: Anhang ${a.id} in «${t.adGruppe}» nicht lesbar – nicht neu verschlüsselt`);
        continue;
      }
      try {
        const inhalt = await api.holenRoh(`/tresore/${t.id}/anhaenge/${a.id}`);
        const datei = K.anhangInhaltOeffnen({ dateiSchluessel: k.schluessel, tresorId: t.id, eintragId: a.eintragId, anhangId: a.id, inhalt });
        const id = crypto.randomUUID();
        const neu = K.anhangErstellen({ schl: s.schluessel, tresorId: t.id, version: s.version, eintragId: a.eintragId, anhangId: id, name: k.name, typ: k.typ, datei });
        datei.fill(0);
        const laenge = Buffer.alloc(4);
        laenge.writeUInt32BE(neu.kopf.length);
        await api.sendenRoh(`/tresore/${t.id}/anhaenge/${a.id}/ersetzen/${id}?schluesselVersion=${s.version}`, Buffer.concat([laenge, neu.kopf, neu.inhalt]));
        n++;
      } catch (f) {
        if (f instanceof ApiFehler && f.status === 404) continue; // inzwischen gelöscht oder schon ersetzt
        throw f;
      } finally {
        k.schluessel.fill(0);
      }
    }
    if (n) log.log(`Tresor-Dienst: ${n} Anhänge in «${t.adGruppe}» neu verschlüsselt`);
    return n;
  }

  /** Einen verwalteten Tresor abgleichen. */
  async function tresorAbgleichen(t, schl, ctx, e) {
    const gruppe = t.adGruppe.toLowerCase();
    if (!ctx.ak.gruppen.has(gruppe)) {
      log.warn(`Tresor-Dienst: AD-Gruppe «${t.adGruppe}» gibt es in authentik nicht – übersprungen`);
      e.uebersprungen.push(t.adGruppe);
      return;
    }
    let s = schl.get(t.id);
    if (!t.eingerichtet) {
      s = await einrichten(t);
      e.eingerichtet++;
    }
    if (!s) {
      e.ohneZugang.push(t.adGruppe);
      return;
    }
    if (s.fremd) {
      s = await schluesselWechseln(t, s, ctx);
      if (!s) return;
      e.gewechselt++;
      t.wechselNoetig = false;
      t.schluesselVersion = s.version;
    }
    const mitglied = new Map(t.mitglieder.map((m) => [m.kontoId, m]));
    const soll = ctx.konten.filter((k) => { const b = ctx.nachUid.get(k.sub); return b?.aktiv && b.gruppen.has(gruppe); });

    for (const k of soll) {
      const m = mitglied.get(k.id);
      if (m?.status === 'aktiv') continue;
      const o = oeffentlichAus(k);
      try {
        K.oeffentlichePruefen(o);
      } catch {
        log.error(`Tresor-Dienst: Konto ${k.id} mit ungültiger Selbstsignatur – nicht freigegeben`);
        continue;
      }
      const p = ablage.freigegeben[k.sub];
      const nein = zugangErlaubt(k, o, ctx);
      if (nein?.warum === 'andere_person') {
        log.error(`Tresor-Dienst: Konto ${k.id} gehörte einer anderen Person – nicht freigegeben`);
        e.wartet.push(k.name);
        continue;
      }
      if (nein) {
        // Noch keine Anfrage, abgelehnt (widerrufen) oder ungültig bestätigt: (neu) anfragen.
        const { b, warum, grund } = nein;
        if (!b || b.widerrufen || warum !== 'keine') {
          await api.post('/dienst/bestaetigungen', { kontoId: k.id, grund, erneut: Boolean(b) });
          // Für die übrigen Tresore dieses Laufs: angefragt, offen.
          const neu = { kontoId: k.id, grund, angefragt: new Date().toISOString() };
          ctx.bestaetigungen = [...ctx.bestaetigungen.filter((x) => x.kontoId !== k.id), neu];
        }
        if (!m) await api.post(`/dienst/tresore/${t.id}/mitglieder`, { kontoId: k.id, grund });
        if (b && warum !== 'keine') log.warn(`Tresor-Dienst: Bestätigung für ${k.name} (${k.id}) nicht gültig: ${warum}`);
        e.wartet.push(k.name);
        continue;
      }
      const grund = p && gleicherPin(p, o) ? 'ad_gruppe' : 'bestaetigt';
      const z = K.zugangErstellen({ tresorId: t.id, version: s.version, schluessel: s.schluessel, fuer: o, von: konto });
      await api.post(`/dienst/tresore/${t.id}/mitglieder`, {
        kontoId: k.id, grund, zugang: { versiegelt: b64(z.versiegelt), signatur: b64(z.signatur) },
      });
      ablage.freigegeben[k.sub] = pin(o);
      ctx.ablageGeaendert = true;
      e.freigegeben++;
    }

    let entfernt = 0;
    if (ctx.vertrauen) {
      const sollIds = new Set(soll.map((k) => k.id));
      for (const m of t.mitglieder) {
        if (m.kontoId === kontoId || m.quelle === 'dienst' || sollIds.has(m.kontoId)) continue;
        const k = ctx.konten.find((x) => x.id === m.kontoId);
        const b = k && ctx.nachUid.get(k.sub);
        await api.del(`/dienst/tresore/${t.id}/mitglieder/${m.kontoId}`, { grund: b?.aktiv ? 'ad_gruppe' : 'ad_konto' });
        entfernt++;
        e.entfernt++;
      }
    }
    if ((entfernt || t.wechselNoetig) && s) {
      const neu = await schluesselWechseln(t, s, ctx);
      if (neu) {
        e.gewechselt++;
        s = neu;
      }
    }
    // Nach dem Entfernen: Anhänge mit neuem Dateischlüssel (auch eine unterbrochene Runde fortsetzen).
    if (s && !s.fremd && (t.anhaengeNeuVerschluesseln > 0 || entfernt)) e.neuVerschluesselt += await anhaengeNeuVerschluesseln(t, s);
  }

  /** Ein ganzer Lauf. */
  async function lauf() {
    const e = { tresore: 0, eingerichtet: 0, freigegeben: 0, entfernt: 0, gewechselt: 0, neuVerschluesselt: 0, wartet: [], uebersprungen: [], ohneZugang: [], status: '' };
    const stand = await api.get('/dienst/stand');
    const status = !stand.ich.bestaetigt ? 'wartet' : stand.ich.widerrufen ? 'widerrufen' : 'bestaetigt';
    e.status = status;
    if (status !== letzterStatus) {
      letzterStatus = status;
      if (status === 'wartet') log.warn(`Tresor-Dienst: wartet auf die Bestätigung eines Admins. Prüfcode: ${K.pruefcode(ich.box, ich.sign)}`);
      if (status === 'widerrufen') log.error('Tresor-Dienst: Ein Admin hat den Dienst widerrufen – es wird nichts mehr freigegeben.');
      if (status === 'bestaetigt') log.log(`Tresor-Dienst: bestätigt. Prüfcode: ${K.pruefcode(ich.box, ich.sign)}`);
    }
    if (status !== 'bestaetigt') return e;
    if (!authentik) throw new Error('authentik-API fehlt (AUTHENTIK_API_URL/AUTHENTIK_API_TOKEN)');
    const ak = await authentik.stand();
    const nachUid = new Map(ak.benutzer.map((b) => [b.uid, b]));
    const fehlen = stand.konten.filter((k) => !nachUid.has(k.sub)).length;
    const ctx = {
      ak, nachUid, konten: stand.konten, bestaetigungen: stand.bestaetigungen, ablageGeaendert: false,
      // Fehlt mehr als die Hälfte der Konten in authentik (falscher sub-Modus?), niemanden entfernen.
      vertrauen: !(stand.konten.length >= 3 && fehlen * 2 > stand.konten.length),
    };
    // Der Admin, der diesen Dienst bestätigt hat: Signatur über meine Schlüssel selbst prüfen.
    const ichAdmin = stand.konten.find((k) => k.id === stand.ich.vonKonto);
    if (ichAdmin && stand.ich.bestaetigungSignatur && K.bestaetigungPruefen(oeffentlichAus(ichAdmin), ich, B(stand.ich.bestaetigungSignatur), K.ZWECK_DIENST)) {
      ctx.dienstAdmin = ichAdmin.id;
    }
    if (!ctx.vertrauen) log.error(`Tresor-Dienst: ${fehlen} von ${stand.konten.length} Konten fehlen in authentik – nichts entfernt`);
    await ablageLaden();

    // Admin-Schlüssel merken (mit Zeitpunkt): nur wer vor einer Anfrage schon bekannt war, kann sie bestätigen.
    for (const k of stand.konten) {
      const b = nachUid.get(k.sub);
      if (!b?.aktiv || ![...b.gruppen].some((g) => adminGruppen.includes(g))) continue;
      const o = oeffentlichAus(k);
      const p = ablage.admins[k.sub];
      if (p && gleicherPin(p, o)) continue;
      try {
        K.oeffentlichePruefen(o);
      } catch {
        continue;
      }
      ablage.admins[k.sub] = { ...pin(o), seit: new Date().toISOString() };
      ctx.ablageGeaendert = true;
    }

    const schl = await meineSchluessel(ctx);
    for (const t of stand.tresore) {
      e.tresore++;
      try {
        await tresorAbgleichen(t, schl, ctx, e);
      } catch (f) {
        log.error(`Tresor-Dienst: Tresor «${t.adGruppe}»: ${f.message}`);
      }
    }
    if (ctx.ablageGeaendert) await ablageSpeichern();
    return e;
  }

  return { lauf, ich, pruefcode: () => K.pruefcode(ich.box, ich.sign), ablage: () => ablage };
}

module.exports = { dienst, apiKlient, ApiFehler };
