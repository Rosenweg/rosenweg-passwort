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
//
// Admin-Schlüssel (Nachprüfung 12/2026, N4): Der Dienst verankert sie selbst
// und überschreibt einen verankerten Schlüssel nie. Ein neuer oder geänderter
// Admin-Schlüssel gilt erst mit der Bestätigung eines schon verankerten Admins
// (nicht der Person selbst) oder nach «tresor-dienst.js admin-verankern» am
// Dienst (Prüfcode vergleichen). Nur beim allerersten Lauf ohne verankerte
// Admins verankert er den Admin, der ihn selbst bestätigt hat (Signatur über
// die Dienstschlüssel; Prüfcode steht im Log). Wann er um eine Bestätigung
// gebeten hat, merkt er sich selbst (Ablage), nicht der Server.
//
// Admin-Liste (App 0.7.2): Nach jedem Lauf veröffentlicht der Dienst die
// verankerten Admin-Schlüssel, signiert mit seinem Dienstschlüssel (nur wenn sich
// etwas geändert hat). Die App eines Admins prüft damit selbst, ob ihr Schlüssel
// richtig verankert ist – statt Prüfcodes abzulesen.
//
// Rollback der Ablage (N5): Version und Hash der zuletzt gesehenen Ablage
// liegen zusätzlich lokal im Volume (lokalerStand). Liefert der Server eine
// leere, ältere oder andere Ablage, schlägt der Dienst Alarm und gibt keine
// Zugänge mehr, bis jemand am Dienst «ablage-annehmen» ausführt.
'use strict';
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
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
const sha256 = (s) => crypto.createHash('sha256').update(String(s)).digest('hex');

/**
 * Lokaler Stand der Ablage (N5): Version und SHA-256 des Umschlags, den der Dienst
 * zuletzt gesehen oder geschrieben hat. Datei im Volume (neben dem Schlüssel).
 */
function lokalerStand(datei) {
  return {
    lesen() {
      try {
        return JSON.parse(fs.readFileSync(datei, 'utf8'));
      } catch (e) {
        if (e.code === 'ENOENT') return null;
        throw new Error(`${datei} unlesbar (${e.message}) – Dienst hält an.`);
      }
    },
    schreiben(j) {
      fs.mkdirSync(path.dirname(datei), { recursive: true, mode: 0o700 });
      const neu = `${datei}.neu`;
      fs.writeFileSync(neu, `${JSON.stringify(j)}\n`, { mode: 0o600 });
      fs.renameSync(neu, datei);
    },
  };
}

/** Für Tests: lokaler Stand im Speicher. */
function speicherStand() {
  let j = null;
  return { lesen: () => j, schreiben: (x) => { j = x; } };
}

/**
 * @param {object} o
 * @param {ReturnType<apiKlient>} o.api
 * @param {{stand: Function}|null} o.authentik  lib/authentik.js klient
 * @param {object} o.konto  Kontoschlüssel (krypto.kontoschluesselAus)
 * @param {string} o.kontoId
 * @param {string[]} o.adminGruppen  klein geschrieben
 */
function dienst({ api, authentik, konto, kontoId, adminGruppen, log = console, lokal = speicherStand() }) {
  const ich = K.oeffentlich(konto, kontoId);
  let ablage = null;
  let ablageVersion = 0;
  let letzterStatus = '';
  /** Grund, warum der Dienst angehalten hat (Ablage leer/zurückgerollt), sonst null. */
  let alarm = null;
  /** Fehler beim Veröffentlichen der Admin-Liste schon gemeldet (Log nicht fluten). */
  let adminListeFehler = false;
  /** Admins, deren abweichenden Schlüssel der Dienst schon gemeldet hat (Log nicht fluten). */
  const gemeldet = new Set();
  const selbstAngefragt = (k, o) => {
    const f = ablage.anfragen[k.id];
    return Boolean(f && f.box === hex(o.box) && f.sign === hex(o.sign));
  };

  const ablageLeer = () => ({ v: 1, freigegeben: {}, admins: {}, anfragen: {} });

  /**
   * Ablage laden und gegen den lokalen Stand prüfen (N5). Leer, ältere Version oder
   * gleiche Version mit anderem Inhalt: Alarm, der Dienst gibt nichts mehr frei.
   */
  async function ablageLaden() {
    const a = await api.get('/konto/ablage');
    const l = lokal.lesen();
    if (l && l.kontoId === kontoId) {
      const hash = a.umschlag ? sha256(a.umschlag) : null;
      const grund = !a.umschlag && l.hash ? 'leer'
        : a.version < l.version ? 'zurueck'
          : a.version === l.version && hash !== l.hash ? 'veraendert' : null;
      if (grund) {
        if (alarm !== grund) {
          log.error(`Tresor-Dienst: ALARM – der Server liefert ${grund === 'leer' ? 'eine leere' : grund === 'zurueck' ? 'eine ältere' : 'eine veränderte'} `
            + `Ablage (Server Version ${a.version}, hier zuletzt ${l.version}). Es gibt keine Zugänge mehr, bis das geklärt ist `
            + '(betrieb/AUSROLLEN.md, «Ablage-Alarm»; danach «node tresor-dienst.js ablage-annehmen»).');
        }
        alarm = grund;
        return false;
      }
    }
    alarm = null;
    ablageVersion = a.version;
    ablage = ablageLeer();
    if (a.umschlag) {
      // Unlesbar = verändert: dann lieber nichts tun, als Schlüssel neu zu lernen.
      const j = K.ablageEntschluesseln(konto, kontoId, a.version, B(a.umschlag));
      ablage = { v: 1, freigegeben: j.freigegeben || {}, admins: j.admins || {}, anfragen: j.anfragen || {} };
      if (!l || l.kontoId !== kontoId || l.version !== a.version) lokal.schreiben({ kontoId, version: a.version, hash: sha256(a.umschlag) });
    }
    return true;
  }

  async function ablageSpeichern() {
    const u = b64(K.ablageVerschluesseln(konto, kontoId, ablageVersion + 1, ablage));
    const r = await api.put('/konto/ablage', { basisVersion: ablageVersion, umschlag: u });
    ablageVersion = r.version;
    lokal.schreiben({ kontoId, version: r.version, hash: sha256(u) });
  }

  /** Am Dienst bewusst den Stand des Servers annehmen (nach einem geklärten Alarm). */
  async function ablageAnnehmen() {
    const a = await api.get('/konto/ablage');
    if (a.umschlag) K.ablageEntschluesseln(konto, kontoId, a.version, B(a.umschlag));
    lokal.schreiben({ kontoId, version: a.version, hash: a.umschlag ? sha256(a.umschlag) : null, angenommen: new Date().toISOString() });
    alarm = null;
    return { version: a.version, leer: !a.umschlag };
  }

  const pin = (k) => ({ kontoId: k.kontoId, box: hex(k.box), sign: hex(k.sign) });
  const gleicherPin = (p, k) => p.kontoId === k.kontoId && p.box === hex(k.box) && p.sign === hex(k.sign);

  /** Ist [k] laut authentik (vom Dienst selbst gelesen) ein aktiver Admin? */
  const istAdmin = (k, ctx) => {
    const a = k && ctx.nachUid.get(k.sub);
    return Boolean(a?.aktiv && [...a.gruppen].some((g) => adminGruppen.includes(g)));
  };

  /** Ist der Schlüssel dieses Admin-Kontos beim Dienst verankert (genau dieser)? */
  const adminVerankert = (k) => {
    const p = k && ablage.admins[k.sub];
    return Boolean(p && gleicherPin(p, oeffentlichAus(k)));
  };

  /**
   * Bestätigung eines Kontoschlüssels durch einen Admin: dessen Schlüssel ist beim
   * Dienst verankert (nie vom Server übernommen), er ist nicht die Person selbst,
   * der Dienst hat selbst um genau diese Schlüssel gebeten (ablage.anfragen), und
   * die Signatur stimmt.
   */
  function bestaetigungGueltig(b, k, person, ctx) {
    if (!b?.bestaetigt || b.widerrufen || !b.signatur || !b.vonKonto) return 'keine';
    const admin = ctx.konten.find((x) => x.id === b.vonKonto);
    if (!admin) return 'admin_unbekannt';
    if (admin.sub === person.sub || admin.id === person.id) return 'selbst';
    if (!istAdmin(admin, ctx)) return 'kein_admin';
    if (!adminVerankert(admin)) return 'admin_schluessel_neu';
    const f = ablage.anfragen[person.id];
    if (!f || f.box !== hex(k.box) || f.sign !== hex(k.sign)) return 'nicht_angefragt';
    if (!K.bestaetigungPruefen(oeffentlichAus(admin), k, B(b.signatur), K.ZWECK_KONTO)) return 'signatur';
    return null;
  }

  /** Beim Server um eine Bestätigung bitten und sich selbst merken, für welche Schlüssel und wann. */
  async function anfragen(k, o, grund, erneut, ctx) {
    await api.post('/dienst/bestaetigungen', { kontoId: k.id, grund, erneut });
    ablage.anfragen[k.id] = { box: hex(o.box), sign: hex(o.sign), zeit: new Date().toISOString(), grund };
    ctx.ablageGeaendert = true;
    // Für die übrigen Tresore dieses Laufs: angefragt, offen.
    ctx.bestaetigungen = [...ctx.bestaetigungen.filter((x) => x.kontoId !== k.id), { kontoId: k.id, grund, angefragt: new Date().toISOString() }];
  }

  /**
   * Admin-Schlüssel verankern (N4). Verankerte nie überschreiben; neue oder geänderte
   * nur mit gültiger Bestätigung eines anderen verankerten Admins. Ohne jeden Anker
   * (allererster Lauf) den Admin, der den Dienst bestätigt hat.
   */
  async function adminsVerankern(stand, ctx) {
    const ohneAnker = Object.keys(ablage.admins).length === 0;
    for (const k of stand.konten) {
      if (!istAdmin(k, ctx)) continue;
      const o = oeffentlichAus(k);
      const p = ablage.admins[k.sub];
      if (p && gleicherPin(p, o)) continue;
      try {
        K.oeffentlichePruefen(o);
      } catch {
        continue;
      }
      if (!p && ohneAnker && ctx.dienstAdminKandidat === k.id) {
        ablage.admins[k.sub] = { ...pin(o), seit: new Date().toISOString(), quelle: 'dienst_bestaetigt' };
        ctx.ablageGeaendert = true;
        log.warn(`Tresor-Dienst: erster Admin verankert: ${k.name} (${k.id}), eigener Prüfcode des Admins ${K.pruefcode(o.box, o.sign)}. `
          + 'Seine App zeigt auf der Seite «Tresor-Dienst» ein grünes Häkchen, wenn das stimmt; sonst: Dienst anhalten (betrieb/AUSROLLEN.md).');
        continue;
      }
      const b = ctx.bestaetigungen.find((x) => x.kontoId === k.id);
      const warum = bestaetigungGueltig(b, o, k, ctx);
      if (!warum) {
        ablage.admins[k.sub] = { ...pin(o), seit: new Date().toISOString(), quelle: 'bestaetigt', von: b.vonKonto };
        delete ablage.anfragen[k.id];
        ctx.ablageGeaendert = true;
        log.log(`Tresor-Dienst: Admin-Schlüssel von ${k.name} (${k.id}) verankert (bestätigt durch ${b.vonKonto})`);
        continue;
      }
      const grund = p ? 'admin_schluessel_geaendert' : 'admin_neu';
      if (p && !ctx.gemeldet.has(k.sub)) {
        log.error(`Tresor-Dienst: Der Server liefert für Admin ${k.name} (${k.sub}) einen anderen Schlüssel als verankert – nicht übernommen`);
        ctx.gemeldet.add(k.sub);
      }
      // Offene, selbst gestellte Anfrage abwarten; sonst (neu) anfragen – das setzt auch eine
      // ungültige (z. B. vom Server gefälschte) Bestätigung zurück.
      if (!b || b.widerrufen || warum !== 'keine' || !selbstAngefragt(k, o)) await anfragen(k, o, grund, Boolean(b), ctx);
    }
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
    // Der Admin, der den Dienst bestätigt hat, mit verankertem Schlüssel.
    if (ctx.dienstAdmin === k.id && istAdmin(k, ctx) && adminVerankert(k)) return null;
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
        // Nach einem neuen Dienstschlüssel hat mich ein Mitglied freigeschaltet. Annehmen nur von
        // einem Konto, dem ich mit genau diesem Schlüssel schon Zugang gab (gemerkt), oder dessen
        // Schlüssel ein verankerter Admin auf meine eigene Anfrage bestätigt hat (N7) – nie von
        // einem Konto, das allein der Server meldet – und dann sofort den Schlüssel wechseln.
        const v = ctx.konten.find((x) => x.id === z.vonKonto);
        if (!v) {
          log.error(`Tresor-Dienst: Zugang zu ${t.id} von unbekanntem Konto ${z.vonKonto} – nicht angenommen`);
          continue;
        }
        const o = oeffentlichAus(v);
        const p = ablage.freigegeben[v.sub];
        if (!p || !gleicherPin(p, o)) {
          const b = ctx.bestaetigungen.find((x) => x.kontoId === v.id);
          const warum = bestaetigungGueltig(b, o, v, ctx);
          if (warum) {
            log.error(`Tresor-Dienst: Zugang zu ${t.id} von ${v.name ?? v.id}, dessen Schlüssel ich nicht kenne – nicht angenommen (${warum})`);
            try {
              K.oeffentlichePruefen(o);
              if (!b || b.widerrufen || warum !== 'keine' || !selbstAngefragt(v, o)) {
                await anfragen(v, o, p ? 'schluessel_geaendert' : 'neues_mitglied', Boolean(b), ctx);
              }
            } catch (f) {
              log.error(`Tresor-Dienst: Bestätigung für ${v.id} nicht angefragt (${f.message})`);
            }
            continue;
          }
        }
        signierer = o;
        fremd = true;
      }
      try {
        schl.set(t.id, { version: z.version, fremd, schluessel: K.zugangOeffnen({
          versiegelt: B(z.versiegelt), signatur: B(z.signatur), bindung: z.bindung ? B(z.bindung) : null,
          tresorId: t.id, version: z.version, ich: konto, meinKonto: kontoId, signierer,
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
      zugang: { versiegelt: b64(z.versiegelt), signatur: b64(z.signatur), bindung: b64(z.bindung) },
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
      zugaenge.push({ kontoId: z.kontoId, versiegelt: b64(z.versiegelt), signatur: b64(z.signatur), bindung: b64(z.bindung) });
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
        // Offene, selbst gestellte Anfrage abwarten; sonst (neu) anfragen – das setzt auch eine
        // ungültige (z. B. vom Server gefälschte) Bestätigung zurück.
        if (!b || b.widerrufen || warum !== 'keine' || !selbstAngefragt(k, o)) await anfragen(k, o, grund, Boolean(b), ctx);
        if (!m) await api.post(`/dienst/tresore/${t.id}/mitglieder`, { kontoId: k.id, grund });
        if (b && warum !== 'keine') log.warn(`Tresor-Dienst: Bestätigung für ${k.name} (${k.id}) nicht gültig: ${warum}`);
        e.wartet.push(k.name);
        continue;
      }
      const grund = p && gleicherPin(p, o) ? 'ad_gruppe' : 'bestaetigt';
      const z = K.zugangErstellen({ tresorId: t.id, version: s.version, schluessel: s.schluessel, fuer: o, von: konto });
      await api.post(`/dienst/tresore/${t.id}/mitglieder`, {
        kontoId: k.id, grund, zugang: { versiegelt: b64(z.versiegelt), signatur: b64(z.signatur), bindung: b64(z.bindung) },
      });
      ablage.freigegeben[k.sub] = pin(o);
      delete ablage.anfragen[k.id];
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
    // Ablage-Alarm (N5): nichts tun, bis am Dienst «ablage-annehmen» lief.
    if (!(await ablageLaden())) {
      e.status = 'ablage_alarm';
      e.alarm = alarm;
      return e;
    }
    const stand = await api.get('/dienst/stand');
    const status = !stand.ich.bestaetigt ? 'wartet' : stand.ich.widerrufen ? 'widerrufen' : 'bestaetigt';
    e.status = status;
    if (status !== letzterStatus) {
      letzterStatus = status;
      if (status === 'wartet') log.warn(`Tresor-Dienst: wartet auf die Bestätigung eines Admins. Prüfcode des Tresor-Dienstes: ${K.pruefcode(ich.box, ich.sign)}`);
      if (status === 'widerrufen') log.error('Tresor-Dienst: Ein Admin hat den Dienst widerrufen – es wird nichts mehr freigegeben.');
      if (status === 'bestaetigt') log.log(`Tresor-Dienst: bestätigt. Prüfcode des Tresor-Dienstes: ${K.pruefcode(ich.box, ich.sign)}`);
    }
    if (status !== 'bestaetigt') return e;
    if (!authentik) throw new Error('authentik-API fehlt (AUTHENTIK_API_URL/AUTHENTIK_API_TOKEN)');
    const ak = await authentik.stand();
    const nachUid = new Map(ak.benutzer.map((b) => [b.uid, b]));
    const fehlen = stand.konten.filter((k) => !nachUid.has(k.sub)).length;
    const ctx = {
      ak, nachUid, konten: stand.konten, bestaetigungen: stand.bestaetigungen, ablageGeaendert: false, gemeldet,
      // Fehlt mehr als die Hälfte der Konten in authentik (falscher sub-Modus?), niemanden entfernen.
      vertrauen: !(stand.konten.length >= 3 && fehlen * 2 > stand.konten.length),
    };
    // Der Admin, der diesen Dienst bestätigt hat: Signatur über meine Schlüssel selbst prüfen.
    // Das zeigt nur, dass dieser Schlüssel meine Schlüssel signiert hat (das kann jeder);
    // als Admin gilt er nur mit verankertem Schlüssel (adminsVerankern, N4).
    const ichAdmin = stand.konten.find((k) => k.id === stand.ich.vonKonto);
    if (ichAdmin && stand.ich.bestaetigungSignatur && K.bestaetigungPruefen(oeffentlichAus(ichAdmin), ich, B(stand.ich.bestaetigungSignatur), K.ZWECK_DIENST)) {
      ctx.dienstAdminKandidat = ichAdmin.id;
    }
    if (!ctx.vertrauen) log.error(`Tresor-Dienst: ${fehlen} von ${stand.konten.length} Konten fehlen in authentik – nichts entfernt`);

    await adminsVerankern(stand, ctx);
    if (ichAdmin && ctx.dienstAdminKandidat === ichAdmin.id && adminVerankert(ichAdmin)) ctx.dienstAdmin = ichAdmin.id;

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
    // Erst nach dem Speichern: die Liste zeigt nur, was in der Ablage steht.
    try {
      e.adminListe = await adminListeVeroeffentlichen();
    } catch (f) {
      if (!adminListeFehler) log.error(`Tresor-Dienst: Admin-Liste nicht veröffentlicht: ${f.message}`);
      adminListeFehler = true;
    }
    return e;
  }

  /** Die verankerten Admins, wie sie signiert werden (sortiert nach sub, box/sign base64). */
  const adminListeSoll = () => Object.entries(ablage.admins)
    .map(([sub, p]) => ({ sub, kontoId: p.kontoId, box: b64(Buffer.from(p.box, 'hex')), sign: b64(Buffer.from(p.sign, 'hex')) }))
    .sort((a, b) => (a.sub < b.sub ? -1 : a.sub > b.sub ? 1 : 0));
  const listeText = (l) => JSON.stringify(l.map((a) => [a.sub, a.kontoId, a.box, a.sign]));
  const roh = (l) => ({ ...l, admins: l.admins.map((a) => ({ ...a, box: B(a.box), sign: B(a.sign) })) });

  /**
   * Admin-Liste für die Apps veröffentlichen (App 0.7.2): verankerte Admins mit sub,
   * Konto-ID und Schlüsseln, signiert mit dem Dienstschlüssel. Nur wenn sich etwas
   * geändert hat (oder die Liste beim Server fehlt, falsch signiert ist oder von einem
   * anderen Stand stammt). Liefert true, wenn veröffentlicht.
   */
  async function adminListeVeroeffentlichen() {
    const admins = adminListeSoll();
    let alt = null;
    try {
      alt = (await api.get('/dienst/admin-liste')).liste;
    } catch (f) {
      if (!(f instanceof ApiFehler && f.status === 404 && f.body?.fehler === 'keine_liste')) throw f;
    }
    const altGut = alt && alt.dienstKonto === kontoId && Array.isArray(alt.admins)
      && K.adminListePruefen(ich.sign, roh(alt), B(alt.signatur || ''));
    if (altGut && listeText(alt.admins) === listeText(admins)) {
      adminListeFehler = false;
      return false;
    }
    const liste = { dienstKonto: kontoId, version: (Number.isInteger(alt?.version) ? alt.version : 0) + 1, zeit: new Date().toISOString(), admins };
    const signatur = K.adminListeSignieren(konto, roh(liste));
    await api.put('/dienst/admin-liste', { ...liste, signatur: b64(signatur) });
    adminListeFehler = false;
    log.log(`Tresor-Dienst: Admin-Liste veröffentlicht (Version ${liste.version}, ${admins.length} Admins)`);
    return true;
  }

  /**
   * Am Dienst (Befehl «admin-verankern»): Schlüssel eines Admin-Kontos nach Vergleich
   * des Prüfcodes verankern. [frage] zeigt Name und Prüfcode und liefert true/false.
   * Ersetzt einen verankerten Schlüssel nur mit [ersetzen].
   */
  async function adminManuellVerankern(adminKonto, frage, { ersetzen = false } = {}) {
    if (!(await ablageLaden())) throw new Error(`Ablage-Alarm (${alarm}) – erst klären («ablage-annehmen»).`);
    const stand = await api.get('/dienst/stand');
    const k = stand.konten.find((x) => x.id === adminKonto || x.sub === adminKonto);
    if (!k) throw new Error(`Kein Konto ${adminKonto} beim Server.`);
    if (!authentik) throw new Error('authentik-API fehlt (AUTHENTIK_API_URL/AUTHENTIK_API_TOKEN)');
    const ak = await authentik.stand();
    const ctx = { nachUid: new Map(ak.benutzer.map((b) => [b.uid, b])) };
    if (!istAdmin(k, ctx)) throw new Error(`${k.name} ist laut authentik kein aktiver Admin (${adminGruppen.join(', ')}).`);
    const o = oeffentlichAus(k);
    K.oeffentlichePruefen(o);
    const p = ablage.admins[k.sub];
    if (p && gleicherPin(p, o)) return { schon: true };
    if (p && !ersetzen) throw new Error(`Für ${k.name} ist ein anderer Schlüssel verankert. Nur mit --ersetzen (nach Rücksprache).`);
    if (!(await frage({ name: k.name, kontoId: k.id, sub: k.sub, pruefcode: K.pruefcode(o.box, o.sign), ersetzt: Boolean(p) }))) return { abgebrochen: true };
    ablage.admins[k.sub] = { ...pin(o), seit: new Date().toISOString(), quelle: 'manuell' };
    delete ablage.anfragen[k.id];
    await ablageSpeichern();
    return { verankert: true };
  }

  /** Verankerte Admins (für «tresor-dienst.js admins»). */
  async function admins() {
    if (!(await ablageLaden())) throw new Error(`Ablage-Alarm (${alarm}).`);
    return Object.entries(ablage.admins).map(([sub, p]) => ({
      sub, kontoId: p.kontoId, seit: p.seit, quelle: p.quelle ?? 'alt', pruefcode: K.pruefcode(Buffer.from(p.box, 'hex'), Buffer.from(p.sign, 'hex')),
    }));
  }

  return {
    lauf, ich, pruefcode: () => K.pruefcode(ich.box, ich.sign), ablage: () => ablage, alarm: () => alarm,
    ablageAnnehmen, adminManuellVerankern, admins, adminListeVeroeffentlichen,
  };
}

module.exports = { dienst, apiKlient, ApiFehler, lokalerStand, speicherStand };
