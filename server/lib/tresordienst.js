// SPDX-License-Identifier: GPL-3.0-or-later
//
// Tresor-Dienst: hält die Schlüssel der verwalteten AD-Tresore.
//
// ═══ Invariante (vierte Prüfung 12/2026) ═══════════════════════════════════════
// Wer Zugang zum Schlüssel eines verwalteten Tresors bekommt oder behält, entscheidet
// der Dienst ausschliesslich aus
//   (a) authentik (eigenes Token): Person aktiv und in der AD-Gruppe – geprüft über
//       den sub, den der Dienst SELBST zum Konto gemerkt hat, nie über die Zuordnung
//       Konto → sub, die der Server gerade liefert, und
//   (b) seiner eigenen Ablage: je Tresor die gemerkten Konten (Konto-ID → sub; der
//       Schlüssel-Pin je sub in «freigegeben») sowie höchste Version + Fingerabdruck.
// Alles vom Server ist nur Transport: Schlüssel und Zugänge prüft der Dienst
// kryptografisch, Listen (Mitglieder, Konten, wechselNoetig, Markierungen) sind nur
// ein Hinweis, dass es etwas Neues gibt – sie können einen Wechsel zusätzlich
// auslösen, aber nie einen verhindern oder jemanden aufnehmen.
//   • Austritt = gemerktes Konto, dessen gemerkter sub laut authentik nicht mehr in
//     der Gruppe ist, oder das der Server unter einem anderen sub führt (ALARM).
//     Folge: Wechsel mit Entfernten. Den neuen Schlüssel bekommen nur gemerkte Konten,
//     deren gemerkter sub laut authentik drin ist und deren Schlüssel dem Pin
//     entspricht, und der Dienst selbst. Gelingt der Wechsel nicht: in diesem Tresor
//     keine neuen Zugänge.
//   • Fremde Zugänge (von einer App ausgestellt) nur von einem in DIESEM Tresor
//     gemerkten Konto, das laut authentik drin ist (bei einem dem Dienst unbekannten
//     Tresor, nach einem neuen Dienstschlüssel: Konto in der Gruppe mit gemerktem oder
//     von einem verankerten Admin bestätigtem Schlüssel). Version und Fingerabdruck
//     merkt er sich erst nach dem gelungenen Wechsel – eine Fälschung sperrt ihn nicht aus.
//   • Zweifel (authentik liefert die gemerkten Personen grossteils nicht): nichts tun,
//     kein Wechsel, keine Freigabe, ALARM.
// Erstzuordnung: Ein neues Konto ordnet der Dienst bei der ersten Freigabe dem sub zu,
// den der Server meldet (nach Bestätigung des Schlüssels durch einen Admin); ab da gilt
// nur noch die gemerkte Zuordnung.
// ═══════════════════════════════════════════════════════════════════════════════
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
// Dienst (Prüfcode vergleichen). Ohne jeden verankerten Admin gibt er
// niemandem Zugang, bis am Dienst «admin-verankern» lief (dritte Prüfung, kein
// Vertrauen beim ersten Mal mehr). Wann er um eine Bestätigung gebeten hat,
// merkt er sich selbst (Ablage), nicht der Server.
//
// Je verwaltetem Tresor merkt er sich in der Ablage (dritte Prüfung 12/2026,
// D1/D2): die höchste Schlüsselversion mit Fingerabdruck des Schlüssels und
// die Konten, denen er Zugang gab. Ältere oder andere Schlüssel nimmt er nicht
// an (Rollback). Wer davon nicht mehr in der AD-Gruppe ist, löst einen
// Schlüsselwechsel aus, auch wenn der Server ihn nicht mehr als Mitglied
// führt; den neuen Schlüssel bekommen nur (AD-Gruppe ∩ gemerkte Konten mit
// genau dem gemerkten Schlüssel) und der Dienst selbst.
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

  const ablageLeer = () => ({ v: 1, freigegeben: {}, admins: {}, anfragen: {}, tresore: {} });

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
      ablage = { v: 1, freigegeben: j.freigegeben || {}, admins: j.admins || {}, anfragen: j.anfragen || {}, tresore: j.tresore || {}, adminListeVersion: j.adminListeVersion || 0 };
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

  /** Fingerabdruck eines Tresorschlüssels (liegt nur in der verschlüsselten Ablage). */
  const fingerabdruck = (tresorId, version, schl) => crypto.createHash('sha256')
    .update(`rosenweg-tresorschluessel|${tresorId}|${version}|`).update(schl).digest('hex');

  /**
   * Höchste Version und Fingerabdruck merken (D2); Konten (wem der Dienst Zugang gab, D1)
   * bleiben, bis ein Wechsel sie ersetzt. konten null = noch nicht bekannt (Ablage von
   * vor der dritten Prüfung): einmal aus der Mitgliederliste übernehmen.
   */
  function schluesselMerken(tresorId, version, schl, ctx) {
    const g = ablage.tresore[tresorId];
    if (g && g.version === version) return;
    ablage.tresore[tresorId] = { version, fp: fingerabdruck(tresorId, version, schl), konten: g?.konten ?? null, ersetzen: g?.ersetzen ?? false };
    ctx.ablageGeaendert = true;
  }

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
   * verankert der Dienst niemanden selbst (dritte Prüfung, N4): erst
   * «tresor-dienst.js admin-verankern» am Dienst; bis dahin gibt er keine Zugänge.
   */
  async function adminsVerankern(stand, ctx) {
    if (Object.keys(ablage.admins).length === 0) {
      if (!ctx.gemeldet.has('(ohne_anker)')) {
        log.error('Tresor-Dienst: Kein Admin-Schlüssel verankert – es gibt keine Zugänge, bis am Dienst '
          + '«node tresor-dienst.js admin-verankern <Konto>» lief (Prüfcode mit der App des Admins vergleichen).');
        ctx.gemeldet.add('(ohne_anker)');
      }
      ctx.ohneAnker = true;
      return;
    }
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

  /** Ist die Person mit [sub] laut authentik aktiv und in [gruppe] (klein geschrieben)? */
  const inGruppe = (sub, gruppe, ctx) => {
    const b = sub && ctx.nachUid.get(sub);
    return Boolean(b?.aktiv && b.gruppen.has(gruppe));
  };

  /**
   * Hat das gemerkte Konto [id] (gemerkter [sub]) beim Server genau den Schlüssel, dem der
   * Dienst Zugang gab? Liefert die öffentlichen Schlüssel oder null. Führt der Server das
   * Konto unter einem anderen sub, nie.
   */
  function gemerktePruefen(id, sub, ctx) {
    const k = ctx.konten.find((x) => x.id === id);
    if (!k || k.sub !== sub || ctx.umgehaengt.has(id)) return null;
    const p = ablage.freigegeben[sub];
    if (!p || p.kontoId !== id) return null;
    const o = oeffentlichAus(k);
    return gleicherPin(p, o) ? o : null;
  }

  /**
   * Tresorschlüssel aus meinen Zugängen (GET /tresore) öffnen. Eigene Zugänge (von mir
   * signiert) merkt er sich gleich; fremde erst nach dem gelungenen Wechsel (P4-3).
   */
  async function meineSchluessel(ctx, gruppen) {
    const schl = new Map();
    for (const t of (await api.get('/tresore')).tresore) {
      if (t.art !== 'verwaltet' || t.status !== 'aktiv' || !t.zugang) continue;
      const z = t.zugang;
      let signierer = ich;
      let fremd = false;
      const g = ablage.tresore[t.id];
      if (z.vonKonto !== kontoId) {
        // Ein Mitglied hat mich freigeschaltet (nach einem neuen Dienstschlüssel). Invariante:
        // nur ein in DIESEM Tresor gemerktes Konto, laut authentik (gemerkter sub) in der Gruppe,
        // mit gemerktem Schlüssel. Kennt der Dienst den Tresor gar nicht (neuer Dienst): Konto in
        // der Gruppe mit gemerktem oder von einem verankerten Admin bestätigtem Schlüssel.
        const gruppe = gruppen.get(t.id);
        const v = ctx.konten.find((x) => x.id === z.vonKonto);
        if (!v || !gruppe) {
          log.error(`Tresor-Dienst: Zugang zu ${t.id} von unbekanntem Konto ${z.vonKonto} – nicht angenommen`);
          continue;
        }
        if (g) {
          const sub = g.konten?.[v.id];
          const o = sub && inGruppe(sub, gruppe, ctx) ? gemerktePruefen(v.id, sub, ctx) : null;
          if (!o) {
            log.error(`Tresor-Dienst: ALARM – Zugang zu ${t.id} von ${v.name ?? v.id}, das in diesem Tresor nicht (mehr) `
              + 'gemerkt, nicht in der AD-Gruppe oder mit anderem Schlüssel ist – nicht angenommen.');
            continue;
          }
          signierer = o;
        } else {
          if (ctx.umgehaengt.has(v.id) || !inGruppe(v.sub, gruppe, ctx)) {
            log.error(`Tresor-Dienst: Zugang zu ${t.id} von ${v.name ?? v.id}, laut authentik nicht in der Gruppe – nicht angenommen`);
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
        }
        fremd = true;
      }
      let schluessel;
      try {
        schluessel = K.zugangOeffnen({
          versiegelt: B(z.versiegelt), signatur: B(z.signatur), bindung: z.bindung ? B(z.bindung) : null,
          tresorId: t.id, version: z.version, ich: konto, meinKonto: kontoId, signierer,
        });
      } catch (e) {
        log.error(`Tresor-Dienst: Zugang zu ${t.id} ungültig (${e.message})`);
        continue;
      }
      // Rollback (D2): nie einen älteren Schlüssel als den höchsten gemerkten, und bei
      // gleicher Version genau denselben (dann ist auch ein fremder Zugang nichts Neues).
      const gleich = g && z.version === g.version && g.fp === fingerabdruck(t.id, z.version, schluessel);
      if (gleich) fremd = false;
      if (g && !gleich && z.version <= g.version) {
        log.error(`Tresor-Dienst: ALARM – Zugang zu ${t.id} mit ${z.version < g.version ? `älterer Version ${z.version} (gemerkt ${g.version})` : `anderem Schlüssel als gemerkt (Version ${z.version})`}`
          + ' – nicht angenommen; der Server spielt einen alten Stand ein.');
        ctx.rollback.push(t.id);
        schluessel.fill(0);
        continue;
      }
      if (!fremd) schluesselMerken(t.id, z.version, schluessel, ctx);
      schl.set(t.id, { version: z.version, fremd, schluessel });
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

  /**
   * Schlüssel wechseln (Invariante oben). Den neuen Schlüssel bekommen nur der Dienst selbst
   * und gemerkte Konten dieses Tresors, deren gemerkter sub laut authentik in der Gruppe ist
   * und deren Schlüssel dem Pin entspricht. Wen der Server sonst als aktiv meldet, steht in
   * «ausgelassen» und wartet danach (Freigabe wie ein neues Mitglied, wenn in der Gruppe).
   * [mitEntfernten]: jemand kannte den alten Schlüssel und hat keinen Zugang mehr – die Köpfe
   * der Anhänge werden zum Ersetzen markiert (A1). Unlesbares (P4-4) geht als «verwerfen» mit.
   * Erst nach dem gelungenen Wechsel merkt er sich Version, Fingerabdruck und Konten.
   */
  async function schluesselWechseln(t, alt, ctx, { mitEntfernten = false } = {}) {
    const gruppe = t.adGruppe.toLowerCase();
    const { tresore } = await api.get('/dienst/stand');
    const aktuell = tresore.find((x) => x.id === t.id);
    if (!aktuell || aktuell.schluesselVersion !== alt.version) return null;
    const neuV = alt.version + 1;
    const neu = K.neuerSchluessel();
    const verwerfen = { eintraege: [], verlauf: [], anhaenge: [] };
    // Nur Krypto-Fehler heissen «unlesbar»; alles andere bricht ab.
    const lesbar = (f, was) => {
      try {
        return f();
      } catch (e) {
        if (!(e instanceof K.KryptoFehler)) throw e;
        log.error(`Tresor-Dienst: «${t.adGruppe}»: ${was} ist mit dem Schlüssel Version ${alt.version} nicht lesbar (${e.message}) – wird beim Wechsel verworfen`);
        return null;
      }
    };
    const umschluesseln = (eintragId, umschlag) => b64(K.eintragUmschluesseln({
      tresorId: t.id, eintragId, alt: alt.schluessel, altVersion: alt.version, neu, neuVersion: neuV, umschlag: B(umschlag),
    }));
    // Die Schlüsselversion, die der Server nennt, zählt nicht: entscheidend ist, ob es sich öffnen lässt.
    const { eintraege } = await api.get(`/tresore/${t.id}/eintraege?seit=0`);
    const umgeschluesselt = eintraege.map((e) => {
      let u = lesbar(() => umschluesseln(e.id, e.umschlag), `Eintrag ${e.id}`);
      if (u === null) {
        // Platzhalter mit dem neuen Schlüssel, Eintrag in den Papierkorb (lesbare Fassungen bleiben).
        u = b64(K.eintragVerschluesseln(neu, t.id, neuV, e.id, { titel: '(unlesbar, beim Schlüsselwechsel verworfen)' }));
        verwerfen.eintraege.push(e.id);
      }
      return { id: e.id, basisVersion: e.version, umschlag: u };
    });
    // Frühere Fassungen (V2): gehören zum Tresor, werden umgeschlüsselt; unlesbare verworfen.
    const { fassungen } = await api.get(`/tresore/${t.id}/verlauf`);
    const verlauf = [];
    for (const f of fassungen) {
      const u = lesbar(() => umschluesseln(f.eintragId, f.umschlag), `Fassung ${f.version} von Eintrag ${f.eintragId}`);
      if (u === null) verwerfen.verlauf.push({ eintragId: f.eintragId, version: f.version });
      else verlauf.push({ eintragId: f.eintragId, version: f.version, umschlag: u });
    }
    // Anhänge (Etappe 4b): nur den Kopf mit dem Dateischlüssel neu verschlüsseln, die Dateien bleiben.
    // Mit Entfernten trägt der Kopf danach «ersetzen» (A1): neu verschlüsseln, egal was der Server meldet.
    const { anhaenge } = await api.get(`/tresore/${t.id}/anhaenge`);
    const koepfe = [];
    for (const a of anhaenge) {
      const kopf = lesbar(() => b64(K.anhangKopfUmschluesseln({
        tresorId: t.id, eintragId: a.eintragId, anhangId: a.id, alt: alt.schluessel, altVersion: alt.version, neu, neuVersion: neuV, kopf: B(a.kopf),
        ersetzen: mitEntfernten,
      })), `Kopf von Anhang ${a.id} (Eintrag ${a.eintragId})`);
      if (kopf === null) verwerfen.anhaenge.push(a.id);
      else koepfe.push({ id: a.id, kopf });
    }
    const gemerkt = ablage.tresore[t.id]?.konten || {};
    const zugaenge = [];
    const empfaenger = {};
    const ausgelassen = [];
    for (const m of aktuell.mitglieder.filter((x) => x.status === 'aktiv')) {
      let o = null;
      if (m.kontoId === kontoId) {
        o = ich;
      } else {
        const sub = gemerkt[m.kontoId];
        if (sub && !inGruppe(sub, gruppe, ctx)) {
          log.error(`Tresor-Dienst: ALARM – Server meldet ${m.kontoId} in «${t.adGruppe}» als aktiv, laut authentik nicht in der Gruppe – kein neuer Zugang`);
        } else if (sub) {
          o = gemerktePruefen(m.kontoId, sub, ctx);
          if (o) empfaenger[m.kontoId] = sub;
        }
      }
      if (!o) {
        log.warn(`Tresor-Dienst: Mitglied ${m.kontoId} in «${t.adGruppe}» nicht gemerkt/geprüft – kein neuer Zugang`);
        ausgelassen.push(m.kontoId);
        continue;
      }
      const z = K.zugangErstellen({ tresorId: t.id, version: neuV, schluessel: neu, fuer: o, von: konto });
      zugaenge.push({ kontoId: z.kontoId, versiegelt: b64(z.versiegelt), signatur: b64(z.signatur), bindung: b64(z.bindung) });
    }
    const etwasVerworfen = verwerfen.eintraege.length + verwerfen.verlauf.length + verwerfen.anhaenge.length;
    const r = await api.post(`/tresore/${t.id}/schluesselwechsel`, {
      basisVersion: alt.version,
      name: b64(K.tresornameVerschluesseln(neu, t.id, neuV, t.adGruppe)),
      zugaenge,
      ausgelassen,
      eintraege: umgeschluesselt,
      verlauf,
      anhaenge: koepfe,
      ...(etwasVerworfen ? { verwerfen } : {}),
      neuVerschluesseln: mitEntfernten,
    });
    log.log(`Tresor-Dienst: Schlüssel von «${t.adGruppe}» gewechselt (Version ${neuV}, ${r.zuAendern.length} Passwörter zu ändern`
      + `${etwasVerworfen ? `, ${etwasVerworfen} unlesbare Stücke verworfen` : ''})`);
    // Ab jetzt gilt: diese Version, und nur diese Konten haben Zugang (D1, D2). Gleich speichern.
    const vorher = ablage.tresore[t.id];
    ablage.tresore[t.id] = {
      version: neuV, fp: fingerabdruck(t.id, neuV, neu), konten: empfaenger, ersetzen: Boolean(mitEntfernten || vorher?.ersetzen),
    };
    ctx.ablageGeaendert = true;
    await ablageSpeichern();
    ctx.ablageGeaendert = false;
    // Die Ausgelassenen warten jetzt (für den Rest dieses Laufs).
    for (const m of t.mitglieder) if (ausgelassen.includes(m.kontoId)) m.status = 'ausstehend';
    return { version: neuV, schluessel: neu, ausgelassen };
  }

  /**
   * Anhänge mit neuem Dateischlüssel ersetzen (auch im Papierkorb), die ein Entfernter
   * kennen konnte: Der Kopf trägt «ersetzen» (vom wechselnden Gerät gesetzt, A1) oder der
   * Server hat sie markiert. Läuft bei jedem Lauf, solange etwas offen ist, setzt also
   * nach einer Unterbrechung fort. Liefert die Zahl der ersetzten.
   */
  async function anhaengeNeuVerschluesseln(t, s, ctx) {
    const { anhaenge } = await api.get(`/tresore/${t.id}/anhaenge`);
    let n = 0;
    let offen = 0;
    for (const a of anhaenge.filter((x) => x.schluesselVersion === s.version)) {
      let k;
      try {
        k = K.anhangKopfOeffnen({ schl: s.schluessel, tresorId: t.id, version: s.version, eintragId: a.eintragId, anhangId: a.id, kopf: B(a.kopf) });
      } catch {
        if (a.neuVerschluesseln) log.warn(`Tresor-Dienst: Anhang ${a.id} in «${t.adGruppe}» nicht lesbar – nicht neu verschlüsselt`);
        continue;
      }
      if (!k.ersetzen && !a.neuVerschluesseln) {
        k.schluessel.fill(0);
        continue;
      }
      try {
        const inhalt = await api.holenRoh(`/tresore/${t.id}/anhaenge/${a.id}`);
        const datei = K.anhangInhaltOeffnen({ dateiSchluessel: k.schluessel, tresorId: t.id, eintragId: a.eintragId, anhangId: a.id, inhalt, inhaltHash: k.inhalt });
        const id = crypto.randomUUID();
        const neu = K.anhangErstellen({ schl: s.schluessel, tresorId: t.id, version: s.version, eintragId: a.eintragId, anhangId: id, name: k.name, typ: k.typ, datei });
        datei.fill(0);
        const laenge = Buffer.alloc(4);
        laenge.writeUInt32BE(neu.kopf.length);
        await api.sendenRoh(`/tresore/${t.id}/anhaenge/${a.id}/ersetzen/${id}?schluesselVersion=${s.version}`, Buffer.concat([laenge, neu.kopf, neu.inhalt]));
        n++;
      } catch (f) {
        if (f instanceof ApiFehler && f.status === 404) {
          // Inzwischen gelöscht oder schon ersetzt – oder der Server behauptet es nur. Nicht als
          // erledigt zählen: der nächste Lauf holt die Liste neu und prüft die Köpfe.
          offen++;
          continue;
        }
        if (f instanceof K.KryptoFehler) {
          // Inhalt passt nicht zum Kopf (A1: verändert) – nicht ersetzen, im Log melden.
          log.error(`Tresor-Dienst: Anhang ${a.id} in «${t.adGruppe}»: Inhalt passt nicht zum Kopf (${f.message}) – nicht neu verschlüsselt`);
          offen++;
          continue;
        }
        if (f instanceof ApiFehler) {
          log.error(`Tresor-Dienst: Anhang ${a.id} in «${t.adGruppe}» nicht ersetzt (${f.message})`);
          offen++;
          continue;
        }
        throw f;
      } finally {
        k.schluessel.fill(0);
      }
    }
    if (n) log.log(`Tresor-Dienst: ${n} Anhänge in «${t.adGruppe}» neu verschlüsselt`);
    const g = ablage.tresore[t.id];
    if (g?.ersetzen && !offen) {
      g.ersetzen = false;
      ctx.ablageGeaendert = true;
    }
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
      if (ablage.tresore[t.id]) {
        // D2: Den Tresor gibt es schon (gemerkt) – der Server tut, als wäre er neu.
        log.error(`Tresor-Dienst: ALARM – Server meldet «${t.adGruppe}» als nicht eingerichtet, der Dienst hat dort schon Version ${ablage.tresore[t.id].version} – nichts getan`);
        e.ohneZugang.push(t.adGruppe);
        return;
      }
      s = await einrichten(t);
      ablage.tresore[t.id] = { version: 1, fp: fingerabdruck(t.id, 1, s.schluessel), konten: {}, ersetzen: false };
      ctx.ablageGeaendert = true;
      e.eingerichtet++;
    }
    if (!s) {
      e.ohneZugang.push(t.adGruppe);
      return;
    }
    // Wer laut authentik in der Gruppe ist (für neue Freigaben; Konten, die der Server unter einem
    // anderen sub führt als gemerkt, nie).
    const soll = ctx.konten.filter((k) => !ctx.umgehaengt.has(k.id) && inGruppe(k.sub, gruppe, ctx));
    const sollIds = new Set(soll.map((k) => k.id));
    let g = ablage.tresore[t.id];
    if (g && !g.konten) {
      // Ablage von vor der dritten Prüfung: gemerkte Konten aus der eigenen Freigabeliste nehmen,
      // soweit laut authentik in der Gruppe (nicht aus der Mitgliederliste des Servers).
      g.konten = {};
      for (const [sub, p] of Object.entries(ablage.freigegeben)) if (inGruppe(sub, gruppe, ctx)) g.konten[p.kontoId] = sub;
      ctx.ablageGeaendert = true;
      log.warn(`Tresor-Dienst: «${t.adGruppe}»: gemerkte Konten einmalig aus der eigenen Freigabeliste übernommen (${Object.keys(g.konten).length})`);
    }
    // Austritt (Invariante): gemerktes Konto, dessen gemerkter sub laut authentik nicht mehr in
    // der Gruppe ist, oder das der Server unter einem anderen sub führt.
    const austritte = () => Object.entries(ablage.tresore[t.id]?.konten || {})
      .filter(([id, sub]) => !inGruppe(sub, gruppe, ctx) || ctx.umgehaengt.has(id)).map(([id]) => id);
    const wechseln = async (mitEntfernten) => {
      try {
        const neu = await schluesselWechseln(t, s, ctx, { mitEntfernten });
        if (neu) {
          e.gewechselt++;
          t.wechselNoetig = false;
          t.schluesselVersion = neu.version;
          s = neu;
        }
        return neu;
      } catch (f) {
        log.error(`Tresor-Dienst: Schlüsselwechsel von «${t.adGruppe}» gescheitert: ${f.message}`);
        return null;
      }
    };

    // Entfernen: wer laut Server Mitglied ist und laut authentik nicht in der Gruppe (Hinweis,
    // kann nur einen Wechsel zusätzlich auslösen), und jedes gemerkte, ausgetretene Konto –
    // auch wenn der Server es nicht (mehr) als Mitglied führt.
    let entfernt = 0;
    const weg = new Set();
    const gelistet = new Set(t.mitglieder.map((m) => m.kontoId));
    for (const m of t.mitglieder) {
      if (m.kontoId === kontoId || m.quelle === 'dienst' || sollIds.has(m.kontoId)) continue;
      const k = ctx.konten.find((x) => x.id === m.kontoId);
      const b = k && ctx.nachUid.get(k.sub);
      await api.del(`/dienst/tresore/${t.id}/mitglieder/${m.kontoId}`, { grund: b?.aktiv ? 'ad_gruppe' : 'ad_konto' });
      weg.add(m.kontoId);
      e.entfernt++;
      // Wer laut Server den Schlüssel hatte, löst einen Wechsel aus (wartende kannten ihn nie).
      if (m.status === 'aktiv') entfernt++;
    }
    const ausgetreten = austritte();
    for (const id of ausgetreten) {
      const sub = g.konten[id];
      if (ctx.umgehaengt.has(id)) {
        log.error(`Tresor-Dienst: ALARM – der Server führt Konto ${id} unter einem anderen sub als gemerkt (${sub}) – `
          + `gilt in «${t.adGruppe}» als ausgetreten, der Schlüssel wird gewechselt.`);
      } else if (!gelistet.has(id)) {
        log.error(`Tresor-Dienst: ALARM – Konto ${id} hatte Zugang zu «${t.adGruppe}» und ist laut authentik nicht mehr in der AD-Gruppe; `
          + 'der Server führt es nicht mehr als Mitglied – der Schlüssel wird trotzdem gewechselt.');
      }
      entfernt++;
      if (weg.has(id)) continue;
      const b = ctx.nachUid.get(sub);
      try {
        await api.del(`/dienst/tresore/${t.id}/mitglieder/${id}`, { grund: b?.aktiv ? 'ad_gruppe' : 'ad_konto' });
      } catch (f) {
        if (!(f instanceof ApiFehler && f.status === 404)) throw f;
      }
      if (!gelistet.has(id)) e.entfernt++;
    }
    // Wechsel: nach einem Austritt (immer mit Entfernten), bei einem fremden Zugang (sofort
    // auf einen eigenen Schlüssel), oder wenn der Server einen Wechsel verlangt (Hinweis).
    // Kennt der Dienst den Tresor nicht (fremder Zugang nach neuem Dienstschlüssel), weiss er
    // nicht, wer den alten Schlüssel kannte: mit Entfernten.
    const mitEntfernten = entfernt > 0 || !g || Boolean(t.wechselNoetig);
    if (s.fremd || mitEntfernten) {
      const neu = await wechseln(mitEntfernten);
      if (!neu && s.fremd) {
        // Fremden Schlüssel nie merken und nicht damit freigeben (P4-3).
        e.wechselOffen.push(t.adGruppe);
        return;
      }
    }
    g = ablage.tresore[t.id];
    // Wechsel nötig, aber nicht gelungen: niemandem mehr den alten Schlüssel geben, den ein
    // Ausgetretener kennt (beim nächsten Lauf neu versuchen).
    if (austritte().length) {
      log.error(`Tresor-Dienst: «${t.adGruppe}»: Schlüsselwechsel nach Austritt offen – keine neuen Zugänge`);
      e.wechselOffen.push(t.adGruppe);
    } else {
      await freigeben(t, s, soll, ctx, e);
    }
    // Nach dem Entfernen: Anhänge mit neuem Dateischlüssel (auch eine unterbrochene Runde fortsetzen).
    if (s && !s.fremd && (t.anhaengeNeuVerschluesseln > 0 || g.ersetzen)) e.neuVerschluesselt += await anhaengeNeuVerschluesseln(t, s, ctx);
  }

  /** AD-Mitglieder mit Konto freigeben (oder eine Bestätigung anfragen). */
  async function freigeben(t, s, soll, ctx, e) {
    const mitglied = new Map(t.mitglieder.map((m) => [m.kontoId, m]));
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
        // ungültige (z. B. vom Server gefälschte) Bestätigung zurück. Ohne verankerten Admin
        // fragt der Dienst nicht an (es gäbe niemanden, dessen Bestätigung zählt).
        if (!ctx.ohneAnker && (!b || b.widerrufen || warum !== 'keine' || !selbstAngefragt(k, o))) await anfragen(k, o, grund, Boolean(b), ctx);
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
      ablage.tresore[t.id].konten[k.id] = k.sub;
      delete ablage.anfragen[k.id];
      ctx.ablageGeaendert = true;
      e.freigegeben++;
    }
  }

  /** Ein ganzer Lauf. */
  async function lauf() {
    const e = { tresore: 0, eingerichtet: 0, freigegeben: 0, entfernt: 0, gewechselt: 0, neuVerschluesselt: 0, wartet: [], uebersprungen: [], ohneZugang: [], wechselOffen: [], rollback: [], status: '' };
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
    // Zuordnung Konto → sub, wie der Dienst sie sich gemerkt hat (nur aus der eigenen Ablage).
    const gemerktSub = new Map();
    const merke = (id, sub) => {
      if (!gemerktSub.has(id)) gemerktSub.set(id, sub);
      else if (gemerktSub.get(id) !== sub) gemerktSub.set(id, null); // widersprüchlich: passt zu keinem sub
    };
    for (const [sub, p] of Object.entries(ablage.freigegeben)) merke(p.kontoId, sub);
    for (const g of Object.values(ablage.tresore)) for (const [id, sub] of Object.entries(g.konten || {})) merke(id, sub);
    // Konten, die der Server unter einem anderen sub führt als gemerkt (P4-2): gelten als
    // ausgetreten, bekommen nichts, ALARM.
    const umgehaengt = new Set();
    for (const k of stand.konten) {
      if (!gemerktSub.has(k.id) || gemerktSub.get(k.id) === k.sub) continue;
      umgehaengt.add(k.id);
      if (!gemeldet.has(`umgehaengt:${k.id}`)) {
        log.error(`Tresor-Dienst: ALARM – der Server führt Konto ${k.id} unter sub «${k.sub}», gemerkt ist «${gemerktSub.get(k.id) ?? '(widersprüchlich)'}» – kein Zugang, gilt als ausgetreten`);
        gemeldet.add(`umgehaengt:${k.id}`);
      }
    }
    // Zweifel an authentik (P4-1): nur aus der eigenen Ablage gezählt, nie aus der Kontoliste des
    // Servers. Fehlt mehr als die Hälfte der gemerkten Personen (falscher sub-Modus, leere
    // Antwort?), tut der Dienst nichts – kein Wechsel, keine Freigabe.
    const gemerktePersonen = new Set([...gemerktSub.values()].filter(Boolean));
    const fehlen = [...gemerktePersonen].filter((sub) => !nachUid.has(sub)).length;
    const vertrauen = !(gemerktePersonen.size >= 3 && fehlen * 2 > gemerktePersonen.size);
    const ctx = {
      ak, nachUid, konten: stand.konten, bestaetigungen: stand.bestaetigungen, ablageGeaendert: false, gemeldet, rollback: e.rollback, umgehaengt,
    };
    // Der Admin, der diesen Dienst bestätigt hat: Signatur über meine Schlüssel selbst prüfen.
    // Das zeigt nur, dass dieser Schlüssel meine Schlüssel signiert hat (das kann jeder);
    // als Admin gilt er nur mit verankertem Schlüssel (adminsVerankern, N4).
    const ichAdmin = stand.konten.find((k) => k.id === stand.ich.vonKonto);
    if (ichAdmin && stand.ich.bestaetigungSignatur && K.bestaetigungPruefen(oeffentlichAus(ichAdmin), ich, B(stand.ich.bestaetigungSignatur), K.ZWECK_DIENST)) {
      ctx.dienstAdminKandidat = ichAdmin.id;
    }
    if (!vertrauen) {
      log.error(`Tresor-Dienst: ALARM – ${fehlen} von ${gemerktePersonen.size} gemerkten Personen fehlen in authentik – `
        + 'nichts getan (kein Wechsel, keine Freigabe), bis authentik wieder stimmt.');
      e.status = 'authentik_zweifel';
      return e;
    }

    await adminsVerankern(stand, ctx);
    if (ctx.ohneAnker) e.ohneAnker = true;
    if (ichAdmin && ctx.dienstAdminKandidat === ichAdmin.id && adminVerankert(ichAdmin)) ctx.dienstAdmin = ichAdmin.id;

    const schl = await meineSchluessel(ctx, new Map(stand.tresore.map((t) => [t.id, t.adGruppe.toLowerCase()])));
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
    // Höchste selbst signierte Version merkt der Dienst in der Ablage (dritte Prüfung): Ein
    // Server, der eine ältere Liste einspielt, bringt ihn nicht dazu, eine Version zu
    // signieren, die eine App schon höher gesehen hat.
    const hoechste = ablage.adminListeVersion || 0;
    if (altGut && alt.version >= hoechste && listeText(alt.admins) === listeText(admins)) {
      adminListeFehler = false;
      return false;
    }
    const version = Math.max(Number.isInteger(alt?.version) ? alt.version : 0, hoechste) + 1;
    const liste = { dienstKonto: kontoId, version, zeit: new Date().toISOString(), admins };
    const signatur = K.adminListeSignieren(konto, roh(liste));
    await api.put('/dienst/admin-liste', { ...liste, signatur: b64(signatur) });
    ablage.adminListeVersion = version;
    await ablageSpeichern();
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
