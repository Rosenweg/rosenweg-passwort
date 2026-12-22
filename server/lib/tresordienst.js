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
//     kein Wechsel, keine Freigabe, ALARM (bis «zweifel-bestaetigen» am Dienst).
// Erstzuordnung: Ein neues Konto ordnet der Dienst bei der ersten Freigabe dem sub zu,
// den der Admin mit dem Schlüssel bestätigt hat (Signatur über Konto-ID, Schlüssel UND
// sub, «kontoschluessel-bestaetigt2»); ab da gilt nur noch die gemerkte Zuordnung.
//
// Ergänzt in der fünften Prüfung 12/2026:
//   • Die AD-Gruppe gehört zur Ablage (tresore[id].gruppe): beim Einrichten gemerkt,
//     für ältere Ablagen einmalig aus dem verschlüsselten Tresornamen. Eine andere
//     Gruppe vom Server: ALARM, nichts tun. Gemerkte Gruppe fehlt in authentik: ALARM.
//   • Freigaben nur mit genau dem gemerkten Schlüssel (Version + Fingerabdruck);
//     ist der Wechsel gelungen, die Ablage aber nicht gespeichert: in diesem Lauf keine.
//   • Fremde Zugänge nur für Tresore, die der Dienst nicht kennt. Bei einem bekannten
//     wechselt nur er selbst den Schlüssel.
//   • Unlesbares verwirft er nur in kleinem Umfang und nie mit einem fremden Schlüssel.
//   • Alles, was ihn am Arbeiten hindert (nicht bestätigt, ohne Zugang, Tresor fehlt),
//     ist ein ALARM mit rotem Healthcheck – nie still.
//
// Ergänzt in der sechsten Prüfung 12/2026:
//   • Den sub eines Kontos nimmt der Dienst AUSSCHLIESSLICH aus seiner eigenen Ablage
//     (gemerkte Konten, Pins, Admin-Anker) oder aus einem von authentik signierten
//     ID-Token, dessen nonce genau dieses Konto und diese Schlüssel nennt (Bindung,
//     lib/bindung.js; JWKS holt der Dienst selbst bei authentik, Aussteller und Client
//     fest im Dienst). Der sub, den der Server zum Konto liefert, ist nur ein Hinweis:
//     weicht er vom Token ab, ALARM und nichts für dieses Konto. Ein unbekanntes Konto
//     ohne gültige Bindung bekommt nie Zugang und wird nie Admin (es wartet).
//   • Einen verankerten Admin-Schlüssel ersetzt nur «admin-verankern --ersetzen» am
//     Dienst, nie eine Bestätigung; ein abweichender Schlüssel ist ALARM, solange er besteht.
//   • Ein neuer Pin für eine Person mit Pin (Konto zurückgesetzt) ist ALARM, bis er am
//     Dienst quittiert ist («ersatz-quittieren»).
//   • Die Gruppe eines alten Tresors (ohne gemerkte Gruppe) übernimmt er aus dem
//     verschlüsselten Namen nur, wenn alle gemerkten Konten laut authentik in genau
//     dieser Gruppe sind; danach ALARM, bis «gruppe-bestaetigen» am Dienst.
//
// Ergänzt in 0.8.6 (Bindung nachfordern):
//   • Gemerkte Konten von vor 0.8.5 reichen die Bindung nach. Der Dienst prüft sie selbst: nennt
//     das Token den gemerkten sub, merkt er «Bindung bestätigt» (ablage.bindungen); nennt es einen
//     anderen, ALARM «sub_abweichend» (dauerhaft, bis «bindungen --quittieren»), und dieses Konto
//     bekommt keine neuen Zugänge. Der gemerkte sub ändert sich durch ein Token nie.
//   • Ein neuer Pin (Konto zurückgesetzt) ist still, wenn das neue Konto eine gültige Bindung mit
//     demselben sub hat UND ein verankerter Admin genau diese Schlüssel bestätigt hat; sonst ALARM
//     wie bisher. Admin-Anker ersetzt weiterhin nur «admin-verankern --ersetzen».
//
// Ergänzt in der siebten Prüfung 12/2026:
//   • Ersetzte Pins (Konto-ID + Schlüssel-Fingerabdruck) merkt sich der Dienst je sub
//     (ablage.ersetzt). Ein ersetztes Konto oder ein ersetzter Schlüssel bekommt nie wieder Zugang,
//     wird nie wieder angefragt und nie Admin; taucht es wieder auf: ALARM «pin_zurueck», bis am
//     Dienst quittiert («ersatz-quittieren»; danach bleibt es still gesperrt).
//   • Still ersetzt wird ein Pin nur, wenn die neue Bindung NACH der des alten Pins ausgestellt
//     wurde (iat in ablage.bindungen; ohne gemerktes iat: nach «seit» des alten Pins). Sonst ALARM.
//   • authentik (Benutzer/Gruppen, JWKS) nur über https: – http: nur mit AUTHENTIK_UNSICHER=1 und
//     dann dauerhaft ALARM «authentik_http».
//
// Ergänzt in der achten Prüfung 12/2026:
//   • Ein Widerruf (des Dienstes oder einer Bestätigung) gilt nur mit gültiger Signatur eines
//     verankerten Admins ('bestaetigung-widerruf' über Konto, Admin, Zeit und Schlüssel). Ein
//     gültiger Widerruf des Dienstes bleibt gemerkt (ablage.widerruf), bis eine gültige Rücknahme
//     mit späterer Zeit vorliegt – verschweigt ihn der Server danach: ALARM «widerruf_unterdrueckt».
//     Ohne gültige Signatur: ALARM «widerruf_ungueltig» (nicht gemerkt; ein abgelehnter Schlüssel
//     einer Person bleibt abgelehnt – das senkt nur ab).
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
const { BindungFehler } = require('./bindung');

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
 * Plausibilitätsgrenze beim Schlüsselwechsel (fünfte Prüfung, D): zu viel Unlesbares deutet auf
 * einen untergeschobenen Schlüssel hin – dann nichts verwerfen, abbrechen. Zu viel heisst: mehr
 * als 3 Stücke UND mehr als 10 % aller Stücke, oder eine Sorte mit mindestens 2 Stücken ganz
 * unlesbar. Ein einzelnes unlesbares Stück (P4-4) bleibt erlaubt. Gleich in der App
 * (app/lib/dienste/gruppen.dart, zuVielUnlesbar).
 * @param {Record<string, [number, number]>} jeSorte  Sorte → [unlesbar, gesamt]
 */
function zuVielUnlesbar(jeSorte) {
  let u = 0;
  let n = 0;
  for (const [a, b] of Object.values(jeSorte)) {
    u += a;
    n += b;
    if (b >= 2 && a === b) return true;
  }
  return u > 3 && u * 10 > n;
}

/** Wechsel bewusst abgebrochen (zu viel Unlesbares, fremder Schlüssel): ALARM. */
class WechselAbgebrochen extends Error {}

/** Lauf-Ergebnis mit einem Zustand, bei dem der Healthcheck rot sein muss? */
const alarmZustand = (e) => e.status === 'ablage_alarm' || e.status === 'authentik_zweifel' || Boolean(e.ohneAnker) || (e.alarme?.length ?? 0) > 0;

/** So viele Läufe nacheinander kann ein Anhang (404) nicht neu verschlüsselt werden, dann ALARM. */
const ANHANG_404_LAEUFE = 5;

/**
 * @param {object} o
 * @param {ReturnType<apiKlient>} o.api
 * @param {{stand: Function}|null} o.authentik  lib/authentik.js klient
 * @param {object} o.konto  Kontoschlüssel (krypto.kontoschluesselAus)
 * @param {string} o.kontoId
 * @param {string[]} o.adminGruppen  klein geschrieben
 * @param {{pruefen: Function}|null} o.bindung  lib/bindung.js bindungPruefer (JWKS direkt von authentik)
 */
function dienst({ api, authentik, bindung, konto, kontoId, adminGruppen, log = console, lokal = speicherStand(), dauerAlarme = [] }) {
  const ich = K.oeffentlich(konto, kontoId);
  let ablage = null;
  let ablageVersion = 0;
  /** Beim Laden ergänzt (siebte Prüfung, nachtragen) – im nächsten Lauf speichern. */
  let nachgetragen = false;
  let letzterStatus = '';
  /** Grund, warum der Dienst angehalten hat (Ablage leer/zurückgerollt), sonst null. */
  let alarm = null;
  /** Fehler beim Veröffentlichen der Admin-Liste schon gemeldet (Log nicht fluten). */
  let adminListeFehler = false;
  /** Admins, deren abweichenden Schlüssel der Dienst schon gemeldet hat (Log nicht fluten). */
  const gemeldet = new Set();
  /** Je Tresor: so viele Läufe nacheinander blieben Anhänge mit 404 offen (sechste Prüfung). */
  const anhang404 = new Map();
  const selbstAngefragt = (k, o) => {
    const f = ablage.anfragen[k.id];
    return Boolean(f && f.box === hex(o.box) && f.sign === hex(o.sign));
  };

  // ausgetreten (fünfte Prüfung): subs, die am Dienst mit «zweifel-bestaetigen» als ausgetreten
  // bestätigt wurden (fehlen in authentik) – zählen nicht mehr zum Zweifel.
  // quittieren (sechste Prüfung): Ereignisse, die ALARM bleiben, bis sie am Dienst quittiert sind
  // («gruppe:<tresor>» → gruppe-bestaetigen, «pin:<sub>» → ersatz-quittieren).
  // bindungen (0.8.6): je gemerktem Konto der Bindungsstand { sub, seit } (sub aus einem geprüften
  // ID-Token, gleich dem gemerkten) und am Dienst quittierte abweichende subs (quittiert: [sub]).
  // «sub:<konto>» in quittieren: nachgereichte Bindung nennt einen anderen sub als gemerkt.
  // ersetzt (siebte Prüfung): je sub die ersetzten Pins [{ kontoId, fp, zeit, quittiert? }] – nie wieder annehmen.
  // «zurueck:<sub>» in quittieren: ein ersetztes Konto/ein ersetzter Schlüssel ist wieder aufgetaucht.
  const ablageLeer = () => ({ v: 1, freigegeben: {}, admins: {}, anfragen: {}, tresore: {}, ausgetreten: {}, quittieren: {}, bindungen: {}, ersetzt: {} });
  /** Hat der Dienst schon etwas zu schützen (Tresore oder Freigaben)? */
  const ablageHatInhalt = () => Boolean(ablage && (Object.keys(ablage.tresore).length || Object.keys(ablage.freigegeben).length));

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
    nachgetragen = false;
    if (a.umschlag) {
      // Unlesbar = verändert: dann lieber nichts tun, als Schlüssel neu zu lernen.
      const j = K.ablageEntschluesseln(konto, kontoId, a.version, B(a.umschlag));
      ablage = {
        v: 1, freigegeben: j.freigegeben || {}, admins: j.admins || {}, anfragen: j.anfragen || {}, tresore: j.tresore || {},
        ausgetreten: j.ausgetreten || {}, adminListeVersion: j.adminListeVersion || 0, quittieren: j.quittieren || {},
        bindungen: j.bindungen || {}, ersetzt: j.ersetzt || {},
        // Achte Prüfung: gültiger Widerruf des Dienstes (bis zur gültigen Rücknahme).
        ...(j.widerruf ? { widerruf: j.widerruf } : {}),
      };
      // Siebte Prüfung: Ablage von vor 0.8.7 einmalig ergänzen (gleich beim Laden, damit jedes Speichern es enthält).
      nachgetragen = nachtragen(!j.ersetzt);
      if (!l || l.kontoId !== kontoId || l.version !== a.version) lokal.schreiben({ kontoId, version: a.version, hash: sha256(a.umschlag) });
    }
    return true;
  }

  async function ablageSpeichern() {
    const u = b64(K.ablageVerschluesseln(konto, kontoId, ablageVersion + 1, ablage));
    const r = await api.put('/konto/ablage', { basisVersion: ablageVersion, umschlag: u });
    ablageVersion = r.version;
    nachgetragen = false;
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

  /** Fingerabdruck eines Konto-Schlüsselpaars (box, sign als hex) für ablage.ersetzt. */
  const schluesselFp = (boxHex, signHex) => sha256(`rosenweg-pin|${boxHex}|${signHex}`);

  /**
   * Siebte Prüfung (P7-1): Ist Konto [id] mit Schlüsseln [o] ein ersetzter Pin (gleiche Konto-ID
   * oder gleicher Schlüssel)? Liefert { sub, x } (sub, dessen Pin es war) oder null.
   */
  function ersetztVon(id, o) {
    const fp = o ? schluesselFp(hex(o.box), hex(o.sign)) : null;
    for (const [sub, liste] of Object.entries(ablage.ersetzt)) {
      for (const x of liste) if (x.kontoId === id || (fp && x.fp === fp)) return { sub, x };
    }
    return null;
  }

  /** Einen ersetzten Pin merken (der alte Pin [p] von [sub]). */
  function ersetztMerken(sub, p, quelle) {
    const liste = (ablage.ersetzt[sub] ||= []);
    if (liste.some((x) => x.kontoId === p.kontoId && (!p.box || x.fp === schluesselFp(p.box, p.sign)))) return;
    liste.push({ kontoId: p.kontoId, ...(p.box ? { fp: schluesselFp(p.box, p.sign) } : {}), zeit: new Date().toISOString(), quelle });
  }

  /**
   * Ein ersetztes Konto ist wieder aufgetaucht: ALARM «pin_zurueck», dauerhaft (Ablage), bis am Dienst
   * quittiert. Danach nur noch einmal ins Log. Nie Zugang, nie Anfrage.
   */
  function zurueckMelden(id, { sub, x }, ctx) {
    if (x.quittiert) {
      if (!gemeldet.has(`zurueck-still:${id}`)) {
        log.warn(`Tresor-Dienst: Konto ${id} ist ein ersetzter Schlüssel von ${sub} (quittiert) – bleibt gesperrt`);
        gemeldet.add(`zurueck-still:${id}`);
      }
      return;
    }
    const schl = `zurueck:${sub}`;
    if (!ablage.quittieren[schl]) {
      ablage.quittieren[schl] = { alt: x.kontoId, konto: id, zeit: new Date().toISOString() };
      ctx.ablageGeaendert = true;
    }
    if (!ctx.alarme.includes(`pin_zurueck:${sub}`)) ctx.alarme.push(`pin_zurueck:${sub}`);
    if (!gemeldet.has(`quittieren:${schl}`)) {
      log.error(`Tresor-Dienst: ALARM – der Server liefert für ${sub} wieder ein ersetztes Konto bzw. einen ersetzten Schlüssel `
        + `(Konto ${id}, ersetzt war ${x.kontoId}) – kein Zugang, keine Anfrage. Spielt der Server einen alten Stand ein? `
        + 'Prüfen, dann «node tresor-dienst.js ersatz-quittieren» (das alte Konto bleibt gesperrt).');
      gemeldet.add(`quittieren:${schl}`);
    }
  }

  /**
   * Einmalig für Ablagen von vor 0.8.7 (ohne «ersetzt»): frühere Konten einer Person nachtragen –
   * gemerkte Konten eines Tresors bzw. bestätigte Bindungen, deren sub heute einen anderen Pin hat
   * (nur Konto-ID, den Schlüssel kennt der Dienst nicht mehr). Pins ohne «seit» bekommen jetzt.
   * true = Ablage geändert.
   */
  function nachtragen(ersetztFehlt) {
    let geaendert = false;
    if (ersetztFehlt) {
      const frueher = [];
      for (const g of Object.values(ablage.tresore)) for (const [id, sub] of Object.entries(g.konten || {})) frueher.push([id, sub]);
      for (const [id, b] of Object.entries(ablage.bindungen)) if (b?.sub) frueher.push([id, b.sub]);
      for (const [id, sub] of frueher) {
        const p = ablage.freigegeben[sub];
        if (p && p.kontoId !== id && ablage.admins[sub]?.kontoId !== id) ersetztMerken(sub, { kontoId: id }, 'nachgetragen');
      }
      geaendert = true;
    }
    for (const p of Object.values(ablage.freigegeben)) {
      if (!p.seit) {
        p.seit = new Date().toISOString();
        geaendert = true;
      }
    }
    return geaendert;
  }

  /**
   * Siebte Prüfung (P7-1 b): Ausstellung (iat, Sekunden) der Bindung des Pins [p] – gemerkt, sonst
   * «seit» des Pins (der Dienst hat ihn da gemerkt; eine neuere Bindung ist danach ausgestellt).
   */
  function pinZeit(p) {
    const iat = ablage.bindungen[p.kontoId]?.iat;
    if (typeof iat === 'number' && Number.isFinite(iat)) return iat;
    const seit = Date.parse(p.seit ?? '');
    return Number.isFinite(seit) ? seit / 1000 : Infinity;
  }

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
    ablage.tresore[tresorId] = {
      version, fp: fingerabdruck(tresorId, version, schl), konten: g?.konten ?? null, ersetzen: g?.ersetzen ?? false, ...(g?.gruppe ? { gruppe: g.gruppe } : {}),
    };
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
    if (ersetztVon(person.id, k)) return 'ersetzt';
    if (!b?.bestaetigt || b.widerrufen || !b.signatur || !b.vonKonto) return 'keine';
    const admin = ctx.konten.find((x) => x.id === b.vonKonto);
    if (!admin) return 'admin_unbekannt';
    if (admin.sub === person.sub || admin.id === person.id) return 'selbst';
    if (!istAdmin(admin, ctx)) return 'kein_admin';
    if (!adminVerankert(admin)) return 'admin_schluessel_neu';
    const f = ablage.anfragen[person.id];
    if (!f || f.box !== hex(k.box) || f.sign !== hex(k.sign)) return 'nicht_angefragt';
    // Fünfte Prüfung (Erstzuordnung): Die Bestätigung bindet den sub. Die alte Form (ohne sub)
    // gilt nur noch für ein Konto, das der Dienst selbst schon diesem sub zugeordnet hat.
    const ao = oeffentlichAus(admin);
    if (K.kontoBestaetigungPruefen(ao, k, person.sub, B(b.signatur))) return null;
    if (!K.bestaetigungPruefen(ao, k, B(b.signatur), K.ZWECK_KONTO)) return 'signatur';
    if (ctx.gemerktSub?.get(person.id) !== person.sub) return 'ohne_sub';
    return null;
  }

  /** Verankerter Admin-Schlüssel (Ablage, nie vom Server) des Kontos [id], sonst null. */
  function adminAnker(id) {
    const p = id && Object.values(ablage.admins).find((a) => a.kontoId === id);
    return p ? { kontoId: p.kontoId, box: Buffer.from(p.box, 'hex'), sign: Buffer.from(p.sign, 'hex') } : null;
  }

  /** Widerruf bzw. Rücknahme {vonKonto, zeit, signatur} über die Schlüssel [o]: von einem verankerten Admin signiert? */
  function widerrufGueltig(w, o, zweck = K.ZWECK_WIDERRUF) {
    const admin = w && adminAnker(w.vonKonto);
    return Boolean(admin && typeof w.zeit === 'string' && w.signatur && K.widerrufPruefen(admin, o, w.zeit, B(w.signatur), zweck));
  }

  /**
   * Achte Prüfung (A1): Ist der Dienst widerrufen? Nicht der Server allein entscheidet: Ein
   * Widerruf zählt nur mit gültiger Signatur eines verankerten Admins; dann merkt ihn der Dienst
   * (ablage.widerruf) und bleibt widerrufen, bis eine gültige Rücknahme mit späterer Zeit vorliegt
   * – auch wenn der Server ihn danach verschweigt (ALARM «widerruf_unterdrueckt»). Ein Widerruf
   * ohne gültige Signatur ist ALARM «widerruf_ungueltig»: Der Dienst tut dann nichts (der Server
   * lässt ihn ohnehin nicht), merkt ihn aber nicht als Widerruf.
   * Ergebnis: 'widerrufen' | 'widerruf_ungueltig' | null (kein Widerruf).
   */
  function widerrufStatus(d, e) {
    const gemerkt = ablage.widerruf?.kontoId === kontoId ? ablage.widerruf : null;
    if (d.widerrufen) {
      if (widerrufGueltig(d.widerruf, ich)) {
        if (gemerkt?.zeit !== d.widerruf.zeit) {
          ablage.widerruf = { kontoId, zeit: d.widerruf.zeit, von: d.widerruf.vonKonto, gesehen: new Date().toISOString() };
          e.ablageGeaendert = true;
        }
        return 'widerrufen';
      }
      e.alarme.push('widerruf_ungueltig');
      if (!gemeldet.has('(widerruf_ungueltig)')) {
        log.error('Tresor-Dienst: ALARM – der Server meldet den Dienst als widerrufen, aber ohne gültige Signatur eines verankerten '
          + `Admins (${d.widerruf?.vonKonto ? `angeblich Konto ${d.widerruf.vonKonto}` : 'unsigniert'}) – gilt nicht als Widerruf. `
          + 'Server prüfen; ein Admin kann mit der App gültig widerrufen.');
        gemeldet.add('(widerruf_ungueltig)');
      }
      return 'widerruf_ungueltig';
    }
    gemeldet.delete('(widerruf_ungueltig)');
    if (!gemerkt) return null;
    const z = d.zurueck;
    if (z && Date.parse(z.zeit) > Date.parse(gemerkt.zeit) && widerrufGueltig(z, ich, K.ZWECK_WIDERRUF_ZURUECK)) {
      delete ablage.widerruf;
      e.ablageGeaendert = true;
      log.log(`Tresor-Dienst: Widerruf vom ${gemerkt.zeit} zurückgenommen (Admin-Konto ${z.vonKonto}, ${z.zeit})`);
      return null;
    }
    e.alarme.push('widerruf_unterdrueckt');
    if (!gemeldet.has('(widerruf_unterdrueckt)')) {
      log.error(`Tresor-Dienst: ALARM – der Dienst wurde am ${gemerkt.zeit} gültig widerrufen (Admin-Konto ${gemerkt.von}); der Server `
        + 'meldet das nicht mehr, ohne gültige Rücknahme – der Dienst bleibt widerrufen.');
      gemeldet.add('(widerruf_unterdrueckt)');
    }
    return 'widerrufen';
  }

  /**
   * Achte Prüfung (A1): Abgelehnte Schlüssel von Personen (Widerruf einer Bestätigung) ohne gültige
   * Signatur melden. Wirkung bleibt «abgelehnt» (der Dienst fragt neu an) – das senkt nur ab, und
   * eine Bestätigung kann ein Server ohnehin zurückhalten.
   */
  function widerrufePersonenPruefen(stand, e) {
    for (const b of stand.bestaetigungen || []) {
      if (!b.widerrufen) continue;
      const k = stand.konten.find((x) => x.id === b.kontoId);
      if (k && widerrufGueltig(b.widerruf, oeffentlichAus(k))) continue;
      e.alarme.push(`widerruf_ungueltig:${b.kontoId}`);
      if (!gemeldet.has(`widerruf:${b.kontoId}:${b.widerrufen}`)) {
        log.error(`Tresor-Dienst: ALARM – Ablehnung des Schlüssels von Konto ${b.kontoId} ohne gültige Signatur eines verankerten Admins `
          + '– der Dienst fragt neu an; Server prüfen.');
        gemeldet.add(`widerruf:${b.kontoId}:${b.widerrufen}`);
      }
    }
  }

  /** Beim Server um eine Bestätigung bitten und sich selbst merken, für welche Schlüssel und wann. */
  async function anfragen(k, o, grund, erneut, ctx) {
    // Siebte Prüfung: für ersetzte Konten/Schlüssel nie wieder anfragen.
    const zr = ersetztVon(k.id, o);
    if (zr) return zurueckMelden(k.id, zr, ctx);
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
    // Nur Konten mit sub aus der eigenen Ablage oder aus einer gültigen Bindung (ctx.konten).
    for (const k of ctx.konten) {
      if (ctx.umgehaengt.has(k.id) || ctx.abweichend?.has(k.id) || !istAdmin(k, ctx)) continue;
      const o = oeffentlichAus(k);
      const p = ablage.admins[k.sub];
      if (p && gleicherPin(p, o)) continue;
      try {
        K.oeffentlichePruefen(o);
      } catch {
        continue;
      }
      if (p) {
        // Sechste Prüfung: Einen verankerten Admin-Schlüssel ersetzt nie eine Bestätigung, nur
        // «admin-verankern --ersetzen» am Dienst. Solange der Server einen anderen liefert: ALARM.
        if (!ctx.gemeldet.has(`admin:${k.sub}`)) {
          log.error(`Tresor-Dienst: ALARM – der Server liefert für Admin ${k.name} (${k.sub}) ein anderes Konto/einen anderen Schlüssel `
            + `(Konto ${k.id}) als verankert (Konto ${p.kontoId}) – nicht übernommen. Ist das Konto zurückgesetzt: am Dienst `
            + `«node tresor-dienst.js admin-verankern ${k.id} --ersetzen» (Prüfcode vergleichen).`);
          ctx.gemeldet.add(`admin:${k.sub}`);
        }
        ctx.alarme.push(`admin_schluessel_abweichend:${k.sub}`);
        continue;
      }
      const b = ctx.bestaetigungen.find((x) => x.kontoId === k.id);
      const warum = bestaetigungGueltig(b, o, k, ctx);
      if (!warum) {
        ablage.admins[k.sub] = { ...pin(o), seit: new Date().toISOString(), quelle: 'bestaetigt', von: b.vonKonto };
        bindungMerken(k);
        delete ablage.anfragen[k.id];
        ctx.ablageGeaendert = true;
        log.log(`Tresor-Dienst: Admin-Schlüssel von ${k.name} (${k.id}) verankert (bestätigt durch ${b.vonKonto})`);
        continue;
      }
      const grund = 'admin_neu';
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
            ctx.alarme.push(`fremder_zugang:${t.id}`);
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
      // Fünfte Prüfung (D): Einen Tresor, den der Dienst kennt, wechselt nur er selbst. Ein fremder
      // Zugang mit anderer Version oder anderem Schlüssel ist ein untergeschobener Schlüssel –
      // nie annehmen (sonst hielte er alles Echte für «unlesbar»).
      if (fremd && g) {
        log.error(`Tresor-Dienst: ALARM – Zugang zu ${t.id} von Konto ${z.vonKonto} mit einem anderen Schlüssel (Version ${z.version}) `
          + `als gemerkt (Version ${g.version}) – nicht angenommen. Verwaltete Tresore wechselt nur der Dienst.`);
        ctx.alarme.push(`fremder_schluessel:${t.id}`);
        schluessel.fill(0);
        continue;
      }
      if (g && !gleich && z.version <= g.version) {
        log.error(`Tresor-Dienst: ALARM – Zugang zu ${t.id} mit ${z.version < g.version ? `älterer Version ${z.version} (gemerkt ${g.version})` : `anderem Schlüssel als gemerkt (Version ${z.version})`}`
          + ' – nicht angenommen; der Server spielt einen alten Stand ein.');
        ctx.rollback.push(t.id);
        ctx.alarme.push(`rollback:${t.id}`);
        schluessel.fill(0);
        continue;
      }
      if (!fremd) schluesselMerken(t.id, z.version, schluessel, ctx);
      schl.set(t.id, { version: z.version, fremd, schluessel, name: t.name });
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
  async function schluesselWechseln(t, alt, ctx, { mitEntfernten = false, gruppe }) {
    const { tresore } = await api.get('/dienst/stand');
    const aktuell = tresore.find((x) => x.id === t.id);
    if (!aktuell || aktuell.schluesselVersion !== alt.version) {
      // Nie still (fünfte Prüfung): Der Wechsel war nötig, der Server meldet etwas anderes.
      log.error(`Tresor-Dienst: Schlüsselwechsel von «${t.adGruppe}» nicht möglich: der Server meldet `
        + `${aktuell ? `Version ${aktuell.schluesselVersion}` : 'den Tresor nicht mehr'}, der Dienst hat Version ${alt.version}`
        + `${mitEntfernten ? ' – nach einem Austritt (ALARM)' : ''}`);
      if (mitEntfernten) ctx.alarme.push(`wechsel_version:${t.id}`);
      return null;
    }
    const neuV = alt.version + 1;
    const neu = K.neuerSchluessel();
    const verwerfen = { eintraege: [], verlauf: [], anhaenge: [] };
    const unlesbar = [];
    const zaehler = { eintraege: [0, 0], verlauf: [0, 0], anhaenge: [0, 0] };
    // Nur Krypto-Fehler heissen «unlesbar»; alles andere bricht ab.
    const lesbar = (f, was, sorte) => {
      zaehler[sorte][1]++;
      try {
        return f();
      } catch (e) {
        if (!(e instanceof K.KryptoFehler)) throw e;
        zaehler[sorte][0]++;
        unlesbar.push(`${was} (${e.message})`);
        return null;
      }
    };
    const umschluesseln = (eintragId, umschlag) => b64(K.eintragUmschluesseln({
      tresorId: t.id, eintragId, alt: alt.schluessel, altVersion: alt.version, neu, neuVersion: neuV, umschlag: B(umschlag),
    }));
    // Die Schlüsselversion, die der Server nennt, zählt nicht: entscheidend ist, ob es sich öffnen lässt.
    const { eintraege } = await api.get(`/tresore/${t.id}/eintraege?seit=0`);
    const umgeschluesselt = eintraege.map((e) => {
      let u = lesbar(() => umschluesseln(e.id, e.umschlag), `Eintrag ${e.id}`, 'eintraege');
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
      const u = lesbar(() => umschluesseln(f.eintragId, f.umschlag), `Fassung ${f.version} von Eintrag ${f.eintragId}`, 'verlauf');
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
      })), `Kopf von Anhang ${a.id} (Eintrag ${a.eintragId})`, 'anhaenge');
      if (kopf === null) verwerfen.anhaenge.push(a.id);
      else koepfe.push({ id: a.id, kopf });
    }
    // Fünfte Prüfung (D): Mit einem fremden Schlüssel nie etwas verwerfen, und auch sonst nur in
    // kleinem Umfang – viel Unlesbares heisst eher «falscher Schlüssel» als «Müll eines Insiders».
    if (unlesbar.length && (alt.fremd || zuVielUnlesbar(zaehler))) {
      const n = Object.values(zaehler).reduce((x, [, b]) => x + b, 0);
      throw new WechselAbgebrochen(`ALARM – ${unlesbar.length} von ${n} Stücken sind mit dem Schlüssel Version ${alt.version} `
        + `${alt.fremd ? '(von einem Mitglied ausgestellt) ' : ''}nicht lesbar – Wechsel abgebrochen, nichts verworfen. `
        + `Das deutet auf einen untergeschobenen Schlüssel hin. Zuerst: ${unlesbar.slice(0, 3).join('; ')}`);
    }
    for (const x of unlesbar) log.error(`Tresor-Dienst: «${t.adGruppe}»: ${x} ist mit dem Schlüssel Version ${alt.version} nicht lesbar – wird beim Wechsel verworfen`);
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
          ctx.alarme.push(`aktiv_ohne_gruppe:${t.id}`);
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
      version: neuV, fp: fingerabdruck(t.id, neuV, neu), konten: empfaenger, ersetzen: Boolean(mitEntfernten || vorher?.ersetzen), gruppe,
    };
    ctx.ablageGeaendert = true;
    // Die Ausgelassenen warten jetzt (für den Rest dieses Laufs).
    for (const m of t.mitglieder) if (ausgelassen.includes(m.kontoId)) m.status = 'ausstehend';
    // Fünfte Prüfung (C): Der Wechsel beim Server ist gelungen – ab hier gilt der neue Schlüssel,
    // auch wenn das Speichern der Ablage scheitert (dann in diesem Lauf keine Freigaben; der Lauf
    // versucht am Ende nochmals zu speichern).
    let gespeichert = true;
    try {
      await ablageSpeichern();
      ctx.ablageGeaendert = false;
    } catch (f) {
      gespeichert = false;
      log.error(`Tresor-Dienst: ALARM – Schlüssel von «${t.adGruppe}» gewechselt (Version ${neuV}), aber die Ablage ist nicht `
        + `gespeichert (${f.message}) – in diesem Tresor in diesem Lauf keine Freigaben.`);
    }
    return { version: neuV, schluessel: neu, ausgelassen, gespeichert };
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
    let weg404 = 0;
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
          weg404++;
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
    // Sechste Prüfung: Bleibt ein Anhang Lauf für Lauf «nicht gefunden», ist das nicht mehr Zufall
    // (Server verweigert das Ersetzen?) – nach ANHANG_404_LAEUFE Läufen ALARM, solange es so bleibt.
    if (weg404) {
      const z = (anhang404.get(t.id) ?? 0) + 1;
      anhang404.set(t.id, z);
      if (z >= ANHANG_404_LAEUFE) {
        log.error(`Tresor-Dienst: ALARM – in «${t.adGruppe}» lassen sich ${weg404} Anhänge seit ${z} Läufen nicht neu verschlüsseln `
          + '(Server: nicht gefunden) – ein Entfernter kann sie weiter öffnen.');
        ctx.alarme.push(`anhaenge_404:${t.id}`);
      }
    } else {
      anhang404.delete(t.id);
    }
    const g = ablage.tresore[t.id];
    if (g?.ersetzen && !offen) {
      g.ersetzen = false;
      ctx.ablageGeaendert = true;
    }
    return n;
  }

  /** Einen verwalteten Tresor abgleichen. */
  async function tresorAbgleichen(t, schl, ctx, e) {
    const serverGruppe = t.adGruppe.toLowerCase();
    let g = ablage.tresore[t.id];
    // Fünfte Prüfung (A): Die Gruppe eines bekannten Tresors kommt aus der Ablage, nie vom Server.
    if (g?.gruppe && g.gruppe !== serverGruppe) {
      log.error(`Tresor-Dienst: ALARM – der Server meldet Tresor ${t.id} mit AD-Gruppe «${t.adGruppe}», gemerkt ist «${g.gruppe}» – nichts getan`);
      e.alarme.push(`gruppe_abweichend:${t.id}`);
      return;
    }
    let s = schl.get(t.id);
    if (!t.eingerichtet) {
      if (g) {
        // D2: Den Tresor gibt es schon (gemerkt) – der Server tut, als wäre er neu.
        log.error(`Tresor-Dienst: ALARM – Server meldet «${t.adGruppe}» als nicht eingerichtet, der Dienst hat dort schon Version ${g.version} – nichts getan`);
        e.ohneZugang.push(t.adGruppe);
        e.alarme.push(`nicht_eingerichtet:${t.id}`);
        return;
      }
      if (!ctx.ak.gruppen.has(serverGruppe)) {
        log.warn(`Tresor-Dienst: AD-Gruppe «${t.adGruppe}» gibt es in authentik nicht – neuer Tresor nicht eingerichtet`);
        e.uebersprungen.push(t.adGruppe);
        return;
      }
      s = await einrichten(t);
      ablage.tresore[t.id] = { version: 1, fp: fingerabdruck(t.id, 1, s.schluessel), konten: {}, ersetzen: false, gruppe: serverGruppe };
      g = ablage.tresore[t.id];
      ctx.ablageGeaendert = true;
      e.eingerichtet++;
    }
    if (!s) {
      e.ohneZugang.push(t.adGruppe);
      if (g) {
        // Fünfte Prüfung (F): Ohne Zugang kann der Dienst nichts tun – nie still, Austritte nennen.
        const weg = g.gruppe ? Object.entries(g.konten || {}).filter(([id, sub]) => !inGruppe(sub, g.gruppe, ctx) || ctx.umgehaengt.has(id)) : [];
        log.error(`Tresor-Dienst: ALARM – kein gültiger Zugang zu «${g.gruppe ?? t.adGruppe}» (${t.id}), gemerkt ist Version ${g.version} – `
          + `keine Freigaben, kein Schlüsselwechsel${weg.length ? `; offene Austritte: ${weg.map(([id, sub]) => `${sub} (${id})`).join(', ')}` : ''}`);
        e.alarme.push(`ohne_zugang:${t.id}`);
        if (weg.length) e.wechselOffen.push(t.adGruppe);
      }
      return;
    }
    if (g && !g.gruppe) {
      // Ablage von vor der fünften Prüfung: Gruppe einmalig aus dem verschlüsselten Tresornamen
      // (der Dienst hat ihn beim Einrichten und bei jedem Wechsel mit der Gruppe geschrieben).
      let name = null;
      try {
        name = s.name ? K.tresornameEntschluesseln(s.schluessel, t.id, s.version, B(s.name)) : null;
      } catch (f) {
        if (!(f instanceof K.KryptoFehler)) throw f;
      }
      // Sechste Prüfung (S2): Den Namen kann jedes Mitglied mit Schlüssel schreiben, die Gruppe meldet
      // der Server. Übernehmen nur, wenn zusätzlich alle gemerkten Konten dieses Tresors laut authentik
      // (gemerkter sub) in genau dieser Gruppe sind – sonst wäre es ein Umhängen in eine andere Gruppe.
      const gemerkte = Object.entries(g.konten || {});
      const draussen = gemerkte.filter(([id, sub]) => ctx.umgehaengt.has(id) || !inGruppe(sub, serverGruppe, ctx));
      if (name === null || name.toLowerCase() !== serverGruppe || !gemerkte.length || draussen.length) {
        log.error(`Tresor-Dienst: ALARM – AD-Gruppe von Tresor ${t.id} nicht eindeutig: Server «${t.adGruppe}», `
          + `verschlüsselter Name ${name === null ? 'unlesbar' : `«${name}»`}, `
          + `${!gemerkte.length ? 'keine gemerkten Konten' : `${draussen.length} von ${gemerkte.length} gemerkten Konten laut authentik nicht in «${serverGruppe}»`}`
          + ` – nichts getan. Am Dienst prüfen: «node tresor-dienst.js gruppe-bestaetigen ${t.id}»`);
        e.alarme.push(`gruppe_unklar:${t.id}`);
        return;
      }
      g.gruppe = serverGruppe;
      ablage.quittieren[`gruppe:${t.id}`] = { gruppe: serverGruppe, zeit: new Date().toISOString() };
      ctx.ablageGeaendert = true;
      log.error(`Tresor-Dienst: ALARM – AD-Gruppe «${name}» für Tresor ${t.id} aus dem verschlüsselten Tresornamen übernommen (gemerkt). `
        + `Bitte am Dienst prüfen und quittieren: «node tresor-dienst.js gruppe-bestaetigen ${t.id}»`);
      e.alarme.push(`gruppe_uebernommen:${t.id}`);
    }
    // Bekannt: die gemerkte Gruppe. Unbekannt (fremder Zugang nach neuem Dienstschlüssel): die
    // des Servers, gemerkt ab dem Wechsel.
    const gruppe = g?.gruppe ?? serverGruppe;
    if (!ctx.ak.gruppen.has(gruppe)) {
      if (g) {
        log.error(`Tresor-Dienst: ALARM – die gemerkte AD-Gruppe «${gruppe}» gibt es in authentik nicht (mehr) – nichts getan (Zweifel an authentik)`);
        e.alarme.push(`gruppe_fehlt:${t.id}`);
      } else {
        log.warn(`Tresor-Dienst: AD-Gruppe «${t.adGruppe}» gibt es in authentik nicht – übersprungen`);
        e.uebersprungen.push(t.adGruppe);
      }
      return;
    }
    // Wer laut authentik in der Gruppe ist (für neue Freigaben; Konten, die der Server unter einem
    // anderen sub führt als gemerkt, nie).
    const soll = ctx.konten.filter((k) => !ctx.umgehaengt.has(k.id) && inGruppe(k.sub, gruppe, ctx));
    const sollIds = new Set(soll.map((k) => k.id));
    // Sechste Prüfung: Konten ohne gültige Bindung (sub nur vom Server) warten, wenn der Server-sub
    // laut authentik in der Gruppe ist – kein Zugang, keine Zuordnung, aber auch kein Hinauswerfen.
    const ohneBindung = [...ctx.ungebunden.values()].filter((k) => inGruppe(k.sub, gruppe, ctx));
    const ohneBindungIds = new Set(ohneBindung.map((k) => k.id));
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
    let ohneFreigaben = false;
    const wechseln = async (mitEntfernten) => {
      try {
        const neu = await schluesselWechseln(t, s, ctx, { mitEntfernten, gruppe });
        if (neu) {
          e.gewechselt++;
          t.wechselNoetig = false;
          t.schluesselVersion = neu.version;
          s = neu;
          if (!neu.gespeichert) {
            ohneFreigaben = true;
            e.alarme.push(`ablage_nicht_gespeichert:${t.id}`);
          }
        }
        return neu;
      } catch (f) {
        if (f instanceof WechselAbgebrochen) {
          log.error(`Tresor-Dienst: «${t.adGruppe}»: ${f.message}`);
          e.alarme.push(`wechsel_abgebrochen:${t.id}`);
        } else {
          log.error(`Tresor-Dienst: Schlüsselwechsel von «${t.adGruppe}» gescheitert: ${f.message}`);
        }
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
      if (ohneBindungIds.has(m.kontoId) && m.status !== 'aktiv') continue;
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
        e.alarme.push(`austritt_verschwiegen:${t.id}`);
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
      log.error(`Tresor-Dienst: ALARM – «${t.adGruppe}»: Schlüsselwechsel nach Austritt offen – keine neuen Zugänge`);
      e.wechselOffen.push(t.adGruppe);
      e.alarme.push(`wechsel_offen:${t.id}`);
    } else if (ohneFreigaben) {
      e.wechselOffen.push(t.adGruppe);
    } else if (!g || s.fremd || s.version !== g.version || fingerabdruck(t.id, s.version, s.schluessel) !== g.fp) {
      // Fünfte Prüfung (C): Freigeben nur mit genau dem Schlüssel, den die Ablage als aktuell führt.
      log.error(`Tresor-Dienst: ALARM – «${t.adGruppe}»: Schlüssel Version ${s.version} ist nicht der gemerkte `
        + `(${g ? `Version ${g.version}` : 'keiner'}) – keine Freigaben`);
      e.alarme.push(`schluessel_ungemerkt:${t.id}`);
    } else {
      await freigeben(t, s, soll, ctx, e);
      await ohneBindungWarten(t, ohneBindung, ctx, e);
    }
    // Nach dem Entfernen: Anhänge mit neuem Dateischlüssel (auch eine unterbrochene Runde fortsetzen).
    if (s && !s.fremd && g && (t.anhaengeNeuVerschluesseln > 0 || g.ersetzen)) e.neuVerschluesselt += await anhaengeNeuVerschluesseln(t, s, ctx);
  }

  /** AD-Mitglieder mit Konto freigeben (oder eine Bestätigung anfragen). */
  async function freigeben(t, s, soll, ctx, e) {
    const mitglied = new Map(t.mitglieder.map((m) => [m.kontoId, m]));
    for (const k of soll) {
      const m = mitglied.get(k.id);
      if (m?.status === 'aktiv') continue;
      // 0.8.6: Nachgereichte Bindung nennt einen anderen sub (ALARM sub_abweichend): nichts Neues,
      // aber auch kein Austritt (bestehende Zugänge bleiben) – das entscheidet ein Admin am Dienst.
      if (ctx.abweichend?.has(k.id)) {
        e.wartet.push(k.name);
        continue;
      }
      const o = oeffentlichAus(k);
      try {
        K.oeffentlichePruefen(o);
      } catch {
        log.error(`Tresor-Dienst: Konto ${k.id} mit ungültiger Selbstsignatur – nicht freigegeben`);
        continue;
      }
      const p = ablage.freigegeben[k.sub];
      // Siebte Prüfung (P7-1 a): Ein ersetztes Konto/ein ersetzter Schlüssel nie wieder – ALARM, keine Anfrage.
      const zr = p && gleicherPin(p, o) ? null : ersetztVon(k.id, o);
      if (zr) {
        zurueckMelden(k.id, zr, ctx);
        e.wartet.push(k.name);
        continue;
      }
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
        if (p && p.kontoId !== k.id && b?.bestaetigt && !b.widerrufen && (warum === 'ohne_sub' || warum === 'signatur')) {
          // Fünfte Prüfung: Ein neues Konto für eine Person mit Pin nur mit sub-gebundener Bestätigung.
          // Sechste Prüfung: ALARM, solange der Zustand besteht (Log nur einmal).
          if (!ctx.gemeldet.has(`pin:${k.id}`)) {
            log.error(`Tresor-Dienst: ALARM – das bestätigte Konto ${k.id} gehört laut Bindung der Person ${k.sub}, für die schon `
              + `Konto ${p.kontoId} gemerkt ist; die Bestätigung bindet diesen sub nicht – nicht übernommen, neu angefragt.`);
            ctx.gemeldet.add(`pin:${k.id}`);
          }
          e.alarme.push(`pin_ohne_sub:${k.id}`);
        }
        e.wartet.push(k.name);
        continue;
      }
      const grund = p && gleicherPin(p, o) ? 'ad_gruppe' : 'bestaetigt';
      if (p && !gleicherPin(p, o)) {
        // 0.8.6: Zurücksetzen ohne Aufwand am Dienst – kein ALARM, wenn das neue Konto eine gültige
        // Bindung (nonce = neues Konto + neue Schlüssel) mit demselben sub wie der Pin hat UND ein
        // verankerter Admin genau diese Schlüssel bestätigt hat. Sonst (z. B. nur der Admin, der den
        // Dienst bestätigt hat, ohne Bestätigung): ALARM, bis am Dienst quittiert («ersatz-quittieren»).
        // Siebte Prüfung (P7-1 b): still nur mit einer Bindung, die NACH der des alten Pins ausgestellt
        // ist (sonst könnte der Server ein älteres Konto samt alter Bestätigung wieder einspielen).
        const b = ctx.bestaetigungen.find((x) => x.kontoId === k.id);
        const neuer = typeof k.gebunden?.iat === 'number' && k.gebunden.iat > pinZeit(p);
        if (k.gebunden?.sub === k.sub && neuer && b && !bestaetigungGueltig(b, o, k, ctx)) {
          log.log(`Tresor-Dienst: Schlüssel von ${k.gebunden.benutzername ?? k.name} (${k.sub}) ersetzt: Konto ${p.kontoId} → ${k.id} `
            + `(Bindung durch authentik mit demselben sub, neuer als die alte, bestätigt durch ${b.vonKonto})`);
        } else {
          log.error(`Tresor-Dienst: ALARM – Schlüssel von ${k.name} (${k.sub}) ersetzt: Konto ${p.kontoId} → ${k.id} `
            + `(${k.gebunden?.sub === k.sub && !neuer ? 'Bindung nicht neuer als die des alten Kontos' : 'ohne Bindung mit demselben sub und Bestätigung eines Admins'}). `
            + 'Prüfen und quittieren: «node tresor-dienst.js ersatz-quittieren»');
          ablage.quittieren[`pin:${k.sub}`] = { alt: p.kontoId, neu: k.id, zeit: new Date().toISOString() };
          e.alarme.push(`pin_ersetzt:${k.sub}`);
        }
        ersetztMerken(k.sub, p, 'zurueckgesetzt');
      }
      const z = K.zugangErstellen({ tresorId: t.id, version: s.version, schluessel: s.schluessel, fuer: o, von: konto });
      await api.post(`/dienst/tresore/${t.id}/mitglieder`, {
        kontoId: k.id, grund, zugang: { versiegelt: b64(z.versiegelt), signatur: b64(z.signatur), bindung: b64(z.bindung) },
      });
      if (!p || !gleicherPin(p, o)) ablage.freigegeben[k.sub] = { ...pin(o), seit: new Date().toISOString() };
      ablage.tresore[t.id].konten[k.id] = k.sub;
      bindungMerken(k);
      delete ablage.anfragen[k.id];
      ctx.ablageGeaendert = true;
      e.freigegeben++;
    }
  }

  /**
   * Sechste Prüfung: Konten ohne gültige Bindung (unbekannt, kein gültiges Token), deren Server-sub
   * laut authentik in der Gruppe ist: als wartend führen und eine Bestätigung anfragen, damit die
   * Admins sie sehen («App aktualisieren und neu anmelden»). Zugang erst mit Bindung.
   */
  async function ohneBindungWarten(t, liste, ctx, e) {
    const mitglied = new Map(t.mitglieder.map((m) => [m.kontoId, m]));
    for (const k of liste) {
      const m = mitglied.get(k.id);
      if (m?.status === 'aktiv') continue;
      const o = oeffentlichAus(k);
      try {
        K.oeffentlichePruefen(o);
      } catch {
        continue;
      }
      const zr = ersetztVon(k.id, o);
      if (zr) {
        zurueckMelden(k.id, zr, ctx);
        continue;
      }
      const b = ctx.bestaetigungen.find((x) => x.kontoId === k.id);
      // Eine Bestätigung ohne Bindung ist gefälscht oder von vor 0.8.5 (Server-sub): neu anfragen.
      if (!ctx.ohneAnker && (!b || b.widerrufen || b.bestaetigt || !selbstAngefragt(k, o))) await anfragen(k, o, 'neues_mitglied', Boolean(b), ctx);
      if (!m) await api.post(`/dienst/tresore/${t.id}/mitglieder`, { kontoId: k.id, grund: 'neues_mitglied' });
      if (!e.ohneBindung.includes(k.name)) e.ohneBindung.push(k.name);
    }
  }

  /**
   * Zuordnung Konto → sub, wie der Dienst sie sich gemerkt hat (nur aus der eigenen Ablage), und
   * die gemerkten Personen, die laut authentik fehlen (ohne die mit «zweifel-bestaetigen» als
   * ausgetreten bestätigten).
   */
  function gemerktePersonen(nachUid) {
    const gemerktSub = new Map();
    const merke = (id, sub) => {
      if (!gemerktSub.has(id)) gemerktSub.set(id, sub);
      else if (gemerktSub.get(id) !== sub) gemerktSub.set(id, null); // widersprüchlich: passt zu keinem sub
    };
    for (const [sub, p] of Object.entries(ablage.freigegeben)) merke(p.kontoId, sub);
    for (const g of Object.values(ablage.tresore)) for (const [id, sub] of Object.entries(g.konten || {})) merke(id, sub);
    const personen = new Set([...gemerktSub.values()].filter(Boolean));
    const fehlen = [...personen].filter((sub) => !nachUid.has(sub) && !ablage.ausgetreten[sub]);
    const zaehlen = [...personen].filter((sub) => !ablage.ausgetreten[sub] || nachUid.has(sub));
    return { gemerktSub, personen, fehlen, zaehlen };
  }

  /**
   * 0.8.6: Bindung [k.gebunden] (geprüftes Token, sub = gemerkter bzw. neu zugeordneter sub) als
   * bestätigt merken. true = Ablage geändert.
   */
  function bindungMerken(k) {
    if (!k?.gebunden || k.gebunden.sub !== k.sub) return false;
    const alt = ablage.bindungen[k.id];
    // Siebte Prüfung: iat mitführen (nur steigend) – ordnet Bindungen beim stillen Ersetzen.
    const iatNeu = typeof k.gebunden.iat === 'number' && Number.isFinite(k.gebunden.iat) ? k.gebunden.iat : null;
    const iat = Math.max(alt?.sub === k.sub && typeof alt.iat === 'number' ? alt.iat : -Infinity, iatNeu ?? -Infinity);
    if (alt?.sub === k.sub && (iatNeu === null || alt.iat === iat)) return false;
    ablage.bindungen[k.id] = {
      ...(alt ?? {}), sub: k.sub, seit: alt?.sub === k.sub ? alt.seit : new Date().toISOString(), ...(Number.isFinite(iat) ? { iat } : {}),
    };
    return true;
  }

  /**
   * 0.8.6: Bindung eines gemerkten Kontos (sub aus der Ablage = Server-sub) prüfen. Liefert die
   * Angaben aus dem Token, wenn es gültig ist und den gemerkten sub nennt, sonst null.
   * Abweichender sub: ALARM «sub_abweichend», dauerhaft in der Ablage (quittieren «sub:<konto>»).
   */
  async function gemerkteBindungPruefen(k, e) {
    let info;
    try {
      info = await bindung.pruefen(k.bindung, { kontoId: k.id, box: B(k.boxPublic), sign: B(k.signPublic) });
    } catch (f) {
      if (!(f instanceof BindungFehler)) throw f;
      if (f.netz) {
        if (!e.alarme.includes('jwks')) {
          log.error(`Tresor-Dienst: ALARM – Schlüssel von authentik (JWKS) nicht abrufbar (${f.message}) – keine neuen Zuordnungen`);
          e.alarme.push('jwks');
        }
        return null;
      }
      // Für ein gemerktes Konto ändert ein ungültiges Token nichts (Zugang über den Pin), aber es
      // ist nie still.
      e.alarme.push(`bindung_ungueltig:${k.id}`);
      if (!gemeldet.has(`bindung:${k.id}:${f.message}`)) {
        log.error(`Tresor-Dienst: ALARM – die nachgereichte Bindung des gemerkten Kontos ${k.id} (${k.name}) ist ungültig (${f.message})`);
        gemeldet.add(`bindung:${k.id}:${f.message}`);
      }
      return null;
    }
    const merk = ablage.bindungen[k.id];
    if (info.sub === k.sub) {
      if (bindungMerken({ ...k, gebunden: info })) e.ablageGeaendert = true;
      if (merk?.sub !== k.sub) {
        log.log(`Tresor-Dienst: Bindung von Konto ${k.id} (${info.benutzername ?? k.name}) bestätigt – sub ${k.sub} wie gemerkt`);
      }
      return info;
    }
    if (merk?.quittiert?.includes(info.sub)) return null;
    const schl = `sub:${k.id}`;
    if (!ablage.quittieren[schl]) {
      ablage.quittieren[schl] = {
        gemerkt: k.sub, laut: info.sub, name: info.name, benutzername: info.benutzername, email: info.email, zeit: new Date().toISOString(),
      };
      e.ablageGeaendert = true;
      log.error(`Tresor-Dienst: ALARM – die nachgereichte Bindung von Konto ${k.id} nennt sub «${info.sub}» `
        + `(${info.benutzername ?? info.name ?? '?'}), gemerkt ist «${k.sub}» – keine neuen Zugänge für dieses Konto, `
        + 'bis am Dienst geprüft («node tresor-dienst.js bindungen --quittieren»).');
      gemeldet.add(`quittieren:${schl}`);
    }
    return null;
  }

  /**
   * 0.8.6: Gemerkte Konten (Pins, Konten der Tresore, Admin-Anker) mit Bindungsstand.
   * [serverKonten]: Konten beim Server (server = noch vorhanden, bindungBeimServer = Token liegt dort).
   */
  function gemerkteKonten(gemerktSub, serverKonten) {
    const server = new Map(serverKonten.map((k) => [k.id, k]));
    const liste = new Map();
    const eintrag = (id, sub) => {
      if (!liste.has(id)) {
        const b = ablage.bindungen[id];
        liste.set(id, {
          kontoId: id, sub, pin: false, admin: false, tresore: 0, server: server.has(id), bindungBeimServer: Boolean(server.get(id)?.bindung),
          bestaetigt: Boolean(sub && b?.sub === sub), seit: b?.sub === sub ? b.seit : null, abweichend: ablage.quittieren[`sub:${id}`] ?? null,
        });
      }
      return liste.get(id);
    };
    for (const [id, sub] of gemerktSub) eintrag(id, sub);
    for (const [sub, p] of Object.entries(ablage.freigegeben)) if (p.kontoId) eintrag(p.kontoId, gemerktSub.get(p.kontoId) ?? sub).pin = true;
    for (const [sub, p] of Object.entries(ablage.admins)) eintrag(p.kontoId, gemerktSub.get(p.kontoId) ?? sub).admin = true;
    for (const g of Object.values(ablage.tresore)) for (const id of Object.keys(g.konten || {})) if (liste.has(id)) liste.get(id).tresore++;
    return [...liste.values()];
  }

  /** 0.8.6: Konten mit offener Abweichung (nachgereichte Bindung nennt einen anderen sub). */
  const bindungAbweichend = () => new Set(Object.keys(ablage.quittieren).filter((s) => s.startsWith('sub:')).map((s) => s.slice(4)));

  /**
   * Sechste Prüfung (S1): sub je Konto nur aus der eigenen Ablage (gemerkte Konten, Pins,
   * Admin-Anker) oder aus einer gültigen Bindung (ID-Token von authentik mit nonce über Konto und
   * Schlüssel). Liefert die nutzbaren Konten (sub ersetzt), die umgehängten (gemerkt, Server nennt
   * anderen sub: gelten als ausgetreten) und die ungebundenen (unbekannt, ohne gültige Bindung).
   */
  async function kontenZuordnen(serverKonten, gemerktSub, e) {
    e.ablageGeaendert = false;
    const bekannt = new Map(gemerktSub);
    for (const [sub, p] of Object.entries(ablage.admins)) {
      if (!bekannt.has(p.kontoId)) bekannt.set(p.kontoId, sub);
      else if (bekannt.get(p.kontoId) !== sub) bekannt.set(p.kontoId, null);
    }
    const konten = [];
    const umgehaengt = new Set();
    const ungebunden = new Map();
    let netzGemeldet = false;
    for (const k of serverKonten) {
      if (bekannt.has(k.id)) {
        // Konten, die der Server unter einem anderen sub führt als gemerkt (P4-2): gelten als
        // ausgetreten, bekommen nichts, ALARM.
        if (bekannt.get(k.id) !== k.sub) {
          umgehaengt.add(k.id);
          e.alarme.push(`umgehaengt:${k.id}`);
          if (!gemeldet.has(`umgehaengt:${k.id}`)) {
            log.error(`Tresor-Dienst: ALARM – der Server führt Konto ${k.id} unter sub «${k.sub}», gemerkt ist «${bekannt.get(k.id) ?? '(widersprüchlich)'}» – kein Zugang, gilt als ausgetreten`);
            gemeldet.add(`umgehaengt:${k.id}`);
          }
          konten.push(k);
          continue;
        }
        // 0.8.6: Nachgereichte Bindung eines gemerkten Kontos (von vor 0.8.5) selbst prüfen. Passt
        // der sub aus dem Token zum gemerkten: «Bindung bestätigt» merken. Sonst ALARM, dauerhaft
        // (Ablage), bis am Dienst quittiert («bindungen --quittieren»). Am gemerkten sub ändert
        // ein Token nie etwas.
        const info = k.bindung ? await gemerkteBindungPruefen(k, e) : null;
        konten.push(info ? { ...k, gebunden: info } : k);
        continue;
      }
      if (!k.bindung) {
        ungebunden.set(k.id, k);
        if (!gemeldet.has(`ohne_bindung:${k.id}`)) {
          log.warn(`Tresor-Dienst: Konto ${k.id} (${k.name}) hat keine Bindung durch authentik – kein Zugang, bis die App `
            + 'aktualisiert ist und die Person sich neu angemeldet hat.');
          gemeldet.add(`ohne_bindung:${k.id}`);
        }
        continue;
      }
      let info;
      try {
        info = await bindung.pruefen(k.bindung, { kontoId: k.id, box: B(k.boxPublic), sign: B(k.signPublic) });
      } catch (f) {
        if (!(f instanceof BindungFehler)) throw f;
        ungebunden.set(k.id, k);
        if (f.netz) {
          // JWKS nicht erreichbar: nicht prüfbar, ALARM (nichts Neues zuordnen, bis es wieder geht).
          if (!netzGemeldet) log.error(`Tresor-Dienst: ALARM – Schlüssel von authentik (JWKS) nicht abrufbar (${f.message}) – keine neuen Zuordnungen`);
          netzGemeldet = true;
          if (!e.alarme.includes('jwks')) e.alarme.push('jwks');
          continue;
        }
        e.alarme.push(`bindung_ungueltig:${k.id}`);
        if (!gemeldet.has(`bindung:${k.id}:${f.message}`)) {
          log.error(`Tresor-Dienst: ALARM – die Bindung von Konto ${k.id} (${k.name}) ist ungültig (${f.message}) – kein Zugang`);
          gemeldet.add(`bindung:${k.id}:${f.message}`);
        }
        continue;
      }
      if (info.sub !== k.sub) {
        // Der Server nennt einen anderen sub als authentik: nichts für dieses Konto.
        e.alarme.push(`sub_abweichend:${k.id}`);
        if (!gemeldet.has(`sub:${k.id}`)) {
          log.error(`Tresor-Dienst: ALARM – der Server führt Konto ${k.id} unter sub «${k.sub}», laut authentik gehört es «${info.sub}» `
            + `(${info.benutzername ?? info.name ?? '?'}) – kein Zugang, keine Zuordnung`);
          gemeldet.add(`sub:${k.id}`);
        }
        continue;
      }
      konten.push({ ...k, sub: info.sub, gebunden: info });
    }
    return { konten, umgehaengt, ungebunden };
  }

  /** Ein ganzer Lauf. */
  async function lauf() {
    const e = {
      tresore: 0, eingerichtet: 0, freigegeben: 0, entfernt: 0, gewechselt: 0, neuVerschluesselt: 0,
      wartet: [], ohneBindung: [], uebersprungen: [], ohneZugang: [], wechselOffen: [], rollback: [], alarme: [...dauerAlarme], status: '',
    };
    // Siebte Prüfung (P7-2): authentik über http: (AUTHENTIK_UNSICHER=1) bleibt ALARM, solange es so ist.
    if (dauerAlarme.length && !gemeldet.has('(dauer)')) {
      log.error(`Tresor-Dienst: ALARM – ${dauerAlarme.join(', ')}: authentik wird über http: angesprochen (AUTHENTIK_UNSICHER=1). `
        + 'Benutzer, Gruppen, JWKS und das API-Token laufen im Klartext – auf https: umstellen (betrieb/AUSROLLEN.md §25).');
      gemeldet.add('(dauer)');
    }
    // Ablage-Alarm (N5): nichts tun, bis am Dienst «ablage-annehmen» lief.
    if (!(await ablageLaden())) {
      e.status = 'ablage_alarm';
      e.alarm = alarm;
      return e;
    }
    const stand = await api.get('/dienst/stand');
    // Achte Prüfung (A1): Widerruf nur mit gültiger Signatur eines verankerten Admins.
    const status = widerrufStatus(stand.ich, e) ?? (!stand.ich.bestaetigt ? 'wartet' : 'bestaetigt');
    e.status = status;
    if (e.ablageGeaendert && status !== 'bestaetigt') {
      await ablageSpeichern();
      delete e.ablageGeaendert;
    }
    if (status !== letzterStatus) {
      letzterStatus = status;
      if (status === 'wartet' && !ablageHatInhalt()) log.warn(`Tresor-Dienst: wartet auf die Bestätigung eines Admins. Prüfcode des Tresor-Dienstes: ${K.pruefcode(ich.box, ich.sign)}`);
      if (status === 'widerrufen') log.error('Tresor-Dienst: Ein Admin hat den Dienst widerrufen (Signatur geprüft) – es wird nichts mehr freigegeben.');
      if (status === 'bestaetigt') log.log(`Tresor-Dienst: bestätigt. Prüfcode des Tresor-Dienstes: ${K.pruefcode(ich.box, ich.sign)}`);
    }
    if (status !== 'bestaetigt') {
      // Fünfte Prüfung (E): Hat der Dienst schon Tresore, ist «nicht bestätigt/widerrufen» kein
      // Warten, sondern ein Stillstand (Austritte bleiben liegen): ALARM je Lauf, Healthcheck rot.
      if (ablageHatInhalt() && status !== 'widerruf_ungueltig') {
        log.error(`Tresor-Dienst: ALARM – der Server meldet den Dienst als ${status === 'wartet' ? 'nicht bestätigt' : 'widerrufen'}, `
          + `der Dienst hat aber ${Object.keys(ablage.tresore).length} Tresore – es geschieht nichts (auch keine Schlüsselwechsel nach Austritten). `
          + `Prüfcode des Tresor-Dienstes: ${K.pruefcode(ich.box, ich.sign)}`);
        e.alarme.push(`dienst_${status}`);
      }
      return e;
    }
    widerrufePersonenPruefen(stand, e);
    if (!authentik) throw new Error('authentik-API fehlt (AUTHENTIK_API_URL/AUTHENTIK_API_TOKEN)');
    const ak = await authentik.stand();
    const nachUid = new Map(ak.benutzer.map((b) => [b.uid, b]));
    const { gemerktSub, fehlen, zaehlen } = gemerktePersonen(nachUid);
    // Wieder in authentik: nicht mehr als «ausgetreten bestätigt» führen.
    for (const sub of Object.keys(ablage.ausgetreten)) {
      if (nachUid.has(sub)) {
        delete ablage.ausgetreten[sub];
        log.log(`Tresor-Dienst: ${sub} ist wieder in authentik (war als ausgetreten bestätigt)`);
      }
    }
    if (!bindung) throw new Error('Bindungsprüfung fehlt (OIDC_ISSUER/OIDC_CLIENT_ID, JWKS von authentik)');
    const { konten, umgehaengt, ungebunden } = await kontenZuordnen(stand.konten, gemerktSub, e);
    // Zweifel an authentik (P4-1): nur aus der eigenen Ablage gezählt, nie aus der Kontoliste des
    // Servers. Fehlt mehr als die Hälfte der gemerkten Personen (falscher sub-Modus, leere
    // Antwort?), tut der Dienst nichts – kein Wechsel, keine Freigabe. Wirklich Ausgetretene
    // bestätigt man am Dienst («zweifel-bestaetigen»); sie zählen dann nicht mehr.
    const vertrauen = !(zaehlen.length >= 3 && fehlen.length * 2 > zaehlen.length);
    const ctx = {
      ak, nachUid, konten, bestaetigungen: stand.bestaetigungen, ablageGeaendert: e.ablageGeaendert, gemeldet, rollback: e.rollback, umgehaengt,
      ungebunden, gemerktSub, alarme: e.alarme, abweichend: bindungAbweichend(),
    };
    delete e.ablageGeaendert;
    if (nachgetragen) ctx.ablageGeaendert = true;
    // 0.8.6: Wie viele gemerkte Konten (beim Server noch vorhanden) haben noch keine bestätigte
    // Bindung? Einmal je Lauf ins Log, kein ALARM (die App holt sie nach).
    const ohne = gemerkteKonten(gemerktSub, stand.konten).filter((x) => x.server && !x.bestaetigt && !ctx.abweichend.has(x.kontoId));
    e.gemerktOhneBindung = ohne.length;
    if (ohne.length) {
      log.log(`Tresor-Dienst: ${ohne.length} gemerkte Konten noch ohne Bindung durch authentik (App 0.8.6 holt sie nach; `
        + '«node tresor-dienst.js bindungen»)');
    }
    // Sechste Prüfung: Was am Dienst noch nicht quittiert ist, bleibt ALARM.
    for (const [schl, q] of Object.entries(ablage.quittieren)) {
      const [art, id] = [schl.slice(0, schl.indexOf(':')), schl.slice(schl.indexOf(':') + 1)];
      e.alarme.push(`${art === 'gruppe' ? 'gruppe_uebernommen' : art === 'pin' ? 'pin_ersetzt' : art === 'sub' ? 'sub_abweichend' : art === 'zurueck' ? 'pin_zurueck' : art}:${id}`);
      if (!gemeldet.has(`quittieren:${schl}`)) {
        log.error(`Tresor-Dienst: ALARM – noch nicht quittiert: ${art === 'gruppe' ? `AD-Gruppe «${q.gruppe}» von Tresor ${id} aus dem Namen übernommen `
          + `(«gruppe-bestaetigen ${id}»)` : art === 'pin' ? `Schlüssel von ${id} ersetzt (Konto ${q.alt} → ${q.neu}, «ersatz-quittieren»)`
          : art === 'sub' ? `Bindung von Konto ${id} nennt sub «${q.laut}», gemerkt ist «${q.gemerkt}» («bindungen --quittieren»)`
            : art === 'zurueck' ? `ersetztes Konto von ${id} wieder aufgetaucht (Konto ${q.konto}, ersetzt war ${q.alt}, «ersatz-quittieren»)` : schl}`);
        gemeldet.add(`quittieren:${schl}`);
      }
    }
    // Der Admin, der diesen Dienst bestätigt hat: Signatur über meine Schlüssel selbst prüfen.
    // Das zeigt nur, dass dieser Schlüssel meine Schlüssel signiert hat (das kann jeder);
    // als Admin gilt er nur mit verankertem Schlüssel (adminsVerankern, N4).
    const ichAdmin = konten.find((k) => k.id === stand.ich.vonKonto);
    if (ichAdmin && stand.ich.bestaetigungSignatur && K.bestaetigungPruefen(oeffentlichAus(ichAdmin), ich, B(stand.ich.bestaetigungSignatur), K.ZWECK_DIENST)) {
      ctx.dienstAdminKandidat = ichAdmin.id;
    }
    if (!vertrauen) {
      log.error(`Tresor-Dienst: ALARM – ${fehlen.length} von ${zaehlen.length} gemerkten Personen fehlen in authentik – `
        + 'nichts getan (kein Wechsel, keine Freigabe), bis authentik wieder stimmt. Sind sie wirklich ausgetreten: '
        + '«node tresor-dienst.js zweifel-bestaetigen».');
      e.status = 'authentik_zweifel';
      return e;
    }

    await adminsVerankern(stand, ctx);
    if (ctx.ohneAnker) e.ohneAnker = true;
    if (ichAdmin && ctx.dienstAdminKandidat === ichAdmin.id && adminVerankert(ichAdmin)) ctx.dienstAdmin = ichAdmin.id;

    // Gruppe je Tresor: gemerkt (fünfte Prüfung, A); nur für unbekannte die des Servers.
    const schl = await meineSchluessel(ctx, new Map(stand.tresore.map((t) => [t.id, ablage.tresore[t.id]?.gruppe ?? t.adGruppe.toLowerCase()])));
    // Fünfte Prüfung (F): Jeden gemerkten Tresor, den der Server nicht mehr meldet, nennen.
    const gemeldeteTresore = new Set(stand.tresore.map((t) => t.id));
    for (const [id, g] of Object.entries(ablage.tresore)) {
      if (gemeldeteTresore.has(id)) continue;
      log.error(`Tresor-Dienst: ALARM – der Server meldet den gemerkten Tresor ${id} («${g.gruppe ?? '?'}», Version ${g.version}) nicht mehr – nichts möglich`);
      e.alarme.push(`tresor_fehlt:${id}`);
    }
    for (const t of stand.tresore) {
      e.tresore++;
      try {
        await tresorAbgleichen(t, schl, ctx, e);
      } catch (f) {
        log.error(`Tresor-Dienst: Tresor «${t.adGruppe}»: ${f.message}`);
        e.alarme.push(`fehler:${t.id}`);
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
    const kServer = stand.konten.find((x) => x.id === adminKonto) ?? stand.konten.find((x) => x.sub === adminKonto);
    if (!kServer) throw new Error(`Kein Konto ${adminKonto} beim Server.`);
    if (!authentik) throw new Error('authentik-API fehlt (AUTHENTIK_API_URL/AUTHENTIK_API_TOKEN)');
    if (!bindung) throw new Error('Bindungsprüfung fehlt (OIDC_ISSUER/OIDC_CLIENT_ID)');
    // Sechste Prüfung: Der sub kommt nur aus der Ablage oder aus der Bindung durch authentik.
    const ez = { alarme: [] };
    const { konten, umgehaengt, ungebunden } = await kontenZuordnen([kServer], gemerktePersonen(new Map()).gemerktSub, ez);
    if (ez.ablageGeaendert) await ablageSpeichern();
    const k = konten[0];
    if (k && bindungAbweichend().has(k.id)) {
      throw new Error(`Die Bindung von Konto ${k.id} nennt einen anderen sub als gemerkt – erst klären («bindungen»), nichts verankert.`);
    }
    if (!k || umgehaengt.has(k.id)) {
      throw new Error(ungebunden.has(kServer.id)
        ? `Konto ${kServer.id} hat keine gültige Bindung durch authentik – die Person soll die App aktualisieren und sich neu anmelden.`
        : `Der Server führt Konto ${kServer.id} unter einem anderen sub als authentik bzw. die Ablage – nichts verankert (ALARM, Log).`);
    }
    const ak = await authentik.stand();
    const ctx = { nachUid: new Map(ak.benutzer.map((b) => [b.uid, b])) };
    if (!istAdmin(k, ctx)) throw new Error(`${k.name} ist laut authentik kein aktiver Admin (${adminGruppen.join(', ')}).`);
    const o = oeffentlichAus(k);
    K.oeffentlichePruefen(o);
    const p = ablage.admins[k.sub];
    if (p && gleicherPin(p, o)) return { schon: true };
    if (p && !ersetzen) throw new Error(`Für ${k.name} ist ein anderer Schlüssel verankert. Nur mit --ersetzen (nach Rücksprache).`);
    const g = k.gebunden;
    if (!(await frage({
      name: g?.name ?? k.name, benutzername: g?.benutzername ?? null, email: g?.email ?? null, ausToken: Boolean(g),
      kontoId: k.id, sub: k.sub, pruefcode: K.pruefcode(o.box, o.sign), ersetzt: Boolean(p),
    }))) return { abgebrochen: true };
    ablage.admins[k.sub] = { ...pin(o), seit: new Date().toISOString(), quelle: 'manuell' };
    bindungMerken(k);
    delete ablage.anfragen[k.id];
    await ablageSpeichern();
    gemeldet.delete(`admin:${k.sub}`);
    return { verankert: true };
  }

  /** Verankerte Admins (für «tresor-dienst.js admins»). */
  async function admins() {
    if (!(await ablageLaden())) throw new Error(`Ablage-Alarm (${alarm}).`);
    return Object.entries(ablage.admins).map(([sub, p]) => ({
      sub, kontoId: p.kontoId, seit: p.seit, quelle: p.quelle ?? 'alt', pruefcode: K.pruefcode(Buffer.from(p.box, 'hex'), Buffer.from(p.sign, 'hex')),
    }));
  }

  /**
   * Gemerkte Tresore mit Gruppe, Version und Konten neben dem, was der Server meldet
   * (für «tresor-dienst.js gruppen», z. B. nach «ablage-annehmen»).
   */
  async function gruppen() {
    if (!(await ablageLaden())) throw new Error(`Ablage-Alarm (${alarm}) – erst klären («ablage-annehmen»).`);
    const stand = await api.get('/dienst/stand');
    const server = new Map(stand.tresore.map((t) => [t.id, t]));
    const liste = Object.entries(ablage.tresore).map(([id, g]) => ({
      id, gruppe: g.gruppe ?? null, version: g.version, konten: Object.keys(g.konten || {}).length,
      server: server.get(id)?.adGruppe ?? null, serverVersion: server.get(id)?.schluesselVersion ?? null,
    }));
    for (const t of stand.tresore) {
      if (!ablage.tresore[t.id]) liste.push({ id: t.id, gruppe: null, version: null, konten: 0, server: t.adGruppe, serverVersion: t.schluesselVersion, unbekannt: true });
    }
    return liste;
  }

  /**
   * Am Dienst («gruppe-bestaetigen»): AD-Gruppe eines gemerkten Tresors festlegen, wenn sie sich
   * nicht eindeutig aus dem verschlüsselten Namen ergab. [frage] bekommt, was Server und Name
   * sagen, und liefert die Gruppe (oder null = abbrechen).
   */
  async function gruppeBestaetigen(tresorId, frage) {
    if (!(await ablageLaden())) throw new Error(`Ablage-Alarm (${alarm}) – erst klären («ablage-annehmen»).`);
    const g = ablage.tresore[tresorId];
    if (!g) throw new Error(`Tresor ${tresorId} ist in der Ablage nicht gemerkt.`);
    const stand = await api.get('/dienst/stand');
    const t = stand.tresore.find((x) => x.id === tresorId);
    // Den Namen mit dem eigenen, gemerkten Schlüssel öffnen (nur ein vom Dienst signierter Zugang).
    let name = null;
    const z = (await api.get('/tresore')).tresore.find((x) => x.id === tresorId);
    if (z?.zugang && z.zugang.vonKonto === kontoId && z.name) {
      try {
        const schluessel = K.zugangOeffnen({
          versiegelt: B(z.zugang.versiegelt), signatur: B(z.zugang.signatur), bindung: z.zugang.bindung ? B(z.zugang.bindung) : null,
          tresorId, version: z.zugang.version, ich: konto, meinKonto: kontoId, signierer: ich,
        });
        if (z.zugang.version === g.version && fingerabdruck(tresorId, g.version, schluessel) === g.fp) {
          name = K.tresornameEntschluesseln(schluessel, tresorId, g.version, B(z.name));
        }
        schluessel.fill(0);
      } catch (f) {
        if (!(f instanceof K.KryptoFehler)) throw f;
      }
    }
    if (!authentik) throw new Error('authentik-API fehlt (AUTHENTIK_API_URL/AUTHENTIK_API_TOKEN)');
    const ak = await authentik.stand();
    // Sechste Prüfung: die gemerkten Personen dieses Tresors mit ihren Gruppen laut authentik.
    const nachUid = new Map(ak.benutzer.map((b) => [b.uid, b]));
    const personen = Object.entries(g.konten || {}).map(([id, sub]) => {
      const b = nachUid.get(sub);
      return { kontoId: id, sub, name: b?.name ?? null, aktiv: Boolean(b?.aktiv), gruppen: b ? [...b.gruppen].sort() : null };
    });
    const offen = ablage.quittieren[`gruppe:${tresorId}`] ?? null;
    const gewaehlt = await frage({ tresorId, gemerkt: g.gruppe ?? null, server: t?.adGruppe ?? null, name, version: g.version, personen, uebernommen: offen });
    if (!gewaehlt) return { abgebrochen: true };
    const gruppe = String(gewaehlt).trim().toLowerCase();
    if (!ak.gruppen.has(gruppe)) throw new Error(`AD-Gruppe «${gruppe}» gibt es in authentik nicht – nichts geändert.`);
    g.gruppe = gruppe;
    delete ablage.quittieren[`gruppe:${tresorId}`];
    gemeldet.delete(`quittieren:gruppe:${tresorId}`);
    await ablageSpeichern();
    log.log(`Tresor-Dienst: AD-Gruppe von Tresor ${tresorId} am Dienst auf «${gruppe}» gesetzt`);
    return { gruppe };
  }

  /**
   * Ersetzte Pins (art «pin») und wieder aufgetauchte ersetzte Konten (art «zurueck», siebte
   * Prüfung), die noch quittiert werden müssen (für «ersatz-quittieren»).
   */
  async function ersatzListe() {
    if (!(await ablageLaden())) throw new Error(`Ablage-Alarm (${alarm}) – erst klären («ablage-annehmen»).`);
    return Object.entries(ablage.quittieren).filter(([s]) => s.startsWith('pin:') || s.startsWith('zurueck:'))
      .map(([s, q]) => ({ ...q, art: s.slice(0, s.indexOf(':')), sub: s.slice(s.indexOf(':') + 1) }));
  }

  /**
   * Am Dienst: ersetzte Pins [subs] als geprüft quittieren (ALARM weg). Ein wieder aufgetauchtes
   * ersetztes Konto bleibt gesperrt (nur still).
   */
  async function ersatzQuittieren(subs) {
    const offen = new Set((await ersatzListe()).map((x) => x.sub));
    if (!subs.length || subs.some((x) => !offen.has(x))) throw new Error('Die Liste hat sich inzwischen geändert – nichts quittiert, bitte nochmals.');
    for (const sub of subs) {
      delete ablage.quittieren[`pin:${sub}`];
      gemeldet.delete(`quittieren:pin:${sub}`);
      const q = ablage.quittieren[`zurueck:${sub}`];
      if (q) {
        for (const x of ablage.ersetzt[sub] ?? []) if (x.kontoId === q.alt) x.quittiert = new Date().toISOString();
        delete ablage.quittieren[`zurueck:${sub}`];
        gemeldet.delete(`quittieren:zurueck:${sub}`);
      }
    }
    await ablageSpeichern();
    log.log(`Tresor-Dienst: ${subs.length} ersetzte Schlüssel am Dienst quittiert`);
    return { quittiert: subs.length };
  }

  /** 0.8.6: Gemerkte Konten mit Bindungsstand (für «tresor-dienst.js bindungen»). */
  async function bindungenListe() {
    if (!(await ablageLaden())) throw new Error(`Ablage-Alarm (${alarm}) – erst klären («ablage-annehmen»).`);
    const stand = await api.get('/dienst/stand');
    const namen = new Map(stand.konten.map((k) => [k.id, k.name]));
    return gemerkteKonten(gemerktePersonen(new Map()).gemerktSub, stand.konten)
      .map((x) => ({ ...x, name: namen.get(x.kontoId) ?? null }))
      .sort((a, b) => Number(a.bestaetigt) - Number(b.bestaetigt) || String(a.sub).localeCompare(String(b.sub)));
  }

  /**
   * Am Dienst («bindungen --quittieren»): abweichende Bindungen [kontoIds] als geprüft quittieren
   * (ALARM weg). Das gemerkte Konto bleibt bei seinem gemerkten sub; ein Token mit genau diesem
   * abweichenden sub meldet der Dienst danach nicht mehr.
   */
  async function bindungQuittieren(kontoIds) {
    if (!(await ablageLaden())) throw new Error(`Ablage-Alarm (${alarm}) – erst klären («ablage-annehmen»).`);
    const offen = bindungAbweichend();
    if (!kontoIds.length || kontoIds.some((x) => !offen.has(x))) throw new Error('Die Liste hat sich inzwischen geändert – nichts quittiert, bitte nochmals.');
    for (const id of kontoIds) {
      const q = ablage.quittieren[`sub:${id}`];
      const b = ablage.bindungen[id] ?? {};
      ablage.bindungen[id] = { ...b, quittiert: [...new Set([...(b.quittiert ?? []), q.laut])] };
      delete ablage.quittieren[`sub:${id}`];
      gemeldet.delete(`quittieren:sub:${id}`);
    }
    await ablageSpeichern();
    log.log(`Tresor-Dienst: ${kontoIds.length} abweichende Bindungen am Dienst quittiert`);
    return { quittiert: kontoIds.length };
  }

  /**
   * Gemerkte Personen, die in authentik fehlen (für «zweifel-bestaetigen»): sub, Konten und
   * Tresore, in denen sie gemerkt sind.
   */
  async function zweifelListe() {
    if (!(await ablageLaden())) throw new Error(`Ablage-Alarm (${alarm}) – erst klären («ablage-annehmen»).`);
    if (!authentik) throw new Error('authentik-API fehlt (AUTHENTIK_API_URL/AUTHENTIK_API_TOKEN)');
    const ak = await authentik.stand();
    const nachUid = new Map(ak.benutzer.map((b) => [b.uid, b]));
    const { fehlen, zaehlen } = gemerktePersonen(nachUid);
    const tresore = (sub) => Object.entries(ablage.tresore).filter(([, g]) => Object.values(g.konten || {}).includes(sub)).map(([id, g]) => g.gruppe ?? id);
    return {
      gemerkt: zaehlen.length,
      fehlen: fehlen.map((sub) => ({ sub, konto: ablage.freigegeben[sub]?.kontoId ?? null, tresore: tresore(sub) })),
    };
  }

  /**
   * Am Dienst bestätigt: Diese gemerkten Personen sind wirklich ausgetreten (fehlen in authentik).
   * Sie zählen nicht mehr zum Zweifel; der nächste Lauf wechselt die Schlüssel ihrer Tresore.
   */
  async function zweifelBestaetigen(subs) {
    const { fehlen } = await zweifelListe();
    const offen = new Set(fehlen.map((x) => x.sub));
    if (!subs.length || subs.some((x) => !offen.has(x))) throw new Error('Die Liste hat sich inzwischen geändert – nichts bestätigt, bitte nochmals.');
    const zeit = new Date().toISOString();
    for (const sub of subs) ablage.ausgetreten[sub] = zeit;
    await ablageSpeichern();
    log.log(`Tresor-Dienst: ${subs.length} in authentik fehlende Personen am Dienst als ausgetreten bestätigt`);
    return { bestaetigt: subs.length };
  }

  return {
    lauf, ich, pruefcode: () => K.pruefcode(ich.box, ich.sign), ablage: () => ablage, alarm: () => alarm,
    ablageAnnehmen, adminManuellVerankern, admins, adminListeVeroeffentlichen, gruppen, gruppeBestaetigen, zweifelListe, zweifelBestaetigen,
    ersatzListe, ersatzQuittieren, bindungenListe, bindungQuittieren,
  };
}

module.exports = { dienst, apiKlient, ApiFehler, lokalerStand, speicherStand, zuVielUnlesbar, alarmZustand };
