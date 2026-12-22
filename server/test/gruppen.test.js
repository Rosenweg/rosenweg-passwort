// SPDX-License-Identifier: GPL-3.0-or-later
// Gruppentresore (Etappe 2): anlegen, Mitglieder, Rollen, Freischalten,
// Schlüsselwechsel, Protokoll, AD-Abgleich, Ablage, Konto zurücksetzen –
// jeweils auch mit Rechteverletzungen.
'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const { umgebung, uuid } = require('./hilfe');
const K = require('./klient');

// authentik-API als Attrappe: Gruppen und Benutzer lassen sich im Test ändern.
const ak = { gruppen: ['technik', 'Präsident', 'stweg1-ausschuss', 'verwaltung'], benutzer: [], aufrufe: 0, kaputt: false };
async function authentikAttrappe(url) {
  ak.aufrufe++;
  if (ak.kaputt) return { ok: false, status: 500, json: async () => ({}) };
  const u = new URL(url);
  const json = (d) => ({ ok: true, status: 200, json: async () => d });
  if (u.pathname === '/api/v3/core/groups/') {
    return json({ pagination: { next: 0 }, results: ak.gruppen.map((name, i) => ({ pk: `g${i}`, name })) });
  }
  if (u.pathname === '/api/v3/core/users/') {
    // zwei Seiten, damit das Blättern geprüft ist
    const seite = Number(u.searchParams.get('page'));
    const haelfte = Math.ceil(ak.benutzer.length / 2);
    const teil = seite === 1 ? ak.benutzer.slice(0, haelfte) : ak.benutzer.slice(haelfte);
    return json({
      pagination: { next: seite === 1 ? 2 : 0 },
      results: teil.map((b) => ({
        pk: b.uid, uid: b.uid, username: b.uid, name: b.name || b.uid, is_active: b.aktiv !== false,
        groups: b.gruppen.map((g) => `g${ak.gruppen.indexOf(g)}`), groups_obj: b.gruppen.map((g) => ({ name: g })),
      })),
    });
  }
  return { ok: false, status: 404, json: async () => ({}) };
}

let u;
test.before(async () => { u = await umgebung({ authentik: authentikAttrappe }); });
test.after(async () => { await u?.ende(); });

/** Person mit eingerichtetem Konto. */
async function person(sub, gruppen) {
  const c = await K.neuerClient();
  const api = await u.als(sub, gruppen ? { gruppen } : {});
  const r = await api.post('/konto', c.einrichtung);
  assert.equal(r.status, 201, JSON.stringify(r.body));
  return { c, api, sub, id: c.kontoId };
}

/** Gruppentresor anlegen (als Admin); liefert Schlüssel und IDs. */
async function tresorAnlegen(admin, { art = 'eigen', adGruppe } = {}) {
  const id = uuid();
  const schl = admin.c.s.randombytes_buf(32);
  const z = admin.c.zugang(id, 1, schl, admin.c.ich);
  const r = await admin.api.post('/tresore', {
    id, art: 'eigen', name: admin.c.name(id, 1, schl, 'Tresorname-Geheim'), zugang: { versiegelt: z.versiegelt, signatur: z.signatur },
  });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  // AD-Tresore aus Etappe 2 lassen sich nicht mehr anlegen (nur noch verwaltet); die alten gibt es aber weiter.
  if (art === 'ad') await adVerknuepfen(id, adGruppe);
  return { id, schl, version: 1 };
}

async function adVerknuepfen(id, adGruppe) {
  await u.pool.query("UPDATE tresor SET art = 'ad', ad_gruppe = $2 WHERE id = $1", [id, adGruppe]);
  await u.abgleich.tresorAbgleichen(id);
}

async function hinzufuegen(verwalter, t, wer, rolle = 'bearbeiten') {
  const r = await verwalter.api.post(`/tresore/${t.id}/mitglieder`, { kontoId: wer.id, rolle });
  assert.equal(r.status, 201, JSON.stringify(r.body));
}

async function freischalten(von, t, wer) {
  const r = await von.api.post(`/tresore/${t.id}/freischalten`, { schluesselVersion: t.version, zugaenge: [von.c.zugang(t.id, t.version, t.schl, wer.c.ich)] });
  assert.equal(r.status, 200, JSON.stringify(r.body));
}

async function eintragAnlegen(wer, t, daten) {
  const id = uuid();
  const r = await wer.api.post(`/tresore/${t.id}/eintraege`, { id, umschlag: wer.c.eintragMit(t.id, t.schl, t.version, id, daten), schluesselVersion: t.version });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  return id;
}

const tresorVon = async (wer, tId) => (await wer.api.get('/tresore')).body.tresore.find((x) => x.id === tId);

test('Tresor anlegen nur als Admin (Gruppe technik/Präsident), Signatur und Eingaben geprüft', async () => {
  const normal = await person('anlegen-normal');
  const admin = await person('anlegen-admin', ['Präsident']);
  assert.equal((await normal.api.get('/ich')).body.nutzer.admin, false);
  assert.equal((await admin.api.get('/ich')).body.nutzer.admin, true);

  const id = uuid();
  const schl = admin.c.s.randombytes_buf(32);
  const z = admin.c.zugang(id, 1, schl, admin.c.ich);
  const body = { id, art: 'eigen', name: admin.c.name(id, 1, schl, 'Team'), zugang: { versiegelt: z.versiegelt, signatur: z.signatur } };
  let r = await normal.api.post('/tresore', body);
  assert.equal(r.status, 403);
  assert.equal(r.body.fehler, 'nur_admin');
  // Zugang von jemand anderem signiert
  const fremd = normal.c.zugang(id, 1, schl, admin.c.ich);
  r = await admin.api.post('/tresore', { ...body, zugang: { versiegelt: fremd.versiegelt, signatur: fremd.signatur } });
  assert.equal(r.status, 400);
  r = await admin.api.post('/tresore', { ...body, art: 'persoenlich' });
  assert.equal(r.body.feld, 'art');
  r = await admin.api.post('/tresore', { ...body, art: 'ad', adGruppe: 'technik' });
  assert.equal(r.body.fehler, 'ad_nur_verwaltet', 'neue AD-Tresore nur noch verwaltet (Tresor-Dienst)');
  r = await admin.api.post('/tresore', body);
  assert.equal(r.status, 201);
  assert.equal((await admin.api.post('/tresore', body)).status, 409);

  const t = await tresorVon(admin, id);
  assert.equal(t.art, 'eigen');
  assert.equal(t.rolle, 'verwalten');
  assert.equal(t.status, 'aktiv');
  assert.equal(t.verwalter, 1);
  assert.equal(t.wechselNoetig, false);
  assert.equal(t.zugang.vonKonto, admin.id);
  assert.ok(admin.c.zugangOeffnen(id, t.zugang, admin.c.ich.signPublic).equals(Buffer.from(schl)));
});

test('Mitglieder: hinzufügen, ausstehend sieht nichts, Freischalten mit Signatur und Rechten', async () => {
  const admin = await person('m-admin', ['technik']);
  const bea = await person('m-bea');
  const lea = await person('m-lea');
  const neu = await person('m-neu');
  const fremd = await person('m-fremd');
  const t = await tresorAnlegen(admin);
  const eId = await eintragAnlegen(admin, t, { titel: 'WLAN', passwort: 'gruppe-1' });

  // Personen suchen
  let r = await admin.api.get('/konten?suche=m-ne');
  assert.deepEqual(r.body.konten.map((k) => k.id), [neu.id]);
  assert.deepEqual((await admin.api.get('/konten?suche=m')).body.konten, [], 'mindestens 2 Zeichen');
  assert.ok(!(await admin.api.get('/konten?suche=m-admin')).body.konten.length, 'sich selbst nicht');

  await hinzufuegen(admin, t, bea, 'bearbeiten');
  await hinzufuegen(admin, t, lea, 'lesen');
  r = await admin.api.post(`/tresore/${t.id}/mitglieder`, { kontoId: bea.id, rolle: 'lesen' });
  assert.equal(r.body.fehler, 'schon_mitglied');
  r = await admin.api.post(`/tresore/${t.id}/mitglieder`, { kontoId: uuid() });
  assert.equal(r.status, 404);
  r = await admin.api.post(`/tresore/${t.id}/mitglieder`, { kontoId: neu.id, rolle: 'chef' });
  assert.equal(r.body.feld, 'rolle');
  // Fremde und Ausstehende dürfen nichts
  assert.equal((await fremd.api.post(`/tresore/${t.id}/mitglieder`, { kontoId: neu.id })).status, 404);
  assert.equal((await bea.api.post(`/tresore/${t.id}/mitglieder`, { kontoId: neu.id })).status, 404, 'ausstehend = kein Zugriff');

  const tb = await tresorVon(bea, t.id);
  assert.equal(tb.status, 'ausstehend');
  assert.equal(tb.zugang, null);
  assert.equal(tb.name, null, 'Name erst nach Freischalten');
  assert.equal(tb.wartend, undefined);
  assert.equal((await bea.api.get(`/tresore/${t.id}/eintraege`)).status, 404);
  assert.equal((await bea.api.get(`/tresore/${t.id}/mitglieder`)).status, 404);

  // Verwalter sieht Wartende mit öffentlichen Schlüsseln
  assert.equal((await tresorVon(admin, t.id)).wartend, 2);
  r = await admin.api.get(`/tresore/${t.id}/mitglieder`);
  const mb = r.body.mitglieder.find((m) => m.kontoId === bea.id);
  assert.equal(mb.status, 'ausstehend');
  assert.equal(mb.schluessel.boxPublic, bea.c.ich.boxPublic);
  assert.equal(r.body.ich.rolle, 'verwalten');

  // Freischalten: Signatur muss vom Hochladenden sein, Version passen, Person ausstehend sein
  const vonFremd = fremd.c.zugang(t.id, 1, t.schl, bea.c.ich);
  r = await admin.api.post(`/tresore/${t.id}/freischalten`, { schluesselVersion: 1, zugaenge: [vonFremd] });
  assert.equal(r.status, 400);
  r = await admin.api.post(`/tresore/${t.id}/freischalten`, { schluesselVersion: 2, zugaenge: [admin.c.zugang(t.id, 2, t.schl, bea.c.ich)] });
  assert.equal(r.body.fehler, 'schluessel_veraltet');
  r = await admin.api.post(`/tresore/${t.id}/freischalten`, { schluesselVersion: 1, zugaenge: [admin.c.zugang(t.id, 1, t.schl, neu.c.ich)] });
  assert.equal(r.body.fehler, 'nicht_ausstehend', 'nur Mitglieder');
  r = await admin.api.post(`/tresore/${t.id}/freischalten`, { schluesselVersion: 1, zugaenge: [] });
  assert.equal(r.status, 400);
  await freischalten(admin, t, bea);
  r = await admin.api.post(`/tresore/${t.id}/freischalten`, { schluesselVersion: 1, zugaenge: [admin.c.zugang(t.id, 1, t.schl, bea.c.ich)] });
  assert.equal(r.body.fehler, 'nicht_ausstehend', 'schon aktiv');

  // Bearbeiten darf freischalten, Lesen nicht – also schaltet bea lea frei
  const tb2 = await tresorVon(bea, t.id);
  assert.equal(tb2.status, 'aktiv');
  assert.equal(tb2.zugang.vonKonto, admin.id);
  const schlBea = bea.c.zugangOeffnen(t.id, tb2.zugang, admin.c.ich.signPublic);
  assert.ok(schlBea.equals(Buffer.from(t.schl)));
  r = await bea.api.get(`/tresore/${t.id}/eintraege`);
  assert.equal(bea.c.eintragLesenMit(t.id, schlBea, 1, eId, r.body.eintraege[0].umschlag).passwort, 'gruppe-1');
  await freischalten(bea, t, lea);

  // Lesen: kein Schreiben, kein Freischalten, keine Mitglieder, kein Schlüsselwechsel
  await hinzufuegen(admin, t, neu);
  r = await lea.api.post(`/tresore/${t.id}/freischalten`, { schluesselVersion: 1, zugaenge: [lea.c.zugang(t.id, 1, t.schl, neu.c.ich)] });
  assert.equal(r.status, 403);
  const id2 = uuid();
  r = await lea.api.post(`/tresore/${t.id}/eintraege`, { id: id2, umschlag: lea.c.eintragMit(t.id, t.schl, 1, id2, {}), schluesselVersion: 1 });
  assert.equal(r.status, 403);
  assert.equal((await lea.api.put(`/tresore/${t.id}/eintraege/${eId}`, { umschlag: lea.c.eintragMit(t.id, t.schl, 1, eId, {}), basisVersion: 1, schluesselVersion: 1 })).status, 403);
  assert.equal((await lea.api.del(`/tresore/${t.id}/eintraege/${eId}?basisVersion=1`)).status, 403);
  assert.equal((await lea.api.post(`/tresore/${t.id}/mitglieder`, { kontoId: fremd.id })).status, 403);
  assert.equal((await lea.api.put(`/tresore/${t.id}/mitglieder/${bea.id}`, { rolle: 'lesen' })).status, 403);
  assert.equal((await lea.api.post(`/tresore/${t.id}/schluesselwechsel`, { basisVersion: 1 })).status, 403);
  assert.equal((await lea.api.put(`/tresore/${t.id}/name`, { schluesselVersion: 1, name: lea.c.name(t.id, 1, t.schl, 'x') })).status, 403);
  // Bearbeiten: Einträge ja, Mitglieder nein
  assert.equal((await bea.api.post(`/tresore/${t.id}/mitglieder`, { kontoId: fremd.id })).status, 403);
  assert.equal((await bea.api.del(`/tresore/${t.id}/mitglieder/${lea.id}`)).status, 403);
  await eintragAnlegen(bea, t, { titel: 'von bea' });
  // Fremde: gar nichts
  assert.equal((await fremd.api.get(`/tresore/${t.id}/protokoll`)).status, 404);
  assert.equal((await fremd.api.post(`/tresore/${t.id}/freischalten`, { schluesselVersion: 1, zugaenge: [fremd.c.zugang(t.id, 1, t.schl, neu.c.ich)] })).status, 404);

  // Protokoll für Mitglieder, mit Namen, ohne Inhalte
  r = await lea.api.get(`/tresore/${t.id}/protokoll`);
  assert.equal(r.status, 200);
  const aktionen = r.body.protokoll.map((p) => p.aktion);
  for (const a of ['tresor_angelegt', 'mitglied_hinzugefuegt', 'freigeschaltet', 'eintrag_angelegt']) assert.ok(aktionen.includes(a), a);
  const frei = r.body.protokoll.find((p) => p.aktion === 'freigeschaltet' && p.details.konto === lea.id);
  assert.equal(frei.kontoId, bea.id);
  assert.equal(r.body.namen[lea.id], 'Person m-lea');
});

test('Rollen ändern, mindestens ein aktiver Verwalter, Entfernen sperrt sofort', async () => {
  const admin = await person('r-admin', ['technik']);
  const zwei = await person('r-zwei');
  const drei = await person('r-drei');
  const t = await tresorAnlegen(admin);
  await hinzufuegen(admin, t, zwei, 'bearbeiten');
  await freischalten(admin, t, zwei);
  await hinzufuegen(admin, t, drei, 'lesen');
  await freischalten(admin, t, drei);

  let r = await admin.api.put(`/tresore/${t.id}/mitglieder/${admin.id}`, { rolle: 'bearbeiten' });
  assert.equal(r.body.fehler, 'letzter_verwalter');
  r = await admin.api.del(`/tresore/${t.id}/mitglieder/${admin.id}`);
  assert.equal(r.body.fehler, 'letzter_verwalter', 'auch nicht austreten');
  r = await admin.api.put(`/tresore/${t.id}/mitglieder/${zwei.id}`, { rolle: 'verwalten' });
  assert.equal(r.status, 200);
  assert.equal((await tresorVon(admin, t.id)).verwalter, 2);
  // Jetzt darf zwei verwalten
  r = await zwei.api.put(`/tresore/${t.id}/mitglieder/${drei.id}`, { rolle: 'bearbeiten' });
  assert.equal(r.status, 200);
  assert.equal((await admin.api.put(`/tresore/${t.id}/mitglieder/${uuid()}`, { rolle: 'lesen' })).status, 404);

  // drei entfernen: sofort kein Zugriff mehr, Schlüsselwechsel nötig
  r = await zwei.api.del(`/tresore/${t.id}/mitglieder/${drei.id}`);
  assert.equal(r.status, 200);
  assert.equal(r.body.wechselNoetig, true);
  assert.equal((await drei.api.get(`/tresore/${t.id}/eintraege`)).status, 404);
  assert.equal(await tresorVon(drei, t.id), undefined);
  assert.equal((await tresorVon(admin, t.id)).wechselNoetig, true);
  r = await admin.api.get(`/tresore/${t.id}/mitglieder`);
  assert.deepEqual(r.body.tresor.entfernt.map((e) => [e.kontoId, e.grund]), [[drei.id, 'entfernt']]);

  // Austreten geht selbst (nicht als letzter Verwalter)
  r = await admin.api.del(`/tresore/${t.id}/mitglieder/${admin.id}`);
  assert.equal(r.status, 200);
  r = await zwei.api.get(`/tresore/${t.id}/mitglieder`);
  assert.deepEqual(r.body.tresor.entfernt.map((e) => e.grund).sort(), ['ausgetreten', 'entfernt']);

  // persönlicher Tresor: keine Mitglieder
  r = await zwei.api.post(`/tresore/${zwei.c.tresorId}/mitglieder`, { kontoId: drei.id });
  assert.equal(r.body.fehler, 'persoenlich');
});

test('Schlüsselwechsel: atomar, Versionen geprüft, alte Version danach gesperrt', async () => {
  const admin = await person('w-admin', ['technik']);
  const zwei = await person('w-zwei');
  const weg = await person('w-weg');
  const t = await tresorAnlegen(admin);
  for (const p of [zwei, weg]) {
    await hinzufuegen(admin, t, p, 'bearbeiten');
    await freischalten(admin, t, p);
  }
  const e1 = await eintragAnlegen(admin, t, { titel: 'Bank', passwort: 'alt-1' });
  const e2 = await eintragAnlegen(zwei, t, { titel: 'Mail', passwort: 'alt-2' });
  await admin.api.del(`/tresore/${t.id}/eintraege/${e2}?basisVersion=1`); // auch der Papierkorb wird umgeschlüsselt
  await admin.api.del(`/tresore/${t.id}/mitglieder/${weg.id}`);
  const neuVorher = await eintragAnlegen(admin, t, { titel: 'Nach dem Entfernen' });

  const neu = admin.c.s.randombytes_buf(32);
  const { body: { eintraege } } = await admin.api.get(`/tresore/${t.id}/eintraege`);
  const umgeschluesselt = eintraege.map((e) => ({
    id: e.id, basisVersion: e.version,
    umschlag: admin.c.eintragMit(t.id, neu, 2, e.id, admin.c.eintragLesenMit(t.id, t.schl, 1, e.id, e.umschlag)),
  }));
  const zugaenge = [admin.c.zugang(t.id, 2, neu, admin.c.ich), admin.c.zugang(t.id, 2, neu, zwei.c.ich)];
  const body = { basisVersion: 1, name: admin.c.name(t.id, 2, neu, 'Gruppe'), zugaenge, eintraege: umgeschluesselt };

  let r = await admin.api.post(`/tresore/${t.id}/schluesselwechsel`, { ...body, basisVersion: 2 });
  assert.equal(r.body.fehler, 'schluessel_veraltet');
  r = await admin.api.post(`/tresore/${t.id}/schluesselwechsel`, { ...body, zugaenge: [zugaenge[0]] });
  assert.equal(r.body.fehler, 'mitglieder_geaendert');
  r = await admin.api.post(`/tresore/${t.id}/schluesselwechsel`, { ...body, zugaenge: [...zugaenge, admin.c.zugang(t.id, 2, neu, weg.c.ich)] });
  assert.equal(r.body.fehler, 'mitglieder_geaendert', 'Entfernte bekommen keinen Zugang');
  r = await admin.api.post(`/tresore/${t.id}/schluesselwechsel`, { ...body, eintraege: umgeschluesselt.slice(1) });
  assert.equal(r.body.fehler, 'eintraege_geaendert');
  r = await admin.api.post(`/tresore/${t.id}/schluesselwechsel`, { ...body, zugaenge: [admin.c.zugang(t.id, 1, neu, admin.c.ich), zugaenge[1]] });
  assert.equal(r.status, 400, 'Zugang mit alter Version');
  // Jemand ändert einen Eintrag dazwischen → Konflikt, nichts geändert
  r = await zwei.api.put(`/tresore/${t.id}/eintraege/${e1}`, { umschlag: zwei.c.eintragMit(t.id, t.schl, 1, e1, { titel: 'Bank', passwort: 'alt-1b' }), basisVersion: 1, schluesselVersion: 1 });
  assert.equal(r.status, 200);
  r = await admin.api.post(`/tresore/${t.id}/schluesselwechsel`, body);
  assert.equal(r.body.fehler, 'eintraege_geaendert');
  assert.equal((await tresorVon(admin, t.id)).schluesselVersion, 1, 'nichts geändert');

  // mit aktuellem Stand nochmals
  const { body: { eintraege: aktuell } } = await admin.api.get(`/tresore/${t.id}/eintraege`);
  body.eintraege = aktuell.map((e) => ({
    id: e.id, basisVersion: e.version,
    umschlag: admin.c.eintragMit(t.id, neu, 2, e.id, admin.c.eintragLesenMit(t.id, t.schl, 1, e.id, e.umschlag)),
  }));
  r = await admin.api.post(`/tresore/${t.id}/schluesselwechsel`, body);
  assert.equal(r.body.fehler, 'verlauf_geaendert', 'frühere Fassungen gehören dazu (V2)');
  const { body: { fassungen } } = await admin.api.get(`/tresore/${t.id}/verlauf`);
  body.verlauf = fassungen.map((f) => ({
    eintragId: f.eintragId, version: f.version,
    umschlag: admin.c.eintragMit(t.id, neu, 2, f.eintragId, admin.c.eintragLesenMit(t.id, t.schl, 1, f.eintragId, f.umschlag)),
  }));
  r = await admin.api.post(`/tresore/${t.id}/schluesselwechsel`, body);
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.schluesselVersion, 2);
  // Dritte Prüfung: Der Entfernte kannte den alten Schlüssel, also alles, was damit verschlüsselt war –
  // auch was nach dem Entfernen angelegt wurde (ein böswilliger Server reicht es ihm weiter).
  assert.deepEqual(r.body.zuAendern.sort(), [e1, e2, neuVorher].sort(), 'alles mit dem alten Schlüssel');

  // zwei öffnet den neuen Zugang und liest; alte Version wird abgewiesen
  const tz = await tresorVon(zwei, t.id);
  assert.equal(tz.schluesselVersion, 2);
  assert.equal(tz.wechselNoetig, false);
  assert.equal(tz.zugang.version, 2);
  const schl2 = zwei.c.zugangOeffnen(t.id, tz.zugang, admin.c.ich.signPublic);
  const { body: { eintraege: neuListe } } = await zwei.api.get(`/tresore/${t.id}/eintraege`);
  assert.ok(neuListe.every((e) => e.schluesselVersion === 2));
  assert.equal(zwei.c.eintragLesenMit(t.id, schl2, 2, e1, neuListe.find((e) => e.id === e1).umschlag).passwort, 'alt-1b');
  const id = uuid();
  r = await zwei.api.post(`/tresore/${t.id}/eintraege`, { id, umschlag: zwei.c.eintragMit(t.id, t.schl, 1, id, {}), schluesselVersion: 1 });
  assert.equal(r.body.fehler, 'schluessel_veraltet');
  r = await admin.api.post(`/tresore/${t.id}/schluesselwechsel`, body);
  assert.equal(r.body.fehler, 'schluessel_veraltet', 'nicht zweimal');

  // Protokoll merkt sich, wer entfernt wurde und welche Einträge zu ändern sind
  r = await zwei.api.get(`/tresore/${t.id}/protokoll`);
  const w = r.body.protokoll.find((p) => p.aktion === 'schluessel_gewechselt');
  assert.equal(w.details.version, 2);
  assert.deepEqual(w.details.entfernt.map((e) => e.konto), [weg.id]);
  assert.equal(r.body.namen[weg.id], 'Person w-weg');
});

test('AD-Tresor: Abgleich fügt hinzu, entfernt, Ausgetretene, Schutz vor Fehlkonfiguration', async () => {
  const admin = await person('ad-admin', ['technik']);
  const anna = await person('ad-anna');
  const bert = await person('ad-bert');
  const clara = await person('ad-clara');
  const ohne = await person('ad-ohne-gruppe');
  const sub = (p) => p.sub;
  ak.benutzer = [
    { uid: sub(admin), gruppen: ['technik'] },
    { uid: sub(anna), gruppen: ['technik', 'stweg1-ausschuss'] },
    { uid: sub(bert), gruppen: ['technik'] },
    { uid: sub(clara), gruppen: ['stweg1-ausschuss'] },
    { uid: sub(ohne), gruppen: [] },
    { uid: 'noch-ohne-konto', gruppen: ['technik'] },
  ];
  // andere Konten aus früheren Tests sind in authentik nicht bekannt → würden als «gelöscht» gelten.
  // Darum gehören sie hier dazu (aktiv, ohne Gruppe).
  const { rows } = await u.pool.query('SELECT authentik_sub FROM konto WHERE ersetzt_durch IS NULL');
  for (const r of rows) if (!ak.benutzer.some((b) => b.uid === r.authentik_sub)) ak.benutzer.push({ uid: r.authentik_sub, gruppen: [] });

  // Gruppenliste für Admins
  let r = await admin.api.get('/ad-gruppen');
  assert.deepEqual(r.body.gruppen, ['Präsident', 'stweg1-ausschuss', 'technik', 'verwaltung']);
  assert.equal((await clara.api.get('/ad-gruppen')).status, 403);
  assert.equal((await anna.api.get('/ad-gruppen')).status, 200, 'anna ist in technik (aus dem Abgleich)');

  const t = await tresorAnlegen(admin, { art: 'ad', adGruppe: 'Technik' });
  r = await admin.api.post('/abgleich');
  assert.equal(r.status, 200, JSON.stringify(r.body));
  assert.equal(r.body.hinzu, 0, 'schon beim Anlegen abgeglichen');
  r = await admin.api.get(`/tresore/${t.id}/mitglieder`);
  const nach = Object.fromEntries(r.body.mitglieder.map((m) => [m.kontoId, m]));
  assert.equal(nach[anna.id].status, 'ausstehend');
  assert.equal(nach[anna.id].rolle, 'bearbeiten');
  assert.equal(nach[anna.id].quelle, 'ad');
  assert.equal(nach[admin.id].quelle, 'manuell');
  assert.equal(nach[clara.id], undefined);
  assert.equal((await tresorVon(anna, t.id)).status, 'ausstehend');
  assert.equal((await tresorVon(anna, t.id)).adGruppe, 'Technik');

  assert.equal((await admin.api.get(`/tresore/${t.id}/protokoll`)).body.protokoll.filter((p) => p.aktion === 'mitglied_hinzugefuegt').length, 2,
    'anna und bert; admin ist schon Mitglied');

  await freischalten(admin, t, anna);
  r = await admin.api.put(`/tresore/${t.id}/mitglieder/${anna.id}`, { rolle: 'verwalten' });
  assert.equal(r.status, 200, 'Rollen in der App');
  r = await admin.api.del(`/tresore/${t.id}/mitglieder/${bert.id}`);
  assert.equal(r.body.fehler, 'ad_mitglied', 'AD-Mitglieder entfernt authentik');

  // anna verlässt die Gruppe, bert wird deaktiviert
  ak.benutzer.find((b) => b.uid === sub(anna)).gruppen = ['stweg1-ausschuss'];
  ak.benutzer.find((b) => b.uid === sub(bert)).aktiv = false;
  r = await admin.api.post('/abgleich');
  assert.equal(r.body.entfernt, 2);
  r = await admin.api.get(`/tresore/${t.id}/mitglieder`);
  assert.deepEqual(r.body.mitglieder.map((m) => m.kontoId), [admin.id]);
  assert.deepEqual(r.body.tresor.entfernt.map((e) => [e.kontoId, e.grund]), [[anna.id, 'ad_gruppe']], 'bert war nie aktiv → kein Wechsel nötig');
  r = await admin.api.get(`/tresore/${t.id}/protokoll`);
  const weg = r.body.protokoll.filter((p) => p.aktion === 'mitglied_entfernt');
  assert.ok(weg.every((p) => p.kontoId === null), 'Abgleich hat kein Konto');
  assert.deepEqual(weg.map((p) => p.details.grund).sort(), ['ad_gruppe', 'ad_konto']);

  // Ausgetretene verlieren auch manuelle Mitgliedschaften (eigene Gruppen)
  const e = await tresorAnlegen(admin);
  await hinzufuegen(admin, e, clara);
  await freischalten(admin, e, clara);
  ak.benutzer.find((b) => b.uid === sub(clara)).aktiv = false;
  await admin.api.post('/abgleich');
  assert.equal(await tresorVon(clara, e.id), undefined);
  assert.equal((await tresorVon(admin, e.id)).wechselNoetig, true);

  // Gruppe weg in authentik → Tresor wird übersprungen, niemand entfernt
  const t2 = await tresorAnlegen(admin, { art: 'ad', adGruppe: 'gibt-es-nicht' });
  r = await admin.api.post('/abgleich');
  assert.deepEqual(r.body.uebersprungen, ['gibt-es-nicht']);
  assert.equal((await admin.api.get(`/tresore/${t2.id}/mitglieder`)).body.mitglieder.length, 1);

  // Die meisten Konten fehlen in authentik (falscher sub-Modus) → nichts entfernen
  const gesichert = ak.benutzer;
  ak.benutzer = [{ uid: sub(admin), gruppen: ['technik'] }];
  r = await admin.api.post('/abgleich');
  assert.match(r.body.gewarnt, /nichts entfernt/);
  assert.equal(r.body.entfernt, 0);
  // authentik kaputt → Fehler, nichts geändert
  ak.kaputt = true;
  r = await admin.api.post('/abgleich');
  assert.equal(r.status, 502);
  assert.equal(r.body.fehler, 'authentik');
  ak.kaputt = false;
  ak.benutzer = gesichert;

  // Admin ohne groups-Claim im Token: Gruppen aus dem letzten Abgleich
  const ohneClaim = await u.als(sub(admin));
  assert.equal((await ohneClaim.get('/ich')).body.nutzer.admin, true);
  assert.equal((await (await u.als(sub(anna))).get('/ich')).body.nutzer.admin, false);

  // Verknüpfen geht nicht mehr (nur verwaltet); alte AD-Tresore lassen sich lösen: nur Admin + Verwalter
  r = await admin.api.put(`/tresore/${e.id}/ad-gruppe`, { adGruppe: 'stweg1-ausschuss' });
  assert.equal(r.body.fehler, 'ad_nur_verwaltet');
  await adVerknuepfen(e.id, 'stweg1-ausschuss');
  r = await admin.api.get(`/tresore/${e.id}/mitglieder`);
  assert.ok(r.body.mitglieder.some((m) => m.kontoId === anna.id && m.quelle === 'ad'));
  assert.equal(r.body.tresor.art, 'ad');
  await freischalten(admin, e, anna);
  r = await admin.api.put(`/tresore/${e.id}/mitglieder/${anna.id}`, { rolle: 'verwalten' });
  r = await anna.api.put(`/tresore/${e.id}/ad-gruppe`, { adGruppe: null });
  assert.equal(r.body.fehler, 'nur_admin', 'Verwalter ohne Admin');
  r = await admin.api.put(`/tresore/${e.id}/ad-gruppe`, { adGruppe: null });
  assert.equal(r.status, 200);
  r = await admin.api.get(`/tresore/${e.id}/mitglieder`);
  assert.equal(r.body.tresor.art, 'eigen');
  assert.ok(r.body.mitglieder.every((m) => m.quelle === 'manuell'));
});

test('AD-Abgleich entfernt nie den letzten aktiven Verwalter', async () => {
  const admin = await person('lv-admin', ['technik']);
  const dora = await person('lv-dora');
  const emil = await person('lv-emil');
  ak.benutzer = [];
  const { rows } = await u.pool.query('SELECT authentik_sub FROM konto WHERE ersetzt_durch IS NULL');
  for (const r of rows) ak.benutzer.push({ uid: r.authentik_sub, gruppen: [] });
  const b = (p) => ak.benutzer.find((x) => x.uid === p.sub);
  b(admin).gruppen = ['technik'];
  b(dora).gruppen = ['verwaltung'];
  b(emil).gruppen = ['verwaltung'];

  const t = await tresorAnlegen(admin, { art: 'ad', adGruppe: 'verwaltung' });
  let r = await admin.api.post('/abgleich');
  assert.equal(r.status, 200, JSON.stringify(r.body));
  await freischalten(admin, t, dora);
  await freischalten(admin, t, emil);
  r = await admin.api.put(`/tresore/${t.id}/mitglieder/${dora.id}`, { rolle: 'verwalten' });
  assert.equal(r.status, 200);
  r = await admin.api.del(`/tresore/${t.id}/mitglieder/${admin.id}`);
  assert.equal(r.status, 200, 'admin tritt aus, dora ist jetzt einzige Verwalterin');

  // dora verlässt die AD-Gruppe, emil auch: emil geht, dora bleibt
  b(dora).gruppen = [];
  b(emil).gruppen = [];
  r = await admin.api.post('/abgleich');
  assert.equal(r.body.entfernt, 1);
  assert.deepEqual(r.body.behalten, [{ tresor: t.id, konto: dora.id }]);
  r = await dora.api.get(`/tresore/${t.id}/mitglieder`);
  assert.deepEqual(r.body.mitglieder.map((m) => [m.kontoId, m.rolle, m.status]), [[dora.id, 'verwalten', 'aktiv']]);

  // auch deaktiviert bleibt sie (Ausgetretene), Protokoll nur einmal
  b(dora).aktiv = false;
  r = await admin.api.post('/abgleich');
  assert.equal(r.body.entfernt, 0);
  assert.ok(await tresorVon(dora, t.id), 'dora sieht den Tresor weiterhin');
  const p = (await dora.api.get(`/tresore/${t.id}/protokoll`)).body.protokoll.filter((x) => x.aktion === 'letzter_verwalter_behalten');
  assert.equal(p.length, 1, 'höchstens ein Eintrag am Tag');
  assert.equal(p[0].details.konto, dora.id);
  assert.equal(p[0].details.grund, 'ad_gruppe');
  b(dora).aktiv = true;
});

test('Ohne authentik-Token: Abgleich aus, Rest geht', async () => {
  const ohne = await umgebung();
  try {
    const c = await K.neuerClient();
    const api = await ohne.als('ohne-token', { gruppen: ['technik'] });
    await api.post('/konto', c.einrichtung);
    assert.equal((await api.get('/ad-gruppen')).body.fehler, 'abgleich_aus');
    assert.equal((await api.post('/abgleich')).status, 503);
    assert.equal((await api.get('/ich')).body.nutzer.admin, true);
  } finally {
    await ohne.ende();
  }
});

test('Ablage der bekannten Schlüssel: Versionen verhindern Überschreiben', async () => {
  const p = await person('ablage');
  let r = await p.api.get('/konto/ablage');
  assert.deepEqual(r.body, { version: 0, umschlag: null });
  const u1 = K.verschluesseln(p.c.s, p.c.s.randombytes_buf(32), Buffer.from('a'), Buffer.from('x')).toString('base64');
  r = await p.api.put('/konto/ablage', { basisVersion: 0, umschlag: u1 });
  assert.equal(r.body.version, 1);
  r = await p.api.put('/konto/ablage', { basisVersion: 0, umschlag: u1 });
  assert.equal(r.status, 409);
  assert.equal(r.body.version, 1);
  assert.equal(r.body.umschlag, u1);
  assert.equal((await p.api.put('/konto/ablage', { basisVersion: 1, umschlag: 'AAAA' })).status, 400);
});

test('Konto zurücksetzen: Gruppentresore wieder ausstehend, Schlüsselwechsel nötig', async () => {
  const admin = await person('z-admin', ['technik']);
  const p = await person('z-person');
  const t = await tresorAnlegen(admin);
  await hinzufuegen(admin, t, p, 'verwalten');
  await freischalten(admin, t, p);

  const neu = await K.neuerClient();
  let r = await p.api.post('/konto/zuruecksetzen', neu.einrichtung);
  assert.equal(r.body.feld, 'bestaetigung');
  assert.equal((await (await u.als('z-niemand')).post('/konto/zuruecksetzen',
    { ...neu.einrichtung, bestaetigung: 'ZURÜCKSETZEN', ...await u.zuruecksetzenFrisch('z-niemand') })).body.fehler, 'kein_konto');
  // Nur mit frischer Anmeldung derselben Person (ein Token allein genügt nicht)
  r = await p.api.post('/konto/zuruecksetzen', { ...neu.einrichtung, bestaetigung: 'ZURÜCKSETZEN' });
  assert.deepEqual([r.status, r.body.fehler, r.body.grund], [403, 'frische_anmeldung', 'ohne_id_token']);
  r = await p.api.post('/konto/zuruecksetzen', { ...neu.einrichtung, bestaetigung: 'ZURÜCKSETZEN', ...await u.zuruecksetzenFrisch('z-admin') });
  assert.deepEqual([r.status, r.body.grund], [403, 'andere_person']);
  r = await p.api.post('/konto/zuruecksetzen',
    { ...neu.einrichtung, bestaetigung: 'ZURÜCKSETZEN', ...await u.zuruecksetzenFrisch('z-person', { authTime: Math.floor(Date.now() / 1000) - 3600 }) });
  assert.deepEqual([r.status, r.body.grund], [403, 'nicht_frisch']);
  const frisch = await u.zuruecksetzenFrisch('z-person');
  r = await p.api.post('/konto/zuruecksetzen', { ...neu.einrichtung, bestaetigung: 'ZURÜCKSETZEN', ...frisch });
  assert.equal(r.status, 201, JSON.stringify(r.body));
  assert.equal(r.body.gruppentresore, 1);
  // Dieselbe Anmeldung gilt nur einmal
  const nochmal = await K.neuerClient();
  r = await p.api.post('/konto/zuruecksetzen', { ...nochmal.einrichtung, bestaetigung: 'ZURÜCKSETZEN', ...frisch });
  assert.deepEqual([r.status, r.body.grund], [403, 'schon_verwendet']);

  r = await p.api.get('/ich');
  assert.equal(r.body.konto.id, neu.kontoId);
  assert.equal(r.body.geraete.length, 1, 'nur das neue Gerät');
  const ts = (await p.api.get('/tresore')).body.tresore;
  assert.deepEqual(ts.map((x) => [x.art, x.status, x.rolle]), [['persoenlich', 'aktiv', 'verwalten'], ['eigen', 'ausstehend', 'verwalten']]);
  r = await admin.api.get(`/tresore/${t.id}/mitglieder`);
  assert.deepEqual(r.body.tresor.entfernt.map((e) => [e.kontoId, e.grund]), [[p.id, 'zurueckgesetzt']]);
  const m = r.body.mitglieder.find((x) => x.kontoId === neu.kontoId);
  assert.equal(m.schluessel.boxPublic, neu.ich.boxPublic, 'neuer Schlüssel → App warnt «Schlüssel geändert»');
  assert.equal(m.ersetzt, p.id, 'die App erkennt das alte Konto');
  assert.equal(r.body.mitglieder.find((x) => x.kontoId === admin.id).ersetzt, null);
  assert.equal((await admin.api.get(`/konten/${p.id}/schluessel`)).status, 200, 'altes Konto bleibt fürs Protokoll');
});

test('Zero-Knowledge: auch Gruppentresore ohne Klartext in der Datenbank', async () => {
  const admin = await person('zk-admin', ['technik']);
  const t = await tresorAnlegen(admin);
  await eintragAnlegen(admin, t, { titel: 'Gruppen-Titel-Unsichtbar', passwort: 'Gruppen-Geheimnis-4303' });
  for (const tab of ['konto', 'tresor', 'mitglied', 'eintrag', 'protokoll', 'tresor_entfernt']) {
    const { rows } = await u.pool.query(`SELECT * FROM ${tab}`);
    const alles = JSON.stringify(rows, (k, v) => (v && v.type === 'Buffer' ? Buffer.from(v.data).toString('latin1') : v));
    for (const w of ['Gruppen-Titel-Unsichtbar', 'Gruppen-Geheimnis-4303', 'Tresorname-Geheim']) assert.ok(!alles.includes(w), `${w} in ${tab}`);
  }
});
