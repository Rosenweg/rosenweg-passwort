// SPDX-License-Identifier: GPL-3.0-or-later
//
// Regressionstests aus der Nachprüfung vom 22.12.2026 (PoCs N1–N3). Die
// Angriffe stammen unverändert aus den PoCs; die Erwartungen sind umgedreht:
// Nach den Fixes (Sicherheit 2, 0.7.1) muss jeder Angriff scheitern.
import 'package:flutter_test/flutter_test.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_passwort/dienste/anmeldung.dart';
import 'package:rosenweg_passwort/dienste/gruppen.dart';
import 'package:rosenweg_passwort/dienste/passkey.dart';
import 'package:rosenweg_passwort/dienste/tresor_dienst.dart';
import 'package:sodium/sodium_sumo.dart';

import 'fake_server.dart';

const schnell = Argon2Parameter(ops: 1, mem: 8 * 1024 * 1024);

void main() {
  late SodiumSumo sodium;
  late Krypto k;
  late FakeServer server;

  setUpAll(() async {
    sodium = await SodiumSumoInit.init();
    k = Krypto(sodium);
  });
  setUp(() => server = FakeServer());

  Future<(TresorDienst, String)> person(String sub, {bool admin = false}) async {
    if (admin) server.admins.add(sub);
    final d = TresorDienst(
      krypto: k,
      api: server.als(sub),
      anmeldung: Anmeldung(const OidcEinstellungen(issuer: 'https://x.test/', clientId: 'passwort', scopes: 'openid')),
      passkeys: Passkeys(),
    );
    await d.kontoLaden();
    final code = d.einrichtungVorbereiten(parameter: schnell);
    final g = code.split('-');
    expect(d.bestaetigungPasst(g[1], g[5]), isTrue);
    await d.einrichtungAbschliessen();
    return (d, code);
  }

  Future<(TresorDienst, TresorDienst, String, String)> vorstand() async {
    final (anna, _) = await person('anna', admin: true);
    final (bert, bertCode) = await person('bert');
    await anna.tresorAnlegen('Vorstand');
    final tId = anna.tresorId!;
    await anna.mitgliedHinzufuegen(tId, bert.kontoId!, Rolle.bearbeiten);
    await anna.freischalten(anna.wartende.single);
    await anna.speichern(null, Eintrag(titel: 'Bank', passwort: 'geheim-123'));
    await bert.tresoreLaden();
    final t = bert.tresore.firstWhere((t) => t.id == tId);
    await bert.ausstellerBestaetigen(t);
    return (anna, bert, tId, bertCode);
  }

  OeffentlicheSchluessel oeff(String id) {
    final j = server.konten[id]!;
    return OeffentlicheSchluessel(kontoId: id, box: ausB64(j['boxPublic'] as String), sign: ausB64(j['signPublic'] as String), signatur: ausB64(j['signatur'] as String));
  }

  test('N1: Server tauscht den Schlüssel eines Mitglieds vor dem Wechsel – es bekommt keinen neuen Zugang', () async {
    final (anna, bert, tId, _) = await vorstand();
    final (clara, _) = await person('clara');
    await anna.mitgliedHinzufuegen(tId, clara.kontoId!, Rolle.lesen);
    await anna.freischalten(anna.wartende.single); // anna (von bert geprüft) signiert claras Zugang
    expect(server.mitglieder[tId]![clara.kontoId!]!['bindung'], isNotNull, reason: 'Format 2: Empfängerbindung');
    // Bösartiger Server: claras Schlüssel gegen eigenen tauschen (gleiche Konto-ID, gültige Selbstsignatur).
    final fremd = k.neueKontoschluessel();
    final fo = k.oeffentlich(fremd, clara.kontoId!);
    server.konten[clara.kontoId!]!.addAll({'boxPublic': b64(fo.box), 'signPublic': b64(fo.sign), 'signatur': b64(fo.signatur)});
    server.mitglieder[tId]![bert.kontoId!]!['rolle'] = 'verwalten'; // V2: freiwilliger Wechsel nur mit «verwalten»
    final w = await bert.schluesselWechseln(tId);
    expect(w.ausgelassen, ['Person clara'], reason: 'die Bindung deckt den unterschobenen Schlüssel nicht');
    final m = server.mitglieder[tId]![clara.kontoId!]!;
    expect(m['status'], 'ausstehend');
    expect(m['versiegelt'], isNull, reason: 'kein Zugang für den Server-Schlüssel');
  });

  test('N1: ohne Tausch bekommt das Mitglied über die Bindung den neuen Zugang; alter Zugang ohne Bindung → ausgelassen', () async {
    final (anna, bert, tId, _) = await vorstand();
    final (clara, _) = await person('clara');
    final (dora, _) = await person('dora');
    await anna.mitgliedHinzufuegen(tId, clara.kontoId!, Rolle.lesen);
    await anna.freischalten(anna.wartende.single);
    await anna.mitgliedHinzufuegen(tId, dora.kontoId!, Rolle.lesen);
    await anna.freischalten(anna.wartende.single);
    // doras Zugang im alten Format (wie von einer App vor 0.7.1): nur die v1-Signatur
    // und ohne Einladung (wie vor 0.9.0) – mit gültiger Einladung käme sie seit 0.9.1 mit (W1)
    server.mitglieder[tId]![dora.kontoId!]!..remove('bindung')..remove('einladung');
    server.mitglieder[tId]![bert.kontoId!]!['rolle'] = 'verwalten'; // V2: freiwilliger Wechsel nur mit «verwalten»
    final w = await bert.schluesselWechseln(tId);
    expect(w.ausgelassen, ['Person dora'], reason: 'alter Zugang ohne Bindung zählt nicht (auch nicht geprüft, W1)');
    final m = server.mitglieder[tId]![clara.kontoId!]!;
    expect(m['status'], 'aktiv');
    expect(m['version'], 2);
    // clara kennt bert (neuer Aussteller) noch nicht: einmal Prüfcode, dann öffnet sie den neuen Schlüssel.
    await clara.tresoreLaden();
    final tc = clara.tresore.firstWhere((t) => t.id == tId);
    expect(tc.aussteller?.schluessel.kontoId, bert.kontoId);
    await clara.ausstellerBestaetigen(tc);
    expect(clara.tresore.firstWhere((t) => t.id == tId).problem, isNull, reason: 'Zugang für claras echten Schlüssel (bert hat sie nie geprüft)');
  });

  test('N2: verwalteter Tresor mit gefälschtem Admin und gefälschtem Dienst bleibt zu', () async {
    final (bert, _) = await person('bert');
    // Server erzeugt «Admin» und «Dienst» selbst
    final adminId = k.neueId();
    final admin = k.neueKontoschluessel();
    final ao = k.oeffentlich(admin, adminId);
    server.konten[adminId] = {'id': adminId, 'name': 'Admin Echt', 'art': 'person', 'boxPublic': b64(ao.box), 'signPublic': b64(ao.sign), 'signatur': b64(ao.signatur)};
    final dienstId = k.neueId();
    final dk = k.neueKontoschluessel();
    final dO = k.oeffentlich(dk, dienstId);
    server.konten[dienstId] = {'id': dienstId, 'name': 'Tresor-Dienst', 'art': 'dienst', 'boxPublic': b64(dO.box), 'signPublic': b64(dO.sign), 'signatur': b64(dO.signatur)};
    server.bestaetigungen[dienstId] = {
      'zweck': 'dienst', 'vonKonto': adminId, 'signatur': b64(k.schluesselBestaetigen(admin, adminId, dO)),
      'bestaetigt': DateTime.now().toIso8601String(), 'widerrufen': null,
    };
    final tId = k.neueId();
    final tk = Tresorschluessel(tId, 1, k.neuerSchluessel());
    final z = k.zugangErstellen(tresor: tk, fuer: oeff(bert.kontoId!), von: dk, vonKonto: dienstId);
    server.tresore[tId] = {'art': 'verwaltet', 'name': b64(k.tresornameVerschluesseln(tk, 'Vorstand (AD)')), 'version': 1, 'adGruppe': 'vorstand'};
    server.mitglieder[tId] = {
      bert.kontoId!: {'rolle': 'bearbeiten', 'status': 'aktiv', 'quelle': 'ad', 'versiegelt': b64(z.versiegelt), 'signatur': b64(z.signatur), 'von': dienstId, 'version': 1},
    };
    server.eintraege[tId] = {};
    await bert.tresoreLaden();
    final t = bert.tresore.firstWhere((t) => t.id == tId);
    expect(t.problem, contains('eingebaute Schlüssel des Tresor-Dienstes'));
    expect(t.name, isNull);
    expect(bert.bekannte.stand(k, ao), SchluesselStand.unbekannt, reason: 'der Admin wird nicht mehr per TOFU gemerkt');

    // Ein Gruppentresor vom gefälschten Admin öffnet nicht ohne Prüfcode.
    final g = k.neueId();
    final gk = Tresorschluessel(g, 1, k.neuerSchluessel());
    final gz = k.zugangErstellen(tresor: gk, fuer: oeff(bert.kontoId!), von: admin, vonKonto: adminId);
    server.tresore[g] = {'art': 'eigen', 'name': b64(k.tresornameVerschluesseln(gk, 'Familie')), 'version': 1};
    server.mitglieder[g] = {
      bert.kontoId!: {'rolle': 'bearbeiten', 'status': 'aktiv', 'quelle': 'manuell', 'versiegelt': b64(gz.versiegelt), 'signatur': b64(gz.signatur), 'von': adminId, 'version': 1},
    };
    server.eintraege[g] = {};
    await bert.tresoreLaden();
    final tg = bert.tresore.firstWhere((t) => t.id == g);
    expect(tg.problem, isNotNull);
    expect(tg.aussteller?.schluessel.kontoId, adminId, reason: 'wartet auf den Prüfcode-Vergleich');

    // Auch «gesehen» (z. B. früher per TOFU gemerkt) reicht nicht mehr.
    bert.bekannte.merken(k, ao, geprueft: false, name: 'Admin Echt');
    await bert.tresoreLaden();
    expect(bert.tresore.firstWhere((t) => t.id == g).aussteller, isNotNull);
  });

  test('N3: leere Ablage → Gruppentresore bleiben zu, keine neue Ablage, kein Rollback', () async {
    final (anna, bert, tId, bertCode) = await vorstand();
    final alt = Map<String, dynamic>.of(server.mitglieder[tId]![bert.kontoId!]!);
    final altName = server.tresore[tId]!['name'];
    await anna.schluesselWechseln(tId);
    await bert.tresoreLaden();
    expect(server.tresore[tId]!['version'], 2);
    // Server: Ablage von bert «vergessen», dann Rollback auf Version 1
    server.ablage.remove(bert.kontoId!);
    server.mitglieder[tId]![bert.kontoId!]!.addAll(alt);
    server.tresore[tId]!.addAll({'version': 1, 'name': altName});
    bert.sperren();
    await bert.mitCodeEntsperren(bertCode);
    expect(bert.ablageAlarm, contains('leer'));
    final t = bert.tresore.firstWhere((t) => t.id == tId);
    expect(t.problem, isNotNull);
    expect(t.aussteller, isNull, reason: 'keine Prüfcode-Frage, über die der Rollback durchginge');
    expect(bert.tresore.firstWhere((t) => t.persoenlich).problem, isNull, reason: 'der persönliche Tresor bleibt nutzbar');
    await bert.gruppenPflegen();
    expect(server.ablage[bert.kontoId!], isNull, reason: 'die App legt die Ablage nicht still neu an');
    // Bewusst angenommen: kein Alarm mehr, auch nicht nach dem nächsten Entsperren; der
    // zurückgespielte Schlüssel öffnet aber erst nach dem Prüfcode-Vergleich mit anna.
    await bert.ablageAnnehmen();
    expect(bert.ablageAlarm, isNull);
    bert.sperren();
    await bert.mitCodeEntsperren(bertCode);
    expect(bert.ablageAlarm, isNull);
    expect(bert.tresore.firstWhere((t) => t.id == tId).aussteller?.schluessel.kontoId, anna.kontoId);
  });

  test('N3: ältere Ablage-Fassung → Alarm; bewusst annehmen hebt ihn auf', () async {
    final (anna, bert, tId, bertCode) = await vorstand();
    final alteAblage = server.ablage[bert.kontoId!]!;
    await anna.schluesselWechseln(tId);
    await bert.tresoreLaden(); // Marke Version 2 → neue Ablage-Fassung
    expect(server.ablage[bert.kontoId!]!.$1 > alteAblage.$1, isTrue);
    server.ablage[bert.kontoId!] = alteAblage;
    bert.sperren();
    await bert.mitCodeEntsperren(bertCode);
    expect(bert.ablageAlarm, contains('älter'));
    expect(bert.tresore.firstWhere((t) => t.id == tId).problem, isNotNull);
    await bert.ablageAnnehmen();
    expect(bert.ablageAlarm, isNull);
    // Mit der alten Fassung kennt bert annas Schlüssel (geprüft) – der Tresor geht wieder auf.
    expect(bert.tresore.firstWhere((t) => t.id == tId).problem, isNull);
  });
}
