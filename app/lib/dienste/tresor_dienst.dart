// SPDX-License-Identifier: GPL-3.0-or-later
//
// Zustand und Abläufe der App: Anmeldung, Einrichtung, Entsperren, Sync und
// Einträge des persönlichen Tresors. Alles Ver- und Entschlüsseln passiert
// hier im Client; zum Server gehen nur Umschläge.
import 'dart:async';
import 'package:flutter/foundation.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:sodium/sodium_sumo.dart';

import 'anmeldung.dart';
import 'api.dart';
import 'passkey.dart';

enum AppPhase { laden, abgemeldet, einrichten, gesperrt, offen, fehler }

/// Ein Eintrag, wie ihn die App kennt (entschlüsselt).
class EintragZustand {
  EintragZustand({
    required this.id,
    required this.eintrag,
    required this.version,
    required this.geaendert,
    this.geloescht,
    this.kaputt = false,
  });
  final String id;

  /// null, wenn er sich nicht entschlüsseln liess ([kaputt]).
  final Eintrag? eintrag;
  final int version;
  final DateTime geaendert;
  final DateTime? geloescht;
  final bool kaputt;
}

/// Ergebnis beim Speichern.
enum Gespeichert { ok, alsKopie }

class TresorDienst extends ChangeNotifier {
  TresorDienst({required this.krypto, required this.api, required this.anmeldung, required this.passkeys});

  final Krypto krypto;
  final PasswortApi api;
  final Anmeldung anmeldung;
  final Passkeys passkeys;

  AppPhase phase = AppPhase.laden;
  String? fehler;
  String nutzerName = '';
  String? nutzerEmail;

  Map<String, dynamic>? _kontoDaten;
  List<Map<String, dynamic>> geraete = [];

  Kontoschluessel? _konto;
  String? get kontoId => _kontoDaten?['id'] as String?;

  String? tresorId;
  String tresorName = '';
  Tresorschluessel? _tresor;
  int _stand = 0;
  final Map<String, EintragZustand> _eintraege = {};

  /// Wartende Einrichtung (Code angezeigt, noch nicht bestätigt).
  Einrichtung? _einrichtung;

  List<Map<String, dynamic>> get passkeyGeraete => geraete.where((g) => g['art'] == 'passkey').toList();

  List<EintragZustand> eintraege({String suche = '', bool papierkorb = false}) {
    final l = _eintraege.values
        .where((e) => (e.geloescht != null) == papierkorb)
        .where((e) => e.kaputt || e.eintrag!.passt(suche))
        .toList();
    l.sort((a, b) {
      if (a.kaputt != b.kaputt) return a.kaputt ? 1 : -1;
      if (a.kaputt) return a.id.compareTo(b.id);
      return a.eintrag!.titel.toLowerCase().compareTo(b.eintrag!.titel.toLowerCase());
    });
    return l;
  }

  int get anzahl => _eintraege.values.where((e) => e.geloescht == null).length;

  void _setze(AppPhase p, {String? f}) {
    phase = p;
    fehler = f;
    notifyListeners();
  }

  // ───────────────────────── Start und Anmeldung ─────────────────────────

  Future<void> starten() async {
    try {
      final angemeldet = await anmeldung.beimStart();
      if (!angemeldet) return _setze(AppPhase.abgemeldet);
      await _kontoLaden();
    } on AnmeldeFehler catch (e) {
      _setze(AppPhase.abgemeldet, f: e.meldung);
    } catch (e) {
      _setze(AppPhase.fehler, f: _text(e));
    }
  }

  Future<void> anmelden() async {
    try {
      await anmeldung.anmelden();
    } catch (e) {
      _setze(AppPhase.abgemeldet, f: _text(e));
    }
  }

  Future<void> _kontoLaden() async {
    final ich = await api.ich();
    final n = ich['nutzer'] as Map<String, dynamic>;
    nutzerName = n['name'] as String? ?? '';
    nutzerEmail = n['email'] as String?;
    _kontoDaten = ich['konto'] as Map<String, dynamic>?;
    geraete = (ich['geraete'] as List).cast<Map<String, dynamic>>();
    _setze(_kontoDaten == null ? AppPhase.einrichten : AppPhase.gesperrt);
  }

  // ───────────────────────── Einrichtung ─────────────────────────

  /// Schritt 1: Schlüssel und Wiederherstellungscode im Browser erzeugen.
  /// Noch nichts geht an den Server.
  String einrichtungVorbereiten({Argon2Parameter parameter = Argon2Parameter.standard}) {
    _einrichtung?.schluessel.vernichten();
    _einrichtung = krypto.einrichten(krypto.neueId(), parameter: parameter);
    return _einrichtung!.code;
  }

  /// Welche zwei Vierergruppen (1-basiert) zur Bestätigung abgefragt werden.
  static const bestaetigungsGruppen = [2, 6];

  bool bestaetigungPasst(String a, String b) {
    final teile = _einrichtung!.code.split('-');
    String n(String s) => s.replaceAll(RegExp(r'\s'), '').toUpperCase().replaceAll('O', '0').replaceAll(RegExp('[IL]'), '1');
    return n(a) == teile[bestaetigungsGruppen[0] - 1] && n(b) == teile[bestaetigungsGruppen[1] - 1];
  }

  /// Schritt 2 (nach Bestätigung): Konto mit persönlichem Tresor anlegen.
  Future<void> einrichtungAbschliessen() async {
    final e = _einrichtung!;
    final kId = e.oeffentlich.kontoId;
    final tId = krypto.neueId();
    final t = krypto.neuerTresorschluessel(tId, 1);
    final zugang = krypto.zugangErstellen(tresor: t, fuer: e.oeffentlich, von: e.schluessel, vonKonto: kId);
    await api.kontoEinrichten({
      'id': kId,
      'boxPublic': b64(e.oeffentlich.box),
      'signPublic': b64(e.oeffentlich.sign),
      'signatur': b64(e.oeffentlich.signatur),
      'wiederherstellung': _whJson(e.wiederherstellung),
      'tresor': {
        'id': tId,
        'name': b64(krypto.tresornameVerschluesseln(t, 'Persönlich')),
        'zugang': {'versiegelt': b64(zugang.versiegelt), 'signatur': b64(zugang.signatur)},
      },
    });
    t.vernichten();
    final ich = await api.ich();
    _kontoDaten = ich['konto'] as Map<String, dynamic>;
    geraete = (ich['geraete'] as List).cast<Map<String, dynamic>>();
    _konto = e.schluessel;
    _einrichtung = null;
    await _tresorOeffnen();
  }

  Map<String, Object?> _whJson(Wiederherstellung w) => {
    'salz': b64(w.salz),
    'ops': w.parameter.ops,
    'mem': w.parameter.mem,
    'umschlag': b64(w.umschlag),
  };

  // ───────────────────────── Entsperren ─────────────────────────

  OeffentlicheSchluessel get _meineOeffentlichen => OeffentlicheSchluessel(
    kontoId: kontoId!,
    box: ausB64(_kontoDaten!['boxPublic'] as String),
    sign: ausB64(_kontoDaten!['signPublic'] as String),
    signatur: ausB64(_kontoDaten!['signatur'] as String),
  );

  /// Wiederherstellungscode eingeben. Wirft FormatFehler (Tippfehler) oder KryptoFehler.
  Future<void> mitCodeEntsperren(String code) async {
    final w = _kontoDaten!['wiederherstellung'] as Map<String, dynamic>;
    final wh = Wiederherstellung(
      salz: ausB64(w['salz'] as String),
      parameter: Argon2Parameter(ops: w['ops'] as int, mem: w['mem'] as int),
      umschlag: ausB64(w['umschlag'] as String),
    );
    final k = krypto.wiederherstellen(wh, kontoId!, code);
    _pruefeEigeneSchluessel(k);
    _konto = k;
    await _tresorOeffnen();
  }

  Future<void> mitPasskeyEntsperren() async {
    final ids = [for (final g in passkeyGeraete) ausB64(g['credentialId'] as String)];
    if (ids.isEmpty) throw PasskeyFehler('Noch kein Passkey eingerichtet.');
    final (credId, prf) = await passkeys.prfHolen(credentialIds: ids, prfSalz: krypto.passkeyPrfSalz);
    final g = passkeyGeraete.firstWhere((g) => g['credentialId'] == b64(credId),
        orElse: () => throw PasskeyFehler('Dieser Passkey gehört nicht zu deinem Konto.'));
    final schl = krypto.passkeySchluessel(prf);
    try {
      final k = krypto.vonGeraet(ausB64(g['umschlag'] as String), schl, kontoId!, g['id'] as String);
      _pruefeEigeneSchluessel(k);
      _konto = k;
    } on KryptoFehler {
      throw PasskeyFehler('Der Passkey passt nicht (Schlüssel lässt sich nicht öffnen).');
    } finally {
      schl.dispose();
    }
    unawaited(api.geraetGesehen(g['id'] as String).catchError((_) {}));
    await _tresorOeffnen();
  }

  /// Die vom Server gelieferten öffentlichen Schlüssel müssen zu den
  /// entschlüsselten privaten passen (sonst hat jemand etwas vertauscht).
  void _pruefeEigeneSchluessel(Kontoschluessel k) {
    final o = _meineOeffentlichen;
    krypto.oeffentlichePruefen(o);
    final boxGleich = krypto.sodium.memcmp(o.box, k.boxPublic);
    final signGleich = krypto.sodium.memcmp(o.sign, k.signPublic);
    if (!boxGleich || !signGleich) {
      k.vernichten();
      throw KryptoFehler('Die Schlüssel des Servers passen nicht zu deinem Konto.');
    }
  }

  Future<void> passkeyEinrichten(String name) async {
    final k = _konto!;
    final p = await passkeys.erstellen(
      benutzerId: uuidBytes(kontoId!),
      name: nutzerEmail ?? nutzerName,
      anzeigename: nutzerName.isEmpty ? 'Rosenweg' : nutzerName,
      prfSalz: krypto.passkeyPrfSalz,
    );
    Uint8List prf;
    try {
      prf = p.prf ?? (await passkeys.prfHolen(credentialIds: [p.credentialId], prfSalz: krypto.passkeyPrfSalz)).$2;
    } catch (_) {
      await passkeys.verwerfen(p.credentialId);
      rethrow;
    }
    final schl = krypto.passkeySchluessel(prf);
    final gId = krypto.neueId();
    try {
      final umschlag = krypto.fuerGeraet(k, schl, kontoId!, gId);
      await api.geraetAnmelden({
        'id': gId,
        'art': 'passkey',
        'name': name,
        'umschlag': b64(umschlag),
        'credentialId': b64(p.credentialId),
        'signatur': b64(krypto.geraetAnmeldungSignieren(k, kontoId!, gId, 'passkey', umschlag, p.credentialId)),
      });
    } finally {
      schl.dispose();
    }
    geraete = await api.geraete();
    notifyListeners();
  }

  Future<void> geraetEntfernen(String id) async {
    await api.geraetEntfernen(id);
    geraete = await api.geraete();
    notifyListeners();
  }

  /// Neuen Wiederherstellungscode erstellen (der alte gilt danach nicht mehr).
  Future<String> neuerCode({Argon2Parameter parameter = Argon2Parameter.standard}) async {
    final k = _konto!;
    final bytes = krypto.zufall(16);
    final w = krypto.wiederherstellungErstellen(k, kontoId!, bytes, parameter: parameter);
    await api.wiederherstellungErsetzen({..._whJson(w), 'signatur': b64(krypto.wiederherstellungSignieren(k, kontoId!, w))});
    _kontoDaten = (await api.ich())['konto'] as Map<String, dynamic>;
    return krypto.codeAus(bytes);
  }

  void sperren() {
    _konto?.vernichten();
    _konto = null;
    _tresor?.vernichten();
    _tresor = null;
    _eintraege.clear();
    _stand = 0;
    if (phase == AppPhase.offen) _setze(AppPhase.gesperrt);
  }

  void abmelden() {
    sperren();
    anmeldung.abmelden();
    _kontoDaten = null;
    _setze(AppPhase.abgemeldet);
  }

  // ───────────────────────── Tresor und Sync ─────────────────────────

  Future<void> _tresorOeffnen() async {
    final tresore = await api.tresore();
    final t = tresore.firstWhere((t) => t['art'] == 'persoenlich');
    final z = t['zugang'] as Map<String, dynamic>;
    if (z['vonKonto'] != kontoId) throw KryptoFehler('Der persönliche Tresor wurde nicht von dir freigegeben.');
    _tresor = krypto.zugangOeffnen(
      zugang: TresorZugang(versiegelt: ausB64(z['versiegelt'] as String), signatur: ausB64(z['signatur'] as String), vonKonto: z['vonKonto'] as String),
      tresorId: t['id'] as String,
      version: z['version'] as int,
      ich: _konto!,
      meinKonto: kontoId!,
      signierer: _meineOeffentlichen,
    );
    tresorId = t['id'] as String;
    tresorName = krypto.tresornameEntschluesseln(_tresor!, ausB64(t['name'] as String));
    _eintraege.clear();
    _stand = 0;
    await synchronisieren();
    _setze(AppPhase.offen);
  }

  Future<void> synchronisieren() async {
    if (_tresor == null) return;
    final r = await api.eintraege(tresorId!, seit: _stand);
    for (final e in (r['eintraege'] as List).cast<Map<String, dynamic>>()) {
      _uebernehmen(e);
    }
    _stand = r['stand'] as int;
    notifyListeners();
  }

  EintragZustand _uebernehmen(Map<String, dynamic> e) {
    final id = e['id'] as String;
    Eintrag? eintrag;
    var kaputt = false;
    try {
      final t = _tresor!;
      if (e['schluesselVersion'] != t.version) throw KryptoFehler('andere Schlüsselversion');
      eintrag = Eintrag.fromJson(krypto.eintragEntschluesseln(t, id, ausB64(e['umschlag'] as String)));
    } on Exception {
      kaputt = true;
    }
    final z = EintragZustand(
      id: id,
      eintrag: eintrag,
      version: e['version'] as int,
      geaendert: DateTime.parse(e['geaendert'] as String).toLocal(),
      geloescht: e['geloescht'] == null ? null : DateTime.parse(e['geloescht'] as String).toLocal(),
      kaputt: kaputt,
    );
    _eintraege[id] = z;
    final a = e['aenderung'] as int;
    if (a > _stand) _stand = a;
    return z;
  }

  Map<String, Object?> _umschlagFuer(String id, Eintrag e) =>
      {'umschlag': b64(krypto.eintragVerschluesseln(_tresor!, id, e.toJson())), 'schluesselVersion': _tresor!.version};

  /// Neu anlegen ([alt] == null) oder ändern. Bei einem Konflikt (jemand war
  /// schneller) wird die eigene Fassung als Kopie gespeichert.
  Future<Gespeichert> speichern(EintragZustand? alt, Eintrag neu) async {
    if (alt != null && alt.eintrag != null && alt.eintrag!.passwort != neu.passwort && alt.eintrag!.passwort.isNotEmpty) {
      neu.verlaufHinzufuegen(alt.eintrag!.passwort, alt.geaendert);
    }
    if (alt == null) {
      final id = krypto.neueId();
      _uebernehmen(await api.eintragAnlegen(tresorId!, {'id': id, ..._umschlagFuer(id, neu)}));
      notifyListeners();
      return Gespeichert.ok;
    }
    try {
      _uebernehmen(await api.eintragAendern(tresorId!, alt.id, {..._umschlagFuer(alt.id, neu), 'basisVersion': alt.version}));
      notifyListeners();
      return Gespeichert.ok;
    } on AntwortFehler catch (f) {
      if (f.status != 409 || (f.fehler != 'konflikt' && f.fehler != 'geloescht')) rethrow;
      _uebernehmen(f.body['aktuell'] as Map<String, dynamic>);
      final kopie = neu.kopie()..titel = '${neu.titel} (Konflikt-Kopie)';
      final id = krypto.neueId();
      _uebernehmen(await api.eintragAnlegen(tresorId!, {'id': id, ..._umschlagFuer(id, kopie)}));
      notifyListeners();
      return Gespeichert.alsKopie;
    }
  }

  Future<void> inPapierkorb(EintragZustand e) async {
    _uebernehmen(await api.eintragLoeschen(tresorId!, e.id, e.version));
    notifyListeners();
  }

  Future<void> ausPapierkorb(EintragZustand e) async {
    _uebernehmen(await api.eintragWiederherstellen(tresorId!, e.id, e.version));
    notifyListeners();
  }

  /// Nach einem 409 auf Löschen: neu laden und nochmals versuchen lassen.
  Future<void> neuLaden() => synchronisieren();

  static String _text(Object e) => switch (e) {
    ServerWeg() => 'Der Server ist nicht erreichbar. Bitte später nochmals versuchen.',
    AnmeldungAbgelaufen() => 'Die Anmeldung ist abgelaufen. Bitte neu anmelden.',
    AntwortFehler(status: final s) => 'Der Server hat die Anfrage abgelehnt ($s).',
    _ => e.toString(),
  };

  static String fehlerText(Object e) => _text(e);
}

/// Sodium-Instanz holen (Web: sodium.js, sonst FFI).
Future<SodiumSumo> sodiumLaden() async => await SodiumSumoInit.init();
