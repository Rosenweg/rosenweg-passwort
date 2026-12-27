// SPDX-License-Identifier: GPL-3.0-or-later
//
// Rosenweg Passwort als Passkey-Anbieter (Etappe 4c, Android 14+): Ablauf der
// eigenen Seite, die der Credential-Manager-Dienst öffnet
// (android/…/passkey/PasskeyActivity.kt). Wer fragt und ob die rpId zu ihm passt,
// hat der Kotlin-Teil schon geprüft (Browserliste mit Signatur bzw. Digital Asset
// Links). Hier: entsperren wie beim Ausfüllen, Passkey wählen bzw. Eintrag für einen
// neuen Passkey wählen und speichern. Danach wird der Tresor gesperrt.
import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:passwort_krypto/passwort_krypto.dart';

import 'app_schluessel.dart';
import 'autofill_abgleich.dart';
import 'gruppen.dart';
import 'passkey_verzeichnis.dart';
import 'passkeys_eintrag.dart';
import 'tresor_dienst.dart';

enum PasskeyModus { erstellen, anmelden }

/// Was der Kotlin-Teil nach seiner Prüfung übergibt.
class PasskeyAnfrage {
  PasskeyAnfrage({
    required this.modus,
    required this.rpId,
    required this.herkunft,
    this.rpName = '',
    this.benutzerId = '',
    this.benutzerName = '',
    this.anzeigeName = '',
    this.ausgeschlossen = const [],
    this.erlaubt = const [],
    this.gewaehlt,
  });

  final PasskeyModus modus;
  final String rpId;

  /// Browser mit Domain bzw. App – nur für die Anzeige und den neuen Eintrag.
  final AutofillHerkunft herkunft;
  final String rpName;

  /// Erstellen: Konto der Seite (user.id base64url, Name, Anzeigename) und excludeCredentials.
  final String benutzerId;
  final String benutzerName;
  final String anzeigeName;
  final List<String> ausgeschlossen;

  /// Anmelden: allowCredentials (leer = jeder Passkey dieser rpId).
  final List<String> erlaubt;

  /// Anmelden: im Auswahlblatt von Android schon gewählter Passkey (lokales Verzeichnis).
  /// Nur eine Vorauswahl unter den Treffern; fehlt er im Tresor, gilt die normale Auswahl.
  final String? gewaehlt;

  /// [fehler]: der Kotlin-Teil hat abgelehnt (Text für die Person).
  static ({PasskeyAnfrage? anfrage, String? fehler}) ausKanal(Map<String, Object?>? m) {
    if (m == null) return (anfrage: null, fehler: null);
    if (m['fehler'] case final String f) return (anfrage: null, fehler: f);
    List<String> liste(String k) => [for (final x in (m[k] as List? ?? const [])) if (x is String) x];
    final herkunft = switch (m['art']) {
      'web' => AutofillHerkunft.web(m['domain'] as String, browser: m['browser'] as String?),
      // zertifikate: SHA-256 des aktuellen Signierzertifikats (vom Kotlin-Teil gelesen, B-4)
      'app' => AutofillHerkunft.app(m['paket'] as String, appName: m['appName'] as String?, zertifikate: liste('zertifikate')),
      _ => null,
    };
    final rpId = m['rpId'];
    if (herkunft == null || rpId is! String || rpId.isEmpty) return (anfrage: null, fehler: null);
    return (
      anfrage: PasskeyAnfrage(
        modus: m['modus'] == 'erstellen' ? PasskeyModus.erstellen : PasskeyModus.anmelden,
        rpId: rpId,
        herkunft: herkunft,
        rpName: m['rpName'] as String? ?? '',
        benutzerId: m['benutzerId'] as String? ?? '',
        benutzerName: m['benutzerName'] as String? ?? '',
        anzeigeName: m['anzeigeName'] as String? ?? '',
        ausgeschlossen: liste('ausgeschlossen'),
        erlaubt: liste('erlaubt'),
        gewaehlt: m['gewaehlt'] is String && (m['gewaehlt'] as String).isNotEmpty ? m['gewaehlt'] as String : null,
      ),
      fehler: null,
    );
  }

  /// Für die Anzeige: «webauthn.io (Chrome)» bzw. Name der App.
  String get wo => herkunft.web ? '${herkunft.domain}${herkunft.browser != null ? ' (${herkunft.browser})' : ''}' : herkunft.anzeige;
}

/// Neuer Schlüssel vom Kotlin-Teil.
typedef NeuerSchluessel = ({String credentialId, String schluessel, String format, int alg});

/// Verbindung zum Android-Teil (Tests: im Speicher).
abstract class PasskeyBruecke {
  Future<({PasskeyAnfrage? anfrage, String? fehler})> anfrage();

  /// Schlüsselpaar und credentialId erzeugen; der Kotlin-Teil behält den öffentlichen Teil für die Antwort.
  Future<NeuerSchluessel> erzeugen();

  /// Nach dem Speichern: Antwort an die Seite (schliesst die Seite).
  Future<void> registrieren();

  /// Mit [p] anmelden: Kotlin signiert und antwortet der Seite (schliesst die Seite).
  Future<void> anmelden(GespeicherterPasskey p);

  /// Ablehnen mit Grund («vorhanden» = excludeCredentials) und Text.
  Future<void> ablehnen(String grund, String text);

  /// Abbrechen.
  Future<void> schliessen();
}

class PasskeyKanalBruecke implements PasskeyBruecke {
  static const _k = MethodChannel('ch.rosenweg4303.passwort/passkey');

  @override
  Future<({PasskeyAnfrage? anfrage, String? fehler})> anfrage() async =>
      PasskeyAnfrage.ausKanal(await _k.invokeMapMethod<String, Object?>('anfrage'));
  @override
  Future<NeuerSchluessel> erzeugen() async {
    final m = (await _k.invokeMapMethod<String, Object?>('erzeugen'))!;
    return (credentialId: m['credentialId'] as String, schluessel: m['schluessel'] as String, format: m['format'] as String, alg: m['alg'] as int);
  }

  @override
  Future<void> registrieren() => _k.invokeMethod<void>('registrieren');
  @override
  Future<void> anmelden(GespeicherterPasskey p) => _k.invokeMethod<void>('anmelden', {
    'credentialId': p.credentialId,
    'benutzerId': p.benutzerId,
    'schluessel': p.schluessel,
    'alg': p.alg,
    'signCount': p.signCount,
  });
  @override
  Future<void> ablehnen(String grund, String text) => _k.invokeMethod<void>('ablehnen', {'grund': grund, 'text': text});
  @override
  Future<void> schliessen() => _k.invokeMethod<void>('schliessen');
}

enum PasskeyPhase {
  laden,
  abgemeldet,
  ohneGeraet,
  entsperren,

  /// Anmelden: Passkey wählen.
  auswahl,

  /// Erstellen: Eintrag bzw. Tresor wählen.
  erstellen,
  fertig,
  fehler,
}

class PasskeyAblauf extends ChangeNotifier {
  PasskeyAblauf({
    required this.dienst,
    required this.bruecke,
    this.verzeichnis,
    this.untaetigkeit = const Duration(minutes: 3),
    DateTime Function()? uhr,
  }) : _uhr = uhr ?? DateTime.now;

  final TresorDienst dienst;
  final PasskeyBruecke bruecke;

  /// Lokales Passkey-Verzeichnis (Android): nach dem Laden aller Einträge und nach dem
  /// Speichern eines neuen Passkeys nachführen. null = keins (Tests, ältere Android).
  final PasskeyVerzeichnisPflege? verzeichnis;
  final DateTime Function() _uhr;
  final Duration untaetigkeit;

  PasskeyPhase phase = PasskeyPhase.laden;
  String? meldung;
  PasskeyAnfrage? anfrage;

  /// Anmelden: passende Passkeys.
  List<PasskeyTreffer> treffer = [];

  /// Erstellen: beschreibbare Tresore und Einträge, die zur Seite passen.
  List<TresorInfo> tresore = [];
  List<TresorEintrag> eintraege = [];

  Timer? _wecker;
  bool _beendet = false;

  void _setze(PasskeyPhase p, {String? m}) {
    phase = p;
    meldung = m;
    bedient();
    notifyListeners();
  }

  void bedient() {
    _wecker?.cancel();
    if (!_beendet) _wecker = Timer(untaetigkeit, abbrechen);
  }

  bool get mitPin => dienst.geteiltesTelefon;

  Future<void> starten() async {
    try {
      final r = await bruecke.anfrage();
      if (r.fehler != null) return _setze(PasskeyPhase.fehler, m: r.fehler);
      anfrage = r.anfrage;
      if (anfrage == null) return _setze(PasskeyPhase.fehler, m: 'Die Anfrage ist abgelaufen. Bitte auf der Seite nochmals versuchen.');
      if (rpIdOeffentlich(anfrage!.rpId)) {
        return _setze(PasskeyPhase.fehler, m: '«${anfrage!.rpId}» ist eine öffentliche Endung. Dafür gibt es keinen Passkey.');
      }
      await dienst.starten();
      switch (dienst.phase) {
        case AppPhase.abgemeldet || AppPhase.einrichten:
          await _verzeichnisLoeschen();
          return _setze(PasskeyPhase.abgemeldet);
        case AppPhase.fehler:
          return _setze(PasskeyPhase.fehler, m: dienst.fehler);
        default:
      }
      if (dienst.geteiltesTelefon) {
        if (!dienst.pinEntsperrenMoeglich) return _setze(PasskeyPhase.ohneGeraet, m: dienst.kontoMeldung);
        return _setze(PasskeyPhase.entsperren, m: dienst.pinGesperrt ? TresorDienst.fehlerText(PinGesperrt()) : null);
      }
      if (!dienst.appEntsperrenMoeglich) {
        // Gerät entfernt bzw. nicht eingerichtet: das Verzeichnis führt nirgends hin.
        await _verzeichnisLoeschen();
        return _setze(PasskeyPhase.ohneGeraet, m: dienst.kontoMeldung);
      }
      await entsperren();
    } catch (e) {
      _setze(PasskeyPhase.fehler, m: TresorDienst.fehlerText(e));
    }
  }

  /// Bildschirmsperre (geteiltes Telefon: [pin]) – das ist auch die Prüfung der Person (UV).
  Future<void> entsperren({String? pin}) async {
    _setze(PasskeyPhase.entsperren);
    try {
      if (mitPin) {
        await dienst.mitPinEntsperren(pin ?? '');
      } else {
        await dienst.mitAppEntsperren();
      }
    } on AppSchluesselAbgebrochen {
      return _setze(PasskeyPhase.entsperren, m: 'Abgebrochen.');
    } catch (e) {
      return _setze(PasskeyPhase.entsperren, m: TresorDienst.fehlerText(e));
    }
    if (dienst.phase != AppPhase.offen) {
      if (!mitPin && !dienst.appEntsperrenMoeglich) await _verzeichnisLoeschen();
      return _setze(PasskeyPhase.ohneGeraet, m: dienst.kontoMeldung);
    }
    try {
      await _suchen();
    } catch (e) {
      _setze(PasskeyPhase.fehler, m: TresorDienst.fehlerText(e));
    }
  }

  Future<void> _suchen() async {
    final a = anfrage!;
    final alle = await dienst.eintraegeAllerTresore();
    _alle = alle;
    // Frisch geladen: Verzeichnis gleich nachführen (z. B. am Computer entfernte Passkeys).
    await _verzeichnisSchreiben(alle);
    if (a.modus == PasskeyModus.anmelden) {
      treffer = passkeysFuer(a.rpId, alle, erlaubt: a.erlaubt, herkunft: a.herkunft);
      // Im Auswahlblatt von Android schon gewählt: nur dieser (falls es ihn im Tresor gibt).
      if (a.gewaehlt case final g?) {
        final nur = [for (final t in treffer) if (t.passkey.credentialId == g) t];
        if (nur.isNotEmpty) treffer = nur;
      }
      // Genau einer im persönlichen Tresor: gleich anmelden – die Bildschirmsperre war die
      // Zustimmung. Aus Gruppen- und verwalteten Tresoren nie von selbst (achte Prüfung B-5):
      // Jedes Mitglied könnte dort einen Passkey für diese Seite anlegen, mit dem die Person
      // sonst still im Konto des Mitglieds landet. Dann immer Auswahl mit Konto und Tresor.
      if (ohneAuswahl(treffer) case final t?) return waehlen(t);
      return _setze(PasskeyPhase.auswahl);
    }
    // excludeCredentials: Für dieses Konto liegt schon ein Passkey im Tresor.
    if (a.ausgeschlossen.isNotEmpty) {
      final vorhanden = passkeysFuer(a.rpId, alle, erlaubt: a.ausgeschlossen);
      if (vorhanden.isNotEmpty) {
        const text = 'Für dieses Konto liegt schon ein Passkey in Rosenweg Passwort.';
        _setze(PasskeyPhase.fehler, m: '$text («${vorhanden.first.eintrag.titel}», ${vorhanden.first.quelle.tresorName})');
        _beenden();
        await bruecke.ablehnen('vorhanden', text);
        return;
      }
    }
    tresore = dienst.schreibbareTresore;
    if (tresore.isEmpty) return _setze(PasskeyPhase.fehler, m: 'Sie haben keinen Tresor, in den Sie schreiben dürfen.');
    final schreibbar = {for (final t in tresore) t.id};
    eintraege = [for (final q in eintraegeFuerPasskey(a.rpId, alle, benutzer: a.benutzerName)) if (schreibbar.contains(q.tresorId)) q];
    _setze(PasskeyPhase.erstellen);
  }

  /// Anmelden mit [t].
  Future<void> waehlen(PasskeyTreffer t) async {
    final p = t.passkey;
    _beenden();
    await bruecke.anmelden(p);
  }

  /// Neuen Passkey speichern: in [ziel] (bestehender Eintrag) oder als neuer Eintrag in [tresorId].
  Future<void> erstellen({TresorEintrag? ziel, String? tresorId, String titel = ''}) async {
    final a = anfrage!;
    try {
      final k = await bruecke.erzeugen();
      final p = GespeicherterPasskey(
        rpId: a.rpId,
        credentialId: k.credentialId,
        benutzerId: a.benutzerId,
        benutzerName: a.benutzerName,
        anzeigeName: a.anzeigeName,
        rpName: a.rpName,
        schluessel: k.schluessel,
        format: k.format,
        alg: k.alg,
        erstellt: _uhr().toUtc(),
      );
      final String tId;
      final Eintrag neu;
      if (ziel != null) {
        neu = ziel.zustand.eintrag!.kopie();
        passkeyHinzufuegen(neu, p);
        if (!neu.urls.any((u) => hostVon(u) != null)) neu.urls.add('https://${a.rpId}');
        // Aus einer App: Paket und Signatur vermerken (fehlende Signatur nachtragen, eine
        // andere gemerkte bleibt – dann passt der Eintrag dieser App nicht, B-4).
        if (!a.herkunft.web) herkunftErgaenzen(neu, a.herkunft);
        tId = ziel.tresorId;
        await dienst.inTresorSpeichern(tId, ziel.zustand, neu);
      } else {
        neu = neuerPasskeyEintrag(a, titel: titel);
        passkeyHinzufuegen(neu, p);
        tId = tresorId ?? tresore.first.id;
        await dienst.inTresorSpeichern(tId, null, neu);
      }
      // Den neuen Passkey gleich ins Verzeichnis, damit Android ihn beim nächsten Anmelden anbietet.
      await _verzeichnisSchreiben([
        // der gewählte Eintrag in der neuen Fassung (ein ersetzter Passkey fällt weg)
        for (final q in _alle ?? const <TresorEintrag>[]) if (ziel == null || q.zustand.id != ziel.zustand.id) q,
        TresorEintrag(
          tresorId: tId,
          tresorName: '',
          schreibbar: true,
          zustand: EintragZustand(id: '', eintrag: neu, version: 0, geaendert: _uhr()),
        ),
      ]);
    } catch (e) {
      return _setze(PasskeyPhase.erstellen, m: TresorDienst.fehlerText(e));
    }
    _beenden();
    phase = PasskeyPhase.fertig;
    notifyListeners();
    await bruecke.registrieren();
  }

  /// Erstellen: Liegt [tresorId] nicht im persönlichen Tresor (Gruppen- oder verwalteter
  /// Tresor)? Dann zeigt die Seite «Alle Mitglieder dieses Tresors können sich damit anmelden».
  bool gemeinsamerTresor(String? tresorId) {
    final t = tresore.where((t) => t.id == tresorId).firstOrNull;
    return t != null && !t.persoenlich;
  }

  /// Einträge aller Tresore aus [_suchen] (für das Verzeichnis nach dem Erstellen).
  List<TresorEintrag>? _alle;

  Future<void> _verzeichnisSchreiben(List<TresorEintrag> alle) async {
    try {
      await verzeichnis?.ausEintraegen(alle);
    } catch (_) {
      // nur Komfort: ohne Verzeichnis bietet Android den allgemeinen Eintrag an
    }
  }

  Future<void> _verzeichnisLoeschen() async {
    try {
      await verzeichnis?.loeschen();
    } catch (_) {
      // dito
    }
  }

  Future<void> abbrechen() async {
    if (_beendet) return;
    _beenden();
    await bruecke.schliessen();
  }

  void _beenden() {
    _beendet = true;
    _wecker?.cancel();
    treffer = [];
    eintraege = [];
    _alle = null;
    dienst.sperren();
  }

  @override
  void dispose() {
    _wecker?.cancel();
    if (!_beendet) {
      _beendet = true;
      dienst.sperren();
    }
    super.dispose();
  }

  @visibleForTesting
  bool get beendet => _beendet;
}

/// Passkey, mit dem ohne Auswahl angemeldet werden darf: genau ein Treffer, und der liegt im
/// persönlichen Tresor. Sonst null (Auswahl mit Kontoname und Tresorname, B-5).
PasskeyTreffer? ohneAuswahl(List<PasskeyTreffer> treffer) =>
    treffer.length == 1 && treffer.single.quelle.persoenlich ? treffer.single : null;

/// Passkeys aus Tresoren, die auch andere Mitglieder beschreiben können (für den Hinweis).
bool ausGemeinsamemTresor(List<PasskeyTreffer> treffer) => treffer.any((t) => !t.quelle.persoenlich);

/// Neuer Eintrag für einen Passkey (ohne Passwort): Titel, Benutzer und Adresse der Seite.
/// Kommt die Anfrage aus einer App, wird sie wie beim Autofill mit Paketname **und**
/// Signatur vermerkt (`androidapp://<paket>`, `apps` im Eintrag). Achte Prüfung B-4: vorher
/// nur der Paketname – Autofill hätte den Eintrag dann jeder App dieses Namens (mit
/// Warnhinweis) vorgeschlagen.
Eintrag neuerPasskeyEintrag(PasskeyAnfrage a, {String titel = ''}) {
  final e = Eintrag(
    titel: titel.trim().isNotEmpty ? titel.trim() : (a.rpName.isNotEmpty ? a.rpName : ohneWww(a.rpId)),
    benutzer: a.benutzerName,
    urls: ['https://${a.rpId}'],
  );
  if (!a.herkunft.web) herkunftErgaenzen(e, a.herkunft);
  return e;
}
