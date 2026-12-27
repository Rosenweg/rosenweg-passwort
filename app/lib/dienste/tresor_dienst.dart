// SPDX-License-Identifier: GPL-3.0-or-later
//
// Zustand und Abläufe der App: Anmeldung, Einrichtung, Entsperren, Sync,
// Einträge, Gruppentresore (Freischalten, Mitglieder, Schlüsselwechsel).
// Alles Ver- und Entschlüsseln passiert hier im Client; zum Server gehen nur
// Umschläge.
import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart' show groesseText;
import 'package:sodium/sodium_sumo.dart';

import 'admin_liste.dart';
import 'ablage_stand.dart';
import 'anhaenge.dart';
import 'anhang_dateien.dart';
import 'anmeldung.dart';
import 'api.dart';
import 'app_schluessel.dart';
import 'argon2_grenzen.dart';
import 'bindung.dart';
import 'dienst_pin.dart';
import 'geraeteschluessel.dart';
import 'gesundheit.dart';
import 'geteilt.dart';
import 'gruppen.dart';
import 'konto.dart';
import 'geraet_worte.dart';
import 'passkey.dart';
import 'push.dart';
import 'signale.dart';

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

/// Eine frühere Fassung eines Eintrags (Verlauf auf dem Server).
class Fassung {
  const Fassung({required this.version, required this.eintrag, required this.geaendert, required this.ersetzt});
  final int version;
  final Eintrag eintrag;

  /// Wann diese Fassung gespeichert wurde.
  final DateTime geaendert;

  /// Wann sie durch eine neuere ersetzt wurde.
  final DateTime ersetzt;
}

/// Ein Eintrag samt Tresor (Ausfüllen in anderen Apps: Einträge aller Tresore).
class TresorEintrag {
  const TresorEintrag({
    required this.tresorId,
    required this.tresorName,
    required this.schreibbar,
    required this.zustand,
    this.verwaltet = false,
    this.persoenlich = false,
  });
  final String tresorId;
  final String tresorName;

  /// Liegt der Eintrag im eigenen persönlichen Tresor? Sonst (Gruppen- oder verwalteter
  /// Tresor) können auch andere Mitglieder ihn angelegt haben. Unbekannt = false.
  final bool persoenlich;

  /// Liegt der Eintrag in einem verwalteten AD-Tresor (Tresor-Dienst)?
  final bool verwaltet;

  /// Darf das eigene Konto in diesem Tresor schreiben (Rolle Bearbeiten/Verwalten)?
  final bool schreibbar;
  final EintragZustand zustand;
}

/// Ergebnis beim Speichern.
enum Gespeichert { ok, alsKopie }

class TresorDienst extends ChangeNotifier {
  TresorDienst({
    required this.krypto,
    required this.api,
    required this.anmeldung,
    required this.passkeys,
    GeraeteSchluessel? geraeteSchluessel,
    this.appSchluessel,
    this.kontoFrischSekunden = 600,
    this.freigabeSekunden = 600,
    this.nurAutofill = false,
    GeraetWorte? worte,
    this.geraetHinweis,
    this.signale,
    this.push,
    this.geteilt,
    this.dienstPin = DienstPin.vorgabe,
    AblageStandSpeicher? ablageStand,
    BindungsPruefer? bindungsPruefer,
  }) : geraeteSchluessel = geraeteSchluessel ?? GeraeteSchluessel(),
       ablageStand = ablageStand ?? AblageStandImSpeicher(),
       // Aussteller und Client fest in der App (nie vom Server); JWKS direkt von authentik.
       bindungsPruefer = bindungsPruefer ??
           BindungsPruefer(issuer: OidcEinstellungen.eingebaut.issuer, clientId: OidcEinstellungen.eingebaut.clientId, sodium: krypto.sodium),
       _worte = worte { // ignore: prefer_initializing_formals
    signale?.signale.listen(signalEmpfangen);
    signale?.addListener(notifyListeners);
  }

  /// Fest eingebauter Schlüssel des Tresor-Dienstes (N2); Tests setzen ihren eigenen.
  final DienstPin dienstPin;

  /// Prüft die Bindung Konto → Person durch authentik (sechste Prüfung) – beim Bestätigen.
  final BindungsPruefer bindungsPruefer;

  /// Höchste gesehene Ablage-Version und ihr Hash, im sicheren Speicher des Geräts (N3).
  final AblageStandSpeicher ablageStand;

  /// Geteiltes Rosenweg-Telefon (Etappe 3e): angemeldet über Rosenweg Gerät,
  /// entsperrt mit der persönlichen PIN. null = eigenes Gerät.
  final GeteiltesTelefon? geteilt;

  /// Läuft die App auf einem geteilten Rosenweg-Telefon?
  bool get geteiltesTelefon => geteilt != null;

  late final GeteiltKrypto _gk = GeteiltKrypto(krypto);

  /// Geteiltes Telefon: Hat die Person in Rosenweg Gerät eine PIN?
  bool pinVorhanden = false;

  /// Geteiltes Telefon, nach dem Entsperren mit Code oder Freigabe: die
  /// Oberfläche bietet an, die PIN einzurichten ([pinEinrichten]).
  bool pinFrage = false;

  /// Geteiltes Telefon ohne PIN in Rosenweg Gerät: Hinweis «PIN in Rosenweg Gerät festlegen».
  bool pinHinweis = false;

  /// Geteiltes Telefon: Gerät dieser Person auf diesem Telefon (vom Server).
  Map<String, dynamic>? get _geteiltGeraet =>
      geteilt == null ? null : geraete.where((g) => g['art'] == 'geteilt' && g['diesesTelefon'] == true).firstOrNull;

  /// Lässt sich der Tresor hier mit der PIN entsperren?
  bool get pinEntsperrenMoeglich => _geteiltGeraet != null;

  /// Nach zu vielen falschen PINs gesperrt (frische authentik-Anmeldung nötig)?
  bool get pinGesperrt => (_geteiltGeraet?['pin'] as Map<String, dynamic>?)?['gesperrt'] == true;

  /// Signale vom Server (Strom, solange die App läuft); null = nur Abfrage.
  final SignalVerbindung? signale;

  /// Android: FCM bzw. eigene MQTT-Verbindung für Signale im Hintergrund.
  final PushZustellung? push;

  /// Ist der Signal-Strom verbunden? Dann fragt die App seltener selbst nach.
  bool get signaleLive => signale?.live ?? false;

  /// Zählt Signale zu Freigaben: Seiten, die auf eine Freigabe warten, sehen
  /// sofort nach (statt erst beim nächsten Abfragen).
  final freigabeSignal = ValueNotifier<int>(0);

  final Krypto krypto;
  final PasswortApi api;
  final Anmeldung anmeldung;
  final Passkeys passkeys;

  /// Nicht exportierbarer Schlüssel dieses Browsers für die Konto-Hülle.
  final GeraeteSchluessel geraeteSchluessel;

  /// App: Geräteschlüssel, entsperrt mit der Abfrage des Systems (Android:
  /// Keystore und Bildschirmsperre; macOS/Windows: Schlüsselbund und Touch ID
  /// bzw. Windows Hello). Im Browser und unter Linux null (Konto-Hülle).
  final AppSchluessel? appSchluessel;

  final GeraetWorte? _worte;

  /// Wie die Oberfläche dieses Gerät und seine Abfrage nennt.
  GeraetWorte get worte => _worte ?? appSchluessel?.worte ?? GeraetWorte.browser;

  /// Warum sich dieses Gerät nichts merken kann (Rosenweg-Station, kein
  /// Schlüsselbund); null = es kann. Zeigen Entsperren und Einstellungen.
  final String? geraetHinweis;

  /// Wartet die App gerade auf die Anmeldung im Browser (Computer: mit
  /// «Abbrechen», falls die Person den Browser geschlossen hat)?
  bool anmeldungLaeuft = false;

  /// Die wartende Anmeldung abbrechen.
  void anmeldungAbbrechen() {
    if (anmeldung case final Abbrechbar a) a.abbrechen();
  }

  /// [authentik] false: keine Anmeldung bei authentik selbst (geteiltes Telefon: Rosenweg Gerät).
  Future<void> _mitAnmeldung(Future<void> Function() f, {bool authentik = true}) async {
    anmeldungLaeuft = true;
    notifyListeners();
    try {
      await f();
      // 0.8.6: Eben bei authentik angemeldet (App): Die Bindung lässt sich jetzt ohne Eingabe holen.
      if (authentik && anmeldung.bleibtInApp) _authentikGerade = true;
    } finally {
      anmeldungLaeuft = false;
      notifyListeners();
    }
  }

  /// So frisch muss die authentik-Anmeldung zum Entsperren sein (vom Server, /konfiguration).
  final int kontoFrischSekunden;

  /// So lange gilt eine Freigabe-Anfrage (vom Server, /konfiguration).
  final int freigabeSekunden;

  /// Ausfüllen in anderen Apps (Autofill, Android): nach dem Entsperren nur die Tresore
  /// öffnen – keine Gruppenpflege, keine Freigaben, keine Fragen zum Gerät.
  final bool nurAutofill;

  AppPhase phase = AppPhase.laden;
  String? fehler;
  String nutzerName = '';
  String? nutzerEmail;

  Map<String, dynamic>? _kontoDaten;
  List<Map<String, dynamic>> geraete = [];

  Kontoschluessel? _konto;
  String? get kontoId => _kontoDaten?['id'] as String?;

  /// Ist die Person Admin des Passwortmanagers (Tresore anlegen, AD-Gruppen)?
  bool admin = false;

  /// Admins: wie viele Bestätigungen (Tresor-Dienst, geänderte Schlüssel) offen sind.
  int offeneBestaetigungen = 0;

  /// Admins: Mail bei offenen Bestätigungen an? null = Server kennt das nicht (vor 0.8.8).
  bool? mailHinweisAn;

  /// Kann der Server solche Mails senden (Haupt-API eingerichtet)?
  bool mailHinweisEingerichtet = false;

  /// Meldung zur Bestätigung nach der frischen Anmeldung (erledigt oder Fehler).
  String? dienstMeldung;

  /// Zurück von der frischen Anmeldung: Auftrag und ID-Token, bis entsperrt ist.
  ({String auftrag, String idToken})? _frisch;
  bool get bestaetigungWartet => _frisch != null;

  // ───── Bindung Konto → Person durch authentik (sechste Prüfung) ─────

  /// Auftrag der Anmeldung, die die Bindung holt.
  static const bindungAuftrag = 'konto-bindung';

  /// Fehlt beim Server die Bindung dieses Kontos? (false auch bei einem Server von vor 0.8.5.)
  bool get bindungFehlt => _kontoDaten?['bindung'] == false;

  /// Meldung zur Bindung (z. B. ging nicht); Einstellungen zeigen sie.
  String? bindungMeldung;

  /// Browser: ID-Token der Bindung, zurück von authentik, bis entsperrt ist.
  String? _bindungOffen;

  /// 0.8.6: Die App war eben bei authentik angemeldet (Sitzung frisch) – die Bindung lässt sich
  /// gleich danach ohne Eingabe holen (authentik leitet direkt zurück).
  bool _authentikGerade = false;

  /// Holt die App gerade die Bindung? (nicht zweimal, nicht aus sich selbst heraus)
  bool _bindungLaeuft = false;

  /// 0.8.6: Hinweis oben in der Tresorliste («Bitte einmal mit authentik verbinden»): Das Konto hat
  /// noch keine Bindung (von vor 0.8.5), die App konnte sie nicht still nachholen.
  bool get bindungHinweis => bindungFehlt && !nurAutofill && _konto != null;

  /// 0.8.6: Bindung bei der nächsten Gelegenheit nachholen – still: auf der Rosenweg-Station mit dem
  /// Kerberos-Ticket, in der App direkt nach einer ohnehin erfolgten authentik-Anmeldung (die
  /// Sitzung ist frisch, authentik fragt nichts). Geht das nicht, bleibt der Hinweis in der Liste.
  /// Browser: nie von selbst (verliesse die Seite) – dort über den Hinweis/die Einstellungen.
  Future<void> _bindungNachholen() async {
    final gerade = _authentikGerade;
    _authentikGerade = false;
    if (nurAutofill || !bindungFehlt || _konto == null || _bindungLaeuft) return;
    try {
      if (anmeldung case final StillFaehig s when s.stillMoeglich) {
        if (await bindungHolen(still: true)) return;
      }
      if (gerade && anmeldung.bleibtInApp) await bindungHolen();
    } catch (_) {
      // Still: kein Fehler anzeigen, der Hinweis bleibt.
    }
  }

  static bool _istBindung(String auftrag) {
    try {
      final j = jsonDecode(auftrag);
      return j is Map && j['art'] == bindungAuftrag;
    } on FormatException {
      return false;
    }
  }

  /// Bindung holen: Anmeldung bei authentik mit nonce über Konto-ID und die eigenen (entsperrten)
  /// Schlüssel. App: kehrt zurück und lädt sie gleich hoch. Browser: verlässt die Seite; nach dem
  /// Neuladen und Entsperren lädt die App sie hoch. [still]: nur ohne Browser (Rosenweg-Station).
  /// true = hochgeladen.
  Future<bool> bindungHolen({bool still = false}) async {
    if (_bindungLaeuft) return false;
    _bindungLaeuft = true;
    try {
      return await _bindungHolen(still: still);
    } finally {
      _bindungLaeuft = false;
      _authentikGerade = false;
    }
  }

  Future<bool> _bindungHolen({required bool still}) async {
    final k = _konto;
    final id = kontoId;
    if (k == null || id == null) throw StateError('Zuerst entsperren.');
    final nonce = bindungNonce(krypto.sodium, id, k.boxPublic, k.signPublic);
    final auftrag = jsonEncode({'art': bindungAuftrag, 'konto': id});
    // Siebte Prüfung: wer vor dem Verbinden angemeldet war – die Bindung muss dieselbe Person nennen.
    final vorher = await _eigenerSub();
    if (still) {
      if (anmeldung case final StillFaehig s when s.stillMoeglich) {
        s.nurStill = true;
        try {
          await anmeldung.anmelden(nonce: nonce, auftrag: auftrag);
        } on AnmeldeFehler {
          return false;
        } finally {
          s.nurStill = false;
        }
      } else {
        return false;
      }
    } else if (anmeldung case final GeteiltAnmeldung g) {
      // Geteiltes Telefon: kein eigener Login über Rosenweg Gerät – die Bindung holt die App mit
      // der Anmeldung, die sie sonst für frische Anmeldungen nutzt (0.8.6).
      await _mitAnmeldung(() => g.frisch.anmelden(nonce: nonce, auftrag: auftrag));
    } else {
      await _mitAnmeldung(() => anmeldung.anmelden(nonce: nonce, auftrag: auftrag));
    }
    if (!anmeldung.bleibtInApp) return false;
    final f = anmeldung.frischeAnmeldungAbholen();
    if (f == null) return false;
    if (!_istBindung(f.auftrag)) {
      _frisch ??= f;
      return false;
    }
    return _bindungEinreichen(f.idToken, erwartet: vorher);
  }

  /// sub der eigenen Anmeldung (Access-Token der App), null wenn nicht bestimmbar.
  Future<String?> _eigenerSub() async {
    try {
      final t = await anmeldung.zugangsToken();
      final s = t == null ? null : jwtNutzlast(t)?['sub'];
      return s is String && s.isNotEmpty ? s : null;
    } catch (_) {
      return null;
    }
  }

  /// Bindung hochladen – nur, wenn ihre nonce zu den eigenen, entsperrten Schlüsseln passt.
  Future<bool> _bindungEinreichen(String idToken, {String? erwartet}) async {
    final k = _konto;
    final id = kontoId;
    if (k == null || id == null) return false;
    final nutzlast = jwtNutzlast(idToken);
    if (nutzlast?['nonce'] != bindungNonce(krypto.sodium, id, k.boxPublic, k.signPublic)) {
      bindungMeldung = 'Die Anmeldung bei authentik gehört nicht zu diesem Konto. Bitte nochmals verbinden.';
      notifyListeners();
      return false;
    }
    // Siebte Prüfung: Nennt die Anmeldung eine andere Person als die, mit der die App angemeldet ist
    // (z. B. jemand anderes hat sich im Browser angemeldet), nicht hochladen.
    final eigen = erwartet ?? await _eigenerSub();
    final tokenSub = nutzlast?['sub'];
    if (eigen != null && tokenSub != eigen) {
      bindungMeldung = 'Bei authentik hat sich eine andere Person angemeldet als die, mit der die App angemeldet ist – '
          'nicht verbunden. Bitte mit dem eigenen Benutzer nochmals verbinden.';
      notifyListeners();
      return false;
    }
    try {
      await api.kontoBindung(idToken);
    } catch (e) {
      bindungMeldung = 'Verbinden mit authentik ging nicht: ${_text(e)}';
      notifyListeners();
      return false;
    }
    _kontoDaten = {...?_kontoDaten, 'bindung': true};
    bindungMeldung = null;
    notifyListeners();
    return true;
  }

  /// Bestätigen (Admin): Bindung der Person selbst prüfen (Signatur von authentik, nonce = diese
  /// Schlüssel). Liefert, was authentik über die Person sagt – nicht, was der Server sagt.
  Future<BindungInfo> bindungPruefen(Bestaetigung b) =>
      bindungsPruefer.pruefen(b.bindung, kontoId: b.kontoId, box: b.schluessel.box, sign: b.schluessel.sign);

  static const ohneBindungText = 'Dieses Konto ist noch nicht mit authentik verbunden. Die Person muss die App '
      'aktualisieren und sich neu anmelden (Einstellungen → «Mit authentik verbinden»); danach lässt es sich bestätigen.';

  // ───── Entsperren mit dem Rosenweg-Konto ─────

  /// Konto-Hülle dieses Browsers (Geräteschlüssel in IndexedDB), falls vorhanden.
  GespeicherteHuelle? _huelle;

  /// Zurück von der Anmeldung zum Entsperren: Gerät, Zufall der nonce, ID-Token.
  ({KontoAuftrag auftrag, String idToken})? _kontoAnmeldung;

  /// Meldung auf der Entsperren-Seite (z. B. Anmeldung nicht frisch genug).
  String? kontoMeldung;

  /// Nach dem ersten Entsperren in diesem Browser: die Oberfläche fragt
  /// «Ist das Ihr persönliches Gerät?» (siehe [persoenlichSetzen]).
  bool geraetFrage = false;

  /// Antwort dieser Person für diesen Browser (null = noch nicht gefragt).
  bool? persoenlichesGeraet;

  // ───── App: Geräteschlüssel im Keystore ─────

  /// Hülle dieses Handys (Geräteschlüssel im Keystore), falls vorhanden.
  GespeicherteHuelle? _appHuelle;

  /// Hat das Handy eine Bildschirmsperre? Ohne sie legt die App keinen
  /// Geräteschlüssel an (dann bleiben Code und Freigabe).
  bool appSperreVorhanden = false;

  /// Läuft gerade die Abfrage der Bildschirmsperre? (Die App geht dabei kurz
  /// in den Hintergrund; das soll sie nicht sperren.)
  bool abfrageLaeuft = false;

  /// Das neue Gerät wartet auf eine Freigabe.
  NeueFreigabe? neueFreigabe;

  /// Meldung zur Freigabe auf dem neuen Gerät (abgelehnt, abgelaufen).
  String? freigabeMeldung;

  /// Offenes Gerät: Anfragen neuer Geräte desselben Kontos.
  List<FreigabeAnfrage> freigabeAnfragen = [];
  final Map<String, FreigabeAntwort> _antworten = {};

  /// Alle Tresore des Kontos (auch die wartenden) und ihre geöffneten Schlüssel.
  List<TresorInfo> tresore = [];
  final Map<String, Tresorschluessel> _schluessel = {};

  /// Der angezeigte Tresor.
  String? tresorId;
  TresorInfo? get aktiver => tresore.where((t) => t.id == tresorId).firstOrNull;
  String get tresorName => aktiver?.anzeigeName ?? '';
  Rolle get rolle => aktiver?.rolle ?? Rolle.lesen;
  Tresorschluessel? get _tresor => tresorId == null ? null : _schluessel[tresorId];
  int _stand = 0;

  /// Bekannte öffentliche Schlüssel anderer (verschlüsselte Ablage beim Server).
  BekannteSchluessel bekannte = BekannteSchluessel();
  int _ablageVersion = 0;

  /// Die Ablage beim Server ist leer, älter oder anders als die, die dieses Gerät
  /// zuletzt gesehen hat (N3): Gruppentresore bleiben zu, die App schreibt die
  /// Ablage nicht neu, bis jemand das bewusst annimmt ([ablageAnnehmen]).
  String? ablageAlarm;

  /// Personen, die auf Freischaltung warten und eine Bestätigung brauchen.
  List<Wartend> wartende = [];
  final Set<String> _spaeter = {};

  /// Abgeschlossene Schlüsselwechsel, deren Liste «Passwörter ändern» noch zu zeigen ist.
  List<WechselErgebnis> wechsel = [];

  /// Fehler bei der Gruppenpflege nach dem Entsperren (nicht blockierend).
  String? gruppenHinweis;

  /// Einrichtung als Kontorücksetzung (Code und Passkeys verloren).
  bool zuruecksetzen = false;
  final Map<String, EintragZustand> _eintraege = {};

  /// Einträge (und Anhänge) des angezeigten Tresors vergessen.
  void _eintraegeLeeren() {
    _eintraege.clear();
    _anhaengeVergessen();
  }

  /// Wartende Einrichtung (Code angezeigt, noch nicht bestätigt).
  Einrichtung? _einrichtung;

  List<Map<String, dynamic>> get passkeyGeraete => geraete.where((g) => g['art'] == 'passkey').toList();

  /// ID dieses Geräts in der Geräteliste (Konto-Hülle im Browser bzw.
  /// Geräteschlüssel der App), sonst null.
  String? get diesesGeraet {
    if (geteilt != null) return _geteiltGeraet?['id'] as String?;
    final h = appSchluessel != null ? _appHuelle : _huelle;
    if (h == null || h.kontoId != kontoId || !geraete.any((g) => g['id'] == h.geraetId)) return null;
    return h.geraetId;
  }

  /// Lässt sich dieser Browser mit dem Rosenweg-Konto entsperren?
  bool get kontoEntsperrenMoeglich => geteilt == null && appSchluessel == null && diesesGeraet != null && geraeteSchluessel.verfuegbar;

  /// Lässt sich diese App mit der Bildschirmsperre entsperren?
  bool get appEntsperrenMoeglich => appSchluessel != null && diesesGeraet != null;

  /// Kann dieses Gerät überhaupt eine Hülle halten (Frage «persönliches Gerät?»)?
  bool get geraetEinrichtbar => geteilt != null ? false : appSchluessel != null ? appSperreVorhanden : geraeteSchluessel.verfuegbar;

  String get _geraetName => geteilt?.name ?? appSchluessel?.geraetName ?? geraeteSchluessel.geraetName;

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
    // Signale nur mit eingerichtetem Konto (gesperrt: Freigaben; offen: alles).
    if (!nurAutofill) {
      if (p == AppPhase.gesperrt || p == AppPhase.offen) {
        signale?.starten();
      } else if (p != AppPhase.laden) {
        signale?.stoppen();
      }
    }
    notifyListeners();
  }

  // ───────────────────────── Start und Anmeldung ─────────────────────────

  Future<void> starten() async {
    try {
      final angemeldet = await anmeldung.beimStart();
      if (!angemeldet) {
        _setze(AppPhase.abgemeldet);
        // Rosenweg-Station: still mit dem Kerberos-Ticket (geht das nicht, bleibt der Knopf).
        if (anmeldung case final StillFaehig s when s.stillMoeglich) {
          s.nurStill = true;
          try {
            await anmelden();
          } finally {
            s.nurStill = false;
          }
          // Ging es nicht still, bleibt einfach der Knopf (ohne Fehlermeldung).
          if (phase == AppPhase.abgemeldet) _setze(AppPhase.abgemeldet);
        }
        return;
      }
      await _angemeldet();
    } on AnmeldeFehler catch (e) {
      _setze(AppPhase.abgemeldet, f: e.meldung);
    } catch (e) {
      _setze(AppPhase.fehler, f: _text(e));
    }
  }

  /// Nach der Anmeldung (im Browser nach dem Neuladen, in der App direkt).
  Future<void> _angemeldet() async {
    _frisch = anmeldung.frischeAnmeldungAbholen();
    _kontoAnmeldung = null;
    final zurueck = _zuruecksetzenAus(_frisch);
    if (zurueck != null) _frisch = null;
    // Zurück von der Anmeldung für die Bindung (Browser): bis entsperrt ist.
    if (_frisch case final f? when _istBindung(f.auftrag)) {
      _bindungOffen = f.idToken;
      _frisch = null;
    }
    if (_frisch case final f? when KontoAuftrag.aus(f.auftrag) != null) {
      final a = KontoAuftrag.aus(f.auftrag)!;
      _kontoAnmeldung = (auftrag: a, idToken: f.idToken);
      _frisch = a.bestaetigung;
      _bindungOffen ??= a.bindung;
    }
    _huelle = await geraeteSchluessel.laden();
    if (appSchluessel case final s?) {
      _appHuelle = await s.laden();
      appSperreVorhanden = await s.verfuegbar();
    }
    if (geteilt case final t?) pinVorhanden = await t.pinVorhanden();
    await kontoLaden();
    if (zurueck != null && phase == AppPhase.gesperrt) {
      // Zurück von der frischen Anmeldung für «Konto zurücksetzen» (Browser).
      _zuruecksetzenFrisch = zurueck;
      zuruecksetzen = true;
      _setze(AppPhase.einrichten);
      return;
    }
    if (phase == AppPhase.gesperrt && _kontoAnmeldung != null) await _kontoAnmeldungEinloesen();
  }

  /// Frische Anmeldung für «Konto zurücksetzen» (ID-Token und Zufall der nonce).
  ({String idToken, String zufall})? _zuruecksetzenFrisch;

  static ({String idToken, String zufall})? _zuruecksetzenAus(({String auftrag, String idToken})? f) {
    if (f == null) return null;
    try {
      final j = jsonDecode(f.auftrag);
      if (j is Map && j['art'] == 'konto-zuruecksetzen' && j['zufall'] is String) return (idToken: f.idToken, zufall: j['zufall'] as String);
    } on FormatException {
      // anderer Auftrag
    }
    return null;
  }

  /// Anmelden. Hat dieser Browser eine Konto-Hülle, gleich mit nonce und
  /// max_age: Ist die authentik-Anmeldung jünger, entsperrt die App nach der
  /// Rückkehr direkt; sonst fragt authentik vorher nochmals nach.
  /// In der App kehrt die Anmeldung zurück, und es geht gleich weiter.
  Future<void> anmelden() async {
    try {
      final h = geraeteSchluessel.verfuegbar ? await geraeteSchluessel.laden() : null;
      await _mitAnmeldung(authentik: anmeldung is! GeteiltAnmeldung, () async {
        if (h == null) {
          await anmeldung.anmelden();
        } else {
          final a = KontoAuftrag(geraetId: h.geraetId, zufall: _zufallText());
          await anmeldung.anmelden(
              nonce: entsperrenNonce(a.geraetId, a.zufall), auftrag: a.toJson(), maxAlter: (kontoFrischSekunden - 60).clamp(0, kontoFrischSekunden));
        }
      });
      if (anmeldung.bleibtInApp) await _angemeldet();
    } on AnmeldeFehler catch (e) {
      _setze(AppPhase.abgemeldet, f: e.meldung);
    } catch (e) {
      _setze(AppPhase.abgemeldet, f: _text(e));
    }
  }

  /// Person und Konto vom Server laden (nach der Anmeldung).
  Future<void> kontoLaden() async {
    final ich = await api.ich();
    final n = ich['nutzer'] as Map<String, dynamic>;
    nutzerName = n['name'] as String? ?? '';
    nutzerEmail = n['email'] as String?;
    admin = n['admin'] == true;
    offeneBestaetigungen = n['offeneBestaetigungen'] as int? ?? 0;
    final mh = n['mailHinweis'];
    mailHinweisAn = mh is Map ? mh['an'] != false : null;
    mailHinweisEingerichtet = mh is Map && mh['eingerichtet'] == true;
    _kontoDaten = ich['konto'] as Map<String, dynamic>?;
    geraete = (ich['geraete'] as List).cast<Map<String, dynamic>>();
    await _appHuellePruefen();
    _setze(_kontoDaten == null ? AppPhase.einrichten : AppPhase.gesperrt);
  }

  /// Gehört die Hülle dieses Handys zu einem Gerät, das es beim Server nicht
  /// mehr gibt (in der Geräteliste entfernt)? Dann ist sie wertlos: weg damit.
  Future<bool> _appHuellePruefen() async {
    final h = _appHuelle;
    if (appSchluessel == null || h == null || h.kontoId != kontoId) return true;
    if (geraete.any((g) => g['id'] == h.geraetId && g['art'] == 'app')) return true;
    await _appHuelleVergessen();
    kontoMeldung = '${worte.dieses} wurde aus Ihrer Geräteliste entfernt. Entsperren Sie mit dem Wiederherstellungscode '
        'oder lassen Sie ${worte.es} von einem anderen Gerät freigeben; danach richtet die App ${worte.es} neu ein.';
    return false;
  }

  Future<void> _appHuelleVergessen() async {
    await appSchluessel?.vergessen();
    _appHuelle = null;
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
    final frisch = _zuruecksetzenFrisch;
    if (zuruecksetzen && frisch == null) throw StateError('Zum Zurücksetzen braucht es eine frische Anmeldung. Bitte nochmals beginnen.');
    await (zuruecksetzen ? api.kontoZuruecksetzen : api.kontoEinrichten)({
      if (zuruecksetzen) ...{'bestaetigung': 'ZURÜCKSETZEN', 'idToken': frisch!.idToken, 'zufall': frisch.zufall},
      'id': kId,
      'boxPublic': b64(e.oeffentlich.box),
      'signPublic': b64(e.oeffentlich.sign),
      'signatur': b64(e.oeffentlich.signatur),
      'wiederherstellung': _whJson(e.wiederherstellung),
      'tresor': {
        'id': tId,
        'name': b64(krypto.tresornameVerschluesseln(t, 'Persönlich')),
        'zugang': zugangJson(zugang),
      },
    });
    t.vernichten();
    _neuerPersoenlich = tId;
    final ich = await api.ich();
    _kontoDaten = ich['konto'] as Map<String, dynamic>;
    geraete = (ich['geraete'] as List).cast<Map<String, dynamic>>();
    _konto = e.schluessel;
    _einrichtung = null;
    zuruecksetzen = false;
    _zuruecksetzenFrisch = null;
    bekannte = BekannteSchluessel();
    _ablageVersion = 0;
    await _nachEntsperren();
    // Sechste Prüfung: gleich die Bindung durch authentik holen (App: kurz zu authentik und zurück).
    // Im Browser würde das die Seite verlassen – dort erst auf Knopfdruck (Einstellungen).
    if (bindungFehlt && anmeldung.bleibtInApp) {
      try {
        await bindungHolen();
      } catch (e) {
        bindungMeldung = 'Verbinden mit authentik ging nicht: ${_text(e)}';
        notifyListeners();
      }
    }
  }

  /// Hinweis zu «Konto zurücksetzen» (achte Prüfung P8-H1): Verwaltete AD-Tresore nimmt der
  /// Tresor-Dienst dem alten Schlüssel erst weg, wenn ein Admin den neuen bestätigt hat. Wer
  /// zurücksetzt, weil Code oder Gerät in fremde Hände geraten sein könnten, muss also einen
  /// Admin anstossen – sonst bleiben diese Tresore für den alten Schlüssel offen.
  static const zuruecksetzenHinweisVerwaltet = 'Verwaltete Tresore (AD-Tresore des Tresor-Dienstes) bleiben für Ihren '
      'alten Schlüssel offen, bis ein Admin Ihren neuen Schlüssel bestätigt hat. Melden Sie sich deshalb gleich bei einem Admin '
      '(technik) – besonders, wenn Code, Passkey oder ein Gerät in fremde Hände geraten sein könnten.';

  /// Code und alle Passkeys verloren: neu einrichten. Der alte persönliche
  /// Tresor ist danach nicht mehr zu öffnen; Gruppentresore warten auf Freischaltung.
  /// Zuerst eine frische Anmeldung bei authentik (verlässt im Browser die
  /// Seite): Der Server ersetzt ein Konto nur mit einem frischen ID-Token, dessen
  /// nonce zu diesem Vorgang gehört.
  Future<void> zuruecksetzenStarten() async {
    final zufall = _zufallText();
    await _mitAnmeldung(() => anmeldung.frischAnmelden(
        nonce: zuruecksetzenNonce(zufall), auftrag: jsonEncode({'art': 'konto-zuruecksetzen', 'zufall': zufall})));
    if (!anmeldung.bleibtInApp) return;
    // App: zurück von authentik, ohne Neuladen.
    final z = _zuruecksetzenAus(anmeldung.frischeAnmeldungAbholen());
    if (z == null) return;
    _zuruecksetzenFrisch = z;
    zuruecksetzen = true;
    _setze(AppPhase.einrichten);
  }

  void zuruecksetzenAbbrechen() {
    zuruecksetzen = false;
    _zuruecksetzenFrisch = null;
    _einrichtung?.schluessel.vernichten();
    _einrichtung = null;
    _setze(AppPhase.gesperrt);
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
      // Achte Prüfung P1: nur mit Mindestwerten (ops 3, 64 MiB), nie was der Server will.
      parameter: Argon2Grenzen.ausServer(w, wofuer: 'den Wiederherstellungscode'),
      umschlag: ausB64(w['umschlag'] as String),
    );
    final k = krypto.wiederherstellen(wh, kontoId!, code);
    _pruefeEigeneSchluessel(k);
    _konto = k;
    await _nachEntsperren();
  }

  Future<void> mitPasskeyEntsperren() async {
    final ids = [for (final g in passkeyGeraete) ausB64(g['credentialId'] as String)];
    if (ids.isEmpty) throw PasskeyFehler('Noch kein Passkey eingerichtet.');
    final (credId, prf) = await passkeys.prfHolen(credentialIds: ids, prfSalz: krypto.passkeyPrfSalz);
    final g = passkeyGeraete.firstWhere((g) => g['credentialId'] == b64(credId),
        orElse: () => throw PasskeyFehler('Dieser Passkey gehört nicht zu Ihrem Konto.'));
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
    await _nachEntsperren();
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
      throw KryptoFehler('Die Schlüssel des Servers passen nicht zu Ihrem Konto.');
    }
  }

  String _zufallText() => base64Url.encode(krypto.zufall(24)).replaceAll('=', '');

  /// Mit dem Rosenweg-Konto entsperren: zu authentik (verlässt im Browser die
  /// Seite; die App unter Linux wartet auf die Rückkehr und entsperrt gleich).
  /// Normalerweise mit prompt=login (frisch anmelden). Wartet noch eine
  /// Bestätigung von eben, reicht max_age – die Anmeldung ist ja frisch.
  Future<void> mitKontoEntsperren() async {
    final g = diesesGeraet;
    if (g == null) throw StateError('Dieses Gerät ist nicht eingerichtet.');
    final a = KontoAuftrag(geraetId: g, zufall: _zufallText(), bestaetigung: _frisch, bindung: _bindungOffen);
    final nonce = entsperrenNonce(g, a.zufall);
    await _mitAnmeldung(() async {
      if (_frisch != null) {
        await anmeldung.anmelden(nonce: nonce, auftrag: a.toJson(), maxAlter: (kontoFrischSekunden - 60).clamp(0, kontoFrischSekunden));
      } else {
        await anmeldung.frischAnmelden(nonce: nonce, auftrag: a.toJson());
      }
    });
    if (anmeldung.bleibtInApp) await _angemeldet();
  }

  /// Nach der Rückkehr von authentik: Serverhälfte holen, beide Schichten öffnen.
  Future<void> _kontoAnmeldungEinloesen() async {
    final (:auftrag, :idToken) = _kontoAnmeldung!;
    _kontoAnmeldung = null;
    // Hülle einer anderen Person in diesem Browser: still übergehen.
    if (_huelle == null || _huelle!.kontoId != kontoId) return;
    final g = diesesGeraet;
    if (g == null || g != auftrag.geraetId) {
      await _huelleVergessen();
      kontoMeldung = 'Dieses Gerät ist nicht mehr eingerichtet (entfernt). Entsperren Sie mit dem Wiederherstellungscode '
          'oder lassen Sie es von einem anderen Gerät freigeben.';
      return notifyListeners();
    }
    try {
      final r = await api.kontoEntsperren(g, idToken, auftrag.zufall);
      final umschlag = ausB64(geraete.firstWhere((x) => x['id'] == g)['umschlag'] as String);
      final innen = await geraeteSchluessel.auspacken(geraetId: g, aussen: umschlag, aad: Krypto.kontoHuelleGeraetAad(kontoId!, g));
      final s = SecureKey.fromList(krypto.sodium, ausB64(r['serverHaelfte'] as String));
      final Kontoschluessel k;
      try {
        k = krypto.vonKontoHuelle(innen, s, kontoId!, g);
      } finally {
        s.dispose();
        innen.fillRange(0, innen.length, 0);
      }
      _pruefeEigeneSchluessel(k);
      _konto = k;
      kontoMeldung = null;
      await _nachEntsperren();
    } on AntwortFehler catch (e) {
      if (e.status == 404) {
        await _huelleVergessen();
        kontoMeldung = 'Dieses Gerät ist nicht mehr eingerichtet (entfernt). Entsperren Sie mit dem Wiederherstellungscode '
            'oder lassen Sie es von einem anderen Gerät freigeben.';
      } else if (e.fehler == 'frische_anmeldung') {
        kontoMeldung = 'Die Anmeldung bei authentik war nicht frisch genug. Bitte nochmals mit dem Rosenweg-Konto entsperren.';
      } else {
        kontoMeldung = 'Entsperren ging nicht: ${_text(e)}';
      }
      notifyListeners();
    } on GeraeteSchluesselFehler catch (e) {
      kontoMeldung = '${e.meldung} Entsperren Sie mit dem Wiederherstellungscode; danach richtet die App dieses Gerät neu ein.';
      await _huelleVergessen();
      notifyListeners();
    } on KryptoFehler catch (e) {
      kontoMeldung = e.meldung.startsWith('Die') ? e.meldung : 'Die Hülle dieses Geräts lässt sich nicht öffnen.';
      notifyListeners();
    }
  }

  Future<void> _huelleVergessen() async {
    await geraeteSchluessel.vergessen();
    _huelle = null;
  }

  /// App: mit der Bildschirmsperre entsperren. Zuerst beim Server nachsehen, ob
  /// es dieses Gerät noch gibt (sonst ist es entfernt worden), dann die
  /// Bildschirmsperre abfragen, den Geräteschlüssel holen und den Umschlag des
  /// Servers öffnen. Wirft [AppSchluesselAbgebrochen], wenn die Person abbricht.
  Future<void> mitAppEntsperren() async {
    final s = appSchluessel;
    final g = diesesGeraet;
    if (s == null || g == null) throw StateError('Dieses Gerät ist nicht eingerichtet.');
    geraete = await api.geraete();
    if (!await _appHuellePruefen()) return notifyListeners();
    final umschlag = ausB64(geraete.firstWhere((x) => x['id'] == g)['umschlag'] as String);
    final Uint8List roh;
    abfrageLaeuft = true;
    try {
      roh = await s.aufschliessen(geraetId: g);
    } on GeraeteSchluesselFehler catch (e) {
      if (e.ungueltig) {
        // Android hat den Schlüssel gelöscht (Bildschirmsperre geändert): Gerät neu einrichten.
        await _appHuelleVergessen();
        unawaited(api.geraetEntfernen(g).catchError((_) {}));
        kontoMeldung = '${e.meldung} Entsperren Sie mit dem Wiederherstellungscode oder lassen Sie ${worte.diesesAkk} '
            'von einem anderen Gerät freigeben; danach richtet die App ${worte.es} neu ein.';
        notifyListeners();
        return;
      }
      rethrow;
    } finally {
      abfrageLaeuft = false;
    }
    final schl = SecureKey.fromList(krypto.sodium, roh);
    roh.fillRange(0, roh.length, 0);
    try {
      final k = krypto.vonGeraet(umschlag, schl, kontoId!, g);
      _pruefeEigeneSchluessel(k);
      _konto = k;
    } on KryptoFehler {
      throw KryptoFehler('Der Geräteschlüssel passt nicht (der Umschlag beim Server lässt sich nicht öffnen).');
    } finally {
      schl.dispose();
    }
    kontoMeldung = null;
    unawaited(api.geraetGesehen(g).catchError((_) {}));
    await _nachEntsperren();
  }

  /// Nach jedem Entsperren: Hat dieser Browser noch keine (gültige)
  /// Konto-Hülle, je nach Antwort auf «Ist das Ihr persönliches Gerät?»
  /// eine anlegen (ja), nichts tun (nein) oder fragen (noch keine Antwort).
  Future<void> _huelleSicherstellen() async {
    if (geteilt case final t?) {
      // Geteiltes Telefon: keine Frage «persönlich?». Mit PIN in Rosenweg Gerät anbieten,
      // sie hier einzurichten; ohne PIN bleibt es bei Code und Freigabe (Hinweis in der Oberfläche).
      if (_konto == null) return;
      pinVorhanden = await t.pinVorhanden();
      pinFrage = pinVorhanden && diesesGeraet == null;
      pinHinweis = !pinVorhanden && diesesGeraet == null;
      return notifyListeners();
    }
    if (appSchluessel case final s?) {
      if (_konto == null) return;
      appSperreVorhanden = await s.verfuegbar();
      persoenlichesGeraet = await s.persoenlich(kontoId!);
    } else {
      if (!geraeteSchluessel.verfuegbar || _konto == null) return;
      persoenlichesGeraet = await geraeteSchluessel.persoenlich(kontoId!);
    }
    if (!geraetEinrichtbar) return notifyListeners();
    if (diesesGeraet != null || persoenlichesGeraet == false) return;
    if (persoenlichesGeraet == null) {
      geraetFrage = true;
      return notifyListeners();
    }
    try {
      await _huelleAnlegen();
    } catch (_) {
      // nicht schlimm – dann eben ohne Hülle (nächstes Mal wieder versuchen)
    }
  }

  /// Konto-Hülle für diesen Browser anlegen. Wirft bei Fehlern (der
  /// Geräteschlüssel wird dann wieder vergessen).
  Future<void> _huelleAnlegen() async {
    if (appSchluessel != null) return _appGeraetAnlegen();
    final kId = kontoId!;
    final gId = krypto.neueId();
    final s = krypto.neuerSchluessel();
    var gespeichert = false;
    try {
      final innen = krypto.kontoHuelleInnen(_konto!, s, kId, gId);
      final aussen = await geraeteSchluessel.einpacken(kontoId: kId, geraetId: gId, innen: innen, aad: Krypto.kontoHuelleGeraetAad(kId, gId));
      gespeichert = true;
      await api.geraetAnmelden({
        'id': gId,
        'art': 'konto',
        'name': _geraetName,
        'umschlag': b64(aussen),
        'serverHaelfte': b64(s.extractBytes()),
        'signatur': b64(krypto.geraetAnmeldungSignieren(_konto!, kId, gId, 'konto', aussen)),
      });
      _huelle = GespeicherteHuelle(kontoId: kId, geraetId: gId);
      geraete = await api.geraete();
      notifyListeners();
    } catch (_) {
      if (gespeichert && _huelle?.geraetId != gId) await geraeteSchluessel.vergessen();
      rethrow;
    } finally {
      s.dispose();
    }
  }

  /// App: Geräteschlüssel (32 Byte) erzeugen, nach der Abfrage der
  /// Bildschirmsperre im Keystore einschliessen und den Umschlag des
  /// Kontogeheimnisses damit beim Server anmelden (Art «app»). Bricht die Person
  /// die Abfrage ab, bleibt alles wie es war ([AppSchluesselAbgebrochen]).
  Future<void> _appGeraetAnlegen() async {
    final s = appSchluessel!;
    final kId = kontoId!;
    final gId = krypto.neueId();
    final d = krypto.neuerSchluessel();
    var eingeschlossen = false;
    try {
      final umschlag = krypto.fuerGeraet(_konto!, d, kId, gId);
      abfrageLaeuft = true;
      try {
        await s.einschliessen(kontoId: kId, geraetId: gId, geheimnis: d.extractBytes());
      } finally {
        abfrageLaeuft = false;
      }
      eingeschlossen = true;
      await api.geraetAnmelden({
        'id': gId,
        'art': 'app',
        'name': s.geraetName,
        'umschlag': b64(umschlag),
        'signatur': b64(krypto.geraetAnmeldungSignieren(_konto!, kId, gId, 'app', umschlag)),
      });
      _appHuelle = GespeicherteHuelle(kontoId: kId, geraetId: gId);
      geraete = await api.geraete();
      notifyListeners();
    } catch (_) {
      if (eingeschlossen) await _appHuelleVergessen();
      rethrow;
    } finally {
      d.dispose();
    }
  }

  /// Mail bei offenen Bestätigungen an- oder abmelden (Einstellungen, nur Admins).
  Future<void> mailHinweisSetzen(bool an) async {
    await api.mailHinweisSetzen(an);
    mailHinweisAn = an;
    notifyListeners();
  }

  /// Antwort auf «Ist das Ihr persönliches Gerät?» (oder der Schalter in
  /// den Einstellungen): ja = Konto-Hülle anlegen, nein = keine Hülle und eine
  /// vorhandene entfernen. Gilt für diesen Browser und diese Person.
  Future<void> persoenlichSetzen(bool persoenlich) async {
    if (!geraetEinrichtbar || kontoId == null) return;
    await (appSchluessel?.persoenlichSetzen ?? geraeteSchluessel.persoenlichSetzen)(kontoId!, persoenlich);
    persoenlichesGeraet = persoenlich;
    geraetFrage = false;
    notifyListeners();
    if (persoenlich) {
      if (_konto != null && diesesGeraet == null) await _huelleAnlegen();
    } else if (diesesGeraet case final g?) {
      await geraetEntfernen(g);
    }
  }

  // ───── Geteiltes Telefon: PIN aus Rosenweg Gerät (Etappe 3e) ─────

  /// Mit der PIN entsperren: Nachweis an den Server (er zählt die Fehlversuche),
  /// Serverhälfte zurück, äussere Schicht mit dem Keystore, innere mit PIN-Teil
  /// und Serverhälfte öffnen. Wirft [PinFalsch] bzw. [PinGesperrt].
  Future<void> mitPinEntsperren(String pin) async {
    final t = geteilt;
    if (t == null) throw StateError('Kein geteiltes Telefon.');
    geraete = await api.geraete();
    final g = _geteiltGeraet;
    if (g == null) {
      kontoMeldung = 'Ihre PIN ist auf diesem Telefon nicht mehr eingerichtet (entfernt). Entsperren Sie mit dem '
          'Wiederherstellungscode oder lassen Sie das Telefon von einem anderen Gerät freigeben.';
      return notifyListeners();
    }
    final id = g['id'] as String;
    if (!await t.vorhanden(id)) {
      // Keystore-Schlüssel weg (z. B. App-Daten gelöscht): Gerät ist wertlos.
      unawaited(api.geraetEntfernen(id).catchError((_) {}));
      geraete = [for (final x in geraete) if (x['id'] != id) x];
      kontoMeldung = 'Auf diesem Telefon fehlt der Schlüssel für Ihre PIN. Entsperren Sie mit dem Wiederherstellungscode '
          'oder lassen Sie das Telefon von einem anderen Gerät freigeben; danach richten Sie die PIN neu ein.';
      return notifyListeners();
    }
    final p = g['pin'] as Map<String, dynamic>;
    // Achte Prüfung P1: der PIN-Nachweis geht an den Server – mit schwachen Parametern
    // könnte er die PIN offline erraten. Darunter gar nicht erst rechnen.
    final ps = _gk.pinSchluessel(pin, ausB64(p['salz'] as String), Argon2Grenzen.ausServer(p, wofuer: 'die PIN'));
    try {
      final Map<String, dynamic> r;
      try {
        r = await api.pinEntsperren(id, b64(ps.nachweis));
      } on AntwortFehler catch (e) {
        if (e.status == 403 && e.fehler == 'pin_falsch') throw PinFalsch(e.body['rest'] as int? ?? 0);
        if (e.status == 423) {
          geraete = await api.geraete();
          notifyListeners();
          throw PinGesperrt();
        }
        rethrow;
      }
      final innen = await t.auspacken(geraetId: id, aussen: ausB64(g['umschlag'] as String), aad: GeteiltKrypto.aussenAad(kontoId!, id));
      final s = SecureKey.fromList(krypto.sodium, ausB64(r['serverHaelfte'] as String));
      final schl = _gk.innenSchluessel(s, ps.teil, kontoId!, id);
      s.dispose();
      final Kontoschluessel k;
      try {
        k = _gk.oeffnen(innen, schl, kontoId!, id);
      } on KryptoFehler {
        throw KryptoFehler('Die Hülle Ihrer PIN lässt sich nicht öffnen.');
      } finally {
        schl.dispose();
        innen.fillRange(0, innen.length, 0);
      }
      _pruefeEigeneSchluessel(k);
      _konto = k;
      _pinSitzungMerken(id, ps.nachweis, r['sitzung'] as String?);
    } on GeraeteSchluesselFehlt {
      unawaited(api.geraetEntfernen(id).catchError((_) {}));
      kontoMeldung = 'Auf diesem Telefon fehlt der Schlüssel für Ihre PIN. Entsperren Sie mit dem Wiederherstellungscode '
          'oder lassen Sie das Telefon von einem anderen Gerät freigeben; danach richten Sie die PIN neu ein.';
      geraete = await api.geraete();
      return notifyListeners();
    } finally {
      ps.vernichten();
    }
    kontoMeldung = null;
    await _nachEntsperren();
  }

  // N6: Schreibzugriffe mit dem Anlage-Token nur in einer Sitzung aus dem PIN-Nachweis.
  // Den Nachweis behält die App, solange der Tresor offen ist (wie den Kontoschlüssel),
  // um eine abgelaufene Sitzung ohne neue PIN-Eingabe zu erneuern.
  Uint8List? _pinNachweis;

  void _pinSitzungMerken(String geraetId, Uint8List nachweis, String? sitzung) {
    _pinSitzungVergessen();
    if (sitzung == null) return; // älterer Server ohne Sitzungen
    final n = _pinNachweis = Uint8List.fromList(nachweis);
    api.pinSitzungSetzen(sitzung, erneuern: () async {
      if (_konto == null || !identical(_pinNachweis, n)) return null;
      try {
        return (await api.pinEntsperren(geraetId, b64(n)))['sitzung'] as String?;
      } catch (_) {
        return null;
      }
    });
  }

  void _pinSitzungVergessen() {
    _pinNachweis?.fillRange(0, _pinNachweis!.length, 0);
    _pinNachweis = null;
    api.pinSitzungSetzen(null);
  }

  /// Frische authentik-Anmeldung derselben Person (Custom Tab), gebunden an
  /// [zweck] und [geraetId]. Während sie läuft, sperrt die App nicht (sie ist
  /// dabei kurz im Hintergrund). Gibt ID-Token und Zufall zurück.
  Future<({String idToken, String zufall})> _geteiltFrisch(String zweck, String geraetId) async {
    final zufall = _zufallText();
    abfrageLaeuft = true;
    try {
      await _mitAnmeldung(() => anmeldung.frischAnmelden(
          nonce: geteiltNonce(zweck, geraetId, zufall), auftrag: jsonEncode({'geteilt': zweck, 'geraet': geraetId})));
    } finally {
      abfrageLaeuft = false;
    }
    final f = anmeldung.frischeAnmeldungAbholen();
    if (f == null) throw AnmeldeFehler('Die Anmeldung bei authentik hat kein Ergebnis gebracht. Bitte nochmals.');
    return (idToken: f.idToken, zufall: zufall);
  }

  /// Nach zu vielen falschen PINs: mit dem Rosenweg-Konto (frisch bei authentik)
  /// die PIN wieder freigeben. Danach gibt es wieder alle Versuche.
  Future<void> pinFreigeben() async {
    final id = diesesGeraet;
    if (geteilt == null || id == null) throw StateError('Keine PIN auf diesem Telefon.');
    final f = await _geteiltFrisch('freigeben', id);
    try {
      await api.pinFreigeben(id, f.idToken, f.zufall);
    } on AntwortFehler catch (e) {
      if (e.fehler == 'frische_anmeldung') {
        throw AnmeldeFehler(e.body['grund'] == 'andere_person'
            ? 'Bei authentik hat sich eine andere Person angemeldet als hier am Telefon.'
            : 'Die Anmeldung bei authentik war nicht frisch genug. Bitte nochmals.');
      }
      rethrow;
    }
    geraete = await api.geraete();
    kontoMeldung = 'Ihre PIN ist wieder freigegeben.';
    notifyListeners();
  }

  /// PIN für dieses Telefon einrichten (Tresor offen). Hat das Telefon schon
  /// eine (neue PIN in Rosenweg Gerät), ersetzt die neue sie – nur nach einer
  /// frischen authentik-Anmeldung. [pin] ist die PIN aus Rosenweg Gerät.
  Future<void> pinEinrichten(String pin) async {
    final t = geteilt;
    final konto = _konto;
    if (t == null || konto == null) throw StateError('Der Tresor ist nicht offen.');
    if (!GeteiltKrypto.pinGueltig(pin)) throw StateError('Die PIN hat 4 bis 12 Ziffern.');
    final kId = kontoId!;
    final gId = krypto.neueId();
    final alt = _geteiltGeraet?['id'] as String?;
    final frisch = alt == null ? null : await _geteiltFrisch('ersetzen', gId);
    final salz = krypto.zufall(16);
    const par = GeteiltKrypto.standard;
    final ps = _gk.pinSchluessel(pin, salz, par);
    final s = krypto.neuerSchluessel();
    var eingepackt = false;
    try {
      final schl = _gk.innenSchluessel(s, ps.teil, kId, gId);
      final Uint8List innen;
      try {
        innen = _gk.innen(konto, schl, kId, gId);
      } finally {
        schl.dispose();
      }
      final aussen = await t.einpacken(geraetId: gId, innen: innen, aad: GeteiltKrypto.aussenAad(kId, gId));
      eingepackt = true;
      try {
        await api.geraetAnmelden({
          'id': gId,
          'art': 'geteilt',
          'name': _geraetName,
          'umschlag': b64(aussen),
          'serverHaelfte': b64(s.extractBytes()),
          'pin': {'salz': b64(salz), 'ops': par.ops, 'mem': par.mem, 'nachweis': b64(ps.nachweis)},
          'signatur': b64(krypto.geraetAnmeldungSignieren(konto, kId, gId, 'geteilt', aussen)),
          if (frisch != null) ...{'idToken': frisch.idToken, 'zufall': frisch.zufall},
        });
      } on AntwortFehler catch (e) {
        if (e.fehler == 'frische_anmeldung') throw AnmeldeFehler('Die Anmeldung bei authentik passte nicht (andere Person oder zu alt).');
        rethrow;
      }
      if (alt != null) await t.vergessen(alt);
      // Gleich eine Schreib-Sitzung holen (N6), sonst könnte erst nach dem nächsten
      // Entsperren mit PIN geschrieben werden.
      try {
        final r = await api.pinEntsperren(gId, b64(ps.nachweis));
        _pinSitzungMerken(gId, ps.nachweis, r['sitzung'] as String?);
      } catch (_) {
        // ohne Sitzung: lesen geht, schreiben nach dem nächsten Entsperren mit PIN
      }
    } catch (_) {
      if (eingepackt) await t.vergessen(gId);
      rethrow;
    } finally {
      ps.vernichten();
      s.dispose();
    }
    pinFrage = false;
    geraete = await api.geraete();
    notifyListeners();
  }

  /// «Später»: die Frage nach der PIN für diese Sitzung wegräumen.
  void pinSpaeter() {
    pinFrage = false;
    pinHinweis = false;
    notifyListeners();
  }

  /// PIN auf diesem Telefon entfernen (Gerät beim Server und Keystore-Schlüssel).
  Future<void> pinEntfernen() async {
    final id = diesesGeraet;
    if (geteilt == null || id == null) return;
    await geraetEntfernen(id);
  }

  bool _wechselLaeuft = false;

  /// In Rosenweg Gerät hat sich jemand ab- oder angemeldet: sofort sperren,
  /// alle Schlüssel der Person aus dem Speicher, alles neu laden.
  Future<void> personGewechselt() async {
    if (_wechselLaeuft) return;
    _wechselLaeuft = true;
    try {
      sperren();
      anmeldung.abmelden();
      _kontoDaten = null;
      geraete = [];
      kontoMeldung = null;
      neueFreigabe?.vernichten();
      neueFreigabe = null;
      nutzerName = '';
      nutzerEmail = null;
      mailHinweisAn = null;
      mailHinweisEingerichtet = false;
      _setze(AppPhase.laden);
      await starten();
    } finally {
      _wechselLaeuft = false;
    }
  }

  // ───── Freigabe: neues Gerät ─────

  /// Anfrage stellen: kurzlebiges Schlüsselpaar, erst nur das Kommitment.
  Future<void> freigabeStarten() async {
    neueFreigabe?.vernichten();
    neueFreigabe = null;
    freigabeMeldung = null;
    final id = krypto.neueId();
    final paar = krypto.freigabePaar();
    try {
      await api.freigabeAnfragen(id, b64(krypto.freigabeKommitment(id, paar.publicKey)), _geraetName);
    } catch (_) {
      paar.secretKey.dispose();
      rethrow;
    }
    neueFreigabe = NeueFreigabe(id, paar, DateTime.now().add(Duration(seconds: freigabeSekunden)));
    notifyListeners();
  }

  /// Nachsehen (die Seite fragt regelmässig). Hat das offene Gerät geantwortet,
  /// den eigenen Schlüssel zeigen und den Prüfcode berechnen; ist das
  /// Kontogeheimnis da, öffnen, prüfen und entsperren. true = entsperrt.
  Future<bool> freigabePruefen() async {
    final f = neueFreigabe;
    if (f == null) return false;
    final Map<String, dynamic> j;
    try {
      j = await api.freigabe(f.id);
    } on AntwortFehler catch (e) {
      if (e.status != 404) rethrow;
      _freigabeBeenden('Die Anfrage wurde abgelehnt oder ist abgelaufen.');
      return false;
    }
    if (f.code == null && j['zufall'] != null) {
      f.code = krypto.freigabeCode(f.id, f.paar.publicKey, ausB64(j['zufall'] as String));
      if (j['boxPublic'] == null) await api.freigabeSchluessel(f.id, b64(f.paar.publicKey));
      notifyListeners();
      return false;
    }
    final v = j['versiegelt'] as String?;
    if (v == null || f.code == null) return false;
    final Kontoschluessel k;
    try {
      k = krypto.freigabeOeffnen(f.paar, ausB64(v), f.id, kontoId!);
      _pruefeEigeneSchluessel(k);
    } on KryptoFehler {
      unawaited(api.freigabeLoeschen(f.id).catchError((_) {}));
      _freigabeBeenden('Die Freigabe passt nicht zu Ihrem Konto. Bitte nochmals versuchen.');
      return false;
    }
    unawaited(api.freigabeLoeschen(f.id).catchError((_) {}));
    _freigabeBeenden(null);
    // Achte Prüfung (F1): Noch nicht entsperren. Ein Server, der dem neuen Gerät ein
    // eigenes Konto unterschiebt (und selbst «freigibt»), fiele sonst erst auf, wenn
    // schon Passwörter darin gelandet sind. Erst nach dem Vergleich des eigenen
    // Prüfcodes mit dem des anderen Geräts geht es weiter; bis dahin schreibt das neue
    // Gerät nichts (kein Geräteschlüssel, keine Einträge, keine Ablage).
    _freigabeKonto?.vernichten();
    _freigabeKonto = k;
    notifyListeners();
    return false;
  }

  Kontoschluessel? _freigabeKonto;

  /// Nach einer Freigabe (F1): Prüfcode des erhaltenen Kontos, den die Person mit dem
  /// Prüfcode auf dem freigebenden Gerät vergleicht. null = nichts zu vergleichen.
  String? get freigabeVergleich {
    final k = _freigabeKonto;
    return k == null ? null : krypto.pruefcodeVon(krypto.oeffentlich(k, kontoId!));
  }

  /// Prüfcodes stimmen überein: entsperren (und erst jetzt Geräteschlüssel anlegen).
  Future<void> freigabeKontoBestaetigen() async {
    final k = _freigabeKonto;
    if (k == null) return;
    _freigabeKonto = null;
    _konto = k;
    await _nachEntsperren();
  }

  /// Prüfcodes stimmen nicht: alles verwerfen, nichts gespeichert.
  void freigabeKontoVerwerfen() {
    _freigabeKonto?.vernichten();
    _freigabeKonto = null;
    freigabeMeldung = 'Die Prüfcodes stimmten nicht überein. Dieses Gerät hat nichts übernommen. '
        'Bitte die Technik informieren – jemand könnte versucht haben, Ihnen ein fremdes Konto unterzuschieben.';
    notifyListeners();
  }

  Future<void> freigabeAbbrechen() async {
    final f = neueFreigabe;
    if (f == null) return;
    _freigabeBeenden(null);
    await api.freigabeLoeschen(f.id).catchError((_) {});
  }

  void _freigabeBeenden(String? meldung) {
    neueFreigabe?.vernichten();
    neueFreigabe = null;
    freigabeMeldung = meldung;
    notifyListeners();
  }

  // ───── Freigabe: offenes Gerät ─────

  /// Offene Anfragen neuer Geräte holen (die Oberfläche fragt regelmässig).
  Future<void> freigabenLaden() async {
    if (_konto == null) return;
    final neu = [for (final j in await api.freigaben()) FreigabeAnfrage.ausJson(j)];
    final vorher = freigabeAnfragen.map((f) => '${f.id}${f.beantwortet}').join();
    freigabeAnfragen = neu;
    _antworten.removeWhere((id, _) => !neu.any((f) => f.id == id));
    if (neu.map((f) => '${f.id}${f.beantwortet}').join() != vorher) notifyListeners();
  }

  /// Schritt 1: Anfrage annehmen – eigenen Zufall schicken, Kommitment merken.
  Future<void> freigabeBeantworten(String id) async {
    if (_konto == null) throw StateError('Der Tresor ist gesperrt.');
    if (_antworten.containsKey(id)) return;
    final j = await api.freigabe(id);
    if (j['zufall'] != null) throw StateError('Diese Anfrage bearbeitet schon ein anderes Gerät.');
    final a = FreigabeAntwort(ausB64(j['kommitment'] as String), krypto.zufall(32));
    try {
      await api.freigabeZufall(id, b64(a.zufall));
    } on AntwortFehler catch (e) {
      if (e.status == 409) throw StateError('Diese Anfrage bearbeitet schon ein anderes Gerät.');
      rethrow;
    }
    _antworten[id] = a;
  }

  /// Schritt 2: Prüfcode, sobald das neue Gerät seinen Schlüssel zeigt (sonst null).
  /// Passt der Schlüssel nicht zum Kommitment, wird abgelehnt.
  Future<String?> freigabeCode(String id) async {
    final a = _antworten[id] ?? (throw StateError('Diese Anfrage ist nicht angenommen.'));
    final Map<String, dynamic> j;
    try {
      j = await api.freigabe(id);
    } on AntwortFehler catch (e) {
      if (e.status == 404) throw StateError('Das neue Gerät hat abgebrochen, oder die Anfrage ist abgelaufen.');
      rethrow;
    }
    final box = j['boxPublic'] as String?;
    if (box == null) return null;
    final pk = ausB64(box);
    if (!krypto.freigabeKommitmentPasst(id, pk, a.kommitment)) {
      await freigabeAblehnen(id);
      throw KryptoFehler('Der Schlüssel des neuen Geräts passt nicht zu seiner Anfrage. Die Anfrage wurde abgelehnt.');
    }
    a.boxPublic = pk;
    return krypto.freigabeCode(id, pk, a.zufall);
  }

  /// Schritt 3 (Codes stimmen überein): Kontogeheimnis an das neue Gerät versiegeln.
  Future<void> freigeben(String id) async {
    final a = _antworten[id];
    final pk = a?.boxPublic ?? (throw StateError('Zuerst den Prüfcode vergleichen.'));
    await api.freigeben(id, b64(krypto.freigabeVersiegeln(_konto!, id, kontoId!, pk)));
    _antworten.remove(id);
    await freigabenLaden();
  }

  Future<void> freigabeAblehnen(String id) async {
    _antworten.remove(id);
    await api.freigabeLoeschen(id).catchError((_) {});
    freigabeAnfragen.removeWhere((f) => f.id == id);
    notifyListeners();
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
    if (geteilt case final t? when geraete.any((g) => g['id'] == id && g['art'] == 'geteilt')) {
      await t.vergessen(id);
      geraete = await api.geraete();
      return notifyListeners();
    }
    final app = appSchluessel != null && id == _appHuelle?.geraetId;
    if (app || id == _huelle?.geraetId) {
      await (app ? _appHuelleVergessen() : _huelleVergessen());
      // Selbst entfernt: nicht beim nächsten Entsperren gleich wieder anlegen.
      if (kontoId != null && persoenlichesGeraet != false) {
        await (appSchluessel?.persoenlichSetzen ?? geraeteSchluessel.persoenlichSetzen)(kontoId!, false);
        persoenlichesGeraet = false;
      }
    }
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
    _freigabeKonto?.vernichten();
    _freigabeKonto = null;
    _angenommen.clear();
    _persoenlichVorlaeufig = null;
    for (final t in _schluessel.values) {
      t.vernichten();
    }
    _schluessel.clear();
    tresore = [];
    wartende = [];
    wechsel = [];
    gruppenHinweis = null;
    persoenlichWarnung = null;
    ablageAlarm = null;
    _pinSitzungVergessen();
    dienstMeldung = null;
    geraetFrage = false;
    pinFrage = false;
    pinHinweis = false;
    freigabeAnfragen = [];
    _antworten.clear();
    bekannte = BekannteSchluessel();
    _eintraegeLeeren();
    _stand = 0;
    // Zum Öffnen kurz abgelegte Anhänge (Cache der App) gleich wegräumen.
    unawaited(offeneAnhaengeWegraeumen());
    if (phase == AppPhase.offen) _setze(AppPhase.gesperrt);
  }

  /// Abmelden. Android mit Push: zuerst FCM-Token und Thema beim Server
  /// löschen (solange die Anmeldung noch gilt; offline oder Fehler: egal, die
  /// App verwirft danach ohnehin alles, und mit dem Gerät geht beides weg).
  Future<void> abmelden() async {
    final g = diesesGeraet;
    if (push != null && appSchluessel != null && g != null) {
      try {
        await api.zustellungSetzen(g).timeout(const Duration(seconds: 5));
      } catch (_) {
        // offline, Anmeldung abgelaufen, älterer Server
      }
    }
    unawaited(push?.ausschalten().catchError((Object _) {}));
    sperren();
    anmeldung.abmelden();
    _kontoDaten = null;
    _setze(AppPhase.abgemeldet);
  }

  // ───────────────────────── Tresor und Sync ─────────────────────────

  /// Nach dem Entsperren: Ablage und alle Tresore öffnen, den angezeigten
  /// synchronisieren, dann im Hintergrund Gruppen pflegen (Schlüsselwechsel,
  /// Wartende freischalten).
  Future<void> _nachEntsperren() async {
    await _ablageLaden();
    await tresoreLaden();
    _eintraegeLeeren();
    _stand = 0;
    await synchronisieren();
    kontoMeldung = null;
    _setze(AppPhase.offen);
    if (nurAutofill) return;
    if (_frisch != null) await _bestaetigungAbschliessen();
    if (_bindungOffen case final t?) {
      _bindungOffen = null;
      await _bindungEinreichen(t);
    } else if (bindungFehlt) {
      // 0.8.6: Still nachholen (Rosenweg-Station, oder in der App gleich nach einer authentik-Anmeldung);
      // sonst Hinweis oben in der Tresorliste und in den Einstellungen.
      unawaited(_bindungNachholen());
    } else {
      _authentikGerade = false;
    }
    await _huelleSicherstellen();
    unawaited(freigabenLaden().catchError((_) {}));
    unawaited(gruppenPflegen());
    unawaited(_pushEinschalten());
  }

  /// Android mit Geräteschlüssel: Signale auch im Hintergrund (FCM, sonst MQTT).
  /// Ohne Geräteeintrag (nur Code/Freigabe) gibt es keinen Ort für das Token.
  Future<void> _pushEinschalten() async {
    final p = push;
    final g = diesesGeraet;
    if (p == null || appSchluessel == null || g == null || kontoId == null) return;
    try {
      await p.einschalten(kontoId: kontoId!, geraetId: g);
    } catch (_) {
      // Ohne Push bleibt der Strom (offen) und die Abfrage.
    }
  }

  // ───────────────────────── Signale ─────────────────────────

  final _signalWarteschlange = <Signal>[];
  Future<void>? _signalLauf;

  /// Signal vom Server (Strom) oder von Android (Push, App offen). Signale an
  /// ein anderes Konto verwirft die App. Mehrere kurz hintereinander werden
  /// nacheinander und zusammengefasst abgearbeitet.
  Future<void> signalEmpfangen(Signal s) {
    if (s.konto != null && kontoId != null && s.konto != kontoId) return Future.value();
    _signalWarteschlange.add(s);
    return _signalLauf ??= _signaleAbarbeiten().whenComplete(() => _signalLauf = null);
  }

  Future<void> _signaleAbarbeiten() async {
    while (_signalWarteschlange.isNotEmpty) {
      final liste = [..._signalWarteschlange];
      _signalWarteschlange.clear();
      try {
        await _signaleAnwenden(liste);
      } catch (_) {
        // Netz weg o. ä.: die regelmässige Abfrage holt es nach.
      }
    }
  }

  Future<void> _signaleAnwenden(List<Signal> liste) async {
    final arten = {for (final s in liste) s.art};
    if (arten.contains('freigabe') || arten.contains(Signal.neu)) {
      freigabeSignal.value++;
      if (phase == AppPhase.offen) await freigabenLaden();
    }
    if (phase != AppPhase.offen || _konto == null) return;
    if (arten.contains('bestaetigung') && admin) {
      await bestaetigungenLaden();
      notifyListeners();
    }
    final alles = arten.contains(Signal.neu);
    // Mitgliedschaft, Schlüssel, Name oder Zugang geändert: Liste neu, dann pflegen.
    final tresorListe = alles ||
        arten.contains('tresore') ||
        liste.any((s) => s.art == 'tresor') ||
        (arten.contains('bestaetigung') && !admin) ||
        liste.any((s) => s.art == 'eintraege' && !tresore.any((t) => t.id == s.tresor));
    if (tresorListe) await tresoreLaden();
    // Einträge des angezeigten Tresors: nur, wenn der Server weiter ist (eigene
    // Änderungen kennt die App schon).
    final angezeigt = tresorId;
    if (angezeigt != null &&
        (alles ||
            liste.any((s) => s.tresor == angezeigt && (s.art == 'tresor' || (s.art == 'eintraege' && (s.stand ?? 1 << 52) > _stand))))) {
      await synchronisieren();
    }
    if (tresorListe) unawaited(gruppenPflegen());
  }

  /// Tresorliste vom Server holen und alle aktiven Tresore öffnen. Zugänge
  /// prüft der Client selbst (Signatur, Tresor, Version, Empfänger).
  ///
  /// Wem die App einen Zugang glaubt (Sicherheitsprüfung 12/2026, H1):
  /// - persönlicher Tresor: nur sich selbst;
  /// - verwaltete Tresore: immer nur dem eingebauten Tresor-Dienst
  ///   ([DienstPin], N2), egal was der Server als Art des Ausstellers meldet;
  /// - andere Tresore: nur Ausstellern, deren Prüfcode verglichen ist, oder
  ///   demselben Aussteller wie beim letzten Öffnen (Marke in der Ablage). Ein
  ///   nur «gesehener» oder unbekannter Aussteller wird nicht still angenommen:
  ///   Der Tresor wartet auf Prüfung (Prüfcode des Ausstellers vergleichen,
  ///   [ausstellerBestaetigen]).
  /// - Ablage-Alarm (N3): alle Gruppentresore bleiben zu.
  /// Je Tresor merkt sich die App Aussteller und höchste Schlüsselversion
  /// (verschlüsselte Ablage). Eine ältere Version (Rollback) oder ein anderer
  /// Aussteller bei gleicher Version (untergeschobener Schlüssel) hält den Tresor zu.
  Future<void> tresoreLaden() async {
    if (_konto == null) return;
    final liste = [for (final j in await api.tresore()) TresorInfo.ausJson(j)];
    final behalten = <String>{};
    var markeGeaendert = false;
    // Neunte Prüfung (T1): Persönlich ist nur der Tresor, den die Ablage als eigenen kennt.
    if (await _persoenlichMerken(liste)) markeGeaendert = true;
    final pId = bekannte.persoenlich ?? _persoenlichVorlaeufig;
    final widerspruch = <TresorInfo>[];
    for (final t in liste) {
      t.persoenlichLokal = t.id == pId;
      if (t.persoenlichWiderspruch) widerspruch.add(t);
    }
    persoenlichWarnung = widerspruch.isEmpty
        ? null
        : 'Der Server meldet ${widerspruch.length == 1 ? 'einen Tresor' : '${widerspruch.length} Tresore'} als Ihren persönlichen, '
            'die App kennt aber einen anderen als Ihren persönlichen Tresor. Sie behandelt '
            '${widerspruch.length == 1 ? 'ihn' : 'sie'} wie einen Gruppentresor. Bitte den Betrieb informieren.';
    if (pId != null && !liste.any((t) => t.id == pId)) {
      persoenlichWarnung = 'Der Server liefert Ihren persönlichen Tresor nicht mehr. Bitte den Betrieb informieren.';
    } else if (pId == null && liste.any((t) => t.art == 'persoenlich')) {
      persoenlichWarnung = 'Die App kann nicht sicher sagen, welcher Tresor Ihr persönlicher ist (der Server meldet mehrere '
          'oder einen, den Sie nicht selbst angelegt haben). Alle werden wie Gruppentresore behandelt. Bitte den Betrieb informieren.';
    }
    for (final t in liste.where((t) => t.aktiv)) {
      final z = t.zugang!;
      final version = z['version'] as int;
      try {
        if (ablageAlarm != null && !t.persoenlich) {
          _schluessel.remove(t.id)?.vernichten();
          throw KryptoFehler('Dieser Tresor bleibt zu, weil die Liste Ihrer geprüften Schlüssel beim Server nicht stimmt.');
        }
        var schl = _schluessel[t.id];
        final marke = bekannte.marke(t.id);
        if (marke != null && version < marke.version) {
          throw KryptoFehler('Der Server liefert eine ältere Schlüsselversion dieses Tresors (Version $version) als schon gesehen '
              '(Version ${marke.version}). Der Tresor bleibt zu.');
        }
        if (schl == null || schl.version != version) {
          final von = z['vonKonto'] as String;
          if (t.persoenlich && von != kontoId) throw KryptoFehler('Der persönliche Tresor wurde nicht von Ihnen freigegeben.');
          if (marke != null && marke.version == version && marke.von != von) {
            throw KryptoFehler('Der Zugang zu diesem Tresor kommt plötzlich von jemand anderem (gleiche Schlüsselversion). '
                'Der Tresor bleibt zu.');
          }
          final signierer = von == kontoId ? _meineOeffentlichen : await _ausstellerPruefen(t, von, marke, version);
          if (marke != null && marke.version == version && marke.sign != hex(signierer.sign)) {
            throw KryptoFehler('Der Schlüssel des Ausstellers dieses Tresors hat sich geändert. Der Tresor bleibt zu.');
          }
          schl = krypto.zugangOeffnen(
            zugang: TresorZugang(versiegelt: ausB64(z['versiegelt'] as String), signatur: ausB64(z['signatur'] as String), bindung: z['bindung'] == null ? null : ausB64(z['bindung'] as String), vonKonto: von),
            tresorId: t.id,
            version: version,
            ich: _konto!,
            meinKonto: kontoId!,
            signierer: signierer,
          );
          _schluessel.remove(t.id)?.vernichten();
          _schluessel[t.id] = schl;
          if (bekannte.markeSetzen(t.id, TresorMarke(von: von, sign: hex(signierer.sign), version: version))) markeGeaendert = true;
          _angenommen.remove(t.id); // gilt nur bis zum Öffnen, danach zählt die Marke
        }
        behalten.add(t.id);
        // Ein unlesbarer Name (z. B. vom Server überschrieben) hält den Tresor nicht zu.
        try {
          t.name = krypto.tresornameEntschluesseln(schl, t.nameUmschlag!);
        } on Exception {
          t.nameUnbekannt = true;
        }
      } on _WartetAufPruefung catch (w) {
        t.aussteller = w.aussteller;
        final wer = w.aussteller.name.isEmpty ? 'jemand' : w.aussteller.name;
        t.problem = w.neueVersion
            ? 'Eine neue Schlüsselversion dieses Tresors kommt von $wer. Die App kann nicht nachweisen, dass diese Person '
                'zum Tresor gehört (ihr bisheriger Zugang ist nicht von jemandem ausgestellt, dem die App hier vertraut). '
                'Fragen Sie sie persönlich oder am Telefon, ob sie den Schlüssel gewechselt hat, und vergleichen Sie den Prüfcode.'
            : 'Diesen Tresor hat Ihnen $wer freigegeben, dessen Schlüssel '
                'die App noch nicht kennt. Vergleichen Sie den Prüfcode mit dieser Person, dann öffnet er sich.';
      } on KryptoFehler catch (f) {
        // Nachprüfung (T1): Auch ein Fehler beim persönlichen Tresor bricht das Laden nie ab
        // – nur dieser Tresor bleibt zu, mit Warnung.
        t.problem = f.meldung;
        if (t.persoenlich) {
          persoenlichWarnung = 'Ihr persönlicher Tresor lässt sich nicht öffnen: ${f.meldung} Bitte den Betrieb informieren.';
        }
      }
    }
    if (markeGeaendert) await _ablageSpeichern();
    for (final id in _schluessel.keys.where((id) => !behalten.contains(id)).toList()) {
      _schluessel.remove(id)!.vernichten();
    }
    tresore = liste;
    if (tresorId == null || !_schluessel.containsKey(tresorId)) {
      tresorId = (liste.where((t) => t.persoenlich && _schluessel.containsKey(t.id)).firstOrNull ??
              liste.where((t) => _schluessel.containsKey(t.id)).firstOrNull)
          ?.id;
      _eintraegeLeeren();
      _stand = 0;
    }
    notifyListeners();
  }

  /// Persönlicher Tresor beim Entsperren (neunte Prüfung, T1). Steht er schon in der
  /// Ablage, gilt nur er. Sonst: gerade eingerichtet ([_neuerPersoenlich]); oder kennt der
  /// lokale Gerätestand einen, nur dieser; oder – Konten von vor 0.9.1, neues Gerät nach
  /// einem Ablage-Rollback – Trust on first use: genau ein Tresor, den der Server als
  /// persönlich meldet, dessen Zugang man selbst ausgestellt hat und der keine anderen
  /// Mitglieder hat. Bei mehreren Kandidaten gilt keiner (Warnung). Den gemerkten merkt
  /// sich auch das Gerät. Liefert true, wenn die Ablage zu speichern ist.
  Future<bool> _persoenlichMerken(List<TresorInfo> liste) async {
    final lokal = await _lokalPersoenlichLesen();
    final gemerkt = bekannte.persoenlich;
    if (gemerkt != null) {
      if (lokal != gemerkt && ablageAlarm == null) await _lokalPersoenlichSchreiben(gemerkt);
      return false;
    }
    bool kandidat(TresorInfo t) => t.art == 'persoenlich' && t.aktiv && t.zugang?['vonKonto'] == kontoId && t.mitglieder <= 1;
    final neu = _neuerPersoenlich;
    String? id;
    if (neu != null && liste.any((t) => t.id == neu)) {
      id = neu;
    } else if (lokal != null) {
      // Das Gerät kennt den persönlichen Tresor schon: nur diesen (z. B. Ablage zurückgespielt).
      if (liste.any((t) => t.id == lokal && kandidat(t))) id = lokal;
    } else {
      final kandidaten = liste.where(kandidat).toList();
      if (kandidaten.length == 1) id = kandidaten.single.id;
    }
    if (id == null) return false;
    // Unter Ablage-Alarm oder auf dem geteilten Telefon wird nichts gespeichert: nur bis zum Sperren.
    if (ablageAlarm != null || geteiltesTelefon) {
      _persoenlichVorlaeufig = id;
      return false;
    }
    _neuerPersoenlich = null;
    if (lokal != id) await _lokalPersoenlichSchreiben(id);
    return bekannte.persoenlichSetzen(id);
  }

  /// Persönlicher Tresor im lokalen Gerätestand (sicherer Speicher wie der Ablage-Stand,
  /// eigener Schlüssel, damit ältere Apps den Ablage-Stand weiter lesen). null = keiner.
  Future<String?> _lokalPersoenlichLesen() async {
    try {
      final s = await ablageStand.lesen('persoenlich|${kontoId!}');
      return s == null || s.hash.isEmpty ? null : s.hash;
    } catch (_) {
      return null;
    }
  }

  Future<void> _lokalPersoenlichSchreiben(String id) async {
    try {
      await ablageStand.schreiben('persoenlich|${kontoId!}', AblageStand(1, id));
    } catch (_) {
      // Speicher nicht verfügbar: dann nur die Ablage (Restrisiko wie N3)
    }
  }

  /// Bei der Einrichtung angelegter persönlicher Tresor (bis er in der Ablage steht).
  String? _neuerPersoenlich;

  /// Persönlicher Tresor, der (Ablage-Alarm, geteiltes Telefon) nicht gespeichert wird.
  String? _persoenlichVorlaeufig;

  /// Warnung: Der Server meldet einen anderen Tresor als persönlich als die Ablage (T1).
  String? persoenlichWarnung;

  /// Aussteller eines fremden Zugangs zu Tresor [t] prüfen: Selbstsignatur,
  /// gleicher Schlüssel wie bekannt, und je nach Tresor (siehe [tresoreLaden]):
  /// verwaltet → nur der eingebaute Dienstschlüssel ([DienstPin], N2); sonst:
  /// - derselbe Aussteller (gleicher Schlüssel), von dem dieser Tresor schon einmal
  ///   geöffnet wurde ([marke]);
  /// - ohne Marke (erstes Öffnen): ein Aussteller, dessen Prüfcode verglichen ist;
  /// - eine höhere Version von einem anderen Aussteller (achte Prüfung, G2) nur, wenn
  ///   dieser einen Zugang zur Vorversion ([marke].version) mit Empfängerbindung hatte,
  ///   ausgestellt von einem für diesen Tresor vertrauten Aussteller ([tresorVertraute]).
  ///   «Geprüft» reicht hier nicht: Auch ein entferntes Mitglied ist geprüft.
  /// Wen diese Person selbst aus dem Tresor entfernt hat, nie. Alles andere wartet
  /// auf Prüfung ([_WartetAufPruefung]); [ausstellerBestaetigen] nimmt ihn dann für
  /// genau diesen Tresor und diese Version an.
  Future<OeffentlicheSchluessel> _ausstellerPruefen(TresorInfo t, String id, TresorMarke? marke, int version) async {
    final j = await api.kontoSchluessel(id);
    final o = OeffentlicheSchluessel(
      kontoId: id,
      box: ausB64(j['boxPublic'] as String),
      sign: ausB64(j['signPublic'] as String),
      signatur: ausB64(j['signatur'] as String),
    );
    krypto.oeffentlichePruefen(o);
    final name = j['name'] as String? ?? '';
    final stand = bekannte.stand(krypto, o);
    if (stand == SchluesselStand.geaendert) {
      throw KryptoFehler('Der Schlüssel von ${name.isEmpty ? 'einem Mitglied' : name} hat sich geändert. Der Tresor bleibt zu.');
    }
    if (t.verwaltet) {
      // Verwaltete Tresore: Zugänge nur vom eingebauten Tresor-Dienst – auch wenn
      // der Server den Aussteller als Person ausgibt.
      _dienstPruefen(o, j);
      if (bekannte.merken(krypto, o, geprueft: true, name: name)) await _ablageSpeichern();
      return o;
    }
    if (j['art'] == 'dienst') throw KryptoFehler('Der Tresor-Dienst stellt nur in verwalteten Tresoren Zugänge aus. Der Tresor bleibt zu.');
    if (bekannte.entferntSeit(t.id, o) != null) {
      throw KryptoFehler('Der Zugang zu diesem Tresor kommt von ${name.isEmpty ? 'einem Konto' : name}, das Sie selbst aus dem Tresor '
          'entfernt haben. Der Tresor bleibt zu – bitte den Betrieb informieren.');
    }
    if (marke != null && marke.von == id && marke.sign == hex(o.sign)) return o;
    final a = _angenommen[t.id];
    if (a != null && a.von == id && a.sign == hex(o.sign) && a.version == version) return o;
    if (marke == null) {
      if (stand == SchluesselStand.geprueft) return o;
      throw _WartetAufPruefung(Aussteller(schluessel: o, name: name));
    }
    if (version > marke.version && await _vorversionVertraut(t, o, marke)) return o;
    throw _WartetAufPruefung(Aussteller(schluessel: o, name: name), neueVersion: true);
  }

  /// Von Hand angenommene Aussteller (Prüfcode verglichen) je Tresor, mit Version (G2).
  final Map<String, TresorMarke> _angenommen = {};

  /// G2: Hatte [o] einen Zugang zur Vorversion [marke].version von Tresor [t] mit
  /// Empfängerbindung, ausgestellt von einem Aussteller, dem die App dort vertraute?
  Future<bool> _vorversionVertraut(TresorInfo t, OeffentlicheSchluessel o, TresorMarke marke) async {
    final List<Mitglied> alle;
    try {
      alle = (((await api.mitglieder(t.id))['mitglieder'] as List).cast<Map<String, dynamic>>()).map(Mitglied.ausJson).toList();
    } on AntwortFehler {
      return false;
    }
    final m = alle.where((m) => m.kontoId == o.kontoId).firstOrNull;
    if (m == null || !m.aktiv || !krypto.gleicheSchluessel(m.schluessel, o.box, o.sign)) return false;
    final v = tresorVertraute(krypto,
        tresorId: t.id,
        version: marke.version,
        ich: kontoId!,
        meine: _meineOeffentlichen,
        marke: marke,
        mitglieder: alle,
        bekannt: bekannte,
        vorher: true);
    return v.containsKey(o.kontoId) && krypto.gleicheSchluessel(v[o.kontoId]!, o.box, o.sign);
  }

  /// Der Prüfcode des Ausstellers stimmt (mit der Person verglichen): Schlüssel als
  /// geprüft merken und den Tresor mit genau diesem Aussteller und dieser Version
  /// öffnen. Wen diese Person selbst aus dem Tresor entfernt hat, nicht.
  Future<void> ausstellerBestaetigen(TresorInfo t) async {
    final a = t.aussteller;
    if (a == null) return;
    if (bekannte.stand(krypto, a.schluessel) == SchluesselStand.geaendert || bekannte.entferntSeit(t.id, a.schluessel) != null) {
      throw KryptoFehler('Dieser Schlüssel darf nicht bestätigt werden.');
    }
    final version = t.zugang?['version'];
    if (version is int) _angenommen[t.id] = TresorMarke(von: a.schluessel.kontoId, sign: hex(a.schluessel.sign), version: version);
    if (bekannte.merken(krypto, a.schluessel, geprueft: true, name: a.name)) await _ablageSpeichern();
    await tresoreLaden();
  }

  String pruefcodeVonSchluessel(OeffentlicheSchluessel o) => krypto.pruefcodeVon(o);

  /// Ist [o] der eingebaute Tresor-Dienst (N2)? Wirft KryptoFehler, wenn nicht.
  void _dienstPruefen(OeffentlicheSchluessel o, Map<String, dynamic> j) {
    final f = dienstKetteFehler(krypto, o, j, dienstPin);
    if (f != null) throw KryptoFehler(f);
  }

  /// Anderen Tresor anzeigen.
  Future<void> tresorWaehlen(String id) async {
    if (id == tresorId || !_schluessel.containsKey(id)) return;
    tresorId = id;
    _eintraegeLeeren();
    _stand = 0;
    notifyListeners();
    await synchronisieren();
  }

  // ───────────────────────── Ablage (bekannte Schlüssel) ─────────────────────────

  Future<void> _ablageLaden({bool annehmen = false}) async {
    final a = await api.ablage();
    final version = a['version'] as int;
    final u = a['umschlag'] as String?;
    final roh = u == null ? null : ausB64(u);
    _ablageVersion = version;
    bekannte = BekannteSchluessel();
    _angenommen.clear();
    _persoenlichVorlaeufig = null;
    ablageAlarm = null;
    AblageStand? lokal;
    try {
      lokal = await ablageStand.lesen(kontoId!);
    } catch (_) {
      lokal = null; // Speicher nicht lesbar: wie ein neues Gerät (Restrisiko)
    }
    if (lokal != null && !annehmen) {
      final grund = roh == null
          ? (lokal.hash.isEmpty ? null : 'ist leer')
          : version < lokal.version
          ? 'ist älter (Version $version statt ${lokal.version})'
          : version == lokal.version && AblageStand.hashVon(roh) != lokal.hash
          ? 'wurde verändert (gleiche Version, anderer Inhalt)'
          : null;
      if (grund != null) return _ablageSperren('Die Liste Ihrer geprüften Schlüssel beim Server $grund. ');
    }
    if (roh == null) {
      // Bewusst angenommen: den leeren Stand merken, sonst gäbe es beim nächsten Mal wieder Alarm.
      if (annehmen) await _ablageStandMerken(version, null, erzwingen: true);
      return;
    }
    try {
      bekannte = BekannteSchluessel.ausJson(krypto.ablageEntschluesseln(_konto!, kontoId!, version, roh));
    } on Exception {
      if (!annehmen) {
        return _ablageSperren('Die Liste Ihrer geprüften Schlüssel beim Server lässt sich nicht lesen. ');
      }
      bekannte = BekannteSchluessel();
    }
    await _ablageStandMerken(version, roh, erzwingen: annehmen);
  }

  void _ablageSperren(String warum) {
    bekannte = BekannteSchluessel();
    ablageAlarm = '${warum}Das kann ein Angriff sein (der Server will vergessen machen, welche Schlüssel Sie geprüft haben). '
        'Gruppentresore bleiben deshalb zu. Melden Sie das einem Admin. Nur wenn Sie gemeinsam sicher wissen, warum das passiert ist, '
        'können Sie den Stand des Servers annehmen; danach fragt die App bei allen wieder nach dem Prüfcode.';
  }

  /// Stand merken; nie zurück, ausser beim bewussten Annehmen ([erzwingen]). Ohne
  /// [umschlag] (leer angenommen) mit leerem Hash.
  Future<void> _ablageStandMerken(int version, Uint8List? umschlag, {bool erzwingen = false}) async {
    if (_konto == null) return;
    try {
      final alt = await ablageStand.lesen(kontoId!);
      if (!erzwingen && alt != null && alt.version > version) return;
      await ablageStand.schreiben(kontoId!, AblageStand(version, umschlag == null ? '' : AblageStand.hashVon(umschlag)));
    } catch (_) {
      // Speicher nicht verfügbar: dann schützt nur der Rest (Restrisiko, docs/sicherheit.md)
    }
  }

  /// Der Ablage-Alarm (N3) ist erklärt: den Stand des Servers bewusst annehmen.
  /// Die App vergisst dabei geprüfte Schlüssel, die nur in der neueren Fassung
  /// standen; Gruppentresore öffnen erst wieder nach dem Prüfcode-Vergleich.
  Future<void> ablageAnnehmen() async {
    if (_konto == null || ablageAlarm == null) return;
    await _ablageLaden(annehmen: true);
    await tresoreLaden();
    notifyListeners();
    unawaited(gruppenPflegen());
  }

  Future<void> _ablageSpeichern() async {
    // Geteiltes Telefon: Das Token der Anlage darf die Ablage nicht überschreiben
    // (server/lib/anlage.js); was die App hier lernt, gilt nur bis zum Sperren.
    if (geteiltesTelefon) return;
    // Ablage-Alarm (N3): nichts still neu anlegen oder überschreiben.
    if (ablageAlarm != null) return;
    for (var versuch = 0; versuch < 3; versuch++) {
      final u = krypto.ablageVerschluesseln(_konto!, kontoId!, _ablageVersion + 1, bekannte.toJson());
      try {
        _ablageVersion = (await api.ablageSpeichern(_ablageVersion, b64(u)))['version'] as int;
        await _ablageStandMerken(_ablageVersion, u);
        return;
      } on AntwortFehler catch (f) {
        if (f.status != 409) rethrow;
        // Ein anderes Gerät war schneller: zusammenführen und nochmals.
        final v = f.body['version'] as int;
        final andere = f.body['umschlag'] as String?;
        if (andere != null) {
          try {
            bekannte.zusammenfuehren(krypto, BekannteSchluessel.ausJson(krypto.ablageEntschluesseln(_konto!, kontoId!, v, ausB64(andere))));
          } on Exception {
            // unlesbar: eigene Liste gewinnt
          }
        }
        _ablageVersion = v;
      }
    }
  }

  // ───────────────────────── Gruppen pflegen ─────────────────────────

  /// Nach dem Entsperren und auf Wunsch: offene Schlüsselwechsel erledigen und
  /// Wartende freischalten (geprüfte automatisch, die anderen mit Prüfcode).
  /// Läuft schon eine Pflege (z. B. nach dem Entsperren), warten weitere
  /// Aufrufe auf dieselbe – sonst würden zwei Schlüsselwechsel gleichzeitig starten.
  Future<void> gruppenPflegen() => _pflege ??= _gruppenPflegen().whenComplete(() => _pflege = null);
  Future<void>? _pflege;

  Future<void> _gruppenPflegen() async {
    // Geteiltes Telefon: Freischalten und Schlüsselwechsel nur auf eigenen Geräten.
    if (geteiltesTelefon) {
      try {
        await hinweiseLaden();
      } catch (_) {}
      return;
    }
    // Ablage-Alarm (N3): kein Freischalten, kein Schlüsselwechsel.
    if (ablageAlarm != null) return;
    try {
      // Verwaltete Tresore wechselt der Tresor-Dienst selbst.
      final wartetAufVerwalter = <String>[];
      for (final t in tresore
          .where((t) => t.gruppe && !t.verwaltet && t.aktiv && t.wechselNoetig && t.rolle.darfSchreiben && t.problem == null)
          .toList()) {
        try {
          await schluesselWechseln(t.id);
        } on Object catch (f) {
          // Neunte Prüfung (W1): Wer nicht verwaltet, darf beim Server niemanden mit
          // Empfängerbindung und keine Verwalter auslassen. Kann die App so jemanden nicht
          // nachweisen, wechselt sie nicht und überlässt den Wechsel einem Verwalter. Das
          // prüft sie vorher selbst ([WechselWartetAufVerwalter]); 403 nur als Rückfall.
          if (f is! WechselWartetAufVerwalter && !(f is AntwortFehler && f.fehler == 'auslassen_verboten')) rethrow;
          wartetAufVerwalter.add(t.anzeigeName);
        }
      }
      if (wartetAufVerwalter.isNotEmpty) {
        gruppenHinweis = 'Der Schlüsselwechsel von ${wartetAufVerwalter.map((n) => '«$n»').join(', ')} wartet auf einen Verwalter. '
            'Die App kann nicht nachweisen, dass alle Mitglieder, die der Server meldet, zu '
            '${wartetAufVerwalter.length == 1 ? 'diesem Tresor' : 'diesen Tresoren'} gehören.';
        notifyListeners();
      }
      // Nach dem Entfernen (auch unterbrochen): Anhänge neu verschlüsseln, im Hintergrund.
      anhaengeNeuVerschluesselnStarten();
      await wartendePruefen();
      await hinweiseLaden();
    } catch (e) {
      if (_konto == null) return; // inzwischen gesperrt
      gruppenHinweis = 'Gruppentresore: ${_text(e)}';
      notifyListeners();
    }
  }

  /// Wer wartet auf Freischaltung? Automatisch freigeschaltet wird nur, wer einen
  /// geprüften Schlüssel **und** eine gültige Einladung eines für diesen Tresor
  /// vertrauten Ausstellers hat (achte Prüfung, G1) – wen der Server als wartend
  /// meldet, entscheidet sonst er. Ohne Einladung: Prüfcode bestätigen. Wen diese
  /// Person selbst entfernt hat: nie, ausser mit einer späteren Einladung.
  Future<void> wartendePruefen() async {
    if (_konto == null) return;
    final offen = <Wartend>[];
    for (final t in tresore.where((t) => t.gruppe && t.aktiv && t.wartend > 0 && t.rolle.darfFreischalten && _schluessel.containsKey(t.id))) {
      final info = await api.mitglieder(t.id);
      final alle = (info['mitglieder'] as List).cast<Map<String, dynamic>>().map(Mitglied.ausJson).toList();
      final auto = <Mitglied>[];
      final vertraute = t.verwaltet
          ? const <String, OeffentlicheSchluessel>{}
          : tresorVertraute(krypto,
              tresorId: t.id,
              version: _schluessel[t.id]!.version,
              ich: kontoId!,
              meine: _meineOeffentlichen,
              marke: bekannte.marke(t.id),
              mitglieder: alle,
              bekannt: bekannte);
      for (final m in alle.where((m) => !m.aktiv)) {
        if (t.verwaltet) {
          // Personen gibt hier der Dienst Zugang; Mitglieder schalten nur einen
          // neuen, von einem Admin bestätigten Dienstschlüssel frei.
          if (m.istDienst && await _dienstGueltig(m)) auto.add(m);
          continue;
        }
        final ein = einladungGueltig(krypto, tresorId: t.id, m: m, vertraute: vertraute, ich: kontoId!, mitglieder: alle);
        final e = freischaltungFuer(krypto, bekannte, m,
            eingeladen: ein != null, entferntSeit: bekannte.entferntSeit(t.id, m.schluessel), einladungZeit: ein?.zeit);
        if (e == Freischaltung.automatisch) {
          auto.add(m);
        } else if (!_spaeter.contains('${t.id}|${m.kontoId}')) {
          final einName = ein == null ? null : (ein.von == kontoId ? 'Ihnen' : alle.where((x) => x.kontoId == ein.von).firstOrNull?.name ?? '');
          offen.add(Wartend(tresor: t, mitglied: m, entscheid: e, pruefcode: krypto.pruefcodeVon(m.schluessel), eingeladen: einName));
        }
      }
      if (auto.isNotEmpty) {
        await _freischaltenAn(t, auto);
        var geaendert = false;
        for (final m in auto) {
          if (bekannte.entferntVergessen(t.id, m.schluessel, vor: m.einladung?.zeit ?? 0)) geaendert = true;
        }
        if (geaendert) await _ablageSpeichern();
      }
    }
    wartende = offen;
    if (_konto != null) await tresoreLaden();
  }

  /// Wartender Dienst in einem verwalteten Tresor: dieselben Schlüssel wie
  /// beim Server hinterlegt und der eingebaute Dienstschlüssel (N2)?
  Future<bool> _dienstGueltig(Mitglied m) async {
    try {
      final j = await api.kontoSchluessel(m.kontoId);
      final o = OeffentlicheSchluessel(
        kontoId: m.kontoId,
        box: ausB64(j['boxPublic'] as String),
        sign: ausB64(j['signPublic'] as String),
        signatur: ausB64(j['signatur'] as String),
      );
      if (!krypto.gleicheSchluessel(m.schluessel, o.box, o.sign)) return false;
      if (bekannte.stand(krypto, o) == SchluesselStand.geaendert) return false;
      _dienstPruefen(o, j);
      if (bekannte.merken(krypto, o, geprueft: true, name: j['name'] as String? ?? '')) await _ablageSpeichern();
      return true;
    } on KryptoFehler {
      return false;
    }
  }

  Future<void> _freischaltenAn(TresorInfo t, List<Mitglied> wer) async {
    final schl = _schluessel[t.id]!;
    await api.freischalten(t.id, schl.version, [
      for (final m in wer)
        () {
          final z = krypto.zugangErstellen(tresor: schl, fuer: m.schluessel, von: _konto!, vonKonto: kontoId!);
          return {'kontoId': m.kontoId, ...zugangJson(z)};
        }(),
    ]);
  }

  /// Nach Vergleich des Prüfcodes freischalten (auch in allen anderen
  /// Tresoren, in denen dieselbe Person wartet).
  /// Nach Vergleich des Prüfcodes freischalten – in diesem Tresor und in anderen
  /// Tresoren nur dort, wo dieselbe Person mit gültiger Einladung wartet (G1: sonst
  /// schaltete ein Vergleich für «Allgemein» sie still auch in «Vorstand» frei).
  Future<void> freischalten(Wartend w) async {
    if (w.entscheid == Freischaltung.sperren || w.entscheid == Freischaltung.entfernt) {
      throw KryptoFehler('Dieser Schlüssel darf nicht freigeschaltet werden.');
    }
    final m = w.mitglied;
    var ablage = bekannte.merken(krypto, m.schluessel, geprueft: true, name: m.name);
    for (final x in wartende
        .where((x) => identical(x, w) || (x.mitglied.kontoId == m.kontoId && x.eingeladen != null && x.entscheid != Freischaltung.entfernt &&
            x.entscheid != Freischaltung.sperren && krypto.gleicheSchluessel(x.mitglied.schluessel, m.schluessel.box, m.schluessel.sign)))
        .toList()) {
      await _freischaltenAn(x.tresor, [x.mitglied]);
      wartende.remove(x);
    }
    if (ablage) await _ablageSpeichern();
    await tresoreLaden();
  }

  /// Jetzt nicht freischalten (bis zum nächsten Entsperren).
  void spaeter(Wartend w) {
    _spaeter.add('${w.tresor.id}|${w.mitglied.kontoId}');
    wartende.remove(w);
    notifyListeners();
  }

  /// Prüfcode eines Mitglieds als verglichen merken.
  Future<void> schluesselBestaetigen(Mitglied m) async {
    if (bekannte.merken(krypto, m.schluessel, geprueft: true, name: m.name)) await _ablageSpeichern();
    notifyListeners();
  }

  SchluesselStand schluesselStand(Mitglied m) =>
      m.kontoId == kontoId ? SchluesselStand.geprueft : bekannte.stand(krypto, m.schluessel);

  String get meinPruefcode => krypto.pruefcodeVon(_meineOeffentlichen);
  String pruefcodeVon(Mitglied m) => krypto.pruefcodeVon(m.schluessel);

  // ───────────────────────── Schlüsselwechsel ─────────────────────────

  /// Neuer Tresorschlüssel (Version + 1), alle Einträge neu verschlüsselt,
  /// neue Zugänge für alle aktiven Mitglieder – in einem Schritt beim Server.
  /// Liefert die Liste der Passwörter, die entfernte Personen gesehen haben könnten.
  ///
  /// [entfernt]: Konten, die dieses Gerät gerade entfernt hat (dritte Prüfung, E1). Sie
  /// und alle, die der Server als entfernt meldet, bekommen nie einen neuen Zugang;
  /// führt der Server eines davon weiter als aktiv, bricht der Wechsel ab.
  Future<WechselErgebnis> schluesselWechseln(String tId, {Set<String> entfernt = const {}, String? serverWiderspruch}) async {
    for (var versuch = 0; versuch < 3; versuch++) {
      final t = tresore.firstWhere((t) => t.id == tId);
      final alt = _schluessel[tId];
      if (alt == null) throw KryptoFehler('Der Tresor ist nicht geöffnet.');
      final info = await api.mitglieder(tId);
      final entferntListe = ((info['tresor'] as Map)['entfernt'] as List).cast<Map<String, dynamic>>();
      final entfernte = [for (final e in entferntListe) e['name'] as String? ?? ''];
      final draussen = {...entfernt, for (final e in entferntListe) ?(e['kontoId'] as String?)};
      final mitEntfernten = draussen.isNotEmpty;
      final aktive = <OeffentlicheSchluessel>[];
      final ausgelassen = <Mitglied>[];
      final bekannteVorher = bekannte.anzahl;
      final alle = (info['mitglieder'] as List).cast<Map<String, dynamic>>().map(Mitglied.ausJson).where((m) => m.aktiv).toList();
      final nochDa = alle.where((m) => m.kontoId != kontoId && draussen.contains(m.kontoId)).toList();
      if (nochDa.isNotEmpty) {
        throw StateError('Der Server führt ${nochDa.map((m) => m.name).join(', ')} nach dem Entfernen weiter als Mitglied. '
            'Der Schlüssel wurde nicht gewechselt – bitte den Betrieb informieren.');
      }
      final vertraute = tresorVertraute(krypto,
          tresorId: tId,
          version: alt.version,
          ich: kontoId!,
          meine: _meineOeffentlichen,
          marke: bekannte.marke(tId),
          mitglieder: alle,
          bekannt: bekannte);
      for (final m in alle) {
        if (m.kontoId == kontoId) {
          aktive.add(_meineOeffentlichen);
          continue;
        }
        if (_wechselVertraut(t, alt, m, alle, vertraute)) {
          aktive.add(m.schluessel);
        } else {
          ausgelassen.add(m);
        }
      }
      // Wer nicht verwaltet, darf beim Server keine Verwalter und keine Mitglieder mit
      // Empfängerbindung auslassen (V2). Dann gar nicht erst alles neu verschlüsseln.
      final meineRolle = alle.where((m) => m.kontoId == kontoId).firstOrNull?.rolle ?? t.rolle;
      if (meineRolle != Rolle.verwalten && ausgelassen.any((m) => m.rolle == Rolle.verwalten || m.zugangBindung != null)) {
        throw WechselWartetAufVerwalter(t.anzeigeName);
      }
      final roh = [
        for (final e in ((await api.eintraege(tId))['eintraege'] as List).cast<Map<String, dynamic>>())
          EintragRoh(id: e['id'] as String, version: e['version'] as int, umschlag: ausB64(e['umschlag'] as String),
              schluesselVersion: e['schluesselVersion'] as int),
      ];
      final titel = <String, String>{};
      for (final e in roh) {
        try {
          titel[e.id] = Eintrag.fromJson(krypto.eintragEntschluesseln(alt, e.id, e.umschlag)).titel;
        } on Exception {
          titel[e.id] = '(nicht lesbar)';
        }
      }
      final anhaenge = await _anhaengeFuerWechsel(tId);
      final verlauf = [
        for (final f in ((await api.tresorVerlauf(tId))['fassungen'] as List).cast<Map<String, dynamic>>()) FassungRoh.ausJson(f),
      ];
      final w = schluesselwechselVorbereiten(
          k: krypto,
          alt: alt,
          name: t.name ?? 'Gruppe',
          eintraege: roh,
          aktive: aktive,
          ich: _konto!,
          meinKonto: kontoId!,
          ausgelassen: [for (final m in ausgelassen) m.kontoId],
          anhaenge: anhaenge,
          verlauf: verlauf,
          mitEntfernten: mitEntfernten);
      final Map<String, dynamic> r;
      try {
        r = await api.schluesselwechsel(tId, w.body);
      } on AntwortFehler catch (f) {
        w.neu.vernichten();
        if (f.status == 409) {
          // In der Zwischenzeit hat sich etwas geändert (Eintrag, Mitglied, jemand anders hat gewechselt).
          await tresoreLaden();
          if (!(tresore.firstWhere((x) => x.id == tId).wechselNoetig) && f.fehler == 'schluessel_veraltet') {
            return WechselErgebnis(tresorId: tId, tresorName: t.anzeigeName, entfernte: entfernte, zuAendern: const []);
          }
          continue;
        }
        rethrow;
      }
      _schluessel.remove(tId)?.vernichten();
      _schluessel[tId] = w.neu;
      if (bekannte.anzahl != bekannteVorher) await _ablageSpeichern();
      if (tId == tresorId) {
        _eintraegeLeeren();
        _stand = 0;
      }
      await tresoreLaden();
      if (tId == tresorId) await synchronisieren();
      final ergebnis = WechselErgebnis(
        tresorId: tId,
        tresorName: t.anzeigeName,
        entfernte: entfernte,
        zuAendern: [for (final id in (r['zuAendern'] as List).cast<String>()) (id, titel[id] ?? '')],
        ausgelassen: [for (final m in ausgelassen) m.name],
        verworfen: w.verworfen,
        serverWiderspruch: serverWiderspruch,
      );
      if (ergebnis.zuAendern.isNotEmpty || entfernte.isNotEmpty || ausgelassen.isNotEmpty || ergebnis.verworfen.isNotEmpty || serverWiderspruch != null) {
        wechsel.add(ergebnis);
      }
      // Anhänge, die ein Entfernter kannte: gleich im Hintergrund neu verschlüsseln – das
      // entscheidet die App selbst (A1), nicht die Zahl, die der Server zurückmeldet.
      if (mitEntfernten && (anhaenge?.isNotEmpty ?? false)) _ersetzenOffen.add(tId);
      if (mitEntfernten || (r['anhaengeNeuVerschluesseln'] as int? ?? 0) > 0) anhaengeNeuVerschluesselnStarten();
      notifyListeners();
      return ergebnis;
    }
    throw StateError('Der Schlüsselwechsel klappt gerade nicht (zu viele gleichzeitige Änderungen). Bitte später nochmals.');
  }

  /// Bekommt Mitglied [m] beim Schlüsselwechsel von Tresor [t] den neuen
  /// Schlüssel? Nur wenn die App nachweisen kann, dass genau dieser Schlüssel in
  /// genau diesem Tresor dazugehört (K1/N1, Prüfung 12/2026; neunte Prüfung, W1):
  /// - (a) er steht in [vertraute]: sein bisheriger Zugang (Version [alt]) trägt eine
  ///   Empfängerbindung (Format 2) über genau diese Schlüssel, ausgestellt von einem
  ///   Aussteller, dem die App in diesem Tresor vertraut (Kette ab eigenem Konto und
  ///   Marke, [tresorVertraute]) – oder er ist selbst die Marke; oder
  /// - (b) er hat eine gültige signierte Einladung für genau diesen Tresor von einem
  ///   dort vertrauten Verwalter ([einladungGueltig]).
  /// «Geprüft» allein reicht seit 0.9.1 nicht mehr: Ein Prüfcode-Vergleich (etwa in
  /// einem anderen Tresor) sagt, wem ein Schlüssel gehört, nicht, dass diese Person in
  /// diesem Tresor ist. Sonst nähme ein Wechsel, den der Server mit «wechselNoetig»
  /// auslöst, jede geprüfte Person mit, die der Server als aktiv meldet.
  /// Wen diese Person selbst aus dem Tresor entfernt hat, nie – ausser mit einer
  /// gültigen Einladung, die nach dem Entfernen ausgestellt wurde (G1).
  /// Die alte v1-Signatur deckt den Empfängerschlüssel nicht ab (N1: der Server
  /// kann ihn tauschen) und zählt hier nicht. Alle anderen lässt die App aus; sie
  /// warten danach wieder auf Freischaltung mit Prüfcode (Rückfrage an Verwalter).
  bool _wechselVertraut(TresorInfo t, Tresorschluessel alt, Mitglied m, List<Mitglied> alle, Map<String, OeffentlicheSchluessel> vertraute) {
    try {
      krypto.oeffentlichePruefen(m.schluessel);
    } on KryptoFehler {
      return false;
    }
    final st = bekannte.stand(krypto, m.schluessel);
    // Gleiche Konto-ID mit anderem Schlüssel: nie (auslassen; Freischalten lehnt sie danach ab).
    if (st == SchluesselStand.geaendert) return false;
    final entferntSeit = bekannte.entferntSeit(t.id, m.schluessel);
    final ein = einladungGueltig(krypto, tresorId: t.id, m: m, vertraute: vertraute, ich: kontoId!, mitglieder: alle);
    if (entferntSeit != null) {
      // tresorVertraute lässt selbst Entfernte nie zu; zurück nur mit späterer Einladung.
      return ein != null && ein.zeit > entferntSeit;
    }
    final v = vertraute[m.kontoId];
    final gebunden = v != null && krypto.gleicheSchluessel(m.schluessel, v.box, v.sign);
    if (!gebunden && ein == null) return false;
    // Nachweislich dabei: merken, damit ein späterer Tausch derselben Konto-ID auffällt.
    if (st == SchluesselStand.unbekannt) bekannte.merken(krypto, m.schluessel, geprueft: false, name: m.name);
    return true;
  }

  void wechselGesehen(WechselErgebnis e) {
    wechsel.remove(e);
    if (e.hinweisId != null) unawaited(api.hinweisGesehen(e.hinweisId!).catchError((_) {}));
    notifyListeners();
  }

  /// Hinweise vom Server: Schlüsselwechsel, die andere (z. B. der Tresor-Dienst)
  /// gemacht haben, mit der Liste «diese Passwörter ändern».
  Future<void> hinweiseLaden() async {
    if (_konto == null) return;
    for (final h in await api.hinweise()) {
      final id = h['id'] as int;
      if (h['art'] != 'passwoerter_aendern' || wechsel.any((w) => w.hinweisId == id)) continue;
      final tId = h['tresorId'] as String?;
      final t = tresore.where((t) => t.id == tId).firstOrNull;
      final schl = tId == null ? null : _schluessel[tId];
      final d = (h['details'] as Map?)?.cast<String, Object?>() ?? const {};
      final ids = (d['eintraege'] as List? ?? const []).cast<String>();
      final titel = <String, String>{};
      if (schl != null) {
        for (final e in ((await api.eintraege(tId!))['eintraege'] as List).cast<Map<String, dynamic>>()) {
          if (!ids.contains(e['id']) || e['schluesselVersion'] != schl.version) continue;
          try {
            titel[e['id'] as String] = Eintrag.fromJson(krypto.eintragEntschluesseln(schl, e['id'] as String, ausB64(e['umschlag'] as String))).titel;
          } on Exception {
            // bleibt ohne Titel
          }
        }
      }
      wechsel.add(WechselErgebnis(
        tresorId: tId ?? '',
        tresorName: t?.anzeigeName ?? 'Gruppentresor',
        entfernte: (d['entfernt'] as List? ?? const []).cast<String>(),
        zuAendern: [for (final i in ids) (i, titel[i] ?? '(nicht lesbar)')],
        hinweisId: id,
      ));
    }
    notifyListeners();
  }

  // ───────────────────────── Tresore und Mitglieder verwalten ─────────────────────────

  /// Gruppentresor mit eigener Mitgliederliste anlegen (nur Admins).
  /// Tresore für AD-Gruppen legt [verwaltetAnlegen] an.
  Future<void> tresorAnlegen(String name) async {
    final id = krypto.neueId();
    final t = krypto.neuerTresorschluessel(id, 1);
    try {
      final z = krypto.zugangErstellen(tresor: t, fuer: _meineOeffentlichen, von: _konto!, vonKonto: kontoId!);
      await api.tresorAnlegen({
        'id': id,
        'art': 'eigen',
        'name': b64(krypto.tresornameVerschluesseln(t, name)),
        'zugang': zugangJson(z),
      });
    } finally {
      t.vernichten();
    }
    await tresoreLaden();
    await tresorWaehlen(id);
  }

  Future<Map<String, dynamic>> mitgliederLaden(String tId) => api.mitglieder(tId);

  Future<List<Map<String, dynamic>>> kontenSuchen(String suche) => api.kontenSuchen(suche);

  /// Person hinzufügen; sie wartet dann auf Freischaltung (gleich danach geprüft).
  /// Mit signierter Einladung (achte Prüfung, G1) über die Schlüssel, die der Server
  /// für [kontoId] meldet; freigeschaltet wird trotzdem erst nach dem Prüfcode-Vergleich
  /// (oder automatisch, wenn der Schlüssel schon geprüft ist).
  Future<void> mitgliedHinzufuegen(String tId, String kontoId, Rolle rolle) async {
    final j = await api.kontoSchluessel(kontoId);
    final o = OeffentlicheSchluessel(
      kontoId: kontoId,
      box: ausB64(j['boxPublic'] as String),
      sign: ausB64(j['signPublic'] as String),
      signatur: ausB64(j['signatur'] as String),
    );
    krypto.oeffentlichePruefen(o);
    final zeit = _jetzt();
    await api.mitgliedHinzufuegen(tId, kontoId, rolle.name,
        einladung: {'zeit': zeit, 'signatur': b64(krypto.einladungSignieren(_konto!, tId, o, rolle.name, zeit))});
    await tresoreLaden();
    await wartendePruefen();
  }

  /// Unix-Sekunden. Eine Einladung nach dem Entfernen muss später sein als das Entfernen:
  /// in derselben Sekunde zählt sie nicht – darum nie kleiner als die letzte gemerkte Zeit + 1.
  int _jetzt() {
    final t = DateTime.now().millisecondsSinceEpoch ~/ 1000;
    _letzteZeit = t > _letzteZeit ? t : _letzteZeit + 1;
    return _letzteZeit;
  }

  int _letzteZeit = 0;

  Future<void> rolleAendern(String tId, String kontoId, Rolle rolle) async {
    await api.rolleAendern(tId, kontoId, rolle.name);
    await tresoreLaden();
  }

  /// Entfernen und danach immer den Schlüssel wechseln (vierte Prüfung, E1-Rest): Ob die
  /// Person den Schlüssel kannte, weiss nur der Server (Mitgliederliste, «wechselNoetig»),
  /// und dem vertraut die App nicht. Auch wenn nur noch die entfernende Person übrig ist.
  /// Meint der Server, es sei kein Wechsel nötig, steht das sichtbar im Ergebnis.
  ///
  /// Achte Prüfung (G1): Konto-ID und Schlüssel der entfernten Person merkt sich die App je
  /// Tresor in der Ablage und nimmt sie nie wieder auf (weder Freischalten noch Wechsel),
  /// ausser mit einer Einladung, die nach dem Entfernen ausgestellt wurde.
  Future<WechselErgebnis?> mitgliedEntfernen(String tId, String wer) async {
    if (wer != kontoId) {
      final info = await api.mitglieder(tId);
      final m = (info['mitglieder'] as List).cast<Map<String, dynamic>>().where((m) => m['kontoId'] == wer).map(Mitglied.ausJson).firstOrNull;
      if (m != null) {
        bekannte.entferntMerken(tId, m.schluessel, _jetzt());
        await _ablageSpeichern();
      }
    }
    final r = await api.mitgliedEntfernen(tId, wer);
    await tresoreLaden();
    return schluesselWechseln(tId,
        entfernt: {wer},
        serverWiderspruch: r['wechselNoetig'] == true
            ? null
            : 'Der Server meldete nach dem Entfernen, ein Schlüsselwechsel sei nicht nötig. '
                'Die App hat trotzdem gewechselt. Kommt das öfter vor, bitte den Betrieb informieren.');
  }

  /// Selbst austreten.
  Future<void> austreten(String tId) async {
    await api.mitgliedEntfernen(tId, kontoId!);
    if (tresorId == tId) tresorId = null;
    await tresoreLaden();
    await synchronisieren();
  }

  Future<void> umbenennen(String tId, String name) async {
    final schl = _schluessel[tId]!;
    await api.tresorUmbenennen(tId, schl.version, b64(krypto.tresornameVerschluesseln(schl, name)));
    await tresoreLaden();
  }

  Future<List<String>> adGruppen() => api.adGruppen();

  /// Nur noch Lösen (alte AD-Tresore aus Etappe 2); neue AD-Verknüpfungen
  /// gibt es nur als verwaltete Tresore.
  Future<void> adGruppeLoesen(String tId) async {
    await api.adGruppeSetzen(tId, null);
    await tresoreLaden();
  }

  // ───────────────────────── Tresor-Dienst (Admins) ─────────────────────────

  /// Verwalteten AD-Tresor anlegen: den Schlüssel erzeugt der Tresor-Dienst,
  /// Mitglieder sind die der AD-Gruppe. Wer anlegt, wird dadurch nicht Mitglied.
  Future<void> verwaltetAnlegen(String adGruppe) async {
    await api.verwaltetAnlegen(krypto.neueId(), adGruppe);
    await tresoreLaden();
  }

  Future<List<Map<String, dynamic>>> verwalteteLaden() => api.verwaltet();

  /// Stand des Tresor-Dienstes (null = noch nicht eingerichtet) mit Fingerabdruck.
  Future<({Map<String, dynamic> daten, String fingerabdruck})?> dienstLaden() async {
    final d = await api.dienstStatus();
    if (d == null) return null;
    final o = OeffentlicheSchluessel(
      kontoId: d['kontoId'] as String,
      box: ausB64(d['boxPublic'] as String),
      sign: ausB64(d['signPublic'] as String),
      signatur: ausB64(d['signatur'] as String),
    );
    return (daten: d, fingerabdruck: krypto.pruefcodeVon(o));
  }

  /// Ist der eigene Admin-Schlüssel beim Tresor-Dienst richtig verankert? Prüft die vom
  /// Dienst signierte Admin-Liste gegen den eingebauten Dienstschlüssel und vergleicht den
  /// eigenen Schlüssel selbst (kein Ablesen von Prüfcodes). [dienst]: GET /dienst/status.
  Future<AdminPruefung> adminPruefungLaden(Map<String, dynamic>? dienst) async {
    final antwort = await api.dienstAdminListe();
    final k = _konto;
    final id = kontoId;
    final p = adminListePruefen(
      krypto,
      dienst: dienst,
      antwort: antwort,
      pin: dienstPin,
      meinKonto: id,
      meine: k == null || id == null ? null : krypto.oeffentlich(k, id),
    );
    // Rollback der Liste (dritte Prüfung): höchste gesehene Version im sicheren Speicher
    // merken (wie den Ablage-Stand, N3); eine ältere – oder bei gleicher Version eine
    // andere – gilt als «veraltete Liste».
    final v = p.version;
    final dienstKonto = dienst?['kontoId'] as String?;
    if (v == null || dienstKonto == null || p.stand == AdminPruefStand.signatur) return p;
    final schluessel = 'adminliste|$dienstKonto';
    final hash = AblageStand.hashVon(utf8Bytes(p.signatur ?? ''));
    final alt = await ablageStand.lesen(schluessel);
    if (alt != null && (alt.version > v || (alt.version == v && alt.hash != hash))) return p.veraltetGegen(alt.version);
    if (alt == null || alt.version < v) await ablageStand.schreiben(schluessel, AblageStand(v, hash));
    return p;
  }

  /// Passt der Dienst beim Server zum in die App eingebauten Schlüssel (N2)?
  bool dienstPasst(Map<String, dynamic> d) {
    try {
      return dienstPasstSchluessel(OeffentlicheSchluessel(
        kontoId: d['kontoId'] as String,
        box: ausB64(d['boxPublic'] as String),
        sign: ausB64(d['signPublic'] as String),
        signatur: ausB64(d['signatur'] as String),
      ));
    } catch (_) {
      return false;
    }
  }

  /// Sind [o] die Schlüssel des in die App eingebauten Tresor-Dienstes?
  bool dienstPasstSchluessel(OeffentlicheSchluessel o) {
    try {
      krypto.oeffentlichePruefen(o);
      return dienstPin.passt(krypto, o);
    } catch (_) {
      return false;
    }
  }

  Future<List<Bestaetigung>> bestaetigungenLaden() async {
    final r = await api.bestaetigungen();
    final l = [for (final j in (r['bestaetigungen'] as List).cast<Map<String, dynamic>>()) Bestaetigung.ausJson(j)];
    offeneBestaetigungen = l.where((b) => b.offen && !b.selbst).length;
    notifyListeners();
    return l;
  }

  String fingerabdruckVon(Bestaetigung b) => krypto.pruefcodeVon(b.schluessel);

  /// Bestätigen, Schritt 1: frische Anmeldung bei authentik (verlässt die Seite).
  /// Nach der Rückkehr und dem Entsperren signiert die App die Schlüssel.
  Future<void> bestaetigenStarten(Bestaetigung b) async {
    if (b.selbst) throw StateError('Den eigenen Schlüssel muss ein anderer Admin bestätigen.');
    final o = b.schluessel;
    krypto.oeffentlichePruefen(o);
    if (b.dienst && !dienstPin.passt(krypto, o)) {
      throw KryptoFehler('Dieser Schlüssel ist nicht der in die App eingebaute Schlüssel des Tresor-Dienstes. '
          'Nicht bestätigen – ein neuer Tresor-Dienst braucht eine neue App-Version.');
    }
    // Sechste Prüfung: Personen nur mit gültiger Bindung; signiert wird der sub aus ihr.
    String? sub;
    if (!b.dienst) {
      if (b.bindung == null) throw StateError(ohneBindungText);
      sub = (await bindungPruefen(b)).sub;
    }
    // Achte Prüfung (A4): nonce mit Zufall (reist im Auftrag mit), der Server nimmt jede nur einmal.
    final zufall = _zufallText();
    final auftrag = jsonEncode({
      'konto': b.kontoId, 'zweck': b.zweck, 'name': b.name, 'box': hex(o.box), 'sign': hex(o.sign), 'sub': ?sub, 'zufall': zufall,
    });
    await _mitAnmeldung(() => anmeldung.frischAnmelden(nonce: bestaetigungNonce(b.kontoId, o.box, o.sign, zufall), auftrag: auftrag));
    await _nachFrischerAnmeldung();
  }

  /// Widerrufen (Dienst: die Apps nehmen nichts mehr von ihm an) bzw. ablehnen, oder
  /// ([zurueck]) einen Widerruf des Dienstes zurücknehmen. Seit der achten Prüfung (A1) wie das
  /// Bestätigen: Schritt 1 frische Anmeldung (verlässt im Browser die Seite), Schritt 2 nach der
  /// Rückkehr und dem Entsperren mit dem eigenen Kontoschlüssel signieren
  /// ([_bestaetigungAbschliessen]). Der Tresor-Dienst prüft die Signatur selbst.
  Future<void> widerrufenStarten(Bestaetigung b, {bool zurueck = false}) async {
    final o = b.schluessel;
    krypto.oeffentlichePruefen(o);
    if (zurueck) {
      if (!b.dienst) throw StateError('Zurücknehmen geht nur beim Tresor-Dienst; eine abgelehnte Person fragt der Dienst neu an.');
      if (!dienstPin.passt(krypto, o)) {
        throw KryptoFehler('Dieser Schlüssel ist nicht der in die App eingebaute Schlüssel des Tresor-Dienstes. Nicht zurücknehmen.');
      }
    }
    final zufall = _zufallText();
    final auftrag = jsonEncode({
      'aktion': zurueck ? 'zuruecknehmen' : 'widerrufen',
      'konto': b.kontoId, 'zweck': b.zweck, 'name': b.name, 'box': hex(o.box), 'sign': hex(o.sign), 'zufall': zufall,
    });
    await _mitAnmeldung(
        () => anmeldung.frischAnmelden(nonce: widerrufNonce(b.kontoId, o.box, o.sign, zufall, zurueck: zurueck), auftrag: auftrag));
    await _nachFrischerAnmeldung();
  }

  Future<void> _nachFrischerAnmeldung() async {
    // App: zurück von authentik, ohne Neuladen. Ist der Tresor noch offen, gleich
    // signieren; sonst nach dem Entsperren (wie im Browser).
    if (anmeldung.bleibtInApp) {
      _frisch = anmeldung.frischeAnmeldungAbholen() ?? _frisch;
      if (_frisch != null && _konto != null) await _bestaetigungAbschliessen();
      // 0.8.6: eben bei authentik angemeldet – fehlt die eigene Bindung, gleich still nachholen.
      await _bindungNachholen();
    }
  }

  /// Bestätigen, Schritt 2 (nach der frischen Anmeldung und dem Entsperren):
  /// dieselben Schlüssel wie vor der Anmeldung? Dann mit dem eigenen
  /// Kontoschlüssel signieren und mit dem ID-Token zum Server.
  Future<void> _bestaetigungAbschliessen() async {
    final f = _frisch!;
    _frisch = null;
    final Map<String, dynamic> a;
    try {
      a = jsonDecode(f.auftrag) as Map<String, dynamic>;
    } catch (e) {
      dienstMeldung = 'Bestätigen ging nicht: ${_text(e)}';
      return notifyListeners();
    }
    if (a['aktion'] == 'widerrufen' || a['aktion'] == 'zuruecknehmen') return _widerrufAbschliessen(f.idToken, a);
    try {
      final zufall = a['zufall'];
      if (zufall is! String) throw StateError('Bitte nochmals bestätigen (Anmeldung einer älteren App-Version).');
      final b = (await bestaetigungenLaden()).where((b) => b.kontoId == a['konto'] && b.zweck == a['zweck']).firstOrNull;
      if (b != null && b.bestaetigt != null && b.widerrufen == null) {
        // Schon erledigt, z. B. zweimal auf «Bestätigen» (die Liste war noch nicht neu geladen).
        dienstMeldung = '${b.dienst ? 'Der Tresor-Dienst' : 'Der neue Schlüssel von ${b.name}'} ist schon bestätigt'
            '${b.vonName == null ? '' : ' (von ${b.vonName})'}.';
        return notifyListeners();
      }
      if (b == null || !b.offen) throw StateError('Diese Bestätigung ist nicht mehr offen.');
      if (hex(b.schluessel.box) != a['box'] || hex(b.schluessel.sign) != a['sign']) {
        throw KryptoFehler('Die Schlüssel haben sich seit dem Vergleich geändert. Bitte nochmals vergleichen.');
      }
      if (b.dienst && !dienstPin.passt(krypto, b.schluessel)) {
        throw KryptoFehler('Dieser Schlüssel ist nicht der in die App eingebaute Schlüssel des Tresor-Dienstes.');
      }
      // Personen: sub-gebunden (fünfte Prüfung); ohne sub vom Server nicht signieren.
      final Uint8List sig;
      if (b.dienst) {
        sig = krypto.schluesselBestaetigen(_konto!, kontoId!, b.schluessel, zweck: Krypto.zweckDienst);
      } else {
        // Sechste Prüfung: den sub aus der selbst geprüften Bindung (authentik), nie vom Server.
        if (b.bindung == null) throw StateError(ohneBindungText);
        final sub = (await bindungPruefen(b)).sub;
        if (a['sub'] is String && a['sub'] != sub) {
          throw KryptoFehler('Die authentik-Kennung hat sich seit dem Vergleich geändert. Bitte nochmals vergleichen.');
        }
        sig = krypto.kontoBestaetigen(_konto!, kontoId!, b.schluessel, sub);
      }
      await api.bestaetigen(b.kontoId, b64(sig), f.idToken, zufall);
      if (bekannte.merken(krypto, b.schluessel, geprueft: true, name: b.dienst ? 'Tresor-Dienst' : b.name)) await _ablageSpeichern();
      await bestaetigungenLaden();
      dienstMeldung = b.dienst
          ? 'Der Tresor-Dienst ist bestätigt. Er gibt den Mitgliedern der AD-Gruppen jetzt Zugang.'
          : 'Der neue Schlüssel von ${b.name} ist bestätigt.';
    } on AntwortFehler catch (e) {
      dienstMeldung = switch (e.fehler) {
        'frische_anmeldung' => 'Die Anmeldung war nicht frisch genug. Bitte nochmals bestätigen.',
        'app_zu_alt' => 'Bitte nochmals bestätigen.',
        'selbst' => 'Den eigenen Schlüssel muss ein anderer Admin bestätigen.',
        'ohne_bindung' => ohneBindungText,
        _ => 'Bestätigen ging nicht: ${_text(e)}',
      };
    } catch (e) {
      dienstMeldung = 'Bestätigen ging nicht: ${_text(e)}';
    }
    notifyListeners();
  }

  void dienstMeldungGesehen() {
    dienstMeldung = null;
    notifyListeners();
  }

  /// Widerruf bzw. Rücknahme, Schritt 2 (nach der frischen Anmeldung und dem Entsperren):
  /// dieselben Schlüssel wie beim Start? Dann Zeit und Schlüssel mit dem eigenen Kontoschlüssel
  /// signieren und mit dem ID-Token zum Server (achte Prüfung, A1).
  Future<void> _widerrufAbschliessen(String idToken, Map<String, dynamic> a) async {
    final zurueck = a['aktion'] == 'zuruecknehmen';
    final was = zurueck ? 'Zurücknehmen' : (a['zweck'] == 'dienst' ? 'Widerrufen' : 'Ablehnen');
    try {
      final b = (await bestaetigungenLaden()).where((b) => b.kontoId == a['konto'] && b.zweck == a['zweck']).firstOrNull;
      if (b == null) throw StateError('Diese Bestätigung gibt es nicht mehr.');
      if (hex(b.schluessel.box) != a['box'] || hex(b.schluessel.sign) != a['sign']) {
        throw KryptoFehler('Die Schlüssel haben sich seit dem Start geändert. Bitte nochmals.');
      }
      if (!zurueck && b.widerrufen != null) {
        dienstMeldung = b.dienst ? 'Der Tresor-Dienst ist schon widerrufen.' : 'Der Schlüssel von ${b.name} ist schon abgelehnt.';
        return notifyListeners();
      }
      if (zurueck) {
        if (!b.dienst || !dienstPin.passt(krypto, b.schluessel)) {
          throw KryptoFehler('Dieser Schlüssel ist nicht der in die App eingebaute Schlüssel des Tresor-Dienstes.');
        }
        if (b.widerrufen == null) {
          dienstMeldung = 'Der Tresor-Dienst ist nicht widerrufen.';
          return notifyListeners();
        }
      }
      final zeit = DateTime.fromMillisecondsSinceEpoch(DateTime.now().millisecondsSinceEpoch, isUtc: true).toIso8601String();
      final sig = krypto.widerrufSignieren(_konto!, kontoId!, b.schluessel, zeit, zurueck: zurueck);
      await api.bestaetigungWiderrufen(b.kontoId, signatur: b64(sig), idToken: idToken, zufall: a['zufall'] as String, zeit: zeit, zurueck: zurueck);
      await bestaetigungenLaden();
      dienstMeldung = zurueck
          ? 'Der Widerruf des Tresor-Dienstes ist zurückgenommen.'
          : b.dienst
          ? 'Der Tresor-Dienst ist widerrufen. Die Apps nehmen nichts mehr von ihm an.'
          : 'Der Schlüssel von ${b.name} ist abgelehnt.';
    } on AntwortFehler catch (e) {
      dienstMeldung = switch (e.fehler) {
        'frische_anmeldung' => 'Die Anmeldung war nicht frisch genug. Bitte nochmals.',
        'schon_widerrufen' => 'Schon widerrufen.',
        'nicht_widerrufen' => 'Der Tresor-Dienst ist nicht widerrufen.',
        _ => '$was ging nicht: ${_text(e)}',
      };
    } catch (e) {
      dienstMeldung = '$was ging nicht: ${_text(e)}';
    }
    notifyListeners();
  }

  Future<Map<String, dynamic>> tresorProtokoll(String tId) => api.tresorProtokoll(tId);

  /// Titel eines Eintrags im angezeigten Tresor (für Protokoll und Listen).
  String? titelVon(String eintragId) => _eintraege[eintragId]?.eintrag?.titel;

  Future<void> synchronisieren() async {
    if (_tresor == null) return;
    final r = await api.eintraege(tresorId!, seit: _stand);
    final neu = (r['eintraege'] as List).cast<Map<String, dynamic>>();
    for (final e in neu) {
      _uebernehmen(e);
    }
    _stand = r['stand'] as int;
    // Ein neuer oder gelöschter Anhang zählt den Eintrag beim Server hoch: dann neu laden.
    if (!_anhaengeGeladen || neu.isNotEmpty) await _anhaengeLaden();
    notifyListeners();
  }

  // ───────────────────────── Anhänge (Etappe 4b) ─────────────────────────

  late final AnhangKrypto _ak = AnhangKrypto(krypto);

  /// Anhänge des angezeigten Tresors: Eintrag → geöffnete Köpfe.
  final Map<String, List<AnhangKopf>> _anhaenge = {};
  bool _anhaengeGeladen = false;

  /// Kennt der Server Anhänge? (Ältere Server: 404, dann blendet die App sie aus.)
  bool anhaengeMoeglich = true;

  /// Grenzen vom Server: je Datei, je Tresor, belegt im angezeigten Tresor (Byte).
  int anhangMax = 10 * 1024 * 1024;
  int anhangQuote = 100 * 1024 * 1024;
  int anhangBelegt = 0;

  /// Höchstens so viele Anhänge an einem Eintrag (wie der Server).
  static const anhaengeJeEintrag = 20;

  /// So lange bleiben gelöschte Anhänge im Papierkorb (vom Server).
  int anhangPapierkorbTage = 30;

  /// Anhänge an [eintragId] ohne Papierkorb.
  List<AnhangKopf> anhaengeVon(String eintragId) =>
      List.unmodifiable((_anhaenge[eintragId] ?? const <AnhangKopf>[]).where((a) => a.geloescht == null));

  /// Anhänge an [eintragId] im Papierkorb (zuletzt gelöschte zuerst).
  List<AnhangKopf> anhaengeImPapierkorb(String eintragId) =>
      List.unmodifiable((_anhaenge[eintragId] ?? const <AnhangKopf>[]).where((a) => a.geloescht != null).toList()
        ..sort((a, b) => b.geloescht!.compareTo(a.geloescht!)));

  void _anhaengeVergessen() {
    for (final l in _anhaenge.values) {
      for (final a in l) {
        a.vernichten();
      }
    }
    _anhaenge.clear();
    _anhaengeGeladen = false;
    anhangBelegt = 0;
  }

  Future<void> _anhaengeLaden() async {
    final t = _tresor;
    final tId = tresorId;
    if (t == null || tId == null) return;
    final Map<String, dynamic> r;
    try {
      r = await api.anhaenge(tId);
    } on AntwortFehler catch (f) {
      if (f.status != 404) rethrow;
      // Älterer Server ohne Anhänge (die Einträge liessen sich ja laden).
      anhaengeMoeglich = false;
      _anhaengeGeladen = true;
      return;
    }
    if (tresorId != tId || _tresor != t) return;
    _anhaengeVergessen();
    anhaengeMoeglich = true;
    for (final j in (r['anhaenge'] as List).cast<Map<String, dynamic>>()) {
      final roh = AnhangRoh.ausJson(j);
      AnhangKopf k;
      try {
        k = _ak.kopfOeffnen(t, roh);
      } on Exception {
        k = AnhangKopf.kaputt(roh);
      }
      (_anhaenge[k.eintragId] ??= []).add(k);
    }
    anhangMax = r['max'] as int? ?? anhangMax;
    anhangQuote = r['quote'] as int? ?? anhangQuote;
    anhangBelegt = r['belegt'] as int? ?? 0;
    anhangPapierkorbTage = r['papierkorbTage'] as int? ?? anhangPapierkorbTage;
    _anhaengeGeladen = true;
  }

  /// Datei an [e] anhängen: im Gerät verschlüsseln, dann hochladen.
  Future<AnhangKopf> anhangHochladen(EintragZustand e, {required String name, required String typ, required Uint8List datei}) async {
    if (datei.length > anhangMax) throw StateError('«$name» ist zu gross (höchstens ${groesseText(anhangMax)}).');
    if (anhaengeVon(e.id).length >= anhaengeJeEintrag) throw StateError('Ein Eintrag hat höchstens $anhaengeJeEintrag Anhänge.');
    Future<AnhangKopf> versuch() async {
      final t = _tresor!;
      final tId = tresorId!;
      final id = krypto.neueId();
      final neu = _ak.erstellen(t, e.id, id, name: name, typ: typ, datei: datei);
      final r = await api.anhangHochladen(tId, e.id, id, t.version, neu.kopf, neu.inhalt);
      final k = _ak.kopfOeffnen(t, AnhangRoh.ausJson(r));
      if (tresorId == tId) {
        (_anhaenge[e.id] ??= []).add(k);
        anhangBelegt = r['belegt'] as int? ?? anhangBelegt + k.chiffrat;
      }
      return k;
    }

    try {
      final k = await versuch();
      notifyListeners();
      return k;
    } on AntwortFehler catch (f) {
      switch ((f.status, f.fehler)) {
        case (409, 'schluessel_veraltet'):
          // Jemand hat inzwischen den Tresorschlüssel gewechselt: neu laden und nochmals.
          await tresoreLaden();
          _eintraegeLeeren();
          _stand = 0;
          await synchronisieren();
          final k = await versuch();
          notifyListeners();
          return k;
        case (413, 'quote'):
          throw StateError('Im Tresor ist kein Platz mehr für Anhänge (${groesseText(anhangQuote)} je Tresor). Löschen Sie zuerst andere Anhänge.');
        case (413, _) || (400, _):
          throw StateError('«$name» ist zu gross (höchstens ${groesseText(anhangMax)}).');
        case (409, 'zu_viele'):
          throw StateError('Ein Eintrag hat höchstens $anhaengeJeEintrag Anhänge.');
        case (409, 'geloescht'):
          throw StateError('Der Eintrag liegt im Papierkorb.');
        default:
          rethrow;
      }
    }
  }

  /// Anhang herunterladen und im Gerät entschlüsseln (nur im Speicher).
  Future<Uint8List> anhangLaden(AnhangKopf a) async {
    if (a.kaputt) throw StateError('Dieser Anhang lässt sich nicht öffnen.');
    final tId = tresorId!;
    final inhalt = await api.anhangHerunterladen(tId, a.id);
    return _ak.inhaltOeffnen(tId, a, inhalt);
  }

  /// In den Papierkorb ([anhangPapierkorbTage] Tage, zählt weiter für die Quote).
  Future<void> anhangLoeschen(AnhangKopf a) async {
    try {
      final r = await api.anhangLoeschen(tresorId!, a.id);
      a.geloescht = DateTime.tryParse(r['geloescht'] as String? ?? '')?.toLocal() ?? DateTime.now();
    } on AntwortFehler catch (f) {
      if (f.status != 404) rethrow; // schon endgültig weg
      _anhangVergessen(a);
    }
    notifyListeners();
  }

  /// Aus dem Papierkorb zurückholen.
  Future<void> anhangWiederherstellen(AnhangKopf a) async {
    try {
      await api.anhangWiederherstellen(tresorId!, a.id);
    } on AntwortFehler catch (f) {
      switch ((f.status, f.fehler)) {
        case (409, 'zu_viele'):
          throw StateError('Ein Eintrag hat höchstens $anhaengeJeEintrag Anhänge. Löschen Sie zuerst einen anderen.');
        case (409, 'geloescht'):
          throw StateError('Der Eintrag liegt im Papierkorb. Hol zuerst den Eintrag zurück.');
        case (404, _):
          _anhangVergessen(a);
          notifyListeners();
          throw StateError('Diesen Anhang gibt es nicht mehr.');
        default:
          rethrow;
      }
    }
    a.geloescht = null;
    notifyListeners();
  }

  /// Aus dem Papierkorb endgültig löschen (gibt Platz frei).
  Future<void> anhangEndgueltigLoeschen(AnhangKopf a) async {
    try {
      await api.anhangLoeschen(tresorId!, a.id, endgueltig: true);
    } on AntwortFehler catch (f) {
      if (f.status != 404) rethrow; // schon weg
    }
    _anhangVergessen(a);
    notifyListeners();
  }

  void _anhangVergessen(AnhangKopf a) {
    final l = _anhaenge[a.eintragId];
    if (l != null && l.remove(a)) {
      anhangBelegt = (anhangBelegt - a.chiffrat).clamp(0, anhangQuote);
      a.vernichten();
    }
  }

  // ───── Nach dem Entfernen eines Mitglieds: Anhänge neu verschlüsseln ─────
  //
  // Der Schlüsselwechsel nach dem Entfernen lässt die Dateien, wie sie sind; das
  // frühere Mitglied kannte ihre Dateischlüssel. Der Server markiert sie
  // (neuVerschluesseln, je Tresor gezählt in /tresore). Das Gerät, das gewechselt
  // hat, ersetzt sie gleich danach im Hintergrund durch neu verschlüsselte
  // (neuer Dateischlüssel, auch im Papierkorb); wird das unterbrochen, setzt
  // jedes Gerät mit Schreibrecht beim nächsten Entsperren fort. Verwaltete
  // Tresore macht der Tresor-Dienst selbst.

  /// Stand des Neu-Verschlüsselns für die Anzeige (null = nichts offen).
  AnhangUmschluesselung? umschluesselung;

  /// Anhänge, die neu verschlüsselt werden müssten, deren Kopf sich aber nicht öffnen
  /// lässt: nicht «offen», sondern «unlesbar» mit Löschknopf ([unlesbarenAnhangLoeschen]).
  final anhaengeUnlesbar = <AnhangUnlesbar>[];

  /// Unlesbaren Anhang endgültig löschen (Papierkorb, dann endgültig). Nur auf Wunsch.
  Future<void> unlesbarenAnhangLoeschen(AnhangUnlesbar u) async {
    try {
      if (!u.imPapierkorb) await api.anhangLoeschen(u.tresorId, u.anhangId);
      await api.anhangLoeschen(u.tresorId, u.anhangId, endgueltig: true);
    } on AntwortFehler catch (f) {
      if (f.status != 404) rethrow;
    }
    anhaengeUnlesbar.removeWhere((x) => x.anhangId == u.anhangId);
    if (u.tresorId == tresorId && _konto != null) await _anhaengeLaden();
    notifyListeners();
  }
  Future<void>? _umschluesseln;

  /// Fertig, wenn das laufende Neu-Verschlüsseln durch ist (für Tests).
  Future<void> get anhaengeUmschluesselnFertig => _umschluesseln ?? Future<void>.value();

  /// Tresore, in denen dieses Gerät mit Entfernten gewechselt hat und noch nicht alle
  /// Anhänge ersetzt sind (A1: unabhängig von der Zahl des Servers).
  final _ersetzenOffen = <String>{};

  /// Tresore (mit Schlüsselversion), deren Anhang-Köpfe seit dem Start der App schon auf
  /// «ersetzen» geprüft sind. Vierte Prüfung: [_ersetzenOffen] lebt nur im Speicher; nach
  /// einem Neustart (oder auf einem anderen Gerät) prüft die App die Köpfe darum einmal
  /// selbst, statt sich auf die Markierung des Servers zu verlassen.
  final _ersetzenGeprueft = <String>{};

  bool _umschluesselnNoetig(TresorInfo t) =>
      t.aktiv &&
      !t.verwaltet &&
      t.rolle.darfSchreiben &&
      (t.anhaengeNeuVerschluesseln > 0 || _ersetzenOffen.contains(t.id) || !_ersetzenGeprueft.contains('${t.id}|${_schluessel[t.id]?.version}')) &&
      _schluessel[t.id] != null;

  /// Offene Anhänge aller Tresore im Hintergrund neu verschlüsseln (nicht doppelt,
  /// nicht am geteilten Telefon). Auch der Knopf «Erneut versuchen».
  void anhaengeNeuVerschluesselnStarten() {
    if (_umschluesseln != null || geteiltesTelefon || _konto == null) return;
    final offen = tresore.where(_umschluesselnNoetig).toList();
    if (offen.isEmpty) return;
    _umschluesseln = () async {
      try {
        for (final t in offen) {
          await _neuVerschluesselnIn(t);
        }
        umschluesselung = null;
      } catch (e) {
        if (_konto != null) umschluesselung = umschluesselung?.mitFehler(_text(e));
      } finally {
        _umschluesseln = null;
        if (_konto != null) {
          try {
            await tresoreLaden();
          } catch (_) {}
        }
        notifyListeners();
      }
    }();
  }

  Future<void> _neuVerschluesselnIn(TresorInfo info) async {
    final tId = info.id;
    final t = _schluessel[tId];
    if (t == null) return;
    // Zu ersetzen: was der Server markiert hat oder was im Kopf «ersetzen» trägt (A1; der
    // Server kann eine Markierung verschweigen, den Kopf nicht ändern).
    final liste = <(AnhangRoh, AnhangKopf?)>[];
    for (final j in ((await api.anhaenge(tId))['anhaenge'] as List).cast<Map<String, dynamic>>()) {
      if (j['schluesselVersion'] != t.version) continue;
      final roh = AnhangRoh.ausJson(j);
      AnhangKopf? kopf;
      try {
        kopf = _ak.kopfOeffnen(t, roh);
      } on Exception {
        kopf = null;
      }
      if (roh.neuVerschluesseln || (kopf?.ersetzen ?? false)) {
        liste.add((roh, kopf));
      } else {
        kopf?.vernichten();
      }
    }
    _ersetzenGeprueft.add('$tId|${t.version}');
    if (liste.isEmpty && !_ersetzenOffen.contains(tId) && info.anhaengeNeuVerschluesseln == 0) return;
    var fertig = 0;
    var unlesbar = 0;
    var nichtBestaetigt = 0;
    anhaengeUnlesbar.removeWhere((u) => u.tresorId == tId);
    umschluesselung = AnhangUmschluesselung(tresorName: info.anzeigeName, fertig: 0, alle: liste.length);
    notifyListeners();
    for (final (roh, kopf) in liste) {
      if (_konto == null || _schluessel[tId] != t) return; // gesperrt oder inzwischen neuer Schlüssel
      final AnhangKopf alt;
      try {
        alt = kopf ?? (throw KryptoFehler('Kopf unlesbar'));
      } on Exception {
        // Unlesbar: zählt nicht als offen; bleibt markiert, «Löschen» bietet die Oberfläche an.
        unlesbar++;
        anhaengeUnlesbar.add(AnhangUnlesbar(tresorId: tId, tresorName: info.anzeigeName, anhangId: roh.id, imPapierkorb: roh.geloescht != null));
        umschluesselung = AnhangUmschluesselung(tresorName: info.anzeigeName, fertig: fertig, alle: liste.length - unlesbar);
        notifyListeners();
        continue;
      }
      try {
        final Uint8List datei;
        try {
          datei = _ak.inhaltOeffnen(tId, alt, await api.anhangHerunterladen(tId, roh.id));
        } on KryptoFehler {
          // Inhalt passt nicht zum Kopf (A1: verändert): nicht übernehmen, als «unlesbar» anbieten.
          unlesbar++;
          anhaengeUnlesbar.add(AnhangUnlesbar(tresorId: tId, tresorName: info.anzeigeName, anhangId: roh.id, imPapierkorb: roh.geloescht != null));
          umschluesselung = AnhangUmschluesselung(tresorName: info.anzeigeName, fertig: fertig, alle: liste.length - unlesbar);
          notifyListeners();
          continue;
        }
        final AnhangNeu neu;
        try {
          neu = _ak.erstellen(t, roh.eintragId, krypto.neueId(), name: alt.name, typ: alt.typ, datei: datei);
        } finally {
          datei.fillRange(0, datei.length, 0);
        }
        await api.anhangErsetzen(tId, roh.id, neu.id, t.version, neu.kopf, neu.inhalt);
      } on AntwortFehler catch (f) {
        if (f.status != 404) rethrow;
        // 404: inzwischen gelöscht oder von einem anderen Gerät ersetzt – oder der Server behauptet
        // es nur. Nicht als erledigt zählen: beim nächsten Lauf Liste neu holen und Köpfe prüfen.
        nichtBestaetigt++;
      } finally {
        alt.vernichten();
      }
      fertig++;
      umschluesselung = AnhangUmschluesselung(tresorName: info.anzeigeName, fertig: fertig, alle: liste.length - unlesbar);
      notifyListeners();
    }
    if (nichtBestaetigt == 0) {
      _ersetzenOffen.remove(tId);
    } else {
      _ersetzenOffen.add(tId);
    }
    if (tId == tresorId && _konto != null) await _anhaengeLaden();
  }

  /// Köpfe aller Anhänge eines Tresors für den Schlüsselwechsel (älterer Server: null).
  Future<List<AnhangRoh>?> _anhaengeFuerWechsel(String tId) async {
    try {
      return [for (final j in ((await api.anhaenge(tId))['anhaenge'] as List).cast<Map<String, dynamic>>()) AnhangRoh.ausJson(j)];
    } on AntwortFehler catch (f) {
      if (f.status == 404) return null;
      rethrow;
    }
  }

  EintragZustand _zustandAus(Map<String, dynamic> e, Tresorschluessel t) {
    final id = e['id'] as String;
    Eintrag? eintrag;
    var kaputt = false;
    try {
      if (e['schluesselVersion'] != t.version) throw KryptoFehler('andere Schlüsselversion');
      eintrag = Eintrag.fromJson(krypto.eintragEntschluesseln(t, id, ausB64(e['umschlag'] as String)));
    } on Exception {
      kaputt = true;
    }
    return EintragZustand(
      id: id,
      eintrag: eintrag,
      version: e['version'] as int,
      geaendert: DateTime.parse(e['geaendert'] as String).toLocal(),
      geloescht: e['geloescht'] == null ? null : DateTime.parse(e['geloescht'] as String).toLocal(),
      kaputt: kaputt,
    );
  }

  EintragZustand _uebernehmen(Map<String, dynamic> e) {
    final z = _zustandAus(e, _tresor!);
    final id = z.id;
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
    try {
      return await _speichern(alt, neu);
    } on AntwortFehler catch (f) {
      if (f.status != 409 || f.fehler != 'schluessel_veraltet') rethrow;
      // Jemand hat inzwischen den Tresorschlüssel gewechselt: neu laden und nochmals.
      await tresoreLaden();
      _eintraegeLeeren();
      _stand = 0;
      await synchronisieren();
      final aktuell = alt == null ? null : _eintraege[alt.id];
      return _speichern(aktuell, neu);
    }
  }

  Future<Gespeichert> _speichern(EintragZustand? alt, Eintrag neu) async {
    final jetzt = DateTime.now();
    final anders = alt == null || alt.eintrag == null || alt.eintrag!.passwort != neu.passwort;
    // (zweiter Versuch nach einem Schlüsselwechsel: nicht nochmals in den Verlauf)
    if (anders && alt?.eintrag != null && alt!.eintrag!.passwort.isNotEmpty && neu.verlauf.firstOrNull?.passwort != alt.eintrag!.passwort) {
      // Das alte Passwort galt bis jetzt (nicht bis zur letzten Änderung des Eintrags).
      neu.verlaufHinzufuegen(alt.eintrag!.passwort, jetzt);
    }
    // Für die Passwort-Gesundheit («alt»): seit wann das Passwort gilt.
    if (anders && neu.passwort.isNotEmpty) passwortSeitSetzen(neu, jetzt);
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

  /// Frühere Fassungen eines Eintrags (neueste zuerst; der Server behält die
  /// letzten fünf). Fassungen eines älteren Tresorschlüssels oder solche, die sich
  /// nicht öffnen lassen, fehlen.
  Future<List<Fassung>> fassungen(EintragZustand z) async {
    final t = _tresor!;
    final r = await api.eintragVerlauf(tresorId!, z.id);
    final aus = <Fassung>[];
    for (final f in (r['fassungen'] as List).cast<Map<String, dynamic>>()) {
      if (f['schluesselVersion'] != t.version) continue;
      try {
        final e = Eintrag.fromJson(krypto.eintragEntschluesseln(t, z.id, ausB64(f['umschlag'] as String)));
        aus.add(Fassung(
          version: f['version'] as int,
          eintrag: e,
          geaendert: DateTime.parse(f['geaendert'] as String).toLocal(),
          ersetzt: DateTime.parse(f['ersetzt'] as String).toLocal(),
        ));
      } on Exception {
        // verändert oder fremd: nicht anbieten
      }
    }
    return aus;
  }

  /// Eine frühere Fassung wieder zur aktuellen machen (auch für Einträge, die
  /// sich nicht mehr öffnen lassen).
  Future<Gespeichert> fassungWiederherstellen(EintragZustand aktuell, Fassung f) =>
      speichern(aktuell, f.eintrag.kopie());

  // ───────────────────────── Ausfüllen in anderen Apps (Autofill) ─────────────────────────

  /// Alle Einträge aller offenen Tresore, frisch vom Server und nur im Speicher
  /// (für die Auswahl beim Ausfüllen). Der angezeigte Tresor bleibt unverändert.
  Future<List<TresorEintrag>> eintraegeAllerTresore() async {
    final alle = <TresorEintrag>[];
    for (final t in tresore.where((t) => t.aktiv && _schluessel.containsKey(t.id))) {
      final r = await api.eintraege(t.id);
      final schl = _schluessel[t.id];
      if (schl == null) continue;
      for (final e in (r['eintraege'] as List).cast<Map<String, dynamic>>()) {
        alle.add(TresorEintrag(
            tresorId: t.id,
            tresorName: t.anzeigeName,
            schreibbar: t.rolle.darfSchreiben,
            verwaltet: t.verwaltet,
            persoenlich: t.persoenlich,
            zustand: _zustandAus(e, schl)));
      }
    }
    return alle;
  }

  /// Die Einträge des angezeigten Tresors in der Form von [eintraegeAllerTresore]
  /// (Passwort-Gesundheit für einen Tresor; ohne Papierkorb).
  List<TresorEintrag> eintraegeDiesesTresors() {
    final t = aktiver;
    if (t == null) return const [];
    return [
      for (final z in eintraege())
        TresorEintrag(
            tresorId: t.id, tresorName: t.anzeigeName, schreibbar: t.rolle.darfSchreiben, verwaltet: t.verwaltet, persoenlich: t.persoenlich, zustand: z),
    ];
  }

  /// Tresore, in die das Ausfüllen neue Logins speichern darf (offen, Rolle Bearbeiten
  /// oder Verwalten); der persönliche zuerst.
  List<TresorInfo> get schreibbareTresore => [
    ...tresore.where((t) => t.aktiv && t.persoenlich && _schluessel.containsKey(t.id)),
    ...tresore.where((t) => t.aktiv && !t.persoenlich && t.rolle.darfSchreiben && _schluessel.containsKey(t.id)),
  ];

  /// Login aus einer anderen App in [tresorId] speichern: neu ([alt] == null) oder
  /// [alt] ändern (mit Verlauf und Konflikt-Kopie wie in der App).
  Future<Gespeichert> inTresorSpeichern(String tresorId, EintragZustand? alt, Eintrag neu) async {
    if (!schreibbareTresore.any((t) => t.id == tresorId)) throw StateError('In diesen Tresor dürfen Sie nicht schreiben.');
    if (tresorId != this.tresorId) {
      await tresorWaehlen(tresorId);
    } else {
      await synchronisieren();
    }
    return speichern(alt == null ? null : (_eintraege[alt.id] ?? alt), neu);
  }

  /// Nach einem 409 auf Löschen: neu laden und nochmals versuchen lassen.
  Future<void> neuLaden() => synchronisieren();

  static String _text(Object e) => switch (e) {
    ServerWeg() => 'Der Server ist nicht erreichbar. Bitte später nochmals versuchen.',
    AnmeldungAbgelaufen() => 'Die Anmeldung ist abgelaufen. Bitte neu anmelden.',
    AntwortFehler(status: 403, fehler: 'frische_anmeldung') =>
      'Die Anmeldung bei authentik ist zu alt oder passt nicht. Bitte nochmals von vorne beginnen.',
    AntwortFehler(status: 409, fehler: 'persoenlich') => 'Der persönliche Tresor lässt sich nicht umbenennen.',
    AntwortFehler(status: 426, fehler: 'app_zu_alt') =>
      'Der Server nimmt Änderungen an Gruppentresoren nur von einer neueren App an. Bitte die App aktualisieren.',
    AntwortFehler(status: 409, fehler: 'ohne_bindung') => ohneBindungText,
    AntwortFehler(status: 403, fehler: 'bindung_ungueltig') => 'authentik hat die Verbindung nicht bestätigt (falsche Person oder Anmeldung). Bitte nochmals.',
    BindungFehler() => e.toString(),
    AntwortFehler(status: final s) => 'Der Server hat die Anfrage abgelehnt ($s).',
    AppSchluesselAbgebrochen() => 'Abgebrochen.',
    PinFalsch(:final rest) => rest == 1 ? 'Falsche PIN. Noch ein Versuch.' : 'Falsche PIN. Noch $rest Versuche.',
    PinGesperrt() => 'Zu viele falsche PINs. Geben Sie die PIN mit Ihrem Rosenweg-Konto wieder frei.',
    GeraetFehler(:final meldung) => meldung,
    GeraeteSchluesselFehler(:final meldung) => meldung,
    AnmeldeFehler(:final meldung) => meldung,
    StateError(:final message) => message,
    ZuVielUnlesbar(:final meldung) => meldung,
    _ => e.toString(),
  };

  static String fehlerText(Object e) => _text(e);
}

/// Sodium-Instanz holen (Web: sodium.js, sonst FFI).
Future<SodiumSumo> sodiumLaden() async => await SodiumSumoInit.init();

/// Falsche PIN; [rest] Versuche bleiben, bevor der Server sperrt.
class PinFalsch implements Exception {
  PinFalsch(this.rest);
  final int rest;
  @override
  String toString() => 'Falsche PIN (noch $rest)';
}

/// Zu viele falsche PINs: erst nach einer frischen authentik-Anmeldung wieder.
class PinGesperrt implements Exception {
  @override
  String toString() => 'PIN gesperrt';
}

/// Zugang von einem Aussteller, dessen Schlüssel die App noch nicht kennt.
class _WartetAufPruefung implements Exception {
  _WartetAufPruefung(this.aussteller, {this.neueVersion = false});
  final Aussteller aussteller;

  /// Höhere Schlüsselversion von einem anderen Aussteller als bisher (G2).
  final bool neueVersion;
}
