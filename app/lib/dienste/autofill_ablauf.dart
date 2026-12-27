// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ausfüllen in anderen Apps (Autofill, Android): Ablauf der eigenen Seite, die
// der Autofill-Dienst öffnet (android/…/autofill/AutofillActivity.kt). Entsperrt
// wird nur mit dem Geräteschlüssel (Bildschirmsperre) – wie in der App, derselbe
// Keystore-Schlüssel. Entschlüsselte Einträge liegen nur im Speicher und nur, bis
// gefüllt, gespeichert oder abgebrochen ist; danach wird der Tresor gesperrt.
import 'dart:async';

import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:passwort_krypto/passwort_krypto.dart';

import 'app_schluessel.dart';
import 'autofill_abgleich.dart';
import 'gruppen.dart';
import 'totp.dart';
import 'tresor_dienst.dart';

/// [einmalcode]: Android hat ein Feld für einen Einmalcode erkannt (eigener Vorschlag,
/// Etappe 4b); gefüllt wird nur der aktuelle TOTP-Code des gewählten Eintrags.
enum AutofillModus { fuellen, speichern, einmalcode }

/// Was der Dienst übergibt.
class AutofillAnfrage {
  AutofillAnfrage({required this.modus, required this.herkunft, this.benutzer = '', this.passwort = '', this.benutzerFeld = true});

  final AutofillModus modus;
  final AutofillHerkunft herkunft;

  /// Speichern: was im Formular stand.
  final String benutzer;
  String passwort;

  /// Ausfüllen: gibt es ein Benutzerfeld?
  final bool benutzerFeld;

  static AutofillAnfrage? ausKanal(Map<String, Object?>? m) {
    if (m == null) return null;
    final herkunft = switch (m['art']) {
      'web' => AutofillHerkunft.web(m['domain'] as String, browser: m['browser'] as String?, unsicher: m['schema'] != 'https'),
      'app' => AutofillHerkunft.app(m['paket'] as String,
          appName: m['appName'] as String?, zertifikate: [for (final z in (m['zertifikate'] as List? ?? const [])) z as String]),
      _ => null,
    };
    if (herkunft == null) return null;
    return AutofillAnfrage(
      modus: switch (m['modus']) {
        'speichern' => AutofillModus.speichern,
        'einmalcode' => AutofillModus.einmalcode,
        _ => AutofillModus.fuellen,
      },
      herkunft: herkunft,
      benutzer: m['benutzer'] as String? ?? '',
      passwort: m['passwort'] as String? ?? '',
      benutzerFeld: m['benutzerFeld'] as bool? ?? true,
    );
  }
}

/// Verbindung zum Android-Teil (Tests: im Speicher).
abstract class AutofillBruecke {
  Future<AutofillAnfrage?> anfrage();

  /// Bestätigt die Webseite [domain] die anfragende App (Digital Asset Links)?
  Future<bool> verknuepft(String domain);

  /// Felder füllen und die Seite schliessen. Ist [einmalcode] nicht leer: Hat der
  /// Bildschirm ein Codefeld, kommt er dort hinein (Vorschlag «Einmalcode»); sonst legt
  /// Android ihn nach dem Ausfüllen in die Zwischenablage (30 s) und zeigt einen Hinweis.
  Future<void> fuellen({required String benutzer, required String passwort, required String titel, String einmalcode = ''});

  /// Seite schliessen (abgebrochen bzw. gespeichert).
  Future<void> schliessen();
}

class KanalBruecke implements AutofillBruecke {
  static const _k = MethodChannel('ch.rosenweg4303.passwort/autofill');

  @override
  Future<AutofillAnfrage?> anfrage() async => AutofillAnfrage.ausKanal(await _k.invokeMapMethod<String, Object?>('anfrage'));
  @override
  Future<bool> verknuepft(String domain) async => await _k.invokeMethod<bool>('verknuepft', {'domain': domain}) ?? false;
  @override
  Future<void> fuellen({required String benutzer, required String passwort, required String titel, String einmalcode = ''}) =>
      _k.invokeMethod<void>('fuellen', {'benutzer': benutzer, 'passwort': passwort, 'titel': titel, 'einmalcode': einmalcode});
  @override
  Future<void> schliessen() => _k.invokeMethod<void>('schliessen');
}

enum AutofillPhase {
  laden,

  /// Nicht in der App angemeldet bzw. Tresor noch nicht eingerichtet.
  abgemeldet,

  /// Dieses Handy entsperrt noch nicht mit der Bildschirmsperre (in der App einrichten).
  ohneGeraet,

  /// Abfrage der Bildschirmsperre läuft oder wurde abgebrochen ([meldung]).
  entsperren,
  auswahl,
  speichern,
  fertig,
  fehler,
}

class AutofillAblauf extends ChangeNotifier {
  AutofillAblauf({required this.dienst, required this.bruecke, this.untaetigkeit = const Duration(minutes: 3), DateTime Function()? uhr})
      : _uhr = uhr ?? DateTime.now;

  final TresorDienst dienst;
  final AutofillBruecke bruecke;
  final DateTime Function() _uhr;

  /// So lange darf die Seite unbedient offen sein, dann schliesst sie (und sperrt).
  final Duration untaetigkeit;

  AutofillPhase phase = AutofillPhase.laden;
  String? meldung;
  AutofillAnfrage? anfrage;

  /// Ausfüllen: passende Einträge. Speichern: passende (für «aktualisieren»).
  List<Treffer> treffer = [];

  /// Speichern: Tresore mit Schreibrecht und ein schon vorhandener Eintrag mit diesem Benutzer.
  List<TresorInfo> tresore = [];
  Treffer? bestehend;

  Timer? _wecker;
  bool _beendet = false;

  void _setze(AutofillPhase p, {String? m}) {
    phase = p;
    meldung = m;
    bedient();
    notifyListeners();
  }

  /// Bei jeder Bedienung: Zeit bis zum Schliessen neu starten.
  void bedient() {
    _wecker?.cancel();
    if (!_beendet) _wecker = Timer(untaetigkeit, abbrechen);
  }

  Future<void> starten() async {
    try {
      anfrage = await bruecke.anfrage();
      if (anfrage == null) {
        return _setze(AutofillPhase.fehler, m: 'Die Anfrage ist abgelaufen. Tippen Sie nochmals auf «Rosenweg Passwort».');
      }
      await dienst.starten();
      switch (dienst.phase) {
        case AppPhase.abgemeldet || AppPhase.einrichten:
          return _setze(AutofillPhase.abgemeldet);
        case AppPhase.fehler:
          return _setze(AutofillPhase.fehler, m: dienst.fehler);
        default:
      }
      if (dienst.geteiltesTelefon) {
        // Geteiltes Telefon: Entsperren mit der PIN der angemeldeten Person (Eingabe auf der Seite).
        if (!dienst.pinEntsperrenMoeglich) return _setze(AutofillPhase.ohneGeraet, m: dienst.kontoMeldung);
        return _setze(AutofillPhase.entsperren, m: dienst.pinGesperrt ? TresorDienst.fehlerText(PinGesperrt()) : null);
      }
      if (!dienst.appEntsperrenMoeglich) return _setze(AutofillPhase.ohneGeraet, m: dienst.kontoMeldung);
      await entsperren();
    } catch (e) {
      _setze(AutofillPhase.fehler, m: TresorDienst.fehlerText(e));
    }
  }

  /// Geteiltes Telefon: mit der PIN entsperren statt mit der Bildschirmsperre.
  bool get mitPin => dienst.geteiltesTelefon;

  /// Bildschirmsperre abfragen (geteiltes Telefon: [pin] prüfen), dann passende Einträge suchen.
  Future<void> entsperren({String? pin}) async {
    _setze(AutofillPhase.entsperren);
    try {
      if (mitPin) {
        await dienst.mitPinEntsperren(pin ?? '');
      } else {
        await dienst.mitAppEntsperren();
      }
    } on AppSchluesselAbgebrochen {
      return _setze(AutofillPhase.entsperren, m: 'Abgebrochen.');
    } catch (e) {
      return _setze(AutofillPhase.entsperren, m: TresorDienst.fehlerText(e));
    }
    if (dienst.phase != AppPhase.offen) {
      // z. B. Gerät in der Geräteliste entfernt oder Schlüssel ungültig
      return _setze(AutofillPhase.ohneGeraet, m: dienst.kontoMeldung);
    }
    try {
      await _suchen();
    } catch (e) {
      _setze(AutofillPhase.fehler, m: TresorDienst.fehlerText(e));
    }
  }

  Future<void> _suchen() async {
    final a = anfrage!;
    final alle = await dienst.eintraegeAllerTresore();
    final verknuepft = <String>{};
    if (!a.herkunft.web) {
      final eintraege = [for (final q in alle) if (q.zustand.eintrag != null && q.zustand.geloescht == null) q.zustand.eintrag!];
      for (final d in verknuepfbareDomains(a.herkunft.paket!, eintraege)) {
        if (await bruecke.verknuepft(d)) verknuepft.add(d);
      }
    }
    treffer = auswaehlen(a.herkunft, alle, verknuepft: verknuepft);
    // Vorschlag «Einmalcode»: nur Einträge, die einen gültigen Einmalcode haben.
    if (a.modus == AutofillModus.einmalcode) treffer = [for (final t in treffer) if (Totp.versuchen(t.eintrag.totp) != null) t];
    if (a.modus != AutofillModus.speichern) return _setze(AutofillPhase.auswahl);
    tresore = dienst.schreibbareTresore;
    if (tresore.isEmpty) return _setze(AutofillPhase.fehler, m: 'Sie haben keinen Tresor, in den Sie schreiben dürfen.');
    bestehend = bestehenderEintrag(treffer, a.benutzer);
    _setze(AutofillPhase.speichern);
  }

  /// Ausfüllen mit [t]. Hat der Eintrag Einmalcodes (TOTP), geht der aktuelle
  /// Code mit; Android legt ihn nach dem Ausfüllen in die Zwischenablage.
  Future<void> waehlen(Treffer t) async {
    final e = t.eintrag;
    final code = e.totp.isEmpty ? '' : (Totp.versuchen(e.totp)?.code(_uhr()) ?? '');
    if (anfrage!.modus == AutofillModus.einmalcode) {
      // Nur der Code ins Codefeld; Benutzer und Passwort bleiben, wo sie sind.
      _beenden();
      await bruecke.fuellen(benutzer: '', passwort: '', titel: e.titel, einmalcode: code);
      return;
    }
    final benutzer = anfrage!.benutzerFeld ? e.benutzer : '';
    _beenden();
    await bruecke.fuellen(benutzer: benutzer, passwort: e.passwort, titel: e.titel, einmalcode: code);
  }

  /// Speichern in [tresorId]; mit [aktualisieren] das Passwort von [bestehend] ändern.
  Future<void> speichern({required String tresorId, required String titel, bool aktualisieren = true}) async {
    final a = anfrage!;
    final b = bestehend;
    try {
      if (aktualisieren && b != null && b.quelle.tresorId == tresorId) {
        final neu = b.eintrag.kopie()..passwort = a.passwort;
        if (neu.benutzer.isEmpty) neu.benutzer = a.benutzer;
        herkunftErgaenzen(neu, a.herkunft);
        await dienst.inTresorSpeichern(tresorId, b.quelle.zustand, neu);
      } else {
        await dienst.inTresorSpeichern(tresorId, null, neuerEintrag(a.herkunft, benutzer: a.benutzer, passwort: a.passwort, titel: titel));
      }
    } catch (e) {
      return _setze(AutofillPhase.speichern, m: TresorDienst.fehlerText(e));
    }
    _beenden();
    phase = AutofillPhase.fertig;
    notifyListeners();
    await bruecke.schliessen();
  }

  /// Abbrechen (auch wenn die Seite verlassen wird oder zu lange unbedient ist).
  Future<void> abbrechen() async {
    if (_beendet) return;
    _beenden();
    await bruecke.schliessen();
  }

  /// Entschlüsseltes vergessen und den Tresor sperren.
  void _beenden() {
    _beendet = true;
    _wecker?.cancel();
    treffer = [];
    bestehend = null;
    anfrage?.passwort = '';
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

/// Kurztext eines Eintrags in der Auswahl.
String eintragText(Eintrag e) => e.benutzer.isNotEmpty ? e.benutzer : '(ohne Benutzername)';
