// SPDX-License-Identifier: GPL-3.0-or-later
//
// Lokales Passkey-Verzeichnis (Folgearbeit Etappe 4c, Android 14+): Damit Android
// «Rosenweg Passwort» bei gesperrtem Tresor nur anbietet, wenn ein passender Passkey
// existiert, schreibt die App beim Entsperren und Synchronisieren eine Liste der Passkeys
// aller offenen Tresore – nur rpId, credentialId, Benutzer- und Anzeigename, KEINE
// Schlüssel – in den App-Speicher. Der Android-Teil verschlüsselt sie mit einem
// Keystore-Schlüssel ohne Abfrage (android/…/passkey/VerzeichnisDatei.kt), der
// PasskeyAnbieter liest sie bei jeder Anmelde-Anfrage.
//
// Nicht auf geteilten Rosenweg-Telefonen (dort weiss niemand, wer als Nächstes das Telefon
// hat) und nur, wenn dieses Handy den Tresor mit der Bildschirmsperre entsperrt. Weg bei
// Abmelden, Konto zurücksetzen und wenn dieses Gerät entfernt ist. Normales Sperren lässt
// es stehen – dafür ist es da.
import 'dart:async';
import 'dart:convert';

import 'package:flutter/foundation.dart';

import 'geraet_kanal.dart';
import 'passkeys_eintrag.dart';
import 'tresor_dienst.dart';

/// Ein Passkey im Verzeichnis (ohne Schlüssel).
@immutable
class VerzeichnisEintrag {
  const VerzeichnisEintrag({required this.rpId, required this.credentialId, this.benutzerName = '', this.anzeigeName = ''});
  final String rpId;
  final String credentialId;
  final String benutzerName;
  final String anzeigeName;

  Map<String, Object?> toJson() => {'rpId': rpId, 'credentialId': credentialId, 'userName': benutzerName, 'displayName': anzeigeName};

  @override
  bool operator ==(Object other) =>
      other is VerzeichnisEintrag && other.rpId == rpId && other.credentialId == credentialId && other.benutzerName == benutzerName && other.anzeigeName == anzeigeName;
  @override
  int get hashCode => Object.hash(rpId, credentialId, benutzerName, anzeigeName);
}

/// Verzeichnis aus den Einträgen aller Tresore: ohne Papierkorb und Unlesbares, jede
/// credentialId einmal, sortiert (gleicher Inhalt = gleiches JSON, dann wird nicht neu geschrieben).
List<VerzeichnisEintrag> verzeichnisAus(Iterable<TresorEintrag> alle) {
  final aus = <String, VerzeichnisEintrag>{};
  for (final q in alle) {
    final z = q.zustand;
    final e = z.eintrag;
    if (z.geloescht != null || z.kaputt || e == null) continue;
    for (final p in passkeysVon(e)) {
      aus.putIfAbsent(
          p.credentialId, () => VerzeichnisEintrag(rpId: p.rpId, credentialId: p.credentialId, benutzerName: p.benutzerName, anzeigeName: p.anzeigeName));
    }
  }
  final l = aus.values.toList()
    ..sort((a, b) {
      final r = a.rpId.compareTo(b.rpId);
      return r != 0 ? r : a.credentialId.compareTo(b.credentialId);
    });
  return l;
}

/// Format für den Android-Teil (PasskeyVerzeichnis.ausJson).
String verzeichnisJson(List<VerzeichnisEintrag> l) => jsonEncode({'v': 1, 'passkeys': [for (final e in l) e.toJson()]});

/// Wohin das Verzeichnis geht (Android: Kanal; Tests: Speicher).
abstract class VerzeichnisSpeicher {
  Future<void> schreiben(String json);
  Future<void> loeschen();
}

class KanalVerzeichnisSpeicher implements VerzeichnisSpeicher {
  KanalVerzeichnisSpeicher(this.kanal);
  final GeraetKanal kanal;
  @override
  Future<void> schreiben(String json) => kanal.passkeyVerzeichnisSchreiben(json);
  @override
  Future<void> loeschen() => kanal.passkeyVerzeichnisLoeschen();
}

/// Hält das Verzeichnis zum [TresorDienst] passend. In der App hängt sie am Dienst
/// ([anhaengen]); die Passkey-Seite ruft [ausEintraegen] und [loeschen] selbst auf (sie hat
/// die Einträge aller Tresore ohnehin frisch geladen).
class PasskeyVerzeichnisPflege {
  PasskeyVerzeichnisPflege({required this.dienst, required this.speicher, this.verzoegerung = const Duration(seconds: 2)});

  final TresorDienst dienst;
  final VerzeichnisSpeicher speicher;

  /// Änderungen kurz sammeln, bevor die Einträge aller Tresore neu geladen werden.
  final Duration verzoegerung;

  /// Zuletzt geschriebenes JSON; null = gelöscht; [_unbekannt] = noch nichts getan.
  String? _geschrieben;
  bool _unbekannt = true;

  /// Arbeit nacheinander (Schreiben und Löschen dürfen sich nicht überholen).
  Future<void> _kette = Future.value();

  /// Fehler beim Schreiben (für Tests); das Verzeichnis ist nur Komfort.
  @visibleForTesting
  Object? letzterFehler;

  bool _angehaengt = false;
  bool _warBereit = false;
  Set<String> _tresorIds = {};
  String? _angezeigt;
  Timer? _wecker;

  /// Darf es auf diesem Gerät ein Verzeichnis geben? Eigenes Handy, das mit der
  /// Bildschirmsperre entsperrt – sonst führt jede Anmeldung ohnehin nicht zum Passkey.
  bool get erlaubt => !dienst.geteiltesTelefon && dienst.appEntsperrenMoeglich;

  void anhaengen() {
    if (_angehaengt) return;
    _angehaengt = true;
    dienst.addListener(_geaendert);
    _geaendert();
  }

  void abhaengen() {
    if (!_angehaengt) return;
    _angehaengt = false;
    dienst.removeListener(_geaendert);
    _wecker?.cancel();
  }

  void _geaendert() {
    final phase = dienst.phase;
    if (dienst.geteiltesTelefon || phase == AppPhase.abgemeldet || phase == AppPhase.einrichten) {
      _warBereit = false;
      unawaited(loeschen());
      return;
    }
    // laden/fehler: nichts wissen, nichts tun. gesperrt: stehen lassen, ausser das Gerät ist weg.
    if (phase != AppPhase.gesperrt && phase != AppPhase.offen) return;
    if (!erlaubt) {
      _warBereit = false;
      unawaited(loeschen());
      return;
    }
    final bereit = phase == AppPhase.offen;
    if (!bereit) {
      _warBereit = false;
      _wecker?.cancel();
      return;
    }
    // Offen: beim Entsperren (bzw. wenn das Gerät gerade eingerichtet wurde), wenn sich die
    // Tresore ändern oder sich die Passkeys im angezeigten Tresor ändern, alles neu laden.
    final ids = {for (final t in dienst.tresore) if (t.aktiv) t.id};
    final angezeigt = _passkeysAngezeigt();
    final neu = !_warBereit || !setEquals(ids, _tresorIds) || angezeigt != _angezeigt;
    _warBereit = true;
    _tresorIds = ids;
    _angezeigt = angezeigt;
    if (neu) {
      _wecker?.cancel();
      _wecker = Timer(verzoegerung, () => unawaited(_neuLaden()));
    }
  }

  /// Fingerabdruck der Passkeys im angezeigten Tresor (nur im Speicher, ohne Netz).
  String _passkeysAngezeigt() =>
      '${dienst.tresorId}:${[for (final e in verzeichnisAus(dienst.eintraegeDiesesTresors())) '${e.credentialId}/${e.benutzerName}/${e.anzeigeName}'].join(',')}';

  Future<void> _neuLaden() async {
    if (dienst.phase != AppPhase.offen || !erlaubt) return;
    final List<TresorEintrag> alle;
    try {
      alle = await dienst.eintraegeAllerTresore();
    } catch (e) {
      letzterFehler = e;
      return;
    }
    // Inzwischen gesperrt (dann fehlen die Tresore) oder abgemeldet: nicht überschreiben.
    if (dienst.phase != AppPhase.offen || !erlaubt) return;
    await ausEintraegen(alle);
  }

  /// Verzeichnis aus [alle] schreiben (falls erlaubt und anders als zuletzt).
  Future<void> ausEintraegen(Iterable<TresorEintrag> alle) {
    if (!erlaubt) return loeschen();
    final json = verzeichnisJson(verzeichnisAus(alle));
    return _hinten(() async {
      if (!_unbekannt && _geschrieben == json) return;
      await speicher.schreiben(json);
      _geschrieben = json;
      _unbekannt = false;
    });
  }

  /// Verzeichnis löschen (einmal je Zustand; ein zweites Mal ist nichts mehr da).
  Future<void> loeschen() => _hinten(() async {
    if (!_unbekannt && _geschrieben == null) return;
    await speicher.loeschen();
    _geschrieben = null;
    _unbekannt = false;
  });

  Future<void> _hinten(Future<void> Function() f) {
    final r = _kette.then((_) => f()).catchError((Object e) {
      letzterFehler = e;
    });
    _kette = r;
    return r;
  }

  @visibleForTesting
  Future<void> fertig() => _kette;
}
