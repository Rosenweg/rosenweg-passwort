// SPDX-License-Identifier: GPL-3.0-or-later
//
// Passwort-Gesundheit: doppelte, schwache und alte Passwörter finden. Läuft
// nur im Client über die entschlüsselten Einträge; nichts geht an den Server
// oder an andere Dienste.
import 'package:passwort_krypto/passwort_krypto.dart';

import 'passwort_staerke.dart';
import 'tresor_dienst.dart';

/// Feld (unbekanntes Feld im Sinn von Format 1, wie `apps`): seit wann das
/// aktuelle Passwort gilt, ISO 8601 in UTC. Setzt die App beim Anlegen und
/// bei jeder Änderung des Passworts.
const passwortSeitFeld = 'passwortSeit';

/// Ab wann ein Passwort als «alt» gilt.
const altNach = Duration(days: 365);

/// Seit wann das Passwort von [z] gilt: das Feld [passwortSeitFeld], sonst
/// (ältere Einträge) die letzte Änderung des Eintrags – das kann jünger sein
/// als das Passwort, nie älter.
DateTime passwortSeit(EintragZustand z) {
  final w = z.eintrag?.weitere[passwortSeitFeld];
  final d = w is String ? DateTime.tryParse(w) : null;
  return d?.toLocal() ?? z.geaendert;
}

/// Setzt [passwortSeitFeld] auf [jetzt].
void passwortSeitSetzen(Eintrag e, DateTime jetzt) => e.weitere[passwortSeitFeld] = jetzt.toUtc().toIso8601String();

class SchwachesPasswort {
  const SchwachesPasswort(this.eintrag, this.staerke);
  final TresorEintrag eintrag;
  final Staerke staerke;
}

class AltesPasswortBefund {
  const AltesPasswortBefund(this.eintrag, this.seit);
  final TresorEintrag eintrag;
  final DateTime seit;
}

class Gesundheit {
  const Gesundheit({required this.geprueft, required this.doppelt, required this.schwach, required this.alt, this.codeMitPasswort = const []});

  /// Einträge mit Passwort, die geprüft wurden.
  final int geprueft;

  /// Gruppen von Einträgen mit demselben Passwort (je mindestens zwei).
  final List<List<TresorEintrag>> doppelt;
  final List<SchwachesPasswort> schwach;
  final List<AltesPasswortBefund> alt;

  /// Nur Hinweis, kein Mangel (zählt nicht für [allesGut]): Einträge in
  /// verwalteten AD-Tresoren mit Passwort UND Einmalcode. Wer den Tresor öffnen
  /// kann (alle Mitglieder der AD-Gruppe und der Tresor-Dienst), hat dort beide
  /// Faktoren zusammen. In persönlichen und eigenen Gruppentresoren nicht.
  final List<TresorEintrag> codeMitPasswort;

  int get doppeltEintraege => doppelt.fold(0, (s, g) => s + g.length);
  bool get allesGut => doppelt.isEmpty && schwach.isEmpty && alt.isEmpty;
}

/// Prüft [eintraege] (Papierkorb und unlesbare zählen nicht mit).
Gesundheit gesundheitPruefen(List<TresorEintrag> eintraege, {DateTime? jetzt}) {
  final nun = jetzt ?? DateTime.now();
  final mit = [
    for (final t in eintraege)
      if (!t.zustand.kaputt && t.zustand.geloescht == null && t.zustand.eintrag!.passwort.isNotEmpty) t,
  ];
  String titel(TresorEintrag t) => t.zustand.eintrag!.titel.toLowerCase();

  final gruppen = <String, List<TresorEintrag>>{};
  for (final t in mit) {
    gruppen.putIfAbsent(t.zustand.eintrag!.passwort, () => []).add(t);
  }
  final doppelt = [
    for (final g in gruppen.values)
      if (g.length > 1) (g..sort((a, b) => titel(a).compareTo(titel(b)))),
  ]..sort((a, b) => b.length != a.length ? b.length - a.length : titel(a.first).compareTo(titel(b.first)));

  final schwach = <SchwachesPasswort>[];
  for (final t in mit) {
    final e = t.zustand.eintrag!;
    final s = staerkeSchaetzen(e.passwort, eigene: [e.titel, e.benutzer, ...e.urls]);
    if (s.schwach) schwach.add(SchwachesPasswort(t, s));
  }
  schwach.sort((a, b) => a.staerke.bits != b.staerke.bits ? a.staerke.bits.compareTo(b.staerke.bits) : titel(a.eintrag).compareTo(titel(b.eintrag)));

  final alt = [
    for (final t in mit)
      if (nun.difference(passwortSeit(t.zustand)) >= altNach) AltesPasswortBefund(t, passwortSeit(t.zustand)),
  ]..sort((a, b) => a.seit.compareTo(b.seit));

  final codeMitPasswort = [
    for (final t in mit)
      if (t.verwaltet && t.zustand.eintrag!.totp.trim().isNotEmpty) t,
  ]..sort((a, b) => titel(a).compareTo(titel(b)));

  return Gesundheit(geprueft: mit.length, doppelt: doppelt, schwach: schwach, alt: alt, codeMitPasswort: codeMitPasswort);
}
