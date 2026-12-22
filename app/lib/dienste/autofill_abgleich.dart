// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ausfüllen in anderen Apps (Autofill, Android): welche Einträge zu einer Webseite
// bzw. App passen. Hier entscheidet sich der Schutz vor Phishing: Ein Eintrag
// wird nur vorgeschlagen, wenn seine Adresse zur Domain der Seite passt bzw. er
// der anfragenden App zugeordnet ist. Die Herkunft selbst (Browserliste, Signatur
// des Browsers, Felder) prüft der Kotlin-Teil (app/android/autofill-logik).
//
// Zuordnung von Apps:
//  - `androidapp://<paket>` in den Adressen des Eintrags, dazu im Eintrag unter
//    `apps` die SHA-256 der Signierzertifikate (beim Speichern aus der App
//    gemerkt). Passen sie nicht zur installierten App, gibt es keinen Vorschlag.
//  - Ohne gemerkte Signatur: nur über den Paketnamen, mit Warnhinweis.
//  - Webseite des Eintrags erklärt die App per Digital Asset Links als ihre.
import 'package:passwort_krypto/passwort_krypto.dart';

import 'psl.dart';
import 'punycode.dart';
import 'tresor_dienst.dart';

enum HerkunftArt { web, app }

/// Woher die Anfrage kommt (vom Kotlin-Teil geprüft).
class AutofillHerkunft {
  /// [unsicher]: Die Seite kam nicht sicher über https (http, oder das Schema ist
  /// unbekannt, vor Android 9). Dann passen nur Einträge, die genau diese
  /// http-Adresse gespeichert haben.
  const AutofillHerkunft.web(String this.domain, {this.browser, this.unsicher = false})
      : art = HerkunftArt.web,
        paket = null,
        appName = null,
        zertifikate = const [];

  const AutofillHerkunft.app(String this.paket, {this.appName, this.zertifikate = const []})
      : art = HerkunftArt.app,
        domain = null,
        browser = null,
        unsicher = false;

  final HerkunftArt art;

  /// Web: Rechnername der Seite (klein, ASCII).
  final String? domain;
  final String? browser;
  final bool unsicher;

  /// App: Paketname, Name und SHA-256 der Signierzertifikate (Hex, klein).
  final String? paket;
  final String? appName;
  final List<String> zertifikate;

  bool get web => art == HerkunftArt.web;

  /// Für die Anzeige: Domain bzw. Name der App.
  String get anzeige => web ? domain! : (appName?.isNotEmpty == true ? appName! : paket!);
}

/// Warum ein Eintrag passt (Reihenfolge = Rang in der Liste).
enum Zuordnung {
  domain('Adresse passt'),
  subdomain('Adresse passt (Unterseite)'),
  appSignatur('App mit bekannter Signatur'),
  appVerknuepft('App von der Webseite bestätigt'),
  nurPaket('Nur über den Paketnamen zugeordnet');

  const Zuordnung(this.text);
  final String text;

  /// Vorschlag mit Warnhinweis: Ein anderes Paket mit gleichem Namen (z. B. ausserhalb
  /// eines App-Stores installiert) liesse sich nicht unterscheiden.
  bool get warnung => this == Zuordnung.nurPaket;
}

class Treffer {
  const Treffer(this.quelle, this.zuordnung);
  final TresorEintrag quelle;
  final Zuordnung zuordnung;
  Eintrag get eintrag => quelle.zustand.eintrag!;
}

const _androidApp = 'androidapp://';

final _ipv4 = RegExp(r'^\d{1,3}(\.\d{1,3}){3}$');
bool _istIp(String h) => _ipv4.hasMatch(h);

String ohneWww(String h) => h.startsWith('www.') ? h.substring(4) : h;

/// Rechnername aus einer gespeicherten Adresse («example.com/login», «https://…»),
/// klein und als ASCII (Umlaute als Punycode: `zürich.ch` → `xn--zrich-kva.ch`);
/// null für App-Verweise und Unlesbares.
String? hostVon(String url) {
  var u = url.trim();
  if (u.isEmpty || u.toLowerCase().startsWith(_androidApp)) return null;
  if (!u.contains('://')) u = 'https://$u';
  final uri = Uri.tryParse(u);
  if (uri == null || (uri.scheme != 'https' && uri.scheme != 'http')) return null;
  // Dart kodiert Nicht-ASCII im Rechnernamen mit %; Android liefert Punycode.
  String h;
  try {
    h = hostNachAscii(Uri.decodeComponent(uri.host));
  } on ArgumentError {
    return null;
  }
  while (h.endsWith('.')) {
    h = h.substring(0, h.length - 1);
  }
  return h.isEmpty ? null : h;
}

/// Ist [url] ausdrücklich eine http-Adresse (nicht https) mit genau dem Rechnernamen [domain]?
bool httpGenau(String url, String domain) {
  final u = url.trim();
  return u.toLowerCase().startsWith('http://') && hostVon(u) == domain.toLowerCase();
}

/// Paketname aus `androidapp://<paket>`, sonst null.
String? paketVon(String url) {
  final u = url.trim();
  if (!u.toLowerCase().startsWith(_androidApp)) return null;
  final p = u.substring(_androidApp.length).split(RegExp(r'[/?#]')).first.trim();
  return p.isEmpty ? null : p;
}

/// Passt die Seite [seite] (Rechnername der Webseite) zur Adresse [eintragHost]?
/// Genau gleich (mit oder ohne «www.») oder eine Unterseite davon – nie umgekehrt,
/// und nie für öffentliche Endungen (Public Suffix List), IP-Adressen nur genau.
Zuordnung? domainZuordnung(String seite, String eintragHost) {
  final s = seite.toLowerCase();
  final e = ohneWww(eintragHost.toLowerCase());
  if (s == e || s == 'www.$e') return Zuordnung.domain;
  if (_istIp(s) || _istIp(e)) return null;
  if (istOeffentlicheEndung(e)) return null;
  if (s.endsWith('.$e')) return Zuordnung.subdomain;
  return null;
}

String _hex(String s) => s.replaceAll(RegExp('[^0-9a-fA-F]'), '').toLowerCase();

/// Beim Speichern gemerkte Signaturen je Paket (`apps` im Eintrag).
Map<String, List<String>> appSignaturen(Eintrag e) {
  final a = e.weitere['apps'];
  if (a is! Map) return const {};
  return {
    for (final x in a.entries)
      if (x.key is String && x.value is List) x.key as String: [for (final f in x.value as List) if (f is String) _hex(f)],
  };
}

/// Ist der Eintrag der App [paket] zugeordnet? Mit gemerkter Signatur muss eine
/// der [zertifikate] passen, sonst kein Vorschlag.
Zuordnung? appZuordnung(String paket, List<String> zertifikate, Eintrag e) {
  if (!e.urls.any((u) => paketVon(u) == paket)) return null;
  final gemerkt = appSignaturen(e)[paket] ?? const [];
  if (gemerkt.isEmpty) return Zuordnung.nurPaket;
  final eigene = zertifikate.map(_hex).toSet();
  return gemerkt.any(eigene.contains) ? Zuordnung.appSignatur : null;
}

/// Widerspricht keine gemerkte Signatur? true, wenn der Eintrag für [paket] keine
/// Signatur gemerkt hat oder eine der [zertifikate] dazu passt (Passkeys, B-4).
bool appSignaturPasst(String paket, List<String> zertifikate, Eintrag e) {
  final gemerkt = appSignaturen(e)[paket] ?? const [];
  if (gemerkt.isEmpty) return true;
  final eigene = zertifikate.map(_hex).toSet();
  return gemerkt.any(eigene.contains);
}

/// Webseiten aus den Einträgen, die zur App [paket] gehören könnten (Name der Seite
/// rückwärts = Anfang des Paketnamens, z. B. postfinance.ch ↔ ch.postfinance.android).
/// Nur diese fragt die App nach Digital Asset Links (höchstens [hoechstens]).
List<String> verknuepfbareDomains(String paket, Iterable<Eintrag> eintraege, {int hoechstens = 5}) {
  final teile = paket.toLowerCase().split('.');
  final aus = <String>[];
  for (final e in eintraege) {
    for (final u in e.urls) {
      final h = hostVon(u);
      if (h == null || _istIp(h) || aus.contains(h)) continue;
      final kern = registrierbareDomain(h);
      if (kern == null) continue;
      final rueckwaerts = kern.split('.').reversed.toList();
      if (rueckwaerts.length > teile.length) continue;
      var gleich = true;
      for (var i = 0; i < rueckwaerts.length; i++) {
        if (rueckwaerts[i] != teile[i]) gleich = false;
      }
      if (gleich) aus.add(h);
      if (aus.length >= hoechstens) return aus;
    }
  }
  return aus;
}

/// Passende Einträge für [herkunft], bester zuerst. [verknuepft]: Webseiten, die die
/// anfragende App per Digital Asset Links bestätigt haben. Gelöschte, unlesbare und
/// leere Einträge fallen weg.
List<Treffer> auswaehlen(AutofillHerkunft herkunft, Iterable<TresorEintrag> alle, {Set<String> verknuepft = const {}}) {
  final treffer = <Treffer>[];
  for (final q in alle) {
    final z = q.zustand;
    final e = z.eintrag;
    if (z.geloescht != null || z.kaputt || e == null) continue;
    if (e.passwort.isEmpty && e.benutzer.isEmpty) continue;
    Zuordnung? beste;
    void nehmen(Zuordnung? x) {
      if (x != null && (beste == null || x.index < beste!.index)) beste = x;
    }

    if (herkunft.web && herkunft.unsicher) {
      // Ohne https nur genau die gespeicherte http-Adresse (kein Ausfüllen einer
      // https-Anmeldung in eine Seite, die jemand unterwegs verändern kann).
      if (e.urls.any((u) => httpGenau(u, herkunft.domain!))) nehmen(Zuordnung.domain);
    } else if (herkunft.web) {
      for (final u in e.urls) {
        final h = hostVon(u);
        if (h != null) nehmen(domainZuordnung(herkunft.domain!, h));
      }
    } else {
      nehmen(appZuordnung(herkunft.paket!, herkunft.zertifikate, e));
      if (verknuepft.isNotEmpty && e.urls.any((u) => verknuepft.contains(hostVon(u)))) nehmen(Zuordnung.appVerknuepft);
    }
    if (beste != null) treffer.add(Treffer(q, beste!));
  }
  treffer.sort((a, b) {
    final r = a.zuordnung.index.compareTo(b.zuordnung.index);
    if (r != 0) return r;
    final t = a.eintrag.titel.toLowerCase().compareTo(b.eintrag.titel.toLowerCase());
    return t != 0 ? t : a.eintrag.benutzer.toLowerCase().compareTo(b.eintrag.benutzer.toLowerCase());
  });
  return treffer;
}

/// Beim Speichern: gibt es in einem beschreibbaren Tresor schon einen passenden
/// Eintrag mit diesem Benutzernamen? Dann wird er aktualisiert statt verdoppelt.
Treffer? bestehenderEintrag(List<Treffer> treffer, String benutzer) {
  final b = benutzer.trim().toLowerCase();
  for (final t in treffer) {
    if (t.quelle.schreibbar && t.eintrag.benutzer.trim().toLowerCase() == b) return t;
  }
  return null;
}

/// Neuer Eintrag für einen Login aus einer Webseite bzw. App.
Eintrag neuerEintrag(AutofillHerkunft h, {required String benutzer, required String passwort, String? titel}) {
  final e = Eintrag(
    titel: titel?.trim().isNotEmpty == true ? titel!.trim() : (h.web ? ohneWww(h.domain!) : h.anzeige),
    benutzer: benutzer,
    passwort: passwort,
  );
  herkunftErgaenzen(e, h);
  return e;
}

/// Adresse bzw. App (mit Signatur) im Eintrag nachtragen, falls sie fehlt.
void herkunftErgaenzen(Eintrag e, AutofillHerkunft h) {
  if (h.web && h.unsicher) {
    if (!e.urls.any((u) => httpGenau(u, h.domain!))) e.urls.add('http://${h.domain}');
    return;
  }
  if (h.web) {
    if (!e.urls.any((u) => hostVon(u) != null && domainZuordnung(h.domain!, hostVon(u)!) != null)) e.urls.add('https://${h.domain}');
    return;
  }
  final p = h.paket!;
  if (!e.urls.any((u) => paketVon(u) == p)) e.urls.add('$_androidApp$p');
  final z = h.zertifikate.map(_hex).where((x) => x.isNotEmpty).toList();
  if (z.isEmpty) return;
  final apps = <String, Object?>{...appSignaturen(e)};
  if ((apps[p] as List?)?.isNotEmpty == true) return;
  apps[p] = z;
  e.weitere['apps'] = apps;
}
