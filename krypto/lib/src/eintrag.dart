// SPDX-License-Identifier: GPL-3.0-or-later

/// Inhalt eines Eintrags – liegt nur verschlüsselt beim Server.
///
/// Unbekannte Felder (aus neueren App-Versionen) bleiben in [weitere] erhalten
/// und gehen beim Speichern unverändert zurück.
class Eintrag {
  Eintrag({
    this.titel = '',
    this.benutzer = '',
    this.passwort = '',
    List<String>? urls,
    this.notiz = '',
    this.totp = '',
    List<AltesPasswort>? verlauf,
    Map<String, Object?>? weitere,
  }) : urls = urls ?? [],
       verlauf = verlauf ?? [],
       weitere = weitere ?? {};

  String titel;
  String benutzer;
  String passwort;
  List<String> urls;
  String notiz;
  String totp;

  /// Frühere Passwörter (neuestes zuerst, höchstens [verlaufMax]).
  final List<AltesPasswort> verlauf;
  final Map<String, Object?> weitere;

  static const verlaufMax = 10;
  static const _bekannt = {'v', 'titel', 'benutzer', 'passwort', 'urls', 'notiz', 'totp', 'verlauf'};

  void verlaufHinzufuegen(String passwort, DateTime bis) {
    verlauf.insert(0, AltesPasswort(passwort, bis.toUtc()));
    if (verlauf.length > verlaufMax) verlauf.removeRange(verlaufMax, verlauf.length);
  }

  Map<String, Object?> toJson() => {
    ...weitere,
    'v': 1,
    'titel': titel,
    'benutzer': benutzer,
    'passwort': passwort,
    'urls': urls,
    'notiz': notiz,
    'totp': totp,
    if (verlauf.isNotEmpty) 'verlauf': [for (final v in verlauf) v.toJson()],
  };

  factory Eintrag.fromJson(Map<String, Object?> j) {
    String s(String k) => j[k] is String ? j[k] as String : '';
    return Eintrag(
      titel: s('titel'),
      benutzer: s('benutzer'),
      passwort: s('passwort'),
      urls: [for (final u in (j['urls'] is List ? j['urls'] as List : const [])) if (u is String) u],
      notiz: s('notiz'),
      totp: s('totp'),
      verlauf: [
        for (final v in (j['verlauf'] is List ? j['verlauf'] as List : const []))
          if (v is Map && v['passwort'] is String) AltesPasswort.fromJson(v.cast<String, Object?>()),
      ],
      weitere: {for (final e in j.entries) if (!_bekannt.contains(e.key)) e.key: e.value},
    );
  }

  Eintrag kopie() => Eintrag.fromJson(toJson());

  /// Suche im Client: alle Wörter müssen in Titel, Benutzer, URLs oder Notiz vorkommen.
  bool passt(String suche) {
    final woerter = suche.toLowerCase().split(RegExp(r'\s+')).where((w) => w.isNotEmpty);
    if (woerter.isEmpty) return true;
    final heu = [titel, benutzer, ...urls, notiz].join('\n').toLowerCase();
    return woerter.every(heu.contains);
  }
}

class AltesPasswort {
  AltesPasswort(this.passwort, this.bis);
  final String passwort;

  /// Bis wann es galt.
  final DateTime bis;

  Map<String, Object?> toJson() => {'passwort': passwort, 'bis': bis.toIso8601String()};
  factory AltesPasswort.fromJson(Map<String, Object?> j) =>
      AltesPasswort(j['passwort'] as String, DateTime.tryParse(j['bis'] as String? ?? '') ?? DateTime.utc(2000));
}
