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
    Map<String, Object?>? weitere,
  }) : urls = urls ?? [],
       weitere = weitere ?? {};

  String titel;
  String benutzer;
  String passwort;
  List<String> urls;
  String notiz;
  String totp;
  final Map<String, Object?> weitere;

  static const _bekannt = {'v', 'titel', 'benutzer', 'passwort', 'urls', 'notiz', 'totp'};

  Map<String, Object?> toJson() => {
    ...weitere,
    'v': 1,
    'titel': titel,
    'benutzer': benutzer,
    'passwort': passwort,
    'urls': urls,
    'notiz': notiz,
    'totp': totp,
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
