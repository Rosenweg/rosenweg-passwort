// SPDX-License-Identifier: GPL-3.0-or-later
//
// Wie die Oberfläche das eigene Gerät nennt: Browser (Web), Handy (Android) oder
// Computer (Linux, Windows, macOS), und womit dort entsperrt wird.

/// Wörter für «dieses Gerät» und seine Abfrage beim Entsperren.
class GeraetWorte {
  const GeraetWorte({
    required this.dieses,
    required this.persoenlich,
    required this.ort,
    required this.hier,
    required this.sperre,
    required this.mitSperre,
    required this.knopf,
    required this.hinweis,
    this.computer = false,
  });

  /// «Dieses Handy», «Dieser Computer», «Dieses Gerät».
  final String dieses;

  /// «persönliches Handy», «persönlicher Computer», «persönliches Gerät».
  final String persoenlich;

  /// Wo verschlüsselt wird: «auf deinem Handy», «auf deinem Computer», «in deinem Browser».
  final String ort;

  /// «auf diesem Handy», «auf diesem Computer», «in diesem Browser».
  final String hier;

  /// Name der Abfrage: «Bildschirmsperre», «Touch ID oder Mac-Passwort», «Windows Hello».
  final String sperre;

  /// «mit der Bildschirmsperre», «mit Touch ID oder dem Mac-Passwort», «mit Windows Hello».
  final String mitSperre;

  /// Knopf auf der Entsperren-Seite.
  final String knopf;

  /// Satz unter dem Knopf.
  final String hinweis;

  /// Ein Computer (Symbol, Texte)?
  final bool computer;

  bool get _maennlich => dieses.startsWith('Dieser');

  /// «es» (Handy, Gerät) bzw. «ihn» (Computer).
  String get es => _maennlich ? 'ihn' : 'es';

  /// Akkusativ klein: «dieses Handy», «diesen Computer».
  String get diesesAkk => '${_maennlich ? 'diesen' : 'dieses'} ${dieses.substring(7)}';

  /// Im Browser (Konto-Hülle).
  static const browser = GeraetWorte(
    dieses: 'Dieses Gerät',
    persoenlich: 'persönliches Gerät',
    ort: 'in deinem Browser',
    hier: 'in diesem Browser',
    sperre: 'Rosenweg-Konto',
    mitSperre: 'mit deinem Rosenweg-Konto',
    knopf: 'Mit Rosenweg-Konto entsperren',
    hinweis: 'Du meldest dich dazu nochmals bei authentik an, z. B. mit deinem Passkey.',
    computer: true,
  );

  /// Android: Geräteschlüssel im Keystore hinter der Bildschirmsperre.
  static const handy = GeraetWorte(
    dieses: 'Dieses Handy',
    persoenlich: 'persönliches Handy',
    ort: 'auf deinem Handy',
    hier: 'auf diesem Handy',
    sperre: 'Bildschirmsperre',
    mitSperre: 'mit der Bildschirmsperre',
    knopf: 'Mit Bildschirmsperre entsperren',
    hinweis: 'Mit Fingerabdruck, Gesicht oder der PIN deines Handys.',
  );

  /// macOS: Schlüsselbund, entsperrt mit Touch ID oder dem Passwort des Macs.
  static const mac = GeraetWorte(
    dieses: 'Dieser Computer',
    persoenlich: 'persönlicher Computer',
    ort: 'auf deinem Computer',
    hier: 'auf diesem Computer',
    sperre: 'Touch ID oder Mac-Passwort',
    mitSperre: 'mit Touch ID oder dem Passwort deines Macs',
    knopf: 'Mit Touch ID entsperren',
    hinweis: 'Mit Touch ID oder dem Passwort, mit dem du dich am Mac anmeldest.',
    computer: true,
  );

  /// Windows: Anmeldeinformationen von Windows, entsperrt mit Windows Hello.
  static const windows = GeraetWorte(
    dieses: 'Dieser Computer',
    persoenlich: 'persönlicher Computer',
    ort: 'auf deinem Computer',
    hier: 'auf diesem Computer',
    sperre: 'Windows Hello',
    mitSperre: 'mit Windows Hello',
    knopf: 'Mit Windows Hello entsperren',
    hinweis: 'Mit Gesicht, Fingerabdruck oder der PIN von Windows Hello.',
    computer: true,
  );

  /// Linux (und Computer ohne Systemabfrage): Konto-Hülle wie im Browser, die
  /// Gerätehälfte im Schlüsselbund des Systems (Secret Service).
  static const computerKonto = GeraetWorte(
    dieses: 'Dieser Computer',
    persoenlich: 'persönlicher Computer',
    ort: 'auf deinem Computer',
    hier: 'auf diesem Computer',
    sperre: 'Rosenweg-Konto',
    mitSperre: 'mit deinem Rosenweg-Konto',
    knopf: 'Mit Rosenweg-Konto entsperren',
    hinweis: 'Du meldest dich dazu im Browser nochmals bei authentik an, z. B. mit deinem Passkey.',
    computer: true,
  );

  /// Rosenweg-Station: Konto-Hülle im eigenen (mitreisenden) Schlüsselbund, gilt
  /// an allen Stationen.
  static const station = GeraetWorte(
    dieses: 'Dieser Computer',
    persoenlich: 'persönlicher Computer',
    ort: 'auf dem Computer',
    hier: 'an den Rosenweg-Stationen',
    sperre: 'Rosenweg-Konto',
    mitSperre: 'mit deinem Rosenweg-Konto',
    knopf: 'Mit Rosenweg-Konto entsperren',
    hinweis: 'Beim Öffnen der App entsperrt deine Anmeldung an der Station. Nach dem automatischen Sperren '
        'meldest du dich im Browser nochmals bei authentik an.',
    computer: true,
  );
}
