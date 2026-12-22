// SPDX-License-Identifier: GPL-3.0-or-later
//
// Mindestwerte für Argon2id-Parameter, die vom Server kommen (achte Prüfung P1).
//
// Salz und Parameter der Wiederherstellung (Konto) und der PIN geteilter Telefone
// liegen beim Server. Ein böswilliger Server könnte schwache Werte schicken
// (z. B. ops 1, 8 KiB): Beim PIN-Entsperren ginge der daraus abgeleitete Nachweis
// an ihn zurück, und die PIN (4 bis 12 Ziffern) liesse sich offline in Sekunden
// durchprobieren. Darum rechnet die App nur mit mindestens ops 3 und 64 MiB (wie
// sie selbst anlegt, Argon2Parameter.standard) und höchstens den Grenzen des Servers
// (ops 20, 1 GiB; mehr wäre nur ein Weg, das Handy lahmzulegen).
//
// Tests rechnen mit schnellen Parametern: [Argon2Grenzen.mindest] lässt sich nur im
// Code absenken (test/flutter_test_config.dart), nie über Daten vom Server.
import 'package:flutter/foundation.dart';
import 'package:passwort_krypto/passwort_krypto.dart';

class Argon2Grenzen {
  Argon2Grenzen._();

  /// Untergrenze: ops 3, 64 MiB.
  static const standard = Argon2Parameter.standard;

  /// Obergrenze wie beim Server (P.ganzzahl in server/lib/app.js, geteilt.js).
  static const hoechstens = Argon2Parameter(ops: 20, mem: 1024 * 1024 * 1024);

  /// Nur Tests setzen das tiefer.
  @visibleForTesting
  static Argon2Parameter mindest = standard;

  /// [p] zurück, wenn es die Grenzen einhält; sonst [KryptoFehler]. [wofuer] für die Meldung.
  static Argon2Parameter pruefen(Argon2Parameter p, {String wofuer = 'Schlüssel'}) {
    if (p.ops < mindest.ops || p.mem < mindest.mem) {
      throw KryptoFehler('Der Server verlangt für $wofuer zu schwache Argon2-Parameter '
          '(ops ${p.ops}, ${p.mem ~/ (1024 * 1024)} MiB; mindestens ops ${mindest.ops}, ${mindest.mem ~/ (1024 * 1024)} MiB). '
          'Abgebrochen – bitte der Technik melden.');
    }
    if (p.ops > hoechstens.ops || p.mem > hoechstens.mem) {
      throw KryptoFehler('Der Server verlangt für $wofuer ungültige Argon2-Parameter (ops ${p.ops}, ${p.mem} Byte). Abgebrochen.');
    }
    return p;
  }

  /// Aus Daten vom Server lesen und prüfen (fehlende oder falsche Typen: [KryptoFehler]).
  static Argon2Parameter ausServer(Map<String, dynamic> j, {String wofuer = 'Schlüssel'}) {
    final ops = j['ops'];
    final mem = j['mem'];
    if (ops is! int || mem is! int) throw KryptoFehler('Der Server liefert keine gültigen Argon2-Parameter für $wofuer.');
    return pruefen(Argon2Parameter(ops: ops, mem: mem), wofuer: wofuer);
  }
}
