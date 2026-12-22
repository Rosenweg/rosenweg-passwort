// SPDX-License-Identifier: GPL-3.0-or-later
//
// Läuft vor jeder Testdatei in test/: Die Tests richten Konten mit schnellen
// Argon2-Parametern ein (ops 1, 8 MiB). Die App lehnt vom Server gelieferte Werte
// unter ops 3 / 64 MiB ab (achte Prüfung P1); hier – und nur hier – wird die
// Untergrenze dafür abgesenkt. test/pruefung8_android_test.dart prüft die echte Grenze.
import 'dart:async';

import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_passwort/dienste/argon2_grenzen.dart';

Future<void> testExecutable(FutureOr<void> Function() testMain) async {
  Argon2Grenzen.mindest = const Argon2Parameter(ops: 1, mem: 8 * 1024 * 1024);
  await testMain();
}
