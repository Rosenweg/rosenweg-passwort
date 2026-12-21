// SPDX-License-Identifier: GPL-3.0-or-later
import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter/services.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import 'dienste/geraet_kanal.dart';
import 'dienste/schnellsuche.dart';

/// Zwischenablage von Flutter (Browser, Computer).
class _SystemAblage implements Zwischenablage {
  @override
  Future<String?> lesen() async => (await Clipboard.getData(Clipboard.kTextPlain))?.text;
  @override
  Future<void> schreiben(String text) => Clipboard.setData(ClipboardData(text: text));
}

/// Leert nach 30 s. Auf dem Computer nur, wenn noch das Kopierte drin ist; im
/// Browser liesse sich die Zwischenablage nicht ohne Rückfrage lesen.
final _ablage = AblageMitFrist(_SystemAblage(), pruefen: !kIsWeb);

/// Text in die Zwischenablage; nach 30 Sekunden wird sie wieder geleert. In der
/// App (Android) als sensibel markiert (keine Vorschau) und von Android selbst
/// geleert, auch wenn die App dann im Hintergrund schläft.
Future<void> textKopieren(String text) async {
  final kanal = GeraetKanal.android;
  if (kanal != null) {
    await kanal.kopieren(text, sekunden: 30);
  } else {
    await _ablage.kopieren(text);
  }
}

/// Wie [textKopieren], mit Meldung.
Future<void> kopieren(BuildContext context, String text, String was) async {
  await textKopieren(text);
  if (context.mounted) zeigeMeldung(context, '$was kopiert – wird nach 30 Sekunden gelöscht.');
}

/// Zufälliges Passwort aus libsodium-Zufall (gleichverteilt).
String passwortErzeugen(Krypto k, {int laenge = 20, bool sonderzeichen = true}) {
  const buchstaben = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const sonder = '-_.!?+*#%';
  final zeichen = sonderzeichen ? buchstaben + sonder : buchstaben;
  while (true) {
    final p = String.fromCharCodes([for (var i = 0; i < laenge; i++) zeichen.codeUnitAt(k.sodium.randombytes.uniform(zeichen.length))]);
    // mindestens je ein Klein-, Grossbuchstabe und eine Ziffer
    if (RegExp('[a-z]').hasMatch(p) && RegExp('[A-Z]').hasMatch(p) && RegExp('[0-9]').hasMatch(p)) return p;
  }
}

String datumZeit(DateTime d) =>
    '${d.day}.${d.month}.${d.year} ${d.hour.toString().padLeft(2, '0')}:${d.minute.toString().padLeft(2, '0')}';
