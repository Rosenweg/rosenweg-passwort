// SPDX-License-Identifier: GPL-3.0-or-later
import 'dart:io';

import 'package:path_provider/path_provider.dart';

/// Ordner `rosenweg-oeffnen` im Cache der App löschen (Fehler egal, z. B. in Tests ohne Plugin).
Future<void> offeneAnhaengeWegraeumen() async {
  try {
    final ordner = Directory('${(await getTemporaryDirectory()).path}${Platform.pathSeparator}rosenweg-oeffnen');
    if (await ordner.exists()) await ordner.delete(recursive: true);
  } catch (_) {
    // kein Cache-Ordner, Plugin fehlt (Tests) oder Datei gerade offen (Windows)
  }
}
