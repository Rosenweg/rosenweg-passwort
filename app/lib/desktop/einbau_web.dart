// SPDX-License-Identifier: GPL-3.0-or-later
import '../dienste/desktop_umgebung.dart';

/// Im Browser gibt es keinen Computer-Teil.
Future<DesktopUmgebung?> desktopVorbereiten() async => null;

/// Im Browser kein Tastenkürzel.
Future<void> schnellsucheVorbereiten(DesktopUmgebung d) async {}
