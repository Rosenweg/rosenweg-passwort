// SPDX-License-Identifier: GPL-3.0-or-later
//
// Zum Öffnen legt rosenweg_basis (dateiOeffnen) einen Anhang kurz unverschlüsselt
// in den Cache der App (`<Cache>/rosenweg-oeffnen/`), damit eine andere App ihn
// anzeigen kann. Beim Sperren räumt die Passwort-App diesen Ordner sofort weg
// (die Basis selbst erst nach einem Tag). Im Browser gibt es keinen solchen Ordner.
export 'anhang_dateien_io.dart' if (dart.library.js_interop) 'anhang_dateien_web.dart';
