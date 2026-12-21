// SPDX-License-Identifier: GPL-3.0-or-later
//
// Was die App nur auf dem Computer braucht (Fenster, Tastenkürzel, Systemabfrage).
// Im Browser ein leerer Ersatz: hotkey_manager (FFI) gibt es dort nicht.
export 'einbau_io.dart' if (dart.library.js_interop) 'einbau_web.dart';
