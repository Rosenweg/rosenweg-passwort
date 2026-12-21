// SPDX-License-Identifier: GPL-3.0-or-later
import 'package:flutter/foundation.dart';
import 'package:material_ui/material_ui.dart';
import 'package:flutter/semantics.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import 'app.dart';
import 'dienste/anmeldung.dart';
import 'dienste/api.dart';
import 'dienste/app_schluessel.dart';
import 'dienste/geraet_kanal.dart';
import 'dienste/passkey.dart';
import 'dienste/tresor_dienst.dart';
import 'seiten/einstellungen.dart';

/// Server: im Browser die eigene Adresse; in der App passwort.rosenweg4303.ch
/// (zum Entwickeln --dart-define=PASSWORT_SERVER=…).
const _server = String.fromEnvironment('PASSWORT_SERVER', defaultValue: 'https://passwort.rosenweg4303.ch');

Future<void> main() async {
  WidgetsFlutterBinding.ensureInitialized();
  // Bedienungshilfen im Browser immer an: Bildschirmleser, Tastatur und die
  // End-to-End-Tests sehen so echte Knöpfe und Eingabefelder.
  if (kIsWeb) SemanticsBinding.instance.ensureSemantics();
  final basis = '${kIsWeb ? Uri.base.origin : _server}/api/v1';
  try {
    // Android: Kanal zur App (Keystore, Bildschirmschutz, Rückkehr von authentik)
    final kanal = await GeraetKanal.laden();
    await sperrEinstellungenLaden();
    final sodium = await sodiumLaden();
    final konf = await PasswortApi.konfiguration(basis);
    final anmeldung = Anmeldung(OidcEinstellungen.fromJson(konf['oidc'] as Map<String, dynamic>));
    final dienst = TresorDienst(
      krypto: Krypto(sodium),
      api: PasswortApi(basis, token: anmeldung.zugangsToken),
      anmeldung: anmeldung,
      passkeys: Passkeys(),
      appSchluessel: kanal == null ? null : KeystoreSchluessel(kanal),
      kontoFrischSekunden: ((konf['konto'] as Map<String, dynamic>?)?['frischSekunden'] as num?)?.toInt() ?? 600,
      freigabeSekunden: ((konf['konto'] as Map<String, dynamic>?)?['freigabeSekunden'] as num?)?.toInt() ?? 600,
    );
    runApp(PasswortApp(dienst: dienst));
    await dienst.starten();
  } catch (e) {
    runApp(MaterialApp(
      theme: rosenwegThema(Brightness.light),
      home: Scaffold(body: FehlerAnzeige(text: 'Rosenweg Passwort konnte nicht starten. Ist der Server erreichbar?', details: '$e')),
    ));
  }
}
