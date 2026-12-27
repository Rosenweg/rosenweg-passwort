// SPDX-License-Identifier: GPL-3.0-or-later
import 'package:material_ui/material_ui.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import '../app_info.dart';
import '../dienste/tresor_dienst.dart';

/// Rahmen für die Schritte vor dem Tresor: Logo, Titel, Inhalt mittig.
class Karte extends StatelessWidget {
  const Karte({super.key, required this.titel, required this.kinder});
  final String titel;
  final List<Widget> kinder;

  @override
  Widget build(BuildContext context) => Scaffold(
    body: Center(
      child: SingleChildScrollView(
        padding: const EdgeInsets.all(24),
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 520),
          child: Column(crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            const Center(child: RosenwegLogo(passwortApp, groesse: 88)),
            const SizedBox(height: 16),
            Text(titel, textAlign: TextAlign.center, style: Theme.of(context).textTheme.headlineSmall),
            const SizedBox(height: 24),
            ...kinder,
          ]),
        ),
      ),
    ),
  );
}

class AnmeldenSeite extends StatelessWidget {
  const AnmeldenSeite({super.key, required this.dienst});
  final TresorDienst dienst;

  @override
  Widget build(BuildContext context) => Karte(titel: 'Rosenweg Passwort', kinder: [
    Text('Passwörter und Zugänge sicher aufbewahren. Verschlüsselt wird ${dienst.worte.ort} – '
        'der Server sieht nie ein Passwort.', textAlign: TextAlign.center),
    const SizedBox(height: 24),
    if (dienst.fehler != null) ...[Hinweis(dienst.fehler!, art: HinweisArt.fehler), const SizedBox(height: 16)],
    // Geteiltes Rosenweg-Telefon: kein eigener Login, angemeldet wird in Rosenweg Gerät.
    if (dienst.geteiltesTelefon) ...[
      const Text('Auf diesem geteilten Telefon melden Sie sich in Rosenweg Gerät an (Karte, QR-Code oder '
          'Rosenweg-Konto). Rosenweg Passwort übernimmt die Anmeldung von dort.', textAlign: TextAlign.center),
      const SizedBox(height: 16),
      FilledButton.icon(
        key: const Key('anmelden'),
        onPressed: dienst.anmeldungLaeuft ? null : dienst.anmelden,
        icon: const Icon(Icons.refresh),
        label: const Text('Nochmals versuchen'),
      ),
    ] else
    FilledButton.icon(
      key: const Key('anmelden'),
      onPressed: dienst.anmeldungLaeuft ? null : dienst.anmelden,
      icon: const Icon(Icons.login),
      label: const Text('Mit Rosenweg-Konto anmelden'),
    ),
    if (dienst.anmeldungLaeuft && dienst.anmeldung.bleibtInApp && !dienst.geteiltesTelefon) ...[
      const SizedBox(height: 16),
      const Text('Melden Sie sich im Browser bei authentik an. Danach geht es hier weiter.', textAlign: TextAlign.center),
      TextButton(key: const Key('anmeldung-abbrechen'), onPressed: dienst.anmeldungAbbrechen, child: const Text('Abbrechen')),
    ],
  ]);
}
