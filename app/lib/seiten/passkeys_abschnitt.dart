// SPDX-License-Identifier: GPL-3.0-or-later
//
// Passkeys (Etappe 4c) in der Eintrags-Ansicht (alle Plattformen: ansehen und
// entfernen) und der Schalter zur Systemeinstellung (Android 14+). Erstellt und
// verwendet werden Passkeys nur auf Android (Passkey-Anbieter); Web und Computer
// zeigen sie nur an. Den Privatschlüssel zeigt und exportiert die App nie.
import 'package:material_ui/material_ui.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import '../dienste/geraet_kanal.dart';
import '../dienste/passkeys_eintrag.dart';
import '../werkzeuge.dart';

/// Passkeys von [eintrag] (die bearbeitete Kopie der Eintrags-Seite). Entfernen ändert
/// [eintrag]; wirksam wird es erst mit «Speichern» ([geaendert] meldet es der Seite).
class PasskeysAbschnitt extends StatelessWidget {
  const PasskeysAbschnitt({super.key, required this.eintrag, required this.geaendert, this.nurLesen = false});
  final Eintrag eintrag;
  final VoidCallback geaendert;
  final bool nurLesen;

  @override
  Widget build(BuildContext context) {
    final l = passkeysVon(eintrag);
    if (l.isEmpty) return const SizedBox.shrink();
    final stil = Theme.of(context).textTheme;
    return Padding(
      padding: const EdgeInsets.only(top: 20),
      child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
        Text('Passkeys (${l.length})', style: stil.titleMedium),
        const SizedBox(height: 4),
        Text('Anmelden mit Passkey geht auf Android-Handys ab Android 14, wenn Rosenweg Passwort dort als Anbieter '
            'eingeschaltet ist.', style: stil.bodySmall),
        for (final p in l)
          ListTile(
            key: Key('passkey-${p.credentialId}'),
            contentPadding: EdgeInsets.zero,
            leading: const Icon(Icons.key),
            title: Text(p.konto),
            subtitle: Text([
              p.rpId,
              if (p.anzeigeName.isNotEmpty && p.anzeigeName != p.konto) p.anzeigeName,
              algText(p.alg),
              'erstellt ${datumZeit(p.erstellt.toLocal())}',
            ].join(' · ')),
            trailing: nurLesen
                ? null
                : IconButton(
                    key: Key('passkey-entfernen-${p.credentialId}'),
                    tooltip: 'Passkey entfernen',
                    icon: const Icon(Icons.delete_outline),
                    onPressed: () => _entfernen(context, p),
                  ),
          ),
      ]),
    );
  }

  Future<void> _entfernen(BuildContext context, GespeicherterPasskey p) async {
    final ok = await frage(
      context,
      'Passkey entfernen?',
      'Der Passkey für ${p.rpId} (${p.konto}) wird beim Speichern aus dem Eintrag entfernt. Danach können Sie sich '
          'damit nicht mehr anmelden – entfernen Sie ihn auch in den Einstellungen der Seite. Die letzten Fassungen des '
          'Eintrags behält der Server noch eine Weile (verschlüsselt).',
      ja: 'Entfernen',
      gefaehrlich: true,
    );
    if (!ok) return;
    passkeyEntfernen(eintrag, p.credentialId);
    geaendert();
    if (context.mounted) zeigeMeldung(context, 'Passkey entfernt. Zum Übernehmen speichern.');
  }
}

/// Stand des Passkey-Anbieters und Knopf zur Systemeinstellung (Android).
class PasskeyEinstellung extends StatefulWidget {
  const PasskeyEinstellung({super.key, required this.kanal, required this.appEntsperren});
  final GeraetKanal kanal;
  final bool appEntsperren;

  @override
  State<PasskeyEinstellung> createState() => _PasskeyEinstellungState();
}

class _PasskeyEinstellungState extends State<PasskeyEinstellung> {
  ({bool unterstuetzt, bool aktiv})? _stand;
  AppLifecycleListener? _leben;

  @override
  void initState() {
    super.initState();
    _laden();
    _leben = AppLifecycleListener(onResume: _laden);
  }

  @override
  void dispose() {
    _leben?.dispose();
    super.dispose();
  }

  Future<void> _laden() async {
    try {
      final s = await widget.kanal.passkeyStatus();
      if (mounted) setState(() => _stand = s);
    } catch (_) {
      // ältere App-Teile ohne die Methode: nichts zeigen
      if (mounted) setState(() => _stand = (unterstuetzt: false, aktiv: false));
    }
  }

  @override
  Widget build(BuildContext context) {
    final s = _stand;
    if (s == null) return const SizedBox.shrink();
    if (!s.unterstuetzt) {
      return const ListTile(
        key: Key('passkey-nicht-unterstuetzt'),
        leading: Icon(Icons.block),
        title: Text('Passkeys gehen ab Android 14.'),
        subtitle: Text('Gespeicherte Passkeys sehen Sie trotzdem beim Eintrag.'),
      );
    }
    return Column(children: [
      if (!widget.appEntsperren)
        const ListTile(
          leading: Icon(Icons.info_outline),
          title: Text('Zuerst «Das ist mein persönliches Handy» einschalten'),
          subtitle: Text('Passkeys gehen nur, wenn dieses Handy mit der Bildschirmsperre entsperrt.'),
        ),
      if (s.aktiv)
        const ListTile(
          key: Key('passkey-aktiv'),
          leading: Icon(Icons.check_circle_outline),
          title: Text('Rosenweg Passwort bietet Passkeys an'),
        )
      else
        EinstellungsLink(
          key: const Key('passkey-einrichten'),
          titel: 'Als Anbieter für Passkeys einschalten',
          untertitel: 'Öffnet «Passwörter, Passkeys und Konten»; dort Rosenweg Passwort einschalten.',
          symbol: Icons.settings_suggest_outlined,
          onTap: () async {
            if (!await widget.kanal.passkeyEinrichten() && context.mounted) {
              zeigeMeldung(context, 'Die Einstellung liess sich nicht öffnen. Suchen Sie in den Einstellungen des Handys nach «Passkeys».',
                  fehler: true);
            }
          },
        ),
    ]);
  }
}
