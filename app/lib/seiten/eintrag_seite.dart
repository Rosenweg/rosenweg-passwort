// SPDX-License-Identifier: GPL-3.0-or-later
import 'package:material_ui/material_ui.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import '../dienste/api.dart';
import '../dienste/totp.dart';
import '../dienste/tresor_dienst.dart';
import '../werkzeuge.dart';
import 'anhaenge_abschnitt.dart';
import 'fassungen_dialog.dart';
import 'generator_dialog.dart';
import 'passkeys_abschnitt.dart';
import 'totp_anzeige.dart';

/// Eintrag ansehen und bearbeiten (neu: [zustand] == null). Mit der Rolle
/// «Lesen» nur ansehen ([nurLesen]).
class EintragSeite extends StatefulWidget {
  const EintragSeite({super.key, required this.dienst, this.zustand, this.nurLesen = false});
  final TresorDienst dienst;
  final EintragZustand? zustand;
  final bool nurLesen;

  @override
  State<EintragSeite> createState() => _EintragSeiteState();
}

class _EintragSeiteState extends State<EintragSeite> {
  late final Eintrag _e = widget.zustand?.eintrag?.kopie() ?? Eintrag();
  late final _titel = TextEditingController(text: _e.titel);
  late final _benutzer = TextEditingController(text: _e.benutzer);
  late final _passwort = TextEditingController(text: _e.passwort);
  late final _url = TextEditingController(text: _e.urls.join('\n'));
  late final _notiz = TextEditingController(text: _e.notiz);
  late final _totp = TextEditingController(text: _e.totp);
  bool _zeigen = false;
  bool _totpZeigen = false;
  bool _arbeitet = false;
  final _form = GlobalKey<FormState>();

  bool get _neu => widget.zustand == null;

  @override
  void dispose() {
    for (final c in [_titel, _benutzer, _passwort, _url, _notiz, _totp]) {
      c.dispose();
    }
    super.dispose();
  }

  Future<void> _speichern() async {
    if (!_form.currentState!.validate()) return;
    _e
      ..titel = _titel.text.trim()
      ..benutzer = _benutzer.text.trim()
      ..passwort = _passwort.text
      ..urls = _url.text.split('\n').map((s) => s.trim()).where((s) => s.isNotEmpty).toList()
      ..notiz = _notiz.text
      ..totp = _totp.text.trim();
    setState(() => _arbeitet = true);
    try {
      final r = await widget.dienst.speichern(widget.zustand, _e);
      if (!mounted) return;
      if (r == Gespeichert.alsKopie) {
        await showDialog<void>(context: context, builder: (c) => AlertDialog(
          title: const Text('Gleichzeitig geändert'),
          content: const Text('Jemand hat diesen Eintrag in der Zwischenzeit geändert. Damit nichts verloren geht, '
              'ist Ihre Fassung als «Konflikt-Kopie» gespeichert. Vergleichen Sie beide und löschen Sie die überzählige.'),
          actions: [FilledButton(onPressed: () => Navigator.pop(c), child: const Text('Verstanden'))],
        ));
      } else {
        zeigeMeldung(context, 'Gespeichert.');
      }
      if (mounted) Navigator.pop(context);
    } catch (e) {
      if (mounted) zeigeMeldung(context, TresorDienst.fehlerText(e), fehler: true);
    } finally {
      if (mounted) setState(() => _arbeitet = false);
    }
  }

  Future<void> _loeschen() async {
    if (!await frage(context, 'In den Papierkorb?', '«${_e.titel}» kommt in den Papierkorb. Sie können ihn dort wiederherstellen.',
        ja: 'In den Papierkorb', gefaehrlich: true)) {
      return;
    }
    try {
      await widget.dienst.inPapierkorb(widget.zustand!);
      if (mounted) Navigator.pop(context);
    } on AntwortFehler catch (f) {
      if (f.status == 409) {
        await widget.dienst.neuLaden();
        if (mounted) zeigeMeldung(context, 'Der Eintrag wurde inzwischen geändert. Bitte nochmals ansehen.', fehler: true);
        if (mounted) Navigator.pop(context);
      } else if (mounted) {
        zeigeMeldung(context, TresorDienst.fehlerText(f), fehler: true);
      }
    }
  }

  /// QR-Code der Zwei-Faktor-Einrichtung lesen (Android: Kamera; Computer und
  /// Browser: Bild wählen oder otpauth-Adresse einfügen).
  Future<void> _totpScannen() async {
    final w = await codeScannen(
      context,
      titel: 'QR-Code für Einmalcodes',
      hinweis: scannerMitKamera
          ? 'Den QR-Code aus der Zwei-Faktor-Einrichtung des Dienstes in den Rahmen halten.'
          : 'Die otpauth://-Adresse oder das Geheimnis einfügen – oder den QR-Code aus einem Bildschirmfoto lesen.',
      pruefen: Totp.pruefen,
    );
    if (w == null || !mounted) return;
    final t = Totp.versuchen(w);
    setState(() {
      _totp.text = w.trim();
      // Titel und Benutzername aus der Adresse, wenn noch leer
      if (t != null && _titel.text.trim().isEmpty && t.aussteller.isNotEmpty) _titel.text = t.aussteller;
      if (t != null && _benutzer.text.trim().isEmpty && t.konto.isNotEmpty) _benutzer.text = t.konto;
    });
    zeigeMeldung(context, 'Einmalcodes eingerichtet. Speichern nicht vergessen.');
  }

  Future<void> _erzeugen() async {
    final p = await generatorZeigen(context, sodiumZufall(widget.dienst.krypto), uebernehmen: true);
    if (p == null || !mounted) return;
    setState(() {
      _passwort.text = p;
      _zeigen = true;
    });
  }

  @override
  Widget build(BuildContext context) {
    final z = widget.zustand;
    final totp = Totp.versuchen(_totp.text);
    return Scaffold(
      appBar: AppBar(
        title: Text(_neu ? 'Neuer Eintrag' : _e.titel.isEmpty ? 'Eintrag' : _e.titel),
        actions: [
          if (!_neu)
            IconButton(
              key: const Key('eintrag-fassungen'),
              tooltip: 'Frühere Fassungen',
              icon: const Icon(Icons.history),
              onPressed: () async {
                if (await fassungenZeigen(context, widget.dienst, widget.zustand!) && context.mounted) Navigator.pop(context);
              },
            ),
          if (!_neu && !widget.nurLesen) IconButton(tooltip: 'In den Papierkorb', icon: const Icon(Icons.delete_outline), onPressed: _loeschen),
        ],
      ),
      body: Form(
        key: _form,
        child: ListView(padding: const EdgeInsets.all(16), children: [
          Center(child: ConstrainedBox(constraints: const BoxConstraints(maxWidth: 640), child: Column(children: [
            TextFormField(
              key: const Key('feld-titel'),
              readOnly: widget.nurLesen,
              controller: _titel,
              autofocus: _neu,
              decoration: const InputDecoration(labelText: 'Titel', hintText: 'z. B. Bank, E-Mail, WLAN'),
              validator: (v) => (v ?? '').trim().isEmpty ? 'Bitte einen Titel angeben.' : null,
            ),
            const SizedBox(height: 12),
            TextFormField(
              key: const Key('feld-benutzer'),
              readOnly: widget.nurLesen,
              controller: _benutzer,
              autocorrect: false,
              decoration: InputDecoration(
                labelText: 'Benutzername',
                suffixIcon: IconButton(tooltip: 'Benutzername kopieren', icon: const Icon(Icons.copy),
                    onPressed: () => kopieren(context, _benutzer.text, 'Benutzername')),
              ),
            ),
            const SizedBox(height: 12),
            TextFormField(
              key: const Key('feld-passwort'),
              readOnly: widget.nurLesen,
              controller: _passwort,
              obscureText: !_zeigen,
              autocorrect: false,
              enableSuggestions: false,
              onChanged: (_) => setState(() {}),
              style: const TextStyle(fontFamily: 'monospace'),
              decoration: InputDecoration(
                labelText: 'Passwort',
                suffixIcon: Row(mainAxisSize: MainAxisSize.min, children: [
                  IconButton(tooltip: _zeigen ? 'Verbergen' : 'Zeigen', icon: Icon(_zeigen ? Icons.visibility_off : Icons.visibility),
                      onPressed: () => setState(() => _zeigen = !_zeigen)),
                  if (!widget.nurLesen)
                    IconButton(key: const Key('passwort-erzeugen'), tooltip: 'Neues Passwort erzeugen', icon: const Icon(Icons.casino_outlined), onPressed: _erzeugen),
                  IconButton(tooltip: 'Passwort kopieren', icon: const Icon(Icons.copy),
                      onPressed: () => kopieren(context, _passwort.text, 'Passwort')),
                ]),
              ),
            ),
            if (!widget.nurLesen && _passwort.text.isNotEmpty)
              Padding(
                padding: const EdgeInsets.fromLTRB(12, 6, 12, 0),
                child: StaerkeAnzeige(passwort: _passwort.text, eigene: [_titel.text, _benutzer.text, _url.text]),
              ),
            if (!widget.nurLesen || _totp.text.isNotEmpty) ...[
              const SizedBox(height: 12),
              TextFormField(
                key: const Key('feld-totp'),
                readOnly: widget.nurLesen,
                controller: _totp,
                obscureText: !_totpZeigen,
                autocorrect: false,
                enableSuggestions: false,
                onChanged: (_) => setState(() {}),
                validator: (v) => Totp.pruefen(v ?? ''),
                autovalidateMode: AutovalidateMode.onUserInteraction,
                decoration: InputDecoration(
                  labelText: 'Einmalcodes (TOTP)',
                  hintText: 'otpauth://totp/… oder Geheimnis (Base32)',
                  helperText: _totp.text.isEmpty && !widget.nurLesen ? 'Für die Zwei-Faktor-Anmeldung: QR-Code scannen oder Geheimnis einfügen.' : null,
                  suffixIcon: Row(mainAxisSize: MainAxisSize.min, children: [
                    if (_totp.text.isNotEmpty)
                      IconButton(tooltip: _totpZeigen ? 'Verbergen' : 'Zeigen', icon: Icon(_totpZeigen ? Icons.visibility_off : Icons.visibility),
                          onPressed: () => setState(() => _totpZeigen = !_totpZeigen)),
                    if (!widget.nurLesen)
                      IconButton(key: const Key('totp-scannen'), tooltip: 'QR-Code lesen', icon: const Icon(Icons.qr_code_scanner), onPressed: _totpScannen),
                  ]),
                ),
              ),
              if (totp != null) ...[
                const SizedBox(height: 8),
                TotpAnzeige(key: ValueKey(_totp.text), totp: totp),
              ],
            ],
            const SizedBox(height: 12),
            TextFormField(
              key: const Key('feld-url'),
              readOnly: widget.nurLesen,
              controller: _url,
              minLines: 1,
              maxLines: 4,
              autocorrect: false,
              keyboardType: TextInputType.url,
              decoration: const InputDecoration(labelText: 'Adresse(n)', hintText: 'https://… (eine pro Zeile)'),
            ),
            const SizedBox(height: 12),
            TextFormField(
              key: const Key('feld-notiz'),
              readOnly: widget.nurLesen,
              controller: _notiz,
              minLines: 3,
              maxLines: 10,
              decoration: const InputDecoration(labelText: 'Notiz', alignLabelWithHint: true),
            ),
            PasskeysAbschnitt(eintrag: _e, nurLesen: widget.nurLesen, geaendert: () => setState(() {})),
            const SizedBox(height: 20),
            if (widget.nurLesen)
              const Hinweis('Sie haben in diesem Tresor die Rolle «Lesen» und können nichts ändern.')
            else Align(
              alignment: Alignment.centerRight,
              child: FilledButton.icon(
                key: const Key('speichern'),
                onPressed: _arbeitet ? null : _speichern,
                icon: const Icon(Icons.save_outlined),
                label: const Text('Speichern'),
              ),
            ),
            if (z != null) ...[
              AnhaengeAbschnitt(dienst: widget.dienst, zustand: z, nurLesen: widget.nurLesen),
              const SizedBox(height: 20),
              Text('Geändert ${datumZeit(z.geaendert)} · Version ${z.version}', style: Theme.of(context).textTheme.bodySmall),
            ] else if (!widget.nurLesen) ...[
              const SizedBox(height: 16),
              Text('Dateien anhängen können Sie nach dem ersten Speichern.', style: Theme.of(context).textTheme.bodySmall),
            ],
            if (_e.verlauf.isNotEmpty) ...[
              const SizedBox(height: 20),
              ExpansionTile(
                title: Text('Frühere Passwörter (${_e.verlauf.length})'),
                children: [
                  for (final v in _e.verlauf)
                    ListTile(
                      dense: true,
                      title: Text(_zeigen ? v.passwort : '••••••••', style: const TextStyle(fontFamily: 'monospace')),
                      subtitle: Text('gültig bis ${datumZeit(v.bis.toLocal())}'),
                      trailing: IconButton(icon: const Icon(Icons.copy), tooltip: 'Kopieren',
                          onPressed: () => kopieren(context, v.passwort, 'Früheres Passwort')),
                    ),
                ],
              ),
            ],
          ])))
        ]),
      ),
    );
  }
}
