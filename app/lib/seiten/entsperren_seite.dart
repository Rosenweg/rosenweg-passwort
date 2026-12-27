// SPDX-License-Identifier: GPL-3.0-or-later
import 'dart:async';

import 'package:material_ui/material_ui.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import '../dienste/app_schluessel.dart';
import '../dienste/passkey.dart';
import '../dienste/tresor_dienst.dart';
import 'anmelden_seite.dart';

class EntsperrenSeite extends StatefulWidget {
  const EntsperrenSeite({super.key, required this.dienst});
  final TresorDienst dienst;

  @override
  State<EntsperrenSeite> createState() => _EntsperrenSeiteState();
}

class _EntsperrenSeiteState extends State<EntsperrenSeite> {
  bool _mitCode = false;
  bool _arbeitet = false;
  String? _fehler;
  final _code = TextEditingController();
  final _pin = TextEditingController();
  Timer? _freigabeTimer;
  bool _prueft = false;
  AppLifecycleListener? _leben;

  TresorDienst get d => widget.dienst;

  @override
  void initState() {
    super.initState();
    if (d.neueFreigabe != null) _freigabeBeobachten();
    // App: gleich nach der Bildschirmsperre fragen – beim Öffnen und wenn die
    // App wieder in den Vordergrund kommt.
    if (d.appSchluessel != null) {
      _leben = AppLifecycleListener(
        onShow: _vonSelbst,
        // Erst nach echtem Verlassen der App wieder von selbst fragen (nicht, weil
        // die Abfrage selbst die App kurz verdeckt hat, und nicht nach «Abbrechen»).
        onHide: () => _vonSelbstErlaubt = _vonSelbstErlaubt || !d.abfrageLaeuft,
      );
      WidgetsBinding.instance.addPostFrameCallback((_) => _vonSelbst());
    }
  }

  @override
  void dispose() {
    _freigabeTimer?.cancel();
    d.freigabeSignal.removeListener(_freigabeNachsehen);
    _leben?.dispose();
    _code.dispose();
    _pin.dispose();
    super.dispose();
  }

  bool _vonSelbstErlaubt = true;

  void _vonSelbst() {
    if (!mounted || !_vonSelbstErlaubt || _arbeitet || _mitCode || !d.appEntsperrenMoeglich || d.neueFreigabe != null) return;
    if (d.phase != AppPhase.gesperrt) return;
    _vonSelbstErlaubt = false;
    _los(d.mitAppEntsperren);
  }

  /// Neues Gerät: Anfrage stellen und alle 2 Sekunden nachsehen.
  Future<void> _freigabeStarten() => _los(() async {
    await d.freigabeStarten();
    _freigabeBeobachten();
  });

  /// Neues Gerät: alle 2 s nachsehen; mit Signal-Strom alle 10 s und sofort bei
  /// jedem Signal zur Freigabe.
  void _freigabeBeobachten() {
    _freigabeTimer?.cancel();
    d.freigabeSignal.removeListener(_freigabeNachsehen);
    d.freigabeSignal.addListener(_freigabeNachsehen);
    var takt = 0;
    _freigabeTimer = Timer.periodic(const Duration(seconds: 2), (_) {
      if (d.signaleLive && ++takt % 5 != 0) return;
      _freigabeNachsehen();
    });
  }

  void _freigabeNachsehen() => unawaited(_freigabeNachsehenJetzt());

  Future<void> _freigabeNachsehenJetzt() async {
    if (_prueft) return;
    if (d.neueFreigabe == null) {
      _freigabeTimer?.cancel();
      if (mounted) setState(() {});
      return;
    }
    _prueft = true;
    try {
      await d.freigabePruefen();
      if (mounted && _fehler != null) setState(() => _fehler = null);
    } catch (e) {
      if (mounted) setState(() => _fehler = TresorDienst.fehlerText(e));
    } finally {
      _prueft = false;
    }
  }

  Future<void> _freigabeAbbrechen() async {
    _freigabeTimer?.cancel();
    await d.freigabeAbbrechen();
    if (mounted) setState(() {});
  }

  Future<void> _los(Future<void> Function() f) async {
    setState(() {
      _arbeitet = true;
      _fehler = null;
    });
    await Future<void>.delayed(const Duration(milliseconds: 50));
    try {
      await f();
    } on FormatFehler catch (e) {
      _fehler = e.meldung;
    } on KryptoFehler catch (e) {
      _fehler = e.meldung.startsWith('Der') ? e.meldung : 'Entsperren fehlgeschlagen.';
    } on PasskeyFehler catch (e) {
      _fehler = e.meldung;
    } on PinFalsch catch (e) {
      _fehler = TresorDienst.fehlerText(e);
      _pin.clear();
    } on PinGesperrt catch (e) {
      _fehler = TresorDienst.fehlerText(e);
      _pin.clear();
    } on AppSchluesselAbgebrochen {
      // Person hat die Abfrage der Bildschirmsperre abgebrochen: Knopf bleibt
    } catch (e) {
      _fehler = TresorDienst.fehlerText(e);
    }
    if (mounted) setState(() => _arbeitet = false);
  }

  /// Neues Gerät wartet auf die Freigabe durch ein offenes Gerät.
  List<Widget> _freigabe() {
    final f = d.neueFreigabe!;
    final code = f.code;
    return [
      if (code == null) ...[
        Text('Öffnen Sie Rosenweg Passwort auf einem Gerät, auf dem Ihr Tresor offen ist. Dort erscheint '
            '«Neues Gerät möchte entsperrt werden». Die Anfrage gilt bis ${f.ablauf.hour.toString().padLeft(2, '0')}:'
            '${f.ablauf.minute.toString().padLeft(2, '0')} Uhr.'),
        const SizedBox(height: 24),
        const Center(child: CircularProgressIndicator()),
      ] else ...[
        const Text('Vergleichen Sie diesen Prüfcode mit dem Code auf dem anderen Gerät. Stimmt er überein, bestätigen Sie ihn dort.'),
        const SizedBox(height: 16),
        Semantics(
          label: 'Prüfcode ${code.split('').join(' ')}',
          child: ExcludeSemantics(
            child: SelectableText(code, key: const Key('freigabe-code'), textAlign: TextAlign.center,
                style: const TextStyle(fontFamily: 'monospace', fontSize: 32, fontWeight: FontWeight.bold, letterSpacing: 4)),
          ),
        ),
        const SizedBox(height: 16),
        const Text('Wartet auf die Bestätigung …', textAlign: TextAlign.center),
      ],
      if (_fehler != null) ...[const SizedBox(height: 16), Hinweis(_fehler!, art: HinweisArt.fehler)],
      const SizedBox(height: 24),
      TextButton(key: const Key('freigabe-abbrechen'), onPressed: _freigabeAbbrechen, child: const Text('Abbrechen')),
    ];
  }

  /// F1: Freigabe erhalten – erst den eigenen Prüfcode mit dem anderen Gerät vergleichen.
  List<Widget> _freigabeVergleich(String code) => [
    const Text('Die Freigabe ist angekommen. Vergleichen Sie jetzt noch Ihren Prüfcode: Das andere Gerät zeigt nach dem '
        'Freigeben denselben Code (sonst dort unter «Einstellungen» → «Mein Prüfcode»).'),
    const SizedBox(height: 16),
    Semantics(
      label: 'Prüfcode: $code',
      child: ExcludeSemantics(
        child: SelectableText(code, key: const Key('freigabe-kontocode'), textAlign: TextAlign.center,
            style: const TextStyle(fontFamily: 'monospace', fontSize: 20, fontWeight: FontWeight.bold, letterSpacing: 1)),
      ),
    ),
    const SizedBox(height: 16),
    const Hinweis('Stimmen die Codes nicht überein, nicht bestätigen: Dann wäre das nicht Ihr Konto. Bis Sie bestätigen, '
        'speichert dieses Gerät nichts.', art: HinweisArt.warnung),
    if (_fehler != null) ...[const SizedBox(height: 16), Hinweis(_fehler!, art: HinweisArt.fehler)],
    const SizedBox(height: 24),
    FilledButton(
      key: const Key('freigabe-kontocode-stimmt'),
      onPressed: _arbeitet ? null : () => _los(d.freigabeKontoBestaetigen),
      child: const Text('Prüfcode stimmt überein'),
    ),
    const SizedBox(height: 8),
    TextButton(
      key: const Key('freigabe-kontocode-anders'),
      onPressed: _arbeitet ? null : () => setState(d.freigabeKontoVerwerfen),
      child: const Text('Stimmt nicht überein'),
    ),
  ];

  @override
  Widget build(BuildContext context) {
    if (d.freigabeVergleich case final code?) {
      return Karte(titel: 'Prüfcode vergleichen', kinder: _freigabeVergleich(code));
    }
    if (d.neueFreigabe != null) {
      return Karte(titel: 'Neues Gerät freigeben', kinder: _freigabe());
    }
    final passkey = d.passkeyGeraete.isNotEmpty && d.passkeys.verfuegbar;
    final konto = d.kontoEntsperrenMoeglich;
    final app = d.appEntsperrenMoeglich;
    final pin = d.pinEntsperrenMoeglich;
    final code = _mitCode || (!passkey && !konto && !app && !pin);
    final w = d.worte;
    final geteilt = d.geteiltesTelefon;
    return Karte(titel: 'Tresor gesperrt', kinder: [
      Text(geteilt ? 'Angemeldet als ${d.nutzerName} (über Rosenweg Gerät).' : 'Angemeldet als ${d.nutzerName}.', textAlign: TextAlign.center),
      const SizedBox(height: 24),
      if (d.geraetHinweis != null) ...[Hinweis(d.geraetHinweis!), const SizedBox(height: 16)],
      if (d.kontoMeldung != null) ...[Hinweis(d.kontoMeldung!, art: HinweisArt.warnung), const SizedBox(height: 16)],
      if (d.freigabeMeldung != null) ...[Hinweis(d.freigabeMeldung!, art: HinweisArt.warnung), const SizedBox(height: 16)],
      if (pin && !code && d.pinGesperrt) ...[
        const Hinweis('Zu viele falsche PINs. Melden Sie sich einmal mit Ihrem Rosenweg-Konto an, dann gilt Ihre PIN wieder.',
            art: HinweisArt.warnung),
        const SizedBox(height: 16),
        FilledButton.icon(
          key: const Key('pin-freigeben'),
          onPressed: _arbeitet ? null : () => _los(d.pinFreigeben),
          icon: const Icon(Icons.account_circle_outlined),
          label: const Text('Mit Rosenweg-Konto freigeben'),
        ),
        if (d.anmeldungLaeuft)
          TextButton(onPressed: d.anmeldungAbbrechen, child: const Text('Anmeldung im Browser abbrechen')),
        TextButton(onPressed: () => setState(() => _mitCode = true), child: const Text('Wiederherstellungscode verwenden')),
      ],
      if (pin && !code && !d.pinGesperrt) ...[
        TextField(
          key: const Key('pin-eingabe'),
          controller: _pin,
          autofocus: true,
          obscureText: true,
          keyboardType: TextInputType.number,
          autocorrect: false,
          enableSuggestions: false,
          maxLength: 12,
          decoration: const InputDecoration(labelText: 'PIN', helperText: 'Ihre persönliche PIN aus Rosenweg Gerät', counterText: ''),
          onSubmitted: (_) => _los(() => d.mitPinEntsperren(_pin.text.trim())),
        ),
        const SizedBox(height: 16),
        FilledButton.icon(
          key: const Key('mit-pin'),
          onPressed: _arbeitet ? null : () => _los(() => d.mitPinEntsperren(_pin.text.trim())),
          icon: const Icon(Icons.pin_outlined),
          label: Text(_arbeitet ? 'Wird geprüft …' : 'Mit PIN entsperren'),
        ),
        TextButton(onPressed: () => setState(() => _mitCode = true), child: const Text('Wiederherstellungscode verwenden')),
      ],
      if (app && !code) ...[
        FilledButton.icon(
          key: const Key('mit-bildschirmsperre'),
          onPressed: _arbeitet ? null : () => _los(d.mitAppEntsperren),
          icon: const Icon(Icons.fingerprint),
          label: Text(w.knopf),
        ),
        Padding(
          padding: const EdgeInsets.only(top: 8, bottom: 8),
          child: Text(w.hinweis, textAlign: TextAlign.center),
        ),
        TextButton(onPressed: () => setState(() => _mitCode = true), child: const Text('Wiederherstellungscode verwenden')),
      ],
      if (konto && !code) ...[
        FilledButton.icon(
          key: const Key('mit-konto'),
          onPressed: _arbeitet ? null : () => _los(d.mitKontoEntsperren),
          icon: const Icon(Icons.account_circle_outlined),
          label: Text(w.knopf),
        ),
        Padding(
          padding: const EdgeInsets.only(top: 8, bottom: 8),
          child: Text(w.hinweis, textAlign: TextAlign.center),
        ),
        if (d.anmeldungLaeuft && d.anmeldung.bleibtInApp)
          TextButton(
            key: const Key('anmeldung-abbrechen'),
            onPressed: d.anmeldungAbbrechen,
            child: const Text('Anmeldung im Browser abbrechen'),
          ),
        if (passkey)
          OutlinedButton.icon(
            key: const Key('mit-passkey'),
            onPressed: _arbeitet ? null : () => _los(d.mitPasskeyEntsperren),
            icon: const Icon(Icons.fingerprint),
            label: const Text('Mit Passkey entsperren'),
          ),
        TextButton(onPressed: () => setState(() => _mitCode = true), child: const Text('Wiederherstellungscode verwenden')),
      ],
      if (passkey && !konto && !code) ...[
        FilledButton.icon(
          key: const Key('mit-passkey'),
          onPressed: _arbeitet ? null : () => _los(d.mitPasskeyEntsperren),
          icon: const Icon(Icons.fingerprint),
          label: const Text('Mit Passkey entsperren'),
        ),
        TextButton(onPressed: () => setState(() => _mitCode = true), child: const Text('Wiederherstellungscode verwenden')),
      ],
      if (code) ...[
        if (geteilt && !pin)
          Padding(
            padding: const EdgeInsets.only(bottom: 12),
            child: Text('Zum ersten Mal auf diesem Telefon? Geben Sie Ihren Wiederherstellungscode ein oder lassen Sie es von einem '
                'Gerät freigeben, auf dem Ihr Tresor offen ist. ${d.pinVorhanden ? 'Danach entsperren Sie hier mit Ihrer PIN aus Rosenweg Gerät.' : 'Legen Sie in Rosenweg Gerät eine PIN fest; dann entsperren Sie hier danach mit ihr.'}'),
          )
        else if (!passkey && !konto && !app && !pin)
          Padding(
            padding: const EdgeInsets.only(bottom: 12),
            child: Text('Neues Gerät? Geben Sie Ihren Wiederherstellungscode ein oder lassen Sie es von einem Gerät freigeben, '
                'auf dem Ihr Tresor offen ist. ${d.geraetHinweis != null ? '' : d.appSchluessel != null ? (d.appSperreVorhanden
                    ? 'Danach entsperren Sie hier ${w.mitSperre}.'
                    : w.computer
                        ? 'Mit ${w.sperre} entsperren Sie danach ohne Code.'
                        : 'Mit einer Bildschirmsperre am Handy entsperren Sie danach mit Fingerabdruck oder PIN.')
                    : 'Danach entsperren Sie hier mit Ihrem Rosenweg-Konto.'}'),
          ),
        TextField(
          key: const Key('code-eingabe'),
          controller: _code,
          autofocus: true,
          autocorrect: false,
          enableSuggestions: false,
          style: const TextStyle(fontFamily: 'monospace', letterSpacing: 1),
          decoration: const InputDecoration(labelText: 'Wiederherstellungscode', hintText: 'XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX'),
          onSubmitted: (_) => _los(() => d.mitCodeEntsperren(_code.text)),
        ),
        const SizedBox(height: 16),
        FilledButton(
          key: const Key('mit-code'),
          onPressed: _arbeitet ? null : () => _los(() => d.mitCodeEntsperren(_code.text)),
          child: Text(_arbeitet ? 'Wird geprüft …' : 'Entsperren'),
        ),
        if (pin)
          TextButton(onPressed: () => setState(() => _mitCode = false), child: const Text('Doch mit PIN'))
        else if (app)
          TextButton(onPressed: () => setState(() => _mitCode = false), child: Text('Doch ${w.mitSperre}'))
        else if (konto)
          TextButton(onPressed: () => setState(() => _mitCode = false), child: const Text('Doch mit Rosenweg-Konto'))
        else if (passkey)
          TextButton(onPressed: () => setState(() => _mitCode = false), child: const Text('Doch mit Passkey')),
      ],
      if (!konto && !app && (!pin || code)) ...[
        const SizedBox(height: 8),
        OutlinedButton.icon(
          key: const Key('freigabe-starten'),
          onPressed: _arbeitet ? null : _freigabeStarten,
          icon: const Icon(Icons.devices_other),
          label: const Text('Von einem anderen Gerät freigeben lassen'),
        ),
      ],
      if (_fehler != null) ...[const SizedBox(height: 16), Hinweis(_fehler!, art: HinweisArt.fehler)],
      const SizedBox(height: 24),
      // Geteiltes Telefon: Zurücksetzen nur auf eigenen Geräten; abmelden in Rosenweg Gerät.
      if (!geteilt) ...[
        TextButton(onPressed: _zuruecksetzen, child: const Text('Code und Passkeys verloren?')),
        TextButton(onPressed: d.abmelden, child: const Text('Abmelden')),
      ],
    ]);
  }

  /// Konto zurücksetzen: neue Schlüssel, neuer Code. Der persönliche Tresor
  /// ist dann verloren; Gruppentresore schaltet ein anderes Mitglied neu frei.
  Future<void> _zuruecksetzen() async {
    final eingabe = TextEditingController();
    final ok = await showDialog<bool>(
      context: context,
      builder: (c) => StatefulBuilder(
        builder: (c, setState) => AlertDialog(
          title: const Text('Konto zurücksetzen?'),
          content: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            const Text('Nur wenn Sie den Wiederherstellungscode UND alle Passkeys verloren haben.'),
            const SizedBox(height: 12),
            const Text('Zuerst melden Sie sich bei authentik nochmals an.'),
            const SizedBox(height: 12),
            const Hinweis('Ihr persönlicher Tresor lässt sich danach nicht mehr öffnen – niemand kann ihn wiederherstellen. '
                'Gruppentresore bekommen Sie zurück, sobald ein anderes Mitglied Sie neu freischaltet.', art: HinweisArt.warnung),
            const SizedBox(height: 12),
            const Hinweis(TresorDienst.zuruecksetzenHinweisVerwaltet),
            const SizedBox(height: 12),
            TextField(
              controller: eingabe,
              decoration: const InputDecoration(labelText: 'Zum Bestätigen ZURÜCKSETZEN eintippen'),
              onChanged: (_) => setState(() {}),
            ),
          ]),
          actions: [
            TextButton(onPressed: () => Navigator.pop(c, false), child: const Text('Abbrechen')),
            FilledButton(
              style: FilledButton.styleFrom(backgroundColor: Theme.of(c).colorScheme.error),
              onPressed: eingabe.text.trim().toUpperCase() == 'ZURÜCKSETZEN' ? () => Navigator.pop(c, true) : null,
              child: const Text('Zurücksetzen'),
            ),
          ],
        ),
      ),
    );
    eingabe.dispose();
    if (ok != true) return;
    try {
      // Zuerst nochmals bei authentik anmelden (der Server verlangt eine frische Anmeldung).
      await d.zuruecksetzenStarten();
    } catch (e) {
      if (mounted) zeigeMeldung(context, TresorDienst.fehlerText(e), fehler: true);
    }
  }
}
