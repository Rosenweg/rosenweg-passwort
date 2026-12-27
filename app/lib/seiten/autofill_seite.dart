// SPDX-License-Identifier: GPL-3.0-or-later
//
// Seite für das Ausfüllen in anderen Apps (Autofill): entsperren, Eintrag wählen
// bzw. neuen Login speichern. Gestartet vom Autofill-Dienst (eigener Einstieg
// autofillMain in main.dart, AutofillActivity mit FLAG_SECURE).
import 'package:material_ui/material_ui.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import '../dienste/autofill_abgleich.dart';
import '../dienste/autofill_ablauf.dart';
import '../dienste/tresor_dienst.dart';

class AutofillApp extends StatelessWidget {
  const AutofillApp({super.key, required this.ablauf});
  final AutofillAblauf ablauf;

  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'Rosenweg Passwort',
    debugShowCheckedModeBanner: false,
    theme: rosenwegThema(Brightness.light),
    darkTheme: rosenwegThema(Brightness.dark),
    locale: const Locale('de', 'CH'),
    supportedLocales: const [Locale('de', 'CH'), Locale('de')],
    localizationsDelegates: GlobalMaterialLocalizations.delegates,
    home: AutofillSeite(key: ObjectKey(ablauf), ablauf: ablauf),
  );
}

class AutofillSeite extends StatefulWidget {
  const AutofillSeite({super.key, required this.ablauf, this.mitLebenslauf = true});
  final AutofillAblauf ablauf;

  /// Seite verlassen = abbrechen (in Widget-Tests aus).
  final bool mitLebenslauf;

  @override
  State<AutofillSeite> createState() => _AutofillSeiteState();
}

class _AutofillSeiteState extends State<AutofillSeite> {
  AppLifecycleListener? _leben;
  final _titel = TextEditingController();
  final _pin = TextEditingController();
  String? _tresorId;
  bool _aktualisieren = true;
  bool _arbeitet = false;

  AutofillAblauf get a => widget.ablauf;

  @override
  void initState() {
    super.initState();
    a.addListener(_geaendert);
    // Wer die Seite verlässt (ausser für die Abfrage der Bildschirmsperre), bricht ab.
    if (widget.mitLebenslauf) {
      _leben = AppLifecycleListener(onHide: () {
        if (!a.dienst.abfrageLaeuft && a.phase != AutofillPhase.laden) a.abbrechen();
      });
    }
    if (a.phase == AutofillPhase.laden) WidgetsBinding.instance.addPostFrameCallback((_) => a.starten());
  }

  @override
  void dispose() {
    a.removeListener(_geaendert);
    _leben?.dispose();
    _titel.dispose();
    _pin.dispose();
    super.dispose();
  }

  void _geaendert() {
    if (a.phase == AutofillPhase.speichern && _tresorId == null) {
      final b = a.bestehend;
      _tresorId = b?.quelle.tresorId ?? a.tresore.first.id;
      final h = a.anfrage!.herkunft;
      _titel.text = b?.eintrag.titel ?? (h.web ? ohneWww(h.domain!) : h.anzeige);
    }
    if (mounted) setState(() {});
  }

  Future<void> _los(Future<void> Function() f) async {
    setState(() => _arbeitet = true);
    try {
      await f();
    } finally {
      if (mounted) setState(() => _arbeitet = false);
    }
  }

  String get _wo {
    final h = a.anfrage?.herkunft;
    if (h == null) return '';
    return h.web ? '${h.domain}${h.browser != null ? ' (${h.browser})' : ''}' : h.anzeige;
  }

  @override
  Widget build(BuildContext context) => Listener(
    behavior: HitTestBehavior.translucent,
    onPointerDown: (_) => a.bedient(),
    child: Scaffold(
      appBar: AppBar(
        title: Text(switch (a.anfrage?.modus) {
          AutofillModus.speichern => 'Login speichern',
          AutofillModus.einmalcode => 'Einmalcode ausfüllen',
          _ => 'Ausfüllen',
        }),
        leading: IconButton(key: const Key('autofill-schliessen'), tooltip: 'Schliessen', icon: const Icon(Icons.close), onPressed: a.abbrechen),
      ),
      body: SafeArea(child: _inhalt(context)),
    ),
  );

  Widget _inhalt(BuildContext context) => switch (a.phase) {
    AutofillPhase.laden || AutofillPhase.fertig => const LadeAnzeige(text: 'Rosenweg Passwort …'),
    AutofillPhase.abgemeldet => _hinweis(
        Icons.login,
        'Öffnen Sie zuerst die App Rosenweg Passwort, melden Sie sich an und entsperren Sie Ihren Tresor einmal. '
            'Danach können Sie hier ausfüllen.',
      ),
    AutofillPhase.ohneGeraet => _hinweis(
        Icons.phonelink_lock,
        [
          if (a.meldung != null) a.meldung!,
          if (a.mitPin)
            'Ausfüllen geht auf diesem geteilten Telefon erst, wenn Sie hier Ihre PIN eingerichtet haben. '
                'Öffnen und entsperren Sie die App und richten Sie die PIN aus Rosenweg Gerät ein.'
          else
            'Ausfüllen geht nur, wenn dieses Handy Ihren Tresor mit der Bildschirmsperre entsperrt. '
                'Öffnen und entsperren Sie die App und bejahen Sie «Das ist mein persönliches Handy».',
        ].join('\n\n'),
      ),
    AutofillPhase.entsperren => _entsperren(),
    AutofillPhase.auswahl => _auswahl(),
    AutofillPhase.speichern => _speichern(),
    AutofillPhase.fehler => FehlerAnzeige(text: a.meldung ?? 'Unbekannter Fehler'),
  };

  Widget _hinweis(IconData symbol, String text) => ListView(padding: const EdgeInsets.all(24), children: [
    Icon(symbol, size: 48),
    const SizedBox(height: 16),
    Text(text, textAlign: TextAlign.center),
    const SizedBox(height: 24),
    Center(child: FilledButton(onPressed: a.abbrechen, child: const Text('Schliessen'))),
  ]);

  Future<void> _mitPin() async {
    final p = _pin.text.trim();
    _pin.clear();
    await _los(() => a.entsperren(pin: p));
  }

  /// Geteiltes Telefon: PIN der angemeldeten Person.
  Widget _pinEntsperren() => ListView(padding: const EdgeInsets.all(24), children: [
    const Icon(Icons.pin_outlined, size: 48),
    const SizedBox(height: 16),
    Text('Für $_wo', textAlign: TextAlign.center, style: Theme.of(context).textTheme.titleMedium),
    const SizedBox(height: 8),
    Text('Angemeldet: ${a.dienst.nutzerName}', textAlign: TextAlign.center),
    if (a.meldung != null) ...[const SizedBox(height: 16), Hinweis(a.meldung!, art: HinweisArt.warnung)],
    if (!a.dienst.pinGesperrt) ...[
      const SizedBox(height: 16),
      TextField(
        key: const Key('autofill-pin'),
        controller: _pin,
        autofocus: true,
        obscureText: true,
        keyboardType: TextInputType.number,
        maxLength: 12,
        decoration: const InputDecoration(labelText: 'PIN aus Rosenweg Gerät', counterText: ''),
        onSubmitted: (_) => _arbeitet ? null : _mitPin(),
      ),
      const SizedBox(height: 16),
      Center(
        child: FilledButton.icon(
          key: const Key('autofill-entsperren'),
          onPressed: _arbeitet ? null : _mitPin,
          icon: const Icon(Icons.lock_open),
          label: const Text('Entsperren'),
        ),
      ),
    ],
  ]);

  Widget _entsperren() => a.mitPin ? _pinEntsperren() : ListView(padding: const EdgeInsets.all(24), children: [
    const Icon(Icons.fingerprint, size: 48),
    const SizedBox(height: 16),
    Text('Für $_wo', textAlign: TextAlign.center, style: Theme.of(context).textTheme.titleMedium),
    const SizedBox(height: 8),
    Text(a.meldung ?? 'Bestätigen Sie mit Fingerabdruck, Gesicht oder der PIN Ihres Handys.', textAlign: TextAlign.center),
    if (a.meldung != null) ...[
      const SizedBox(height: 24),
      Center(
        child: FilledButton.icon(
          key: const Key('autofill-entsperren'),
          onPressed: _arbeitet ? null : () => _los(a.entsperren),
          icon: const Icon(Icons.lock_open),
          label: const Text('Entsperren'),
        ),
      ),
    ],
  ]);

  Widget _auswahl() {
    final t = a.treffer;
    final code = a.anfrage?.modus == AutofillModus.einmalcode;
    return ListView(children: [
      Padding(
        padding: const EdgeInsets.fromLTRB(16, 16, 16, 8),
        child: Text(
            t.isEmpty
                ? (code ? 'Kein Eintrag mit Einmalcode für $_wo.' : 'Kein passender Eintrag für $_wo.')
                : (code ? 'Einmalcode für $_wo' : 'Einträge für $_wo'),
            style: Theme.of(context).textTheme.titleMedium),
      ),
      if (t.isEmpty && code)
        const Padding(
          padding: EdgeInsets.symmetric(horizontal: 16),
          child: Text('Vorgeschlagen werden nur Einträge mit Einmalcodes (TOTP), die zur Adresse bzw. App passen. '
              'Richten Sie die Einmalcodes in der App Rosenweg Passwort beim Eintrag ein.'),
        )
      else if (t.isEmpty)
        const Padding(
          padding: EdgeInsets.symmetric(horizontal: 16),
          child: Text('Vorgeschlagen wird nur, was zur Adresse bzw. App passt (Schutz vor Phishing). Tragen Sie die Adresse '
              'oder die App in der App Rosenweg Passwort beim Eintrag ein, oder speichern Sie den Login nach dem Anmelden.'),
        ),
      for (final x in t)
        ListTile(
          key: Key('treffer-${x.quelle.zustand.id}'),
          leading: Icon(x.zuordnung.warnung ? Icons.warning_amber : Icons.key, color: x.zuordnung.warnung ? Theme.of(context).colorScheme.error : null),
          title: Text(x.eintrag.titel.isEmpty ? '(ohne Titel)' : x.eintrag.titel),
          subtitle: Text([
            eintragText(x.eintrag),
            x.quelle.tresorName,
            if (x.zuordnung.warnung) '${x.zuordnung.text} – prüfen Sie, ob das wirklich die richtige App ist.',
          ].join(' · ')),
          onTap: _arbeitet ? null : () => _waehlen(x),
        ),
    ]);
  }

  Future<void> _waehlen(Treffer x) async {
    if (x.zuordnung.warnung) {
      final ok = await frage(
        context,
        'Wirklich ausfüllen?',
        '«${x.eintrag.titel}» ist dieser App nur über den Paketnamen (${a.anfrage!.herkunft.paket}) zugeordnet. '
            'Eine nachgebaute App mit gleichem Namen liesse sich nicht unterscheiden. Ausfüllen, wenn Sie die App '
            'aus einem vertrauenswürdigen App-Store haben.',
        ja: 'Ausfüllen',
      );
      if (!ok) return;
    }
    await _los(() => a.waehlen(x));
  }

  Widget _speichern() {
    final an = a.anfrage!;
    final b = a.bestehend;
    final aktualisieren = b != null && _aktualisieren && b.quelle.tresorId == _tresorId;
    return ListView(padding: const EdgeInsets.all(16), children: [
      Text('Login für $_wo', style: Theme.of(context).textTheme.titleMedium),
      const SizedBox(height: 8),
      Text('Benutzer: ${an.benutzer.isEmpty ? '(leer)' : an.benutzer}'),
      const Text('Passwort: ••••••••'),
      const SizedBox(height: 16),
      if (b != null)
        SwitchListTile(
          key: const Key('autofill-aktualisieren'),
          contentPadding: EdgeInsets.zero,
          title: Text('Passwort von «${b.eintrag.titel}» aktualisieren'),
          subtitle: Text('${b.quelle.tresorName}; das bisherige Passwort bleibt im Verlauf.'),
          value: _aktualisieren,
          onChanged: (v) => setState(() {
            _aktualisieren = v;
            if (v) _tresorId = b.quelle.tresorId;
          }),
        ),
      if (!aktualisieren) ...[
        TextField(key: const Key('autofill-titel'), controller: _titel, decoration: const InputDecoration(labelText: 'Titel')),
        const SizedBox(height: 16),
        DropdownButtonFormField<String>(
          key: const Key('autofill-tresor'),
          initialValue: _tresorId,
          decoration: const InputDecoration(labelText: 'Tresor'),
          items: [for (final t in a.tresore) DropdownMenuItem(value: t.id, child: Text(t.anzeigeName))],
          onChanged: (v) => setState(() {
            _tresorId = v;
            if (b != null && v != b.quelle.tresorId) _aktualisieren = false;
          }),
        ),
      ],
      if (a.meldung != null) ...[const SizedBox(height: 12), Text(a.meldung!, style: TextStyle(color: Theme.of(context).colorScheme.error))],
      const SizedBox(height: 24),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        TextButton(onPressed: _arbeitet ? null : a.abbrechen, child: const Text('Nicht speichern')),
        const SizedBox(width: 8),
        FilledButton(
          key: const Key('autofill-speichern'),
          onPressed: _arbeitet || _tresorId == null
              ? null
              : () => _los(() => a.speichern(tresorId: _tresorId!, titel: _titel.text, aktualisieren: aktualisieren)),
          child: Text(aktualisieren ? 'Aktualisieren' : 'Speichern'),
        ),
      ]),
    ]);
  }
}

/// Fehler beim Start der Seite (z. B. Server nicht erreichbar).
class AutofillFehlerApp extends StatelessWidget {
  const AutofillFehlerApp({super.key, required this.fehler, required this.schliessen});
  final Object fehler;
  final VoidCallback schliessen;

  @override
  Widget build(BuildContext context) => MaterialApp(
    debugShowCheckedModeBanner: false,
    theme: rosenwegThema(Brightness.light),
    darkTheme: rosenwegThema(Brightness.dark),
    home: Scaffold(
      appBar: AppBar(title: const Text('Ausfüllen'), leading: IconButton(icon: const Icon(Icons.close), onPressed: schliessen)),
      body: FehlerAnzeige(text: 'Rosenweg Passwort konnte nicht starten. Ist der Server erreichbar?', details: TresorDienst.fehlerText(fehler)),
    ),
  );
}
