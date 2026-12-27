// SPDX-License-Identifier: GPL-3.0-or-later
//
// Seite des Passkey-Anbieters (Etappe 4c, Android 14+): entsperren, Passkey wählen
// bzw. Eintrag für einen neuen Passkey wählen. Gestartet von Credential Manager
// (Einstieg passkeyMain in main.dart, PasskeyActivity mit FLAG_SECURE).
import 'package:material_ui/material_ui.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import '../dienste/autofill_abgleich.dart';
import '../dienste/passkey_anbieter.dart';
import '../dienste/passkeys_eintrag.dart';
import '../dienste/tresor_dienst.dart';
import '../werkzeuge.dart';

class PasskeyApp extends StatelessWidget {
  const PasskeyApp({super.key, required this.ablauf});
  final PasskeyAblauf ablauf;

  @override
  Widget build(BuildContext context) => MaterialApp(
    title: 'Rosenweg Passwort',
    debugShowCheckedModeBanner: false,
    theme: rosenwegThema(Brightness.light),
    darkTheme: rosenwegThema(Brightness.dark),
    locale: const Locale('de', 'CH'),
    supportedLocales: const [Locale('de', 'CH'), Locale('de')],
    localizationsDelegates: GlobalMaterialLocalizations.delegates,
    home: PasskeySeite(key: ObjectKey(ablauf), ablauf: ablauf),
  );
}

class PasskeySeite extends StatefulWidget {
  const PasskeySeite({super.key, required this.ablauf, this.mitLebenslauf = true});
  final PasskeyAblauf ablauf;

  /// Seite verlassen = abbrechen (in Widget-Tests aus).
  final bool mitLebenslauf;

  @override
  State<PasskeySeite> createState() => _PasskeySeiteState();
}

class _PasskeySeiteState extends State<PasskeySeite> {
  AppLifecycleListener? _leben;
  final _titel = TextEditingController();
  final _pin = TextEditingController();

  /// Erstellen: gewählter Eintrag (Zustands-ID) oder null = neuer Eintrag.
  String? _ziel;
  String? _tresorId;
  bool _vorbereitet = false;
  bool _arbeitet = false;

  PasskeyAblauf get a => widget.ablauf;

  @override
  void initState() {
    super.initState();
    a.addListener(_geaendert);
    if (widget.mitLebenslauf) {
      _leben = AppLifecycleListener(onHide: () {
        if (!a.dienst.abfrageLaeuft && a.phase != PasskeyPhase.laden) a.abbrechen();
      });
    }
    if (a.phase == PasskeyPhase.laden) WidgetsBinding.instance.addPostFrameCallback((_) => a.starten());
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
    if (a.phase == PasskeyPhase.erstellen && !_vorbereitet) {
      _vorbereitet = true;
      _ziel = a.eintraege.firstOrNull?.zustand.id;
      _tresorId = a.tresore.first.id;
      final an = a.anfrage!;
      _titel.text = an.rpName.isNotEmpty ? an.rpName : ohneWww(an.rpId);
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

  String get _wo => a.anfrage?.wo ?? '';

  @override
  Widget build(BuildContext context) => Listener(
    behavior: HitTestBehavior.translucent,
    onPointerDown: (_) => a.bedient(),
    child: Scaffold(
      appBar: AppBar(
        title: Text(a.anfrage?.modus == PasskeyModus.erstellen ? 'Passkey speichern' : 'Mit Passkey anmelden'),
        leading: IconButton(key: const Key('passkey-schliessen'), tooltip: 'Schliessen', icon: const Icon(Icons.close), onPressed: a.abbrechen),
      ),
      body: SafeArea(child: _inhalt(context)),
    ),
  );

  Widget _inhalt(BuildContext context) => switch (a.phase) {
    PasskeyPhase.laden || PasskeyPhase.fertig => const LadeAnzeige(text: 'Rosenweg Passwort …'),
    PasskeyPhase.abgemeldet => _hinweis(
        Icons.login,
        'Öffnen Sie zuerst die App Rosenweg Passwort, melden Sie sich an und entsperren Sie Ihren Tresor einmal. '
            'Danach können Sie hier Passkeys verwenden.',
      ),
    PasskeyPhase.ohneGeraet => _hinweis(
        Icons.phonelink_lock,
        [
          if (a.meldung != null) a.meldung!,
          if (a.mitPin)
            'Passkeys gehen auf diesem geteilten Telefon erst, wenn Sie hier Ihre PIN eingerichtet haben.'
          else
            'Passkeys gehen nur, wenn dieses Handy Ihren Tresor mit der Bildschirmsperre entsperrt. '
                'Öffnen und entsperren Sie die App und bejahen Sie «Das ist mein persönliches Handy».',
        ].join('\n\n'),
      ),
    PasskeyPhase.entsperren => _entsperren(),
    PasskeyPhase.auswahl => _auswahl(),
    PasskeyPhase.erstellen => _erstellen(),
    PasskeyPhase.fehler => FehlerAnzeige(text: a.meldung ?? 'Unbekannter Fehler'),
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

  Widget _entsperren() => ListView(padding: const EdgeInsets.all(24), children: [
    Icon(a.mitPin ? Icons.pin_outlined : Icons.fingerprint, size: 48),
    const SizedBox(height: 16),
    Text('Passkey für ${a.anfrage?.rpId ?? ''}', textAlign: TextAlign.center, style: Theme.of(context).textTheme.titleMedium),
    Text(_wo, textAlign: TextAlign.center),
    const SizedBox(height: 8),
    if (a.mitPin) ...[
      Text('Angemeldet: ${a.dienst.nutzerName}', textAlign: TextAlign.center),
      if (a.meldung != null) ...[const SizedBox(height: 16), Hinweis(a.meldung!, art: HinweisArt.warnung)],
      if (!a.dienst.pinGesperrt) ...[
        const SizedBox(height: 16),
        TextField(
          key: const Key('passkey-pin'),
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
            key: const Key('passkey-entsperren'),
            onPressed: _arbeitet ? null : _mitPin,
            icon: const Icon(Icons.lock_open),
            label: const Text('Entsperren'),
          ),
        ),
      ],
    ] else ...[
      Text(a.meldung ?? 'Bestätigen Sie mit Fingerabdruck, Gesicht oder der PIN Ihres Handys.', textAlign: TextAlign.center),
      if (a.meldung != null) ...[
        const SizedBox(height: 24),
        Center(
          child: FilledButton.icon(
            key: const Key('passkey-entsperren'),
            onPressed: _arbeitet ? null : () => _los(a.entsperren),
            icon: const Icon(Icons.lock_open),
            label: const Text('Entsperren'),
          ),
        ),
      ],
    ],
  ]);

  Widget _auswahl() {
    final t = a.treffer;
    return ListView(children: [
      Padding(
        padding: const EdgeInsets.fromLTRB(16, 16, 16, 8),
        child: Text(t.isEmpty ? 'Kein Passkey für ${a.anfrage!.rpId}.' : 'Passkeys für ${a.anfrage!.rpId}',
            style: Theme.of(context).textTheme.titleMedium),
      ),
      if (t.isEmpty)
        const Padding(
          padding: EdgeInsets.symmetric(horizontal: 16),
          child: Text('In Ihren Tresoren liegt kein Passkey für diese Seite. Melden Sie sich anders an und legen Sie danach in den '
              'Einstellungen der Seite einen Passkey an – Rosenweg Passwort bietet dann an, ihn zu speichern.'),
        ),
      // B-5: Passkeys aus Gruppen- und verwalteten Tresoren nie still; Konto und Tresor prüfen.
      if (ausGemeinsamemTresor(t))
        const Padding(
          key: Key('passkey-gemeinsam'),
          padding: EdgeInsets.fromLTRB(16, 0, 16, 8),
          child: Hinweis('Passkeys aus gemeinsamen Tresoren wählt Rosenweg Passwort nie von selbst: Andere Mitglieder '
              'können dort Passkeys für diese Seite anlegen. Prüfen Sie Konto und Tresor, bevor Sie wählen.', art: HinweisArt.warnung),
        ),
      for (final x in t)
        ListTile(
          key: Key('passkey-${x.passkey.credentialId}'),
          leading: Icon(x.quelle.persoenlich ? Icons.key : Icons.group),
          title: Text(x.passkey.konto),
          subtitle: Text([x.eintrag.titel, x.quelle.persoenlich ? x.quelle.tresorName : 'Tresor «${x.quelle.tresorName}» (gemeinsam)']
              .where((s) => s.isNotEmpty)
              .join(' · ')),
          onTap: _arbeitet ? null : () => _los(() => a.waehlen(x)),
        ),
      if (t.isEmpty)
        Padding(
          padding: const EdgeInsets.all(16),
          child: Align(alignment: Alignment.centerRight, child: FilledButton(onPressed: a.abbrechen, child: const Text('Schliessen'))),
        ),
    ]);
  }

  Widget _wahl(Key key, String? wert, String titel, String? text) => ListTile(
    key: key,
    contentPadding: EdgeInsets.zero,
    leading: Icon(_ziel == wert ? Icons.radio_button_checked : Icons.radio_button_unchecked),
    title: Text(titel),
    subtitle: text == null ? null : Text(text),
    selected: _ziel == wert,
    onTap: () => setState(() => _ziel = wert),
  );

  Widget _erstellen() {
    final an = a.anfrage!;
    final neu = _ziel == null;
    return ListView(padding: const EdgeInsets.all(16), children: [
      Text('Passkey für ${an.rpId}', style: Theme.of(context).textTheme.titleMedium),
      Text(_wo),
      const SizedBox(height: 8),
      Text('Konto: ${an.benutzerName.isNotEmpty ? an.benutzerName : (an.anzeigeName.isNotEmpty ? an.anzeigeName : '(ohne Namen)')}'),
      const SizedBox(height: 8),
      const Text('Der Passkey liegt verschlüsselt im gewählten Tresor und steht auf allen Ihren Geräten zur Verfügung. '
          'Wer den Tresor öffnen kann, kann sich damit anmelden.'),
      const SizedBox(height: 16),
      if (a.eintraege.isNotEmpty) ...[
        Text('Speichern bei', style: Theme.of(context).textTheme.titleSmall),
        for (final q in a.eintraege)
          _wahl(
            Key('passkey-ziel-${q.zustand.id}'),
            q.zustand.id,
            q.zustand.eintrag!.titel.isEmpty ? '(ohne Titel)' : q.zustand.eintrag!.titel,
            [
              if (q.zustand.eintrag!.benutzer.isNotEmpty) q.zustand.eintrag!.benutzer,
              q.tresorName,
              if (hatPasskeys(q.zustand.eintrag!)) 'hat schon ${passkeysVon(q.zustand.eintrag!).length} Passkey(s)',
            ].join(' · '),
          ),
        _wahl(const Key('passkey-ziel-neu'), null, 'Neuer Eintrag', null),
      ],
      if (neu) ...[
        TextField(key: const Key('passkey-titel'), controller: _titel, decoration: const InputDecoration(labelText: 'Titel')),
        const SizedBox(height: 16),
        DropdownButtonFormField<String>(
          key: const Key('passkey-tresor'),
          initialValue: _tresorId,
          decoration: const InputDecoration(labelText: 'Tresor'),
          items: [for (final t in a.tresore) DropdownMenuItem(value: t.id, child: Text(t.anzeigeName))],
          onChanged: (v) => setState(() => _tresorId = v),
        ),
      ],
      // Gruppen- oder verwalteter Tresor: erlaubt, aber nicht nur für mich.
      if (a.gemeinsamerTresor(neu ? _tresorId : a.eintraege.where((q) => q.zustand.id == _ziel).firstOrNull?.tresorId)) ...[
        const SizedBox(height: 12),
        const Hinweis('Alle Mitglieder dieses Tresors können sich damit anmelden.', key: Key('passkey-gemeinsam'), art: HinweisArt.warnung),
      ],
      if (a.meldung != null) ...[const SizedBox(height: 12), Text(a.meldung!, style: TextStyle(color: Theme.of(context).colorScheme.error))],
      const SizedBox(height: 24),
      Row(mainAxisAlignment: MainAxisAlignment.end, children: [
        TextButton(onPressed: _arbeitet ? null : a.abbrechen, child: const Text('Abbrechen')),
        const SizedBox(width: 8),
        FilledButton(
          key: const Key('passkey-speichern'),
          onPressed: _arbeitet
              ? null
              : () => _los(() {
                    final ziel = neu ? null : a.eintraege.firstWhere((q) => q.zustand.id == _ziel);
                    return a.erstellen(ziel: ziel, tresorId: _tresorId, titel: _titel.text);
                  }),
          child: const Text('Passkey speichern'),
        ),
      ]),
    ]);
  }
}

/// Fehler beim Start der Seite (z. B. Server nicht erreichbar).
class PasskeyFehlerApp extends StatelessWidget {
  const PasskeyFehlerApp({super.key, required this.fehler, required this.schliessen});
  final Object fehler;
  final VoidCallback schliessen;

  @override
  Widget build(BuildContext context) => MaterialApp(
    debugShowCheckedModeBanner: false,
    theme: rosenwegThema(Brightness.light),
    darkTheme: rosenwegThema(Brightness.dark),
    home: Scaffold(
      appBar: AppBar(title: const Text('Passkey'), leading: IconButton(icon: const Icon(Icons.close), onPressed: schliessen)),
      body: FehlerAnzeige(text: 'Rosenweg Passwort konnte nicht starten. Ist der Server erreichbar?', details: TresorDienst.fehlerText(fehler)),
    ),
  );
}

/// Kurz für Listen: «Konto · rpId».
String passkeyText(GespeicherterPasskey p) => '${p.konto} · ${p.rpId}';

/// Datum für die Anzeige (Ortszeit).
String passkeyErstellt(GespeicherterPasskey p) => datumZeit(p.erstellt.toLocal());
