// SPDX-License-Identifier: GPL-3.0-or-later
import 'package:material_ui/material_ui.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import '../app_info.dart';
import '../dienste/desktop_umgebung.dart';
import '../dienste/anhaenge.dart';
import '../dienste/gruppen.dart';
import '../dienste/tresor_dienst.dart';
import '../werkzeuge.dart';
import 'eintrag_seite.dart';
import 'fassungen_dialog.dart';
import 'einstellungen.dart';
import 'generator_dialog.dart';
import 'gesundheit_seite.dart';
import 'totp_anzeige.dart';
import 'pin_dialog.dart';
import 'freigabe_dialog.dart';
import 'gruppen_dialoge.dart';
import 'dienst_seite.dart';
import 'mitglieder_seite.dart';
import 'schnellsuche_dialog.dart';

class TresorSeite extends StatefulWidget {
  const TresorSeite({super.key, required this.dienst});
  final TresorDienst dienst;

  @override
  State<TresorSeite> createState() => _TresorSeiteState();
}

class _TresorSeiteState extends State<TresorSeite> {
  final _suche = TextEditingController();
  bool _papierkorb = false;

  TresorDienst get d => widget.dienst;

  @override
  void dispose() {
    _suche.dispose();
    super.dispose();
  }

  Future<void> _oeffnen(EintragZustand? z) async {
    await Navigator.push(context, MaterialPageRoute<void>(
        builder: (_) => EintragSeite(dienst: d, zustand: z, nurLesen: !d.rolle.darfSchreiben)));
    if (mounted) setState(() {});
  }

  void _oeffnenId(String id) {
    final z = d.eintraege().where((e) => e.id == id).firstOrNull;
    if (z != null) _oeffnen(z);
  }

  /// Ablage-Alarm (N3): den Stand des Servers nur nach ausdrücklicher Bestätigung annehmen.
  Future<void> _ablageAnnehmen() async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (c) => AlertDialog(
        title: const Text('Stand des Servers annehmen?'),
        content: const Text('Nur annehmen, wenn ein Admin weiss, warum die Liste beim Server leer oder älter ist '
            '(z. B. Server aus einer Sicherung zurückgeholt). Danach müssen Sie die Prüfcodes der anderen nochmals vergleichen.'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(c, false), child: const Text('Abbrechen')),
          FilledButton(key: const Key('ablage-annehmen-ja'), onPressed: () => Navigator.pop(c, true), child: const Text('Annehmen')),
        ],
      ),
    );
    if (ok != true || !mounted) return;
    await d.ablageAnnehmen();
    if (mounted) setState(() {});
  }

  Future<void> _unlesbarLoeschen(AnhangUnlesbar u) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (c) => AlertDialog(
        title: const Text('Unlesbaren Anhang löschen?'),
        content: const Text('Der Anhang lässt sich nicht öffnen und wird endgültig gelöscht (auch aus dem Papierkorb).'),
        actions: [
          TextButton(onPressed: () => Navigator.pop(c, false), child: const Text('Abbrechen')),
          FilledButton(key: const Key('anhang-unlesbar-ja'), onPressed: () => Navigator.pop(c, true), child: const Text('Löschen')),
        ],
      ),
    );
    if (ok != true || !mounted) return;
    try {
      await d.unlesbarenAnhangLoeschen(u);
    } catch (e) {
      if (mounted) ScaffoldMessenger.of(context).showSnackBar(SnackBar(content: Text(TresorDienst.fehlerText(e))));
    }
  }

  /// Zugang von einem Mitglied, dessen Schlüssel die App noch nicht kennt:
  /// Prüfcode mit dieser Person vergleichen, erst dann öffnen.
  Future<void> _ausstellerPruefen(TresorInfo t, Aussteller a) async {
    final ok = await showDialog<bool>(
      context: context,
      builder: (c) => AlertDialog(
        title: Text(t.anzeigeName),
        content: SizedBox(
          width: 440,
          child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            if (t.problem != null) ...[Text(t.problem!), const SizedBox(height: 12)],
            Text('${a.name} hat Ihnen Zugang zu diesem Tresor gegeben. '
                'Vergleichen Sie den Prüfcode mit ${a.name} – persönlich oder am Telefon, nicht per Mail. '
                'In der App von ${a.name} steht er unter Einstellungen, «Mein Prüfcode». Fragen Sie dabei auch, ob '
                '${a.name} wirklich zu diesem Tresor gehört.'),
            const SizedBox(height: 12),
            PruefcodeAnzeige(d.pruefcodeVonSchluessel(a.schluessel)),
            const SizedBox(height: 12),
            const Hinweis('Stimmt er nicht, nicht bestätigen und die Technik informieren: Dann hat jemand einen fremden '
                'Schlüssel untergeschoben.', art: HinweisArt.warnung),
          ]),
        ),
        actions: [
          TextButton(onPressed: () => Navigator.pop(c, false), child: const Text('Später')),
          FilledButton(key: const Key('aussteller-stimmt'), onPressed: () => Navigator.pop(c, true), child: const Text('Stimmt überein')),
        ],
      ),
    );
    if (ok != true) return;
    try {
      await d.ausstellerBestaetigen(t);
    } catch (e) {
      if (mounted) zeigeMeldung(context, TresorDienst.fehlerText(e), fehler: true);
    }
    if (mounted) setState(() {});
  }

  Future<void> _waehlen(TresorInfo t) async {
    Navigator.of(context).maybePop(); // Drawer zu
    if (t.aussteller case final a?) {
      await _ausstellerPruefen(t, a);
      return;
    }
    if (!t.aktiv || t.problem != null) {
      await showDialog<void>(
        context: context,
        builder: (c) => AlertDialog(
          title: Text(t.anzeigeName),
          content: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            if (t.problem != null)
              Hinweis(t.problem!, art: HinweisArt.fehler)
            else if (t.verwaltet) ...[
              Text('${t.artText}. ${t.wartetText}'),
            ] else ...[
              const Text('Dieser Tresor wartet auf Freischaltung. Sobald ein Mitglied mit Zugriff Rosenweg Passwort öffnet, '
                  'wird er für Sie freigeschaltet. Das Mitglied vergleicht dabei Ihren Prüfcode:'),
              const SizedBox(height: 12),
              PruefcodeAnzeige(d.meinPruefcode),
            ],
          ]),
          actions: [FilledButton(onPressed: () => Navigator.pop(c), child: const Text('OK'))],
        ),
      );
      return;
    }
    _suche.clear();
    _papierkorb = false;
    try {
      await d.tresorWaehlen(t.id);
    } catch (e) {
      if (mounted) zeigeMeldung(context, TresorDienst.fehlerText(e), fehler: true);
    }
  }

  Future<void> _persoenlich(TresorDienst d, bool ja) async {
    try {
      await d.persoenlichSetzen(ja);
      if (!mounted) return;
      zeigeMeldung(
          context,
          ja
              ? (d.diesesGeraet != null
                  ? '${d.worte.dieses} ist eingerichtet: Ab jetzt entsperren Sie hier ${d.worte.mitSperre}.'
                  : 'Dieses Gerät liess sich nicht einrichten. Versuchen Sie es später in den Einstellungen nochmals.')
              : 'Gut, auf diesem Gerät legt die App nichts ab. Ändern können Sie das in den Einstellungen.');
    } catch (e) {
      if (mounted) zeigeMeldung(context, TresorDienst.fehlerText(e), fehler: true);
    }
  }

  Future<void> _aktualisieren() async {
    try {
      await d.tresoreLaden();
      await d.synchronisieren();
      await d.gruppenPflegen();
    } catch (e) {
      if (mounted) zeigeMeldung(context, TresorDienst.fehlerText(e), fehler: true);
    }
  }

  Widget _schublade() => Drawer(
    child: SafeArea(
      child: ListView(children: [
        Padding(
          padding: const EdgeInsets.fromLTRB(16, 16, 16, 8),
          child: Text('Tresore', style: Theme.of(context).textTheme.titleLarge),
        ),
        for (final t in d.tresore)
          ListTile(
            key: Key('tresor-${t.id}'),
            leading: Icon(switch (t.art) {
              _ when t.persoenlich => Icons.person_outline,
              'ad' || 'verwaltet' => Icons.domain,
              _ => Icons.group_outlined,
            }),
            title: Text(t.anzeigeName),
            subtitle: t.aussteller != null
                ? const Text('wartet auf Prüfung')
                : t.problem != null
                ? const Text('lässt sich nicht öffnen')
                : t.aktiv
                ? Text(t.persoenlich ? 'nur Sie' : '${t.artText} · ${t.rolle.text}')
                : Text(t.verwaltet
                    ? (t.wartetAuf == 'admin' ? 'wartet auf Bestätigung durch einen Admin' : 'wartet auf den Tresor-Dienst')
                    : 'wartet auf Freischaltung'),
            selected: t.id == d.tresorId,
            trailing: t.problem != null
                ? const Icon(Icons.error_outline)
                : !t.aktiv
                ? const Icon(Icons.hourglass_empty)
                : (t.wartend > 0 && t.rolle.darfFreischalten && !t.verwaltet)
                ? Badge(label: Text('${t.wartend}'))
                : null,
            onTap: () => _waehlen(t),
          ),
        if (d.admin) ...[
          const Divider(),
          ListTile(
            key: const Key('tresor-neu'),
            leading: const Icon(Icons.add),
            title: const Text('Gruppentresor anlegen'),
            onTap: () async {
              Navigator.pop(context);
              await tresorAnlegenDialog(context, d);
            },
          ),
          ListTile(
            key: const Key('verwaltet-neu'),
            leading: const Icon(Icons.domain_add),
            title: const Text('Verwalteten AD-Tresor anlegen'),
            onTap: () async {
              Navigator.pop(context);
              if (await verwaltetAnlegenDialog(context, d) && mounted) {
                zeigeMeldung(context, 'Angelegt. Der Tresor-Dienst richtet ihn ein und gibt den Mitgliedern Zugang.');
              }
            },
          ),
          ListTile(
            key: const Key('tresor-dienst'),
            leading: const Icon(Icons.smart_toy_outlined),
            title: const Text('Tresor-Dienst'),
            trailing: d.offeneBestaetigungen > 0 ? Badge(label: Text('${d.offeneBestaetigungen}')) : null,
            onTap: () async {
              Navigator.pop(context);
              await Navigator.push(context, MaterialPageRoute<void>(builder: (_) => DienstSeite(dienst: d)));
              if (mounted) setState(() {});
            },
          ),
        ],
      ]),
    ),
  );

  /// Hinweise oben: Wartende freischalten, Passwörter ändern, eigene Wartezeit, Verwalter.
  List<Widget> _hinweise() {
    final a = d.aktiver;
    final eigeneWarten = d.tresore.where((t) => !t.aktiv && !t.verwaltet).length;
    final wartenAufAdmin = d.tresore.where((t) => !t.aktiv && t.wartetAuf == 'admin').toList();
    final warnung = a == null ? null : verwalterWarnung(a);
    Widget abstand(Widget w) => Padding(padding: const EdgeInsets.fromLTRB(16, 12, 16, 0), child: w);
    return [
      for (final f in d.freigabeAnfragen.where((f) => !f.beantwortet))
        abstand(WarnKarte(
          art: HinweisArt.info,
          symbol: Icons.devices_other,
          titel: 'Neues Gerät möchte entsperrt werden',
          text: '«${f.name}» bittet um Freigabe. Vergleichen Sie den Prüfcode, bevor Sie freigeben.',
          aktion: FilledButton(
            key: const Key('freigabe-pruefen'),
            onPressed: () async {
              await freigabeDialog(context, d, f);
              if (mounted) setState(() {});
            },
            child: const Text('Prüfen'),
          ),
        )),
      // 0.8.6: Konto von vor 0.8.5 ohne Bindung durch authentik – einmal verbinden (ein Tipp).
      if (d.bindungHinweis)
        abstand(WarnKarte(
          art: HinweisArt.warnung,
          symbol: Icons.link,
          titel: 'Bitte einmal mit authentik verbinden',
          text: 'Ihr Konto ist noch nicht mit Ihrer authentik-Anmeldung verbunden. Ohne diese Verbindung bekommen Sie '
              'keinen Zugang zu neuen AD-Tresoren, und nach einem Zurücksetzen muss die Technik von Hand nachhelfen.'
              '${d.anmeldung.bleibtInApp ? '' : ' Die Seite wechselt kurz zu authentik; danach entsperren Sie nochmals.'}'
              '${d.bindungMeldung != null ? ' ${d.bindungMeldung}' : ''}',
          aktion: FilledButton(
            key: const Key('bindung-hinweis'),
            onPressed: () async {
              try {
                if (await d.bindungHolen() && mounted) zeigeMeldung(context, 'Ihr Konto ist mit authentik verbunden.');
              } catch (e) {
                if (mounted) zeigeMeldung(context, TresorDienst.fehlerText(e), fehler: true);
              }
              if (mounted) setState(() {});
            },
            child: const Text('Verbinden'),
          ),
        )),
      if (d.pinFrage)
        abstand(WarnKarte(
          art: HinweisArt.info,
          symbol: Icons.pin_outlined,
          titel: 'Mit Ihrer PIN entsperren?',
          text: 'Auf diesem geteilten Telefon entsperren Sie künftig mit Ihrer persönlichen PIN aus Rosenweg Gerät – '
              'ohne Wiederherstellungscode. Die PIN gilt nur zusammen mit diesem Telefon.',
          aktion: Wrap(spacing: 8, children: [
            TextButton(
              key: const Key('pin-spaeter'),
              style: TextButton.styleFrom(foregroundColor: Theme.of(context).colorScheme.onPrimaryContainer),
              onPressed: d.pinSpaeter,
              child: const Text('Später'),
            ),
            FilledButton(
              key: const Key('pin-einrichten'),
              onPressed: () => pinEinrichtenDialog(context, d),
              child: const Text('PIN einrichten'),
            ),
          ]),
        )),
      if (d.pinHinweis)
        abstand(WarnKarte(
          art: HinweisArt.info,
          symbol: Icons.pin_outlined,
          titel: 'PIN in Rosenweg Gerät festlegen',
          text: 'Ohne persönliche PIN in Rosenweg Gerät entsperren Sie hier immer mit dem Wiederherstellungscode oder der '
              'Freigabe von einem anderen Gerät. Mit PIN geht es schneller: In Rosenweg Gerät eine PIN festlegen, dann '
              'hier wieder entsperren.',
          aktion: TextButton(key: const Key('pin-hinweis-ok'), onPressed: d.pinSpaeter, child: const Text('OK')),
        )),
      if (d.geraetFrage)
        abstand(WarnKarte(
          art: HinweisArt.info,
          symbol: d.worte.computer ? Icons.computer : Icons.smartphone,
          titel: 'Ist das Ihr ${d.worte.persoenlich}?',
          text: d.appSchluessel != null && !d.worte.computer
              ? 'Auf Ihrem eigenen Handy entsperren Sie künftig mit der Bildschirmsperre (Fingerabdruck, Gesicht oder PIN). '
                  'Auf einem geteilten Handy, dessen PIN andere kennen, wählen Sie «Nein»: Dann legt die App hier nichts ab.'
              : d.appSchluessel != null
              ? 'Auf Ihrem eigenen Computer entsperren Sie künftig ${d.worte.mitSperre}. Auf einem geteilten Computer '
                  '(Familie, Büro), an dem andere mit Ihrem Benutzerkonto arbeiten, wählen Sie «Nein»: Dann legt die App hier nichts ab.'
              : 'Auf Ihrem eigenen ${d.worte.persoenlich.split(' ').last} entsperren Sie künftig einfach mit Ihrem Rosenweg-Konto (frische Anmeldung '
                  'bei authentik). Auf einem geteilten oder fremden Gerät wählen Sie «Nein»: Dann legt die App hier nichts ab.',
          aktion: Wrap(spacing: 8, children: [
            TextButton(
              key: const Key('geraet-persoenlich-nein'),
              // gut lesbar auf der Info-Karte (Grund primaryContainer)
              style: TextButton.styleFrom(foregroundColor: Theme.of(context).colorScheme.onPrimaryContainer),
              onPressed: () => _persoenlich(d, false),
              child: const Text('Nein'),
            ),
            FilledButton(
              key: const Key('geraet-persoenlich-ja'),
              onPressed: () => _persoenlich(d, true),
              child: const Text('Ja, einrichten'),
            ),
          ]),
        )),
      if (d.dienstMeldung != null)
        abstand(WarnKarte(
          art: HinweisArt.info,
          symbol: Icons.verified_user_outlined,
          titel: 'Tresor-Dienst',
          text: d.dienstMeldung!,
          aktion: TextButton(key: const Key('dienst-meldung-ok'), onPressed: d.dienstMeldungGesehen, child: const Text('OK')),
        )),
      if (d.admin && d.offeneBestaetigungen > 0)
        abstand(WarnKarte(
          art: HinweisArt.info,
          symbol: Icons.verified_user_outlined,
          titel: d.offeneBestaetigungen == 1 ? '1 Schlüssel wartet auf Bestätigung' : '${d.offeneBestaetigungen} Schlüssel warten auf Bestätigung',
          text: 'Der Tresor-Dienst braucht die Bestätigung eines Admins (eigener Dienstschlüssel oder geänderter Schlüssel einer Person).',
          aktion: FilledButton(
            key: const Key('bestaetigungen-oeffnen'),
            onPressed: () async {
              await Navigator.push(context, MaterialPageRoute<void>(builder: (_) => DienstSeite(dienst: d)));
              if (mounted) setState(() {});
            },
            child: const Text('Ansehen'),
          ),
        )),
      if (wartenAufAdmin.isNotEmpty)
        abstand(Hinweis(
          'Ein Admin muss Ihren Schlüssel bestätigen, bevor Sie Zugang zu '
          '${wartenAufAdmin.map((t) => '«${t.adGruppe}»').join(', ')} bekommen (neu in der Gruppe oder Konto zurückgesetzt). '
          'Vergleichen Sie dazu gemeinsam Ihren Prüfcode (Einstellungen, «Mein Prüfcode»). Haben Sie Ihr Konto nicht selbst zurückgesetzt, '
          'melden Sie sich sofort bei der Technik.',
          art: HinweisArt.warnung,
        )),
      if (d.wartende.isNotEmpty)
        abstand(WarnKarte(
          art: HinweisArt.info,
          symbol: Icons.how_to_reg_outlined,
          titel: d.wartende.length == 1 ? '1 Person wartet auf Freischaltung' : '${d.wartende.length} Personen warten auf Freischaltung',
          text: d.wartende.map((w) => '${w.mitglied.name} (${w.tresor.anzeigeName})').join(', '),
          aktion: FilledButton(
            key: const Key('freischalten'),
            onPressed: () async {
              await wartendeFreischalten(context, d);
              if (mounted) setState(() {});
            },
            child: const Text('Prüfen und freischalten'),
          ),
        )),
      for (final w in d.wechsel)
        abstand(WarnKarte(
          titel: 'Schlüssel von «${w.tresorName}» gewechselt',
          text: [
            if (w.zuAendern.isEmpty && w.entfernte.isNotEmpty) 'Weil ${w.entfernte.join(', ')} nicht mehr Mitglied ist.',
            if (w.zuAendern.isNotEmpty)
              '${w.zuAendern.length} ${w.zuAendern.length == 1 ? 'Passwort sollte' : 'Passwörter sollten'} geändert werden, '
                  'weil ${w.entfernte.join(', ')} sie gesehen haben könnte.',
            if (w.ausgelassen.isNotEmpty)
              'Nicht mitgenommen, weil die App nicht nachweisen kann, dass sie zu diesem Tresor gehören '
                  '(kein Zugang von einem hier vertrauten Mitglied, keine Einladung): ${w.ausgelassen.join(', ')}. '
                  'Sie warten jetzt auf Freischaltung mit Prüfcode – nur freischalten, wenn sie wirklich dazugehören.',
          ].join(' '),
          aktion: TextButton(
            key: const Key('zu-aendern'),
            onPressed: () => zuAendernZeigen(context, d, w, oeffnen: _oeffnenId),
            child: const Text('Liste ansehen'),
          ),
        )),
      for (final u in d.anhaengeUnlesbar)
        abstand(WarnKarte(
          titel: 'Unlesbarer Anhang in «${u.tresorName}»',
          text: 'Er müsste neu verschlüsselt werden, lässt sich aber nicht öffnen (beschädigt oder verändert). '
              'Er zählt nicht als offen und wird nicht automatisch gelöscht.',
          art: HinweisArt.warnung,
          aktion: TextButton(
            key: Key('anhang-unlesbar-loeschen-${u.anhangId}'),
            onPressed: () => _unlesbarLoeschen(u),
            child: const Text('Löschen'),
          ),
        )),
      if (d.umschluesselung case final u?)
        abstand(WarnKarte(
          art: u.fehler == null ? HinweisArt.info : HinweisArt.warnung,
          symbol: Icons.lock_reset,
          titel: u.fehler == null
              ? 'Anhänge in «${u.tresorName}» werden neu verschlüsselt'
              : 'Anhänge in «${u.tresorName}» noch nicht neu verschlüsselt',
          text: [
            'Ein früheres Mitglied kannte die Schlüssel dieser Dateien. Die App lädt sie mit neuen Schlüsseln hoch '
                'und löscht die alten (${u.fertig} von ${u.alle}).',
            if (u.fehler != null) u.fehler!,
          ].join(' '),
          aktion: u.fehler == null
              ? SizedBox(width: 120, child: LinearProgressIndicator(key: const Key('anhaenge-fortschritt'), value: u.alle == 0 ? null : u.fertig / u.alle))
              : TextButton(
                  key: const Key('anhaenge-erneut'),
                  onPressed: d.anhaengeNeuVerschluesselnStarten,
                  child: const Text('Erneut versuchen'),
                ),
        )),
      if (eigeneWarten > 0)
        abstand(Hinweis(eigeneWarten == 1
            ? '1 Gruppentresor wartet auf Freischaltung durch ein anderes Mitglied.'
            : '$eigeneWarten Gruppentresore warten auf Freischaltung durch ein anderes Mitglied.')),
      if (warnung != null && a!.rolle.darfVerwalten) abstand(Hinweis(warnung, art: HinweisArt.warnung)),
      if (d.gruppenHinweis != null) abstand(Hinweis(d.gruppenHinweis!, art: HinweisArt.warnung)),
      if (d.persoenlichWarnung != null) abstand(Hinweis(d.persoenlichWarnung!, art: HinweisArt.warnung)),
      if (d.ablageAlarm != null)
        abstand(WarnKarte(
          art: HinweisArt.warnung,
          symbol: Icons.gpp_maybe_outlined,
          titel: 'Gruppentresore bleiben zu',
          text: d.ablageAlarm!,
          aktion: TextButton(key: const Key('ablage-annehmen'), onPressed: _ablageAnnehmen, child: const Text('Stand des Servers annehmen')),
        )),
    ];
  }

  @override
  Widget build(BuildContext context) {
    final liste = d.eintraege(suche: _suche.text, papierkorb: _papierkorb);
    final a = d.aktiver;
    final schreiben = d.rolle.darfSchreiben;
    return Scaffold(
      drawer: _schublade(),
      appBar: AppBar(
        title: Text(_papierkorb ? 'Papierkorb · ${d.tresorName}' : d.tresorName),
        actions: [
          if (a != null && a.gruppe)
            IconButton(
              key: const Key('mitglieder'),
              tooltip: 'Mitglieder',
              icon: Badge(
                isLabelVisible: a.wartend > 0 && a.rolle.darfFreischalten && !a.verwaltet,
                label: Text('${a.wartend}'),
                child: const Icon(Icons.group_outlined),
              ),
              onPressed: () async {
                await Navigator.push(context, MaterialPageRoute<void>(builder: (_) => MitgliederSeite(dienst: d, tresorId: a.id)));
                if (mounted) setState(() {});
              },
            ),
          IconButton(tooltip: 'Aktualisieren', icon: const Icon(Icons.sync), onPressed: _aktualisieren),
          IconButton(
            key: const Key('papierkorb'),
            tooltip: _papierkorb ? 'Zurück zum Tresor' : 'Papierkorb',
            icon: Icon(_papierkorb ? Icons.lock_open : Icons.delete_outline),
            onPressed: () => setState(() => _papierkorb = !_papierkorb),
          ),
          IconButton(key: const Key('sperren'), tooltip: 'Sperren', icon: const Icon(Icons.lock_outline), onPressed: d.sperren),
          PopupMenuButton<String>(
            key: const Key('menue'),
            onSelected: (w) async {
              switch (w) {
                case 'schnellsuche':
                  await schnellsucheZeigen(context, d);
                case 'gesundheit':
                  await Navigator.push(context, MaterialPageRoute<void>(builder: (_) => GesundheitSeite(dienst: d)));
                  if (mounted) setState(() {});
                case 'generator':
                  await generatorZeigen(context, sodiumZufall(d.krypto));
                case 'einstellungen':
                  await zeigePasswortEinstellungen(context, d);
                case 'ueber':
                  await zeigeUeber(context, passwortApp);
                case 'abmelden':
                  await d.abmelden();
              }
            },
            itemBuilder: (_) => [
              if (d.nutzerName.isNotEmpty) PopupMenuItem(enabled: false, child: Text(d.nutzerName)),
              if (DesktopUmgebung.aktuell != null)
                PopupMenuItem(
                  value: 'schnellsuche',
                  child: Text('Schnellsuche (${DesktopUmgebung.aktuell!.system == DesktopSystem.macos ? '⌘K' : 'Strg+K'})'),
                ),
              const PopupMenuItem(key: Key('menue-gesundheit'), value: 'gesundheit', child: Text('Passwort-Gesundheit')),
              const PopupMenuItem(key: Key('menue-generator'), value: 'generator', child: Text('Passwort erzeugen')),
              const PopupMenuItem(value: 'einstellungen', child: Text('Einstellungen')),
              const PopupMenuItem(value: 'ueber', child: Text('Über Rosenweg Passwort')),
              // Geteiltes Telefon: abmelden in Rosenweg Gerät (sperrt hier sofort).
              if (!d.geteiltesTelefon) const PopupMenuItem(value: 'abmelden', child: Text('Abmelden')),
            ],
          ),
        ],
      ),
      floatingActionButton: _papierkorb || !schreiben
          ? null
          : FloatingActionButton.extended(
              key: const Key('neu'),
              onPressed: () => _oeffnen(null),
              icon: const Icon(Icons.add),
              label: const Text('Neuer Eintrag'),
            ),
      body: Center(
        child: ConstrainedBox(
          constraints: const BoxConstraints(maxWidth: 840),
          child: Column(children: [
            ..._hinweise(),
            if (!_papierkorb && d.passkeyGeraete.isEmpty && d.passkeys.verfuegbar)
              Padding(
                padding: const EdgeInsets.fromLTRB(16, 12, 16, 0),
                child: Card(
                  child: ListTile(
                    leading: const Icon(Icons.fingerprint),
                    title: const Text('Passkey einrichten'),
                    subtitle: const Text('Dann entsperren Sie den Tresor mit Fingerabdruck, Gesicht oder Geräte-PIN – ohne Code.'),
                    trailing: FilledButton(key: const Key('passkey-einrichten'), onPressed: () => passkeyEinrichten(context, d), child: const Text('Einrichten')),
                  ),
                ),
              ),
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 12, 16, 4),
              child: TextField(
                key: const Key('suche'),
                controller: _suche,
                onChanged: (_) => setState(() {}),
                decoration: InputDecoration(
                  prefixIcon: const Icon(Icons.search),
                  hintText: _papierkorb ? 'Im Papierkorb suchen' : 'Suchen (Titel, Benutzer, Adresse, Notiz)',
                  suffixIcon: _suche.text.isEmpty ? null : IconButton(icon: const Icon(Icons.clear), onPressed: () => setState(_suche.clear)),
                ),
              ),
            ),
            Expanded(
              child: liste.isEmpty
                  ? Center(child: Padding(
                      padding: const EdgeInsets.all(24),
                      child: Text(_suche.text.isNotEmpty ? 'Nichts gefunden.' : _papierkorb ? 'Der Papierkorb ist leer.'
                          : schreiben ? 'Noch keine Einträge. Legen Sie mit «Neuer Eintrag» den ersten an.' : 'Noch keine Einträge.',
                          textAlign: TextAlign.center),
                    ))
                  : ListView.separated(
                      padding: const EdgeInsets.only(bottom: 88),
                      itemCount: liste.length,
                      separatorBuilder: (_, _) => const Divider(height: 1),
                      itemBuilder: (_, i) => _zeile(liste[i]),
                    ),
            ),
          ]),
        ),
      ),
    );
  }

  Widget _zeile(EintragZustand z) {
    if (z.kaputt) {
      return ListTile(
        key: Key('kaputt-${z.id}'),
        leading: const Icon(Icons.error_outline),
        title: const Text('Eintrag lässt sich nicht öffnen'),
        subtitle: const Text('Er wurde verändert oder gehört zu einem anderen Schlüssel. Tippen: frühere Fassungen.'),
        onTap: () async {
          await fassungenZeigen(context, d, z);
          if (mounted) setState(() {});
        },
      );
    }
    final e = z.eintrag!;
    final unter = [if (e.benutzer.isNotEmpty) e.benutzer, if (e.urls.isNotEmpty) Uri.tryParse(e.urls.first)?.host ?? e.urls.first]
        .where((s) => s.isNotEmpty).join(' · ');
    return ListTile(
      leading: CircleAvatar(child: Text(e.titel.isEmpty ? '?' : e.titel.characters.first.toUpperCase())),
      title: Text(e.titel),
      subtitle: unter.isEmpty ? null : Text(unter),
      onTap: _papierkorb ? null : () => _oeffnen(z),
      trailing: _papierkorb
          ? !d.rolle.darfSchreiben ? null : TextButton(
              onPressed: () async {
                try {
                  await d.ausPapierkorb(z);
                } catch (f) {
                  if (mounted) zeigeMeldung(context, TresorDienst.fehlerText(f), fehler: true);
                }
                if (mounted) setState(() {});
              },
              child: const Text('Wiederherstellen'),
            )
          : Row(mainAxisSize: MainAxisSize.min, children: [
              if (e.benutzer.isNotEmpty)
                IconButton(tooltip: 'Benutzername kopieren', icon: const Icon(Icons.person_outline), onPressed: () => kopieren(context, e.benutzer, 'Benutzername')),
              if (e.passwort.isNotEmpty)
                IconButton(tooltip: 'Passwort kopieren', icon: const Icon(Icons.key_outlined), onPressed: () => kopieren(context, e.passwort, 'Passwort')),
              if (e.totp.isNotEmpty)
                IconButton(
                  key: Key('totp-kopieren-${z.id}'),
                  tooltip: 'Einmalcode kopieren',
                  icon: const Icon(Icons.timer_outlined),
                  onPressed: () => totpKopieren(context, e),
                ),
            ]),
    );
  }
}
