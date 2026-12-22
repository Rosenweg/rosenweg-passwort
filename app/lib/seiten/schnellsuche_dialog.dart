// SPDX-License-Identifier: GPL-3.0-or-later
//
// Schnellsuche (Computer): Suchfeld über alle Tresore. Enter kopiert das
// Passwort, Umschalt+Enter den Benutzernamen, Strg+Enter (macOS ⌘+Enter) den
// Einmalcode, Pfeile wählen, Esc schliesst.
// Kam die Suche über das Tastenkürzel ([vonAussen]), geht das Fenster nach dem
// Kopieren wieder weg, damit man gleich im vorherigen Programm einfügen kann.
import 'package:flutter/services.dart';
import 'package:material_ui/material_ui.dart';
import 'package:rosenweg_basis/rosenweg_basis.dart';

import '../dienste/fenster.dart';
import '../dienste/schnellsuche.dart';
import '../dienste/totp.dart';
import '../dienste/tresor_dienst.dart';
import '../werkzeuge.dart';

/// Öffnet die Schnellsuche über [context] (Tresor muss offen sein).
Future<void> schnellsucheZeigen(BuildContext context, TresorDienst d, {bool vonAussen = false}) async {
  final kopiert = await showDialog<String>(
    context: context,
    builder: (_) => SchnellsucheDialog(dienst: d),
  );
  if (kopiert == null || !context.mounted) return;
  zeigeMeldung(context, '$kopiert kopiert – wird nach 30 Sekunden gelöscht.');
  if (vonAussen) Fenster.minimieren?.call();
}

class SchnellsucheDialog extends StatefulWidget {
  const SchnellsucheDialog({super.key, required this.dienst, this.eintraege});
  final TresorDienst dienst;

  /// Für Tests: Einträge statt vom Server.
  final List<TresorEintrag>? eintraege;

  @override
  State<SchnellsucheDialog> createState() => _SchnellsucheDialogState();
}

class _SchnellsucheDialogState extends State<SchnellsucheDialog> {
  final _suche = TextEditingController();
  List<TresorEintrag>? _alle;
  String? _fehler;
  int _gewaehlt = 0;

  @override
  void initState() {
    super.initState();
    if (widget.eintraege != null) {
      _alle = widget.eintraege;
    } else {
      widget.dienst.eintraegeAllerTresore().then((l) {
        if (mounted) setState(() => _alle = l);
      }, onError: (Object e) {
        if (mounted) setState(() => _fehler = TresorDienst.fehlerText(e));
      });
    }
  }

  @override
  void dispose() {
    _suche.dispose();
    super.dispose();
  }

  List<TresorEintrag> get _treffer => _alle == null ? const [] : schnellsucheTreffer(_alle!, _suche.text);

  Future<void> _kopieren(TresorEintrag t, {bool benutzer = false, bool code = false}) async {
    final e = t.zustand.eintrag!;
    final text = code ? (Totp.versuchen(e.totp)?.code(DateTime.now()) ?? '') : benutzer ? e.benutzer : e.passwort;
    if (text.isEmpty) return;
    await textKopieren(text);
    if (mounted) {
      Navigator.pop(context, code ? 'Einmalcode von «${e.titel}»' : benutzer ? 'Benutzername von «${e.titel}»' : 'Passwort von «${e.titel}»');
    }
  }

  KeyEventResult _taste(FocusNode _, KeyEvent ev) {
    if (ev is! KeyDownEvent && ev is! KeyRepeatEvent) return KeyEventResult.ignored;
    final l = _treffer;
    switch (ev.logicalKey) {
      case LogicalKeyboardKey.arrowDown:
        if (l.isNotEmpty) setState(() => _gewaehlt = (_gewaehlt + 1) % l.length);
        return KeyEventResult.handled;
      case LogicalKeyboardKey.arrowUp:
        if (l.isNotEmpty) setState(() => _gewaehlt = (_gewaehlt - 1 + l.length) % l.length);
        return KeyEventResult.handled;
      case LogicalKeyboardKey.enter || LogicalKeyboardKey.numpadEnter:
        final hw = HardwareKeyboard.instance;
        if (l.isNotEmpty) {
          _kopieren(l[_gewaehlt.clamp(0, l.length - 1)], benutzer: hw.isShiftPressed, code: hw.isControlPressed || hw.isMetaPressed);
        }
        return KeyEventResult.handled;
      default:
        return KeyEventResult.ignored;
    }
  }

  @override
  Widget build(BuildContext context) {
    final l = _treffer;
    final gewaehlt = l.isEmpty ? -1 : _gewaehlt.clamp(0, l.length - 1);
    return Dialog(
      alignment: const Alignment(0, -0.6),
      child: ConstrainedBox(
        constraints: const BoxConstraints(maxWidth: 560, maxHeight: 480),
        child: Focus(
          onKeyEvent: _taste,
          child: Column(mainAxisSize: MainAxisSize.min, crossAxisAlignment: CrossAxisAlignment.stretch, children: [
            Padding(
              padding: const EdgeInsets.fromLTRB(16, 16, 16, 8),
              child: TextField(
                key: const Key('schnellsuche-feld'),
                controller: _suche,
                autofocus: true,
                onChanged: (_) => setState(() => _gewaehlt = 0),
                decoration: const InputDecoration(
                  prefixIcon: Icon(Icons.search),
                  hintText: 'Schnellsuche in allen Tresoren',
                ),
              ),
            ),
            if (_fehler != null)
              Padding(padding: const EdgeInsets.all(16), child: Hinweis(_fehler!, art: HinweisArt.fehler))
            else if (_alle == null)
              const Padding(padding: EdgeInsets.all(24), child: Center(child: CircularProgressIndicator()))
            else if (l.isEmpty)
              const Padding(padding: EdgeInsets.all(24), child: Text('Nichts gefunden.', textAlign: TextAlign.center))
            else
              Flexible(
                child: ListView.builder(
                  shrinkWrap: true,
                  itemCount: l.length,
                  itemBuilder: (_, i) => _zeile(l[i], i == gewaehlt),
                ),
              ),
            const Padding(
              padding: EdgeInsets.fromLTRB(16, 4, 16, 12),
              child: Text('Enter: Passwort kopieren · Umschalt+Enter: Benutzername · Strg+Enter: Einmalcode · Esc: schliessen',
                  style: TextStyle(fontSize: 12), textAlign: TextAlign.center),
            ),
          ]),
        ),
      ),
    );
  }

  Widget _zeile(TresorEintrag t, bool gewaehlt) {
    final e = t.zustand.eintrag!;
    final host = e.urls.isEmpty ? '' : (Uri.tryParse(e.urls.first)?.host ?? e.urls.first);
    final unter = [if (e.benutzer.isNotEmpty) e.benutzer, if (host.isNotEmpty) host, t.tresorName].join(' · ');
    return ListTile(
      key: Key('schnellsuche-${t.zustand.id}'),
      selected: gewaehlt,
      leading: CircleAvatar(child: Text(e.titel.isEmpty ? '?' : e.titel.characters.first.toUpperCase())),
      title: Text(e.titel),
      subtitle: Text(unter),
      onTap: () => _kopieren(t),
      trailing: Row(mainAxisSize: MainAxisSize.min, children: [
        if (e.benutzer.isNotEmpty)
          IconButton(tooltip: 'Benutzername kopieren', icon: const Icon(Icons.person_outline), onPressed: () => _kopieren(t, benutzer: true)),
        if (e.passwort.isNotEmpty)
          IconButton(tooltip: 'Passwort kopieren', icon: const Icon(Icons.key_outlined), onPressed: () => _kopieren(t)),
        if (e.totp.isNotEmpty)
          IconButton(tooltip: 'Einmalcode kopieren', icon: const Icon(Icons.timer_outlined), onPressed: () => _kopieren(t, code: true)),
      ]),
    );
  }
}
