#!/usr/bin/env python3
"""Public Suffix List für das Ausfüllen (Autofill) neu holen.

Schreibt lib/dienste/psl_daten.dart: alle Regeln (ICANN und PRIVATE) eine pro Zeile,
Unicode-Namen als Punycode (xn--…), weil Android die Domain so liefert.
Zur Laufzeit gibt es keine Netzabfrage; die Liste kommt nur über dieses Skript ins Repo.

Aufruf (im Ordner app/):  python3 tool/psl_aktualisieren.py
Optional eine lokale Datei statt des Downloads:  python3 tool/psl_aktualisieren.py liste.dat
"""
import datetime
import pathlib
import re
import sys
import urllib.request

QUELLE = 'https://publicsuffix.org/list/public_suffix_list.dat'
ZIEL = pathlib.Path(__file__).resolve().parent.parent / 'lib' / 'dienste' / 'psl_daten.dart'


def label_ascii(label: str) -> str:
    if label in ('*', '') or label.isascii():
        return label.lower()
    return 'xn--' + label.lower().encode('punycode').decode('ascii')


def regel_ascii(regel: str) -> str:
    vorne = '!' if regel.startswith('!') else ''
    regel = regel.lstrip('!')
    return vorne + '.'.join(label_ascii(x) for x in regel.split('.'))


def main() -> None:
    if len(sys.argv) > 1:
        text = pathlib.Path(sys.argv[1]).read_text(encoding='utf-8')
        herkunft = sys.argv[1]
    else:
        anfrage = urllib.request.Request(QUELLE, headers={'User-Agent': 'psl-aktualisieren'})
        with urllib.request.urlopen(anfrage, timeout=60) as antwort:
            text = antwort.read().decode('utf-8')
        herkunft = QUELLE
    version = re.search(r'^// VERSION: (.+)$', text, re.M)
    commit = re.search(r'^// COMMIT: (.+)$', text, re.M)
    regeln = []
    gesehen = set()
    for zeile in text.splitlines():
        zeile = zeile.strip()
        if not zeile or zeile.startswith('//'):
            continue
        r = regel_ascii(zeile.split()[0])
        if not re.fullmatch(r'!?(\*|[a-z0-9_-]+)(\.(\*|[a-z0-9_-]+))*', r):
            sys.exit(f'Unerwartete Regel: {zeile!r} -> {r!r}')
        if r not in gesehen:
            gesehen.add(r)
            regeln.append(r)
    if len(regeln) < 5000 or 'com' not in gesehen or 'github.io' not in gesehen:
        sys.exit(f'Liste sieht unvollständig aus ({len(regeln)} Regeln), nichts geschrieben.')
    heute = datetime.date.today().isoformat()
    kopf = [
        '// GENERIERT – nicht von Hand ändern. Neu erzeugen: python3 tool/psl_aktualisieren.py',
        '//',
        f'// Quelle: {herkunft}',
        f'// Abgerufen: {heute}',
        f'// Version der Liste: {version.group(1).strip() if version else "unbekannt"}',
        f'// Commit der Liste: {commit.group(1).strip() if commit else "unbekannt"}',
        f'// Regeln: {len(regeln)} (ICANN und PRIVATE, Unicode als Punycode)',
        '//',
        '// Public Suffix List © Mozilla Foundation und Mitwirkende, Mozilla Public License 2.0',
        '// (https://mozilla.org/MPL/2.0/).',
        '',
        "/// Stand der eingebauten Public Suffix List (für die Anzeige/Doku).",
        f"const pslStand = '{heute}';",
        '',
        '/// Alle Regeln, eine pro Zeile (`*` = Platzhalter, `!` = Ausnahme).',
        "const pslRegeln = r'''",
    ]
    ZIEL.write_text('\n'.join(kopf + regeln) + "\n''';\n", encoding='utf-8')
    print(f'{ZIEL}: {len(regeln)} Regeln, Version {version.group(1) if version else "?"}')


if __name__ == '__main__':
    main()
