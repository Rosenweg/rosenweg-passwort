// SPDX-License-Identifier: GPL-3.0-or-later
//
// Ausfüllen in anderen Apps (Autofill): Abgleich von Domain und App mit den
// Einträgen (Phishing-Schutz), Auswahl, Speichern neuer Logins und der ganze
// Ablauf der Autofill-Seite mit TresorDienst gegen den Server im Speicher.
// Die Erkennung von Feldern, Browsern und Signaturen prüfen die Kotlin-Tests
// (app/android/autofill-logik).
import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:material_ui/material_ui.dart';
import 'package:passwort_krypto/passwort_krypto.dart';
import 'package:rosenweg_passwort/dienste/anmeldung.dart';
import 'package:rosenweg_passwort/dienste/anmeldung_app.dart';
import 'package:rosenweg_passwort/dienste/autofill_abgleich.dart';
import 'package:rosenweg_passwort/dienste/autofill_ablauf.dart';
import 'package:rosenweg_passwort/dienste/gruppen.dart';
import 'package:rosenweg_passwort/dienste/passkey.dart';
import 'package:rosenweg_passwort/dienste/tresor_dienst.dart';
import 'package:rosenweg_passwort/seiten/autofill_seite.dart';
import 'package:sodium/sodium_sumo.dart';

import 'app_helfer.dart';
import 'fake_server.dart';

const schnell = Argon2Parameter(ops: 1, mem: 8 * 1024 * 1024);

final _sig = 'ab' * 32;
final _fremd = 'cd' * 32;

/// Android-Teil im Speicher.
class FakeBruecke implements AutofillBruecke {
  FakeBruecke(this.a, {this.bestaetigt = const {}});
  AutofillAnfrage? a;

  /// Webseiten, deren Digital Asset Links die App bestätigen.
  final Set<String> bestaetigt;
  final gefragt = <String>[];
  ({String benutzer, String passwort, String titel})? gefuellt;
  String? einmalcode;
  int geschlossen = 0;

  @override
  Future<AutofillAnfrage?> anfrage() async => a;
  @override
  Future<bool> verknuepft(String domain) async {
    gefragt.add(domain);
    return bestaetigt.contains(domain);
  }

  @override
  Future<void> fuellen({required String benutzer, required String passwort, required String titel, String einmalcode = ''}) async {
    gefuellt = (benutzer: benutzer, passwort: passwort, titel: titel);
    this.einmalcode = einmalcode;
  }
  @override
  Future<void> schliessen() async => geschlossen++;
}

class AbgemeldetAnmeldung extends AppTestAnmeldung {
  @override
  Future<bool> beimStart() async => false;
}

TresorEintrag te(Eintrag e, {String id = 'e', bool schreibbar = true, bool geloescht = false, bool kaputt = false, String tresor = 't'}) =>
    TresorEintrag(
      tresorId: tresor,
      tresorName: tresor,
      schreibbar: schreibbar,
      zustand: EintragZustand(
        id: id,
        eintrag: kaputt ? null : e,
        version: 1,
        geaendert: DateTime(2026),
        geloescht: geloescht ? DateTime(2026) : null,
        kaputt: kaputt,
      ),
    );

void main() {
  group('Abgleich (rein)', () {
    test('Adressen lesen', () {
      expect(hostVon('https://Login.Example.com:8443/pfad'), 'login.example.com');
      expect(hostVon('example.com/login'), 'example.com');
      expect(hostVon('www.example.com.'), 'www.example.com');
      expect(hostVon('androidapp://ch.bank.app'), isNull);
      expect(hostVon('ftp://example.com'), isNull);
      expect(hostVon('  '), isNull);
      expect(paketVon('androidapp://ch.bank.app'), 'ch.bank.app');
      expect(paketVon('AndroidApp://ch.bank.app/'), 'ch.bank.app');
      expect(paketVon('https://bank.ch'), isNull);
    });

    test('Domain: genau, www, Unterseite – nie umgekehrt, nie ähnlich aussehende Seiten', () {
      expect(domainZuordnung('bank.ch', 'bank.ch'), Zuordnung.domain);
      expect(domainZuordnung('www.bank.ch', 'bank.ch'), Zuordnung.domain);
      expect(domainZuordnung('bank.ch', 'www.bank.ch'), Zuordnung.domain);
      expect(domainZuordnung('login.bank.ch', 'bank.ch'), Zuordnung.subdomain);
      expect(domainZuordnung('login.bank.ch', 'www.bank.ch'), Zuordnung.subdomain);
      expect(domainZuordnung('bank.ch', 'login.bank.ch'), isNull, reason: 'Elternseite bekommt nicht die Daten der Unterseite');
      expect(domainZuordnung('andere.login.bank.ch', 'login.bank.ch'), Zuordnung.subdomain);
      expect(domainZuordnung('bank.ch.boese.example', 'bank.ch'), isNull);
      expect(domainZuordnung('boesebank.ch', 'bank.ch'), isNull);
      expect(domainZuordnung('bank.ch', 'bank.com'), isNull);
    });

    test('öffentliche Endungen und IP-Adressen nur genau', () {
      expect(domainZuordnung('fremd.github.io', 'github.io'), isNull);
      expect(domainZuordnung('github.io', 'github.io'), Zuordnung.domain);
      expect(domainZuordnung('irgendwer.co.uk', 'co.uk'), isNull);
      expect(domainZuordnung('x.ch', 'ch'), isNull, reason: 'Endung allein');
      expect(domainZuordnung('ich.github.io', 'ich.github.io'), Zuordnung.domain);
      expect(domainZuordnung('192.168.1.1', '192.168.1.1'), Zuordnung.domain);
      expect(domainZuordnung('1.192.168.1.1', '192.168.1.1'), isNull);
    });

    test('App: Signatur muss passen, sonst nur Paketname mit Warnung', () {
      final mitSig = Eintrag(urls: ['androidapp://ch.bank.app'], weitere: {'apps': {'ch.bank.app': [_sig.toUpperCase()]}});
      expect(appZuordnung('ch.bank.app', [_sig], mitSig), Zuordnung.appSignatur);
      expect(appZuordnung('ch.bank.app', [_fremd], mitSig), isNull, reason: 'nachgebaute App mit gleichem Paketnamen');
      expect(appZuordnung('ch.bank.app', [], mitSig), isNull);
      final ohne = Eintrag(urls: ['androidapp://ch.bank.app']);
      expect(appZuordnung('ch.bank.app', [_fremd], ohne), Zuordnung.nurPaket);
      expect(Zuordnung.nurPaket.warnung, isTrue);
      expect(appZuordnung('ch.bank.app2', [_sig], mitSig), isNull);
      expect(appZuordnung('ch.bank.app', [_sig], Eintrag(urls: ['https://bank.ch'])), isNull, reason: 'Webadresse allein passt nicht auf Apps');
    });

    test('Webseiten, die eine App per Digital Asset Links bestätigen könnte', () {
      final eintraege = [
        Eintrag(urls: ['https://www.postfinance.ch/login', 'https://boese.example']),
        Eintrag(urls: ['https://login.bank.co.uk', 'androidapp://ch.postfinance.android', '10.0.0.1']),
      ];
      expect(verknuepfbareDomains('ch.postfinance.android', eintraege), ['www.postfinance.ch']);
      expect(verknuepfbareDomains('uk.co.bank.mobile', eintraege), ['login.bank.co.uk']);
      expect(verknuepfbareDomains('com.example', eintraege), isEmpty);
      final viele = [for (var i = 0; i < 10; i++) Eintrag(urls: ['https://s$i.ch.example'])];
      expect(verknuepfbareDomains('example.ch.x', viele, hoechstens: 3), hasLength(3));
    });

    test('Auswahl: Rangfolge, Gelöschte, Unlesbare und Leere fallen weg', () {
      final alle = [
        te(Eintrag(titel: 'b-Unterseite', passwort: 'x', urls: ['bank.ch']), id: '1'),
        te(Eintrag(titel: 'Zeta', passwort: 'x', urls: ['https://login.bank.ch']), id: '2'),
        te(Eintrag(titel: 'alpha', passwort: 'x', urls: ['https://login.bank.ch/a']), id: '3'),
        te(Eintrag(titel: 'Phishing', passwort: 'x', urls: ['https://login.bank.ch.boese.example']), id: '4'),
        te(Eintrag(titel: 'Papierkorb', passwort: 'x', urls: ['https://login.bank.ch']), id: '5', geloescht: true),
        te(Eintrag(titel: 'Kaputt'), id: '6', kaputt: true),
        te(Eintrag(titel: 'Leer', urls: ['https://login.bank.ch']), id: '7'),
      ];
      final t = auswaehlen(const AutofillHerkunft.web('login.bank.ch'), alle);
      expect([for (final x in t) x.eintrag.titel], ['alpha', 'Zeta', 'b-Unterseite']);
      expect(t.first.zuordnung, Zuordnung.domain);
      expect(t.last.zuordnung, Zuordnung.subdomain);
    });

    test('T4: ohne https nur genau gespeicherte http-Adressen; Speichern merkt http', () {
      final alle = [
        te(Eintrag(titel: 'https', passwort: 'x', urls: ['https://router.example']), id: '1'),
        te(Eintrag(titel: 'ohne Schema', passwort: 'x', urls: ['router.example']), id: '2'),
        te(Eintrag(titel: 'http', passwort: 'x', urls: ['http://router.example/login']), id: '3'),
        te(Eintrag(titel: 'http andere', passwort: 'x', urls: ['http://anders.example']), id: '4'),
      ];
      const unsicher = AutofillHerkunft.web('router.example', unsicher: true);
      expect([for (final x in auswaehlen(unsicher, alle)) x.eintrag.titel], ['http']);
      expect([for (final x in auswaehlen(const AutofillHerkunft.web('router.example'), alle)) x.eintrag.titel],
          ['http', 'https', 'ohne Schema']);
      expect(neuerEintrag(unsicher, benutzer: 'a', passwort: 'p').urls, ['http://router.example']);
      // vom Kanal: nur «https» gilt als sicher (fehlt das Schema, vor Android 9: unsicher)
      AutofillHerkunft h(Object? schema) =>
          AutofillAnfrage.ausKanal({'modus': 'fuellen', 'art': 'web', 'domain': 'bank.ch', 'schema': schema})!.herkunft;
      expect(h('https').unsicher, isFalse);
      expect(h('http').unsicher, isTrue);
      expect(h(null).unsicher, isTrue);
    });

    test('Auswahl für Apps: Signatur vor Asset Links vor Paketname', () {
      final alle = [
        te(Eintrag(titel: 'Nur Paket', passwort: 'x', urls: ['androidapp://ch.bank.app']), id: '1'),
        te(Eintrag(titel: 'Mit Signatur', passwort: 'x', urls: ['androidapp://ch.bank.app'], weitere: {'apps': {'ch.bank.app': [_sig]}}), id: '2'),
        te(Eintrag(titel: 'Webseite', passwort: 'x', urls: ['https://bank.ch']), id: '3'),
        te(Eintrag(titel: 'Fremde Signatur', passwort: 'x', urls: ['androidapp://ch.bank.app'], weitere: {'apps': {'ch.bank.app': [_fremd]}}), id: '4'),
      ];
      final h = AutofillHerkunft.app('ch.bank.app', zertifikate: [_sig]);
      expect([for (final x in auswaehlen(h, alle)) x.eintrag.titel], ['Mit Signatur', 'Nur Paket']);
      expect([for (final x in auswaehlen(h, alle, verknuepft: {'bank.ch'})) x.zuordnung],
          [Zuordnung.appSignatur, Zuordnung.appVerknuepft, Zuordnung.nurPaket]);
      // Webseite fragt: App-Einträge passen nie
      expect(auswaehlen(const AutofillHerkunft.web('bank.ch'), alle).map((x) => x.eintrag.titel), ['Webseite']);
    });

    test('Speichern: bestehender Eintrag nur in beschreibbaren Tresoren, neuer Eintrag mit Herkunft', () {
      final t = [
        Treffer(te(Eintrag(titel: 'Lesen', benutzer: 'Anna', passwort: 'x'), schreibbar: false), Zuordnung.domain),
        Treffer(te(Eintrag(titel: 'Meins', benutzer: 'anna ', passwort: 'x')), Zuordnung.subdomain),
      ];
      expect(bestehenderEintrag(t, 'ANNA')?.eintrag.titel, 'Meins');
      expect(bestehenderEintrag(t, 'bert'), isNull);

      final web = neuerEintrag(const AutofillHerkunft.web('www.shop.ch'), benutzer: 'a', passwort: 'p');
      expect([web.titel, web.urls], ['shop.ch', ['https://www.shop.ch']]);
      final app = neuerEintrag(AutofillHerkunft.app('ch.bank.app', appName: 'Bank', zertifikate: [_sig]), benutzer: 'a', passwort: 'p', titel: ' Meine Bank ');
      expect(app.titel, 'Meine Bank');
      expect(app.urls, ['androidapp://ch.bank.app']);
      expect(appSignaturen(app), {'ch.bank.app': [_sig]});
      // gespeichert und wieder gelesen (unbekanntes Feld bleibt erhalten)
      expect(appSignaturen(Eintrag.fromJson(jsonDecode(jsonEncode(app.toJson())) as Map<String, Object?>)), {'ch.bank.app': [_sig]});

      // Ergänzen: vorhandene Signatur wird nicht überschrieben, fehlende Adresse nachgetragen
      final alt = Eintrag(urls: ['androidapp://ch.bank.app'], weitere: {'apps': {'ch.bank.app': [_fremd]}});
      herkunftErgaenzen(alt, AutofillHerkunft.app('ch.bank.app', zertifikate: [_sig]));
      expect(appSignaturen(alt)['ch.bank.app'], [_fremd]);
      final w = Eintrag(urls: ['https://bank.ch']);
      herkunftErgaenzen(w, const AutofillHerkunft.web('login.bank.ch'));
      expect(w.urls, ['https://bank.ch'], reason: 'Unterseite passt schon');
      herkunftErgaenzen(w, const AutofillHerkunft.web('neu.example'));
      expect(w.urls, ['https://bank.ch', 'https://neu.example']);
    });

    test('Anfrage vom Kanal', () {
      final a = AutofillAnfrage.ausKanal({'modus': 'speichern', 'art': 'app', 'paket': 'ch.x', 'appName': 'X', 'zertifikate': [_sig],
        'benutzer': 'b', 'passwort': 'p', 'benutzerFeld': true})!;
      expect([a.modus, a.herkunft.paket, a.herkunft.anzeige, a.herkunft.zertifikate, a.benutzer, a.passwort],
          [AutofillModus.speichern, 'ch.x', 'X', [_sig], 'b', 'p']);
      final w = AutofillAnfrage.ausKanal({'modus': 'fuellen', 'art': 'web', 'domain': 'bank.ch', 'browser': 'Chrome', 'benutzerFeld': false})!;
      expect([w.modus, w.herkunft.web, w.herkunft.domain, w.benutzerFeld], [AutofillModus.fuellen, true, 'bank.ch', false]);
      final c = AutofillAnfrage.ausKanal({'modus': 'einmalcode', 'art': 'web', 'domain': 'bank.ch', 'einmalcodeFeld': true})!;
      expect(c.modus, AutofillModus.einmalcode);
      expect(AutofillAnfrage.ausKanal(null), isNull);
      expect(AutofillAnfrage.ausKanal({'art': 'anders'}), isNull);
    });
  });

  group('Ablauf mit Tresor', () {
    late SodiumSumo sodium;
    late Krypto k;
    late FakeServer server;

    setUpAll(() async {
      sodium = await SodiumSumoInit.init();
      k = Krypto(sodium);
    });

    setUp(() => server = FakeServer());

    /// Konto mit Geräteschlüssel auf dem Handy, eingerichtet und offen.
    Future<({TresorDienst d, TestAppSchluessel s})> handy(String sub, {bool admin = false, bool persoenlich = true}) async {
      if (admin) server.admins.add(sub);
      final s = TestAppSchluessel(vorgabe: persoenlich);
      final d = TresorDienst(krypto: k, api: server.als(sub), anmeldung: AppTestAnmeldung(), passkeys: Passkeys(), appSchluessel: s);
      await d.starten();
      d.einrichtungVorbereiten(parameter: schnell);
      await d.einrichtungAbschliessen();
      expect(d.phase, AppPhase.offen);
      return (d: d, s: s);
    }

    /// Autofill-Seite (eigene Instanz wie in der AutofillActivity).
    AutofillAblauf ablauf(String sub, TestAppSchluessel s, FakeBruecke b, {Anmeldung? anmeldung, DateTime Function()? uhr}) => AutofillAblauf(
      dienst: TresorDienst(krypto: k, api: server.als(sub), anmeldung: anmeldung ?? AppTestAnmeldung(), passkeys: Passkeys(),
          appSchluessel: s, nurAutofill: true),
      bruecke: b,
      uhr: uhr,
    );

    Future<String> anlegen() async {
      final h = await handy('anna', admin: true);
      final d = h.d;
      await d.speichern(null, Eintrag(titel: 'Bank', benutzer: 'anna', passwort: 'bank-pw', urls: ['https://bank.ch']));
      await d.speichern(null, Eintrag(titel: 'Phishing', benutzer: 'anna', passwort: 'falsch', urls: ['https://bank.ch.boese.example']));
      await d.speichern(null, Eintrag(titel: 'Bank-App', benutzer: 'anna-app', passwort: 'app-pw', urls: ['androidapp://ch.bank.app'],
          weitere: {'apps': {'ch.bank.app': [_sig]}}));
      await d.speichern(null, Eintrag(titel: 'Andere App', benutzer: 'x', passwort: 'y', urls: ['androidapp://ch.andere.app']));
      await d.tresorAnlegen('Team');
      final team = d.tresorId!;
      await d.speichern(null, Eintrag(titel: 'Team-Bank', benutzer: 'team', passwort: 'team-pw', urls: ['https://login.bank.ch']));
      _handys['anna'] = h.s;
      return team;
    }

    test('Webseite: entsperren, passende Einträge aus allen Tresoren, ausfüllen, danach gesperrt', () async {
      await anlegen();
      final s = _handys['anna']!;
      final vorher = s.abfragen;
      final b = FakeBruecke(AutofillAnfrage(modus: AutofillModus.fuellen, herkunft: const AutofillHerkunft.web('login.bank.ch', browser: 'Chrome')));
      final a = ablauf('anna', s, b);
      await a.starten();
      expect(a.phase, AutofillPhase.auswahl);
      expect(s.abfragen, vorher + 1, reason: 'eine Abfrage der Bildschirmsperre');
      expect([for (final t in a.treffer) (t.eintrag.titel, t.zuordnung, t.quelle.tresorName)],
          [('Team-Bank', Zuordnung.domain, 'Team'), ('Bank', Zuordnung.subdomain, 'Persönlich')]);
      expect(b.gefragt, isEmpty, reason: 'Asset Links nur für Apps');

      await a.waehlen(a.treffer.last);
      expect(b.gefuellt, (benutzer: 'anna', passwort: 'bank-pw', titel: 'Bank'));
      expect(a.dienst.phase, AppPhase.gesperrt, reason: 'Schlüssel vernichtet');
      expect(a.treffer, isEmpty);
      expect(a.beendet, isTrue);
    });

    test('ohne Benutzerfeld wird nur das Passwort gefüllt', () async {
      await anlegen();
      final b = FakeBruecke(AutofillAnfrage(modus: AutofillModus.fuellen, herkunft: const AutofillHerkunft.web('bank.ch'), benutzerFeld: false));
      final a = ablauf('anna', _handys['anna']!, b);
      await a.starten();
      await a.waehlen(a.treffer.single);
      expect(b.gefuellt?.benutzer, '');
      expect(b.gefuellt?.passwort, 'bank-pw');
      expect(b.einmalcode, '', reason: 'Eintrag ohne TOTP');
    });

    test('Eintrag mit TOTP: der aktuelle Einmalcode geht mit (für die Zwischenablage)', () async {
      final h = await handy('anna', admin: true);
      // RFC 6238, Geheimnis «12345678901234567890», SHA1, 8 Stellen: 59 s → 94287082
      await h.d.speichern(null, Eintrag(titel: 'Bank', benutzer: 'anna', passwort: 'bank-pw', urls: ['https://bank.ch'],
          totp: 'otpauth://totp/Bank:anna?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8'));
      _handys['anna'] = h.s;
      final b = FakeBruecke(AutofillAnfrage(modus: AutofillModus.fuellen, herkunft: const AutofillHerkunft.web('bank.ch')));
      final a = ablauf('anna', h.s, b, uhr: () => DateTime.fromMillisecondsSinceEpoch(59 * 1000, isUtc: true));
      await a.starten();
      await a.waehlen(a.treffer.single);
      expect(b.gefuellt?.passwort, 'bank-pw');
      expect(b.einmalcode, '94287082');
    });

    test('Vorschlag «Einmalcode»: nur Einträge mit TOTP, nur der Code wird gefüllt', () async {
      final h = await handy('anna', admin: true);
      await h.d.speichern(null, Eintrag(titel: 'Bank', benutzer: 'anna', passwort: 'bank-pw', urls: ['https://bank.ch'],
          totp: 'otpauth://totp/Bank:anna?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8'));
      await h.d.speichern(null, Eintrag(titel: 'Bank ohne Code', benutzer: 'bea', passwort: 'x', urls: ['https://bank.ch']));
      await h.d.speichern(null, Eintrag(titel: 'Kaputter Code', benutzer: 'cleo', passwort: 'y', urls: ['https://bank.ch'], totp: 'kein base32 !'));
      final b = FakeBruecke(AutofillAnfrage(modus: AutofillModus.einmalcode, herkunft: const AutofillHerkunft.web('login.bank.ch')));
      final a = ablauf('anna', h.s, b, uhr: () => DateTime.fromMillisecondsSinceEpoch(59 * 1000, isUtc: true));
      await a.starten();
      expect(a.phase, AutofillPhase.auswahl);
      expect([for (final t in a.treffer) t.eintrag.titel], ['Bank']);
      await a.waehlen(a.treffer.single);
      expect(b.gefuellt, (benutzer: '', passwort: '', titel: 'Bank'), reason: 'Benutzer und Passwort nicht nochmals');
      expect(b.einmalcode, '94287082');
      expect(a.dienst.phase, AppPhase.gesperrt);

      // Phishing-Schutz gilt auch hier: fremde Domain bekommt keinen Code
      final f = FakeBruecke(AutofillAnfrage(modus: AutofillModus.einmalcode, herkunft: const AutofillHerkunft.web('bank.ch.boese.example')));
      final a2 = ablauf('anna', h.s, f);
      await a2.starten();
      expect(a2.treffer, isEmpty);
    });

    test('App: Signatur, Paketname mit Warnung, nachgebaute App, Digital Asset Links', () async {
      await anlegen();
      final s = _handys['anna']!;
      Future<List<(String, Zuordnung)>> fuer(AutofillHerkunft h, {Set<String> bestaetigt = const {}, List<String>? gefragt}) async {
        final b = FakeBruecke(AutofillAnfrage(modus: AutofillModus.fuellen, herkunft: h), bestaetigt: bestaetigt);
        final a = ablauf('anna', s, b);
        await a.starten();
        expect(a.phase, AutofillPhase.auswahl);
        if (gefragt != null) expect(b.gefragt, gefragt);
        return [for (final t in a.treffer) (t.eintrag.titel, t.zuordnung)];
      }

      expect(await fuer(AutofillHerkunft.app('ch.bank.app', zertifikate: [_sig])), [('Bank-App', Zuordnung.appSignatur)]);
      expect(await fuer(AutofillHerkunft.app('ch.bank.app', zertifikate: [_fremd])), isEmpty, reason: 'gleicher Name, andere Signatur');
      expect(await fuer(AutofillHerkunft.app('ch.andere.app', zertifikate: [_fremd])), [('Andere App', Zuordnung.nurPaket)]);
      // ch.bank.android: Webseite bank.ch bestätigt die App; die Phishing-Seite wird gar nicht erst gefragt
      expect(await fuer(AutofillHerkunft.app('ch.bank.android', zertifikate: [_sig]), bestaetigt: {'bank.ch'}, gefragt: ['bank.ch', 'login.bank.ch']),
          [('Bank', Zuordnung.appVerknuepft)]);
    });

    test('neuen Login speichern: Tresor wählbar, verschlüsselt beim Server', () async {
      final team = await anlegen();
      final b = FakeBruecke(AutofillAnfrage(
          modus: AutofillModus.speichern, herkunft: const AutofillHerkunft.web('www.neu.example'), benutzer: 'anna@neu', passwort: 'neu-pw'));
      final a = ablauf('anna', _handys['anna']!, b);
      await a.starten();
      expect(a.phase, AutofillPhase.speichern);
      expect(a.bestehend, isNull);
      expect([for (final t in a.tresore) t.anzeigeName], ['Persönlich', 'Team']);
      await a.speichern(tresorId: team, titel: 'Neu');
      expect(a.meldung, isNull);
      expect(a.phase, AutofillPhase.fertig);
      expect(b.geschlossen, 1);
      expect(a.dienst.phase, AppPhase.gesperrt);
      expect(a.anfrage!.passwort, '', reason: 'Passwort vergessen');
      // beim Server nur ein Umschlag
      expect(jsonEncode(server.eintraege[team]), isNot(contains('neu-pw')));

      // in der App sichtbar
      final h = handy2(server, k, 'anna', _handys['anna']!);
      await h.starten();
      await h.mitAppEntsperren();
      await h.tresorWaehlen(team);
      final e = h.eintraege().firstWhere((x) => x.eintrag!.titel == 'Neu').eintrag!;
      expect([e.benutzer, e.passwort, e.urls], ['anna@neu', 'neu-pw', ['https://www.neu.example']]);
    });

    test('Passwort eines bestehenden Eintrags aktualisieren (mit Verlauf)', () async {
      await anlegen();
      final b = FakeBruecke(AutofillAnfrage(
          modus: AutofillModus.speichern, herkunft: const AutofillHerkunft.web('bank.ch'), benutzer: 'Anna', passwort: 'neues-bank-pw'));
      final a = ablauf('anna', _handys['anna']!, b);
      await a.starten();
      expect(a.bestehend?.eintrag.titel, 'Bank');
      final persoenlich = a.tresore.first.id;
      await a.speichern(tresorId: persoenlich, titel: 'egal');
      expect(a.meldung, isNull);
      expect(a.phase, AutofillPhase.fertig);
      final h = handy2(server, k, 'anna', _handys['anna']!);
      await h.starten();
      await h.mitAppEntsperren();
      await h.tresorWaehlen(persoenlich);
      final bank = h.eintraege().where((x) => x.eintrag!.titel == 'Bank').toList();
      expect(bank, hasLength(1), reason: 'kein zweiter Eintrag');
      expect(bank.single.eintrag!.passwort, 'neues-bank-pw');
      expect(bank.single.eintrag!.verlauf.first.passwort, 'bank-pw');
    });

    test('Lesen-Tresore: nicht zum Speichern angeboten, ihre Einträge nicht aktualisiert', () async {
      final team = await anlegen();
      final anna = handy2(server, k, 'anna', _handys['anna']!);
      await anna.starten();
      await anna.mitAppEntsperren();
      final bert = await handy('bert');
      await anna.mitgliedHinzufuegen(team, bert.d.kontoId!, Rolle.lesen);
      await anna.freischalten(anna.wartende.single);
      // bert vergleicht annas Prüfcode (unbekannter Aussteller, H1)
      await bert.d.tresoreLaden();
      await bert.d.ausstellerBestaetigen(bert.d.tresore.firstWhere((t) => t.id == team));

      final b = FakeBruecke(AutofillAnfrage(
          modus: AutofillModus.speichern, herkunft: const AutofillHerkunft.web('login.bank.ch'), benutzer: 'team', passwort: 'p'));
      final a = ablauf('bert', bert.s, b);
      await a.starten();
      expect(a.phase, AutofillPhase.speichern);
      expect(a.treffer.single.eintrag.titel, 'Team-Bank', reason: 'zum Ausfüllen sichtbar');
      expect(a.bestehend, isNull, reason: 'nur lesen');
      expect([for (final t in a.tresore) t.anzeigeName], ['Persönlich']);
      await expectLater(a.dienst.inTresorSpeichern(team, null, Eintrag(titel: 'x')), throwsA(isA<StateError>()));
    });

    test('abgebrochen, ohne Gerät, abgemeldet, abgelaufen, zu lange unbedient', () async {
      await anlegen();
      final s = _handys['anna']!;
      AutofillAnfrage web() => AutofillAnfrage(modus: AutofillModus.fuellen, herkunft: const AutofillHerkunft.web('bank.ch'));

      s.abbrechen = true;
      final a = ablauf('anna', s, FakeBruecke(web()));
      await a.starten();
      expect([a.phase, a.meldung], [AutofillPhase.entsperren, 'Abgebrochen.']);
      await a.entsperren();
      expect(a.phase, AutofillPhase.auswahl);
      await a.abbrechen();
      expect(a.dienst.phase, AppPhase.gesperrt);

      // Konto ohne Geräteschlüssel (geteiltes Handy)
      final bert = await handy('bert', persoenlich: false);
      final ohne = ablauf('bert', bert.s, FakeBruecke(web()));
      await ohne.starten();
      expect(ohne.phase, AutofillPhase.ohneGeraet);

      final ab = ablauf('anna', s, FakeBruecke(web()), anmeldung: AbgemeldetAnmeldung());
      await ab.starten();
      expect(ab.phase, AutofillPhase.abgemeldet);

      final weg = ablauf('anna', s, FakeBruecke(null));
      await weg.starten();
      expect(weg.phase, AutofillPhase.fehler);
      expect(weg.meldung, contains('abgelaufen'));
    });

    testWidgets('Seite: Liste mit Warnhinweis, Rückfrage vor dem Ausfüllen nur über den Paketnamen', (tester) async {
      await tester.runAsync(anlegen);
      final b = FakeBruecke(AutofillAnfrage(modus: AutofillModus.fuellen, herkunft: AutofillHerkunft.app('ch.andere.app', appName: 'Andere')));
      final a = AutofillAblauf(
        dienst: TresorDienst(krypto: k, api: server.als('anna'), anmeldung: AppTestAnmeldung(), passkeys: Passkeys(),
            appSchluessel: _handys['anna'], nurAutofill: true),
        bruecke: b,
        untaetigkeit: const Duration(seconds: 30),
      );
      await tester.pumpWidget(AutofillApp(ablauf: a));
      for (var i = 0; i < 10 && a.phase != AutofillPhase.auswahl; i++) {
        await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 50)));
        await tester.pump();
      }
      await tester.pump();
      expect(a.phase, AutofillPhase.auswahl);
      expect(find.text('Andere App'), findsOneWidget);
      expect(find.textContaining('Nur über den Paketnamen'), findsOneWidget);
      await tester.tap(find.text('Andere App'));
      await tester.pumpAndSettle();
      expect(find.text('Wirklich ausfüllen?'), findsOneWidget);
      await tester.tap(find.text('Ausfüllen').last);
      await tester.pumpAndSettle();
      expect(b.gefuellt?.passwort, 'y');

      // zu lange unbedient: schliesst und sperrt
      final b2 = FakeBruecke(AutofillAnfrage(modus: AutofillModus.fuellen, herkunft: const AutofillHerkunft.web('bank.ch')));
      final a2 = AutofillAblauf(
        dienst: TresorDienst(krypto: k, api: server.als('anna'), anmeldung: AppTestAnmeldung(), passkeys: Passkeys(),
            appSchluessel: _handys['anna'], nurAutofill: true),
        bruecke: b2,
        untaetigkeit: const Duration(seconds: 30),
      );
      await tester.pumpWidget(AutofillApp(ablauf: a2));
      for (var i = 0; i < 10 && a2.phase != AutofillPhase.auswahl; i++) {
        await tester.runAsync(() => Future<void>.delayed(const Duration(milliseconds: 50)));
        await tester.pump();
      }
      await tester.pump();
      expect(a2.phase, AutofillPhase.auswahl);
      await tester.pump(const Duration(seconds: 31));
      expect(b2.geschlossen, 1);
      expect(a2.dienst.phase, AppPhase.gesperrt);
      await tester.pumpWidget(const SizedBox());
    });
  });

  group('Anmeldung beim Ausfüllen', () {
    const oidc = OidcEinstellungen(issuer: 'https://authentik.test/o/', clientId: 'passwort', scopes: 'openid offline_access');

    http.Client client(List<Map<String, String>> anfragen, {Set<String> abgelehnt = const {}}) => MockClient((req) async {
      if (req.url.path.endsWith('openid-configuration')) {
        return http.Response(jsonEncode({'authorization_endpoint': 'https://authentik.test/a/', 'token_endpoint': 'https://authentik.test/t/'}), 200);
      }
      final f = req.bodyFields;
      anfragen.add(f);
      if (abgelehnt.contains(f['refresh_token'])) return http.Response('{"error":"invalid_grant"}', 400);
      return http.Response(jsonEncode({'access_token': 'a-${anfragen.length}', 'refresh_token': 'r-${anfragen.length}', 'expires_in': 1}), 200);
    });

    test('nur das gespeicherte Refresh-Token; eine laufende Anmeldung der App bleibt', () async {
      final t = TestAblage()..werte.addAll({'oidc.refresh': 'r-0', 'oidc.unterwegs': '{"s":"x"}'});
      final r = TestRueckweg()..beimNeustart = 'ch.rosenweg4303.passwort.oidc:/anmeldung?code=c&state=x';
      final anfragen = <Map<String, String>>[];
      final a = AppAnmeldung(oidc, rueckweg: r, ablage: t, client: client(anfragen), abbruchErkennen: false, nurGespeichert: true);
      expect(await a.beimStart(), isTrue);
      expect(anfragen.single['grant_type'], 'refresh_token');
      expect(t.werte['oidc.unterwegs'], '{"s":"x"}', reason: 'nicht angefasst');
      expect(r.beimNeustart, isNotNull, reason: 'Rückkehr gehört der App');
      expect(t.werte['oidc.refresh'], 'r-1');
    });

    test('hat ein anderer Teil der App inzwischen erneuert, gilt dessen Token', () async {
      final t = TestAblage()..werte['oidc.refresh'] = 'r-alt';
      final anfragen = <Map<String, String>>[];
      final a = AppAnmeldung(oidc, rueckweg: TestRueckweg(), ablage: t, client: client(anfragen, abgelehnt: {'r-alt'}), abbruchErkennen: false);
      // App hält r-alt im Speicher; die Autofill-Seite hat inzwischen erneuert und r-neu gespeichert
      t.werte['oidc.refresh'] = 'r-neu';
      expect(await a.beimStart(), isTrue);
      expect(anfragen.last['refresh_token'], 'r-neu');
      // gleichzeitig erneuert: abgelehnt, aber im Speicher steht schon ein neueres → damit nochmals
      final t2 = TestAblage()..werte['oidc.refresh'] = 'r-x';
      final anfragen2 = <Map<String, String>>[];
      late AppAnmeldung a2;
      final c = MockClient((req) async {
        if (req.url.path.endsWith('openid-configuration')) {
          return http.Response(jsonEncode({'token_endpoint': 'https://authentik.test/t/', 'authorization_endpoint': 'https://authentik.test/a/'}), 200);
        }
        final f = req.bodyFields;
        anfragen2.add(f);
        if (f['refresh_token'] == 'r-x') {
          t2.werte['oidc.refresh'] = 'r-y'; // der andere Teil war schneller
          return http.Response('{"error":"invalid_grant"}', 400);
        }
        return http.Response(jsonEncode({'access_token': 'ok', 'refresh_token': 'r-z', 'expires_in': 600}), 200);
      });
      a2 = AppAnmeldung(oidc, rueckweg: TestRueckweg(), ablage: t2, client: c, abbruchErkennen: false);
      expect(await a2.beimStart(), isTrue);
      expect([for (final f in anfragen2) f['refresh_token']], ['r-x', 'r-y']);
      expect(t2.werte['oidc.refresh'], 'r-z');
      // abgemeldet (Token gelöscht): kein Erneuern mehr
      t2.werte.remove('oidc.refresh');
      await Future<void>.delayed(const Duration(milliseconds: 1));
      expect(await a2.beimStart(), isFalse);
    });
  });
}

final _handys = <String, TestAppSchluessel>{};

/// Zweite Instanz (wie die App neben der Autofill-Seite) mit demselben Keystore.
TresorDienst handy2(FakeServer server, Krypto k, String sub, TestAppSchluessel s) =>
    TresorDienst(krypto: k, api: server.als(sub), anmeldung: AppTestAnmeldung(), passkeys: Passkeys(), appSchluessel: s);
