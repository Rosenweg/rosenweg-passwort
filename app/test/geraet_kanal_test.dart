// SPDX-License-Identifier: GPL-3.0-or-later
//
// Bytes aus dem Android-Kanal kommen schreibgeschützt an (dart:ui). Entsperren mit
// Bildschirmsperre oder PIN überschreibt sie danach mit Nullen: Der Kanal muss
// beschreibbare Kopien liefern.
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:rosenweg_passwort/dienste/geraet_kanal.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const kanal = 'ch.rosenweg4303.passwort/geraet';
  const codec = StandardMethodCodec();
  final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  final geheimnis = Uint8List.fromList(List.generate(32, (i) => i + 1));
  Object? antwort;

  setUp(() {
    debugDefaultTargetPlatformOverride = TargetPlatform.android;
    antwort = geheimnis;
    messenger.setMockMessageHandler(kanal, (m) async {
      final ruf = codec.decodeMethodCall(m);
      final Object? wert = ruf.method == 'geraet' ? {'name': 'Test', 'sdk': 36} : antwort;
      return codec.encodeSuccessEnvelope(wert).asUnmodifiableView(); // wie dart:ui
    });
  });
  tearDown(() {
    messenger.setMockMessageHandler(kanal, null);
    debugDefaultTargetPlatformOverride = null;
    GeraetKanal.android = null;
  });

  test('Der Prüfaufbau liefert wirklich schreibgeschützte Bytes', () async {
    final roh = (await const MethodChannel(kanal).invokeMethod<Uint8List>('aufschliessen'))!;
    expect(() => roh.fillRange(0, roh.length, 0), throwsUnsupportedError);
  });

  test('aufschliessen (Bildschirmsperre): Bytes lassen sich überschreiben', () async {
    final k = (await GeraetKanal.laden())!;
    final roh = await k.aufschliessen(geraetId: 'g', titel: 't', text: 'x');
    expect(roh, geheimnis);
    roh.fillRange(0, roh.length, 0);
    expect(roh, everyElement(0));
  });

  test('geteiltAuspacken (PIN): Bytes lassen sich überschreiben, null bleibt null', () async {
    final k = (await GeraetKanal.laden())!;
    final innen = (await k.geteiltAuspacken(geraetId: 'g', aussen: Uint8List(1), aad: Uint8List(1)))!;
    expect(innen, geheimnis);
    innen.fillRange(0, innen.length, 0);
    expect(innen, everyElement(0));
    antwort = null;
    expect(await k.geteiltAuspacken(geraetId: 'g', aussen: Uint8List(1), aad: Uint8List(1)), isNull);
  });
}
