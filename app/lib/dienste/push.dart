// SPDX-License-Identifier: GPL-3.0-or-later
//
// Android: Signale auch, wenn die App nicht läuft (Etappe 3d), nach der
// Rosenweg-Regel «FCM, ohne FCM automatisch MQTT» (rosenweg-basis docs/push.md,
// commons-rosenweg Modul zustellung):
//
//   FCM     Token von firebase_messaging (gemeinsames Firebase-Projekt; ohne
//           google-services.json startet Firebase nicht → kein Token)
//   MQTT    eigene Verbindung zum Rosenweg-Broker (Kotlin, PasswortZustellung.kt);
//           den Lesezugang und das Thema gibt die Haupt-API über die
//           Rosenweg-Anmeldung des Handys (Begleit-App «Rosenweg Anmeldung»)
//
// Beides kommt an den Geräteeintrag beim Passwort-Server (PUT
// /geraete/:id/zustellung); der Server sendet über beide, das Handy nimmt, was
// es hat. Ob die eigene Verbindung läuft, entscheidet das Modul zustellung
// (keine Play-Dienste, FCM kaputt, Netz ohne Internet).
//
// Im Hintergrund zeigt die App nur «Neues Gerät wartet auf Freigabe» bzw.
// «Bestätigung wartet» (ohne Namen, ohne Inhalt); Tresor-Signale holt sie beim
// nächsten Öffnen ohnehin nach.
import 'dart:async';
import 'dart:ui' show DartPluginRegistrant;

import 'package:firebase_core/firebase_core.dart';
import 'package:firebase_messaging/firebase_messaging.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter/widgets.dart';
import 'package:flutter_local_notifications/flutter_local_notifications.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';

import 'api.dart';

/// Was der TresorDienst braucht (Tests: Attrappe).
abstract class PushZustellung {
  /// Nach dem Entsperren: Token und Thema holen und beim Server an dieses Gerät melden.
  Future<void> einschalten({required String kontoId, required String geraetId});

  /// Abgemeldet: keine eigene Verbindung, keine Meldungen mehr.
  Future<void> ausschalten();
}

/// Meldung im Hintergrund: was zeigen? (rein, für Tests) null = nichts, '' = Meldung weg.
({int id, String titel, String text})? meldungFuer(Map<String, Object?> daten) {
  final offen = int.tryParse('${daten['offen'] ?? ''}');
  return switch (daten['art']) {
    'freigabe' when offen != null => (
      id: 4401,
      titel: offen > 0 ? 'Neues Gerät wartet auf Freigabe' : '',
      text: 'Öffnen Sie Rosenweg Passwort, um es freizugeben oder abzulehnen.',
    ),
    'bestaetigung' when offen != null => (
      id: 4402,
      titel: offen > 0 ? 'Schlüssel wartet auf Bestätigung' : '',
      text: 'Ein Admin muss einen Schlüssel in Rosenweg Passwort bestätigen.',
    ),
    _ => null,
  };
}

const _kontoSchluessel = 'push_konto';
const _kanalId = 'passwort_freigaben';
const _kanalName = 'Freigaben und Bestätigungen';

/// Meldung zeigen bzw. entfernen (Vordergrund und FCM-Hintergrund-Isolate).
Future<void> meldungZeigen(Map<String, Object?> daten) async {
  final m = meldungFuer(daten);
  if (m == null) return;
  // Nur für das Konto, das auf diesem Handy angemeldet ist.
  final konto = await const FlutterSecureStorage().read(key: _kontoSchluessel);
  if (konto == null || daten['konto'] != konto) return;
  final n = FlutterLocalNotificationsPlugin();
  await n.initialize(settings: const InitializationSettings(android: AndroidInitializationSettings('@mipmap/ic_launcher')));
  if (m.titel.isEmpty) return n.cancel(id: m.id);
  await n.show(
    id: m.id,
    title: m.titel,
    body: m.text,
    notificationDetails: const NotificationDetails(
      android: AndroidNotificationDetails(
        _kanalId,
        _kanalName,
        channelDescription: 'Ein neues Gerät möchte freigegeben werden, oder ein Schlüssel wartet auf Bestätigung.',
        importance: Importance.high,
        priority: Priority.high,
        visibility: NotificationVisibility.public,
        category: AndroidNotificationCategory.status,
      ),
    ),
  );
}

/// FCM-Datennachricht bei geschlossener App (eigener Isolate von firebase_messaging).
@pragma('vm:entry-point')
Future<void> passwortPushImHintergrund(RemoteMessage m) async {
  WidgetsFlutterBinding.ensureInitialized();
  DartPluginRegistrant.ensureInitialized();
  try {
    await meldungZeigen(Map<String, Object?>.of(m.data));
  } catch (_) {
    // nichts zu tun
  }
}

/// Android: FCM über firebase_messaging, eigene Verbindung über Kotlin.
class AndroidPush implements PushZustellung {
  AndroidPush(this.api);
  final PasswortApi api;

  static const kanal = MethodChannel('ch.rosenweg4303.passwort/zustellung');
  StreamSubscription<String>? _neu;

  /// Vor runApp: Hintergrund-Empfang von FCM anmelden (ohne Firebase still).
  static void vorbereiten() {
    if (kIsWeb || defaultTargetPlatform != TargetPlatform.android) return;
    try {
      FirebaseMessaging.onBackgroundMessage(passwortPushImHintergrund);
    } catch (_) {
      // ohne Firebase: nur die eigene Verbindung
    }
  }

  @override
  Future<void> einschalten({required String kontoId, required String geraetId}) async {
    await const FlutterSecureStorage().write(key: _kontoSchluessel, value: kontoId);
    // Android 13+: Meldungen erlauben (einmal gefragt; ohne bleibt es still).
    try {
      await FlutterLocalNotificationsPlugin()
          .resolvePlatformSpecificImplementation<AndroidFlutterLocalNotificationsPlugin>()
          ?.requestNotificationsPermission();
    } catch (_) {
      // weiter ohne Meldungen
    }
    // Eigene Verbindung vorbereiten; das Thema kommt von der Haupt-API (falls das
    // Handy bei Rosenweg angemeldet ist), sonst null.
    final thema = await kanal.invokeMethod<String>('einschalten', {'konto': kontoId});
    final token = await _fcmToken();
    final antwort = await api.zustellungSetzen(geraetId, fcmToken: token, thema: thema);
    // FCM geht nur mit Token UND Schlüssel beim Server; sonst nimmt das Modul die eigene Verbindung.
    await kanal.invokeMethod<void>('fcm', {'ok': token != null && antwort['fcm'] == true});
    // Klassisches Registrierungs-Token wie rosenweg_basis: der Server sendet über HTTP v1 an `token`.
    if (token == null) return;
    // ignore: deprecated_member_use
    _neu ??= FirebaseMessaging.instance.onTokenRefresh.listen((t) {
      unawaited(api.zustellungSetzen(geraetId, fcmToken: t, thema: thema).then((a) => kanal.invokeMethod<void>('fcm', {'ok': a['fcm'] == true})).catchError((Object _) {}));
    }, onError: (Object _) {});
    // Im Vordergrund kommt alles über den Signal-Strom; FCM zeigt dann nichts.
  }

  Future<String?> _fcmToken() async {
    try {
      if (Firebase.apps.isEmpty) await Firebase.initializeApp();
      // ignore: deprecated_member_use
      return await FirebaseMessaging.instance.getToken().timeout(const Duration(seconds: 20));
    } catch (_) {
      // keine google-services.json, keine Play-Dienste, kein Netz
      return null;
    }
  }

  @override
  Future<void> ausschalten() async {
    await _neu?.cancel();
    _neu = null;
    await const FlutterSecureStorage().delete(key: _kontoSchluessel);
    await kanal.invokeMethod<void>('ausschalten');
  }
}
