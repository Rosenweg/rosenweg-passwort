// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.ContentProvider
import android.content.ContentValues
import android.content.Context
import android.database.Cursor
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.util.Log
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import ch.rosenweg4303.cloud.RosenwegAnmeldung
import ch.rosenweg4303.zustellung.Zustellung
import io.flutter.plugin.common.BinaryMessenger
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.util.concurrent.Executors

/**
 * Signale im Hintergrund (Etappe 3d), Android-Teil von lib/dienste/push.dart.
 *
 * Regel «FCM, ohne FCM automatisch MQTT» wie rosenweg-basis (Push.kt) mit dem Modul `zustellung`
 * von commons-rosenweg: Dart meldet nur, ob FCM geht ([Zustellung.fcm]); geht es nicht, haelt das
 * Modul eine eigene MQTT-Verbindung zum Rosenweg-Broker. Den Lesezugang und das Thema
 * `zustellung/<uid>/ch.rosenweg4303.passwort` gibt die Haupt-API (POST /api/me/zustellung) ueber die
 * Rosenweg-Anmeldung des Handys (commons cloud). Das Thema meldet Dart an den Geraeteeintrag beim
 * Passwort-Server; der schreibt dorthin (nur «Tresor X hat Version Y» bzw. «Freigabe wartet»).
 *
 * Eigene Anbindung statt RosenwegPush der Basis: die Passwort-App meldet sich bei ihrem eigenen
 * Server an (nicht /api/me/push-geraete) und zeigt im Hintergrund nur zwei Meldungen, keine
 * HintergrundAbfrage. Geteilte Telefone (Rosenweg Geraet): noch kein Push.
 */
object PasswortZustellung {
    private const val TAG = "PasswortZustellung"
    private const val PREFS = "passwort_zustellung"
    private const val API = "https://rosenweg4303.ch"
    private const val APP = "ch.rosenweg4303.passwort"
    private const val FRIST_MS = 20_000

    // gleich wie lib/dienste/push.dart (meldungFuer, _kanalId)
    private const val KANAL = "passwort_freigaben"
    private const val MELDUNG_FREIGABE = 4401
    private const val MELDUNG_BESTAETIGUNG = 4402

    @Volatile private var eingerichtet = false

    /** Ist die App vorne? (dann kommt alles ueber den Signal-Strom, keine Meldung) */
    @Volatile var vorne = false

    private fun prefs(c: Context) = c.applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    fun an(c: Context) = prefs(c).getBoolean("an", false)

    fun einrichten(c: Context) {
        if (eingerichtet) return
        val app = c.applicationContext as? Application ?: return
        eingerichtet = true
        Zustellung.einrichten(app, Anbindung)
    }

    /** Nach dem Entsperren (Hintergrund-Thread): an, Zugang holen -> Thema oder null. */
    fun einschalten(c: Context, konto: String): String? {
        prefs(c).edit().putBoolean("an", true).putString("konto", konto).apply()
        einrichten(c)
        val thema = if (Anbindung.angemeldet(c)) Anbindung.zugang(c)?.themen?.firstOrNull { it != Zustellung.KRISE } else null
        prefs(c).edit().putString("thema", thema).apply()
        Zustellung.pruefen(c)
        return thema
    }

    fun ausschalten(c: Context) {
        prefs(c).edit().putBoolean("an", false).remove("konto").remove("thema").apply()
        NotificationManagerCompat.from(c).cancel(MELDUNG_FREIGABE)
        NotificationManagerCompat.from(c).cancel(MELDUNG_BESTAETIGUNG)
        if (eingerichtet) Zustellung.pruefen(c)
    }

    fun fcm(c: Context, ok: Boolean) {
        einrichten(c)
        Zustellung.fcm(c, ok)
    }

    fun pruefen(c: Context) {
        if (an(c)) {
            einrichten(c)
            Zustellung.pruefen(c)
        }
    }

    private object Anbindung : Zustellung.Anbindung {
        override fun angemeldet(c: Context): Boolean = try {
            an(c) && !RosenwegAnmeldung.geraetDa(c) && RosenwegAnmeldung.angemeldet(c)
        } catch (e: Exception) {
            false
        }

        override fun zugang(c: Context): Zustellung.Zugang? = try {
            val token = RosenwegAnmeldung.zugangsToken(c) ?: return null
            val v = URL("$API/api/me/zustellung").openConnection() as HttpURLConnection
            try {
                v.requestMethod = "POST"
                v.connectTimeout = FRIST_MS
                v.readTimeout = FRIST_MS
                v.doOutput = true
                v.setRequestProperty("Authorization", "Bearer $token")
                v.setRequestProperty("Content-Type", "application/json")
                v.setRequestProperty("Accept", "application/json")
                v.outputStream.use { it.write(JSONObject().put("app", APP).toString().toByteArray()) }
                val status = v.responseCode
                if (status == 401) RosenwegAnmeldung.zugangUngueltig()
                if (status != 200) {
                    Log.w(TAG, "kein Zugang (HTTP $status)")
                    null
                } else {
                    v.inputStream.bufferedReader().use { it.readText() }.let { Zustellung.Zugang.ausJson(it) }
                }
            } finally {
                v.disconnect()
            }
        } catch (e: Exception) {
            Log.w(TAG, "Zugang: ${e.javaClass.simpleName}")
            null
        }

        override fun nachricht(c: Context, thema: String, inhalt: ByteArray) {
            val o = try {
                JSONObject(String(inhalt, Charsets.UTF_8))
            } catch (e: Exception) {
                return
            }
            val p = prefs(c)
            // nur fuer das Konto, das hier angemeldet ist (Schutz gegen fremd gemeldete Themen)
            if (o.optString("app") != APP || o.optString("konto") != p.getString("konto", null)) return
            // retained: der letzte Stand kommt bei jeder Verbindung - nur Neues zaehlt
            val version = o.optLong("version", 0L)
            val schluessel = "version:$thema:${o.optString("art")}"
            if (version <= p.getLong(schluessel, 0L)) return
            p.edit().putLong(schluessel, version).apply()
            if (!vorne) meldung(c, o.optString("art"), if (o.has("offen")) o.optInt("offen", 0) else null)
        }
    }

    /** Gleiche Regel wie meldungFuer in lib/dienste/push.dart. */
    private fun meldung(c: Context, art: String, offen: Int?) {
        if (offen == null) return
        val (id, titel, text) = when (art) {
            "freigabe" -> Triple(MELDUNG_FREIGABE, "Neues Gerät wartet auf Freigabe", "Öffne Rosenweg Passwort, um es freizugeben oder abzulehnen.")
            "bestaetigung" -> Triple(MELDUNG_BESTAETIGUNG, "Schlüssel wartet auf Bestätigung", "Ein Admin muss einen Schlüssel in Rosenweg Passwort bestätigen.")
            else -> return
        }
        val nm = NotificationManagerCompat.from(c)
        if (offen <= 0) return nm.cancel(id)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            c.getSystemService(NotificationManager::class.java)?.createNotificationChannel(
                NotificationChannel(KANAL, "Freigaben und Bestätigungen", NotificationManager.IMPORTANCE_HIGH).apply {
                    description = "Ein neues Gerät möchte freigegeben werden, oder ein Schlüssel wartet auf Bestätigung."
                },
            )
        }
        val oeffnen = c.packageManager.getLaunchIntentForPackage(c.packageName)?.let {
            android.app.PendingIntent.getActivity(c, id, it, android.app.PendingIntent.FLAG_IMMUTABLE or android.app.PendingIntent.FLAG_UPDATE_CURRENT)
        }
        val n = NotificationCompat.Builder(c, KANAL)
            .setSmallIcon(c.applicationInfo.icon)
            .setContentTitle(titel)
            .setContentText(text)
            .setPriority(NotificationCompat.PRIORITY_HIGH)
            .setCategory(NotificationCompat.CATEGORY_STATUS)
            .setVisibility(NotificationCompat.VISIBILITY_PUBLIC)
            .setAutoCancel(true)
            .setContentIntent(oeffnen)
            .build()
        try {
            nm.notify(id, n)
        } catch (e: SecurityException) {
            // Android 13+ ohne Erlaubnis fuer Meldungen
        }
    }
}

/** Startet mit dem Prozess: Zustellung einrichten, falls die Signale an sind (auch nach Neustart). */
class PasswortZustellungStart : ContentProvider() {
    override fun onCreate(): Boolean {
        val c = context ?: return true
        try {
            if (PasswortZustellung.an(c)) PasswortZustellung.einrichten(c)
        } catch (e: Exception) {
            Log.w("PasswortZustellung", "Start: ${e.javaClass.simpleName}")
        }
        return true
    }

    override fun query(u: Uri, p: Array<out String>?, s: String?, a: Array<out String>?, o: String?): Cursor? = null
    override fun getType(u: Uri): String? = null
    override fun insert(u: Uri, v: ContentValues?): Uri? = null
    override fun delete(u: Uri, s: String?, a: Array<out String>?): Int = 0
    override fun update(u: Uri, v: ContentValues?, s: String?, a: Array<out String>?): Int = 0
}

/**
 * Kanal "ch.rosenweg4303.passwort/zustellung" (lib/dienste/push.dart):
 *  - einschalten {konto} -> Thema oder null
 *  - fcm {ok}
 *  - ausschalten
 */
class ZustellungKanal(private val c: Context, messenger: BinaryMessenger) : MethodChannel.MethodCallHandler {
    private val kanal = MethodChannel(messenger, NAME).also { it.setMethodCallHandler(this) }
    private val faden = Executors.newSingleThreadExecutor()
    private val haupt = Handler(Looper.getMainLooper())

    fun abbauen() {
        kanal.setMethodCallHandler(null)
        faden.shutdown()
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "einschalten" -> {
                val konto = call.argument<String>("konto") ?: return result.error("argument", "konto fehlt", null)
                faden.execute {
                    val thema = try {
                        PasswortZustellung.einschalten(c, konto)
                    } catch (e: Exception) {
                        null
                    }
                    haupt.post { result.success(thema) }
                }
            }
            "fcm" -> {
                PasswortZustellung.fcm(c, call.argument<Boolean>("ok") ?: false)
                result.success(null)
            }
            "ausschalten" -> {
                PasswortZustellung.ausschalten(c)
                result.success(null)
            }
            else -> result.notImplemented()
        }
    }

    companion object {
        const val NAME = "ch.rosenweg4303.passwort/zustellung"
    }
}
