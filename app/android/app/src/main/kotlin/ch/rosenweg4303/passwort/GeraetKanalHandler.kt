// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort

import android.content.ActivityNotFoundException
import android.content.ComponentName
import android.content.Context
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import android.view.WindowManager
import android.view.autofill.AutofillManager
import androidx.credentials.CredentialManager
import androidx.fragment.app.FragmentActivity
import ch.rosenweg4303.passwort.passkey.PasskeyAnbieter
import ch.rosenweg4303.passwort.passkey.VerzeichnisDatei
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel

/**
 * Kanal "ch.rosenweg4303.passwort/geraet" fuer lib/dienste/geraet_kanal.dart, gemeinsam fuer
 * die App (MainActivity) und das Ausfuellen (AutofillActivity): Geraeteschluessel,
 * Bildschirmschutz, Zwischenablage, kleine Einstellungen, Autofill-Einstellung.
 * [rueckkehrAbholen]: Rueckkehr von authentik (nur MainActivity).
 */
class GeraetKanalHandler(
    private val activity: FragmentActivity,
    private val rueckkehrAbholen: () -> String? = { null },
) : MethodChannel.MethodCallHandler {
    companion object {
        const val NAME = "ch.rosenweg4303.passwort/geraet"
    }

    private val tresor = GeraeteTresor(activity)
    private val geteilt by lazy { GeteiltTresor(activity.applicationContext) }
    private val werte by lazy { activity.getSharedPreferences("rosenweg-passwort-werte", Context.MODE_PRIVATE) }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "geraet" -> result.success(
                mapOf(
                    "name" to listOf(Build.MANUFACTURER.replaceFirstChar { it.uppercase() }, Build.MODEL)
                        .distinct().joinToString(" ").trim(),
                    "sdk" to Build.VERSION.SDK_INT,
                ),
            )
            "verfuegbar" -> result.success(tresor.verfuegbar())
            "laden" -> result.success(tresor.laden())
            "einschliessen" -> tresor.einschliessen(
                call.argument<String>("kontoId")!!,
                call.argument<String>("geraetId")!!,
                call.argument<ByteArray>("geheimnis")!!,
                call.argument<String>("titel")!!,
                call.argument<String>("text")!!,
            ) { f -> if (f == null) result.success(null) else result.error(f.code, f.message, null) }
            "aufschliessen" -> tresor.aufschliessen(
                call.argument<String>("geraetId")!!,
                call.argument<String>("titel")!!,
                call.argument<String>("text")!!,
            ) { wert, f -> if (f == null) result.success(wert) else result.error(f.code, f.message, null) }
            "vergessen" -> {
                tresor.vergessen()
                result.success(null)
            }
            "wert" -> result.success(werte.getString(call.argument<String>("schluessel")!!, null))
            "wertSetzen" -> {
                val s = call.argument<String>("schluessel")!!
                val w = call.argument<String>("wert")
                werte.edit().apply { if (w == null) remove(s) else putString(s, w) }.apply()
                result.success(null)
            }
            "bildschirmSchutz" -> {
                // Entsperrt: keine Bildschirmfotos, Aufnahmen und keine Vorschau in «Zuletzt verwendet».
                if (call.argument<Boolean>("an") == true) {
                    activity.window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                } else {
                    activity.window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                }
                result.success(null)
            }
            "kopieren" -> {
                Zwischenablage.kopieren(activity, call.argument<String>("text")!!, (call.argument<Int>("sekunden") ?: 30).toLong())
                result.success(null)
            }
            "ablageLeeren" -> {
                Zwischenablage.leeren(activity)
                result.success(null)
            }
            "rueckkehrAbholen" -> result.success(rueckkehrAbholen())
            "autofillStatus" -> {
                val am = activity.getSystemService(AutofillManager::class.java)
                result.success(
                    mapOf(
                        "unterstuetzt" to (am?.isAutofillSupported == true),
                        "aktiv" to (am?.hasEnabledAutofillServices() == true),
                    ),
                )
            }
            "autofillEinrichten" -> {
                // Systemeinstellung «Autofill-Dienst»: Android fragt dort selbst nach.
                val intent = Intent(Settings.ACTION_REQUEST_SET_AUTOFILL_SERVICE, Uri.parse("package:${activity.packageName}"))
                try {
                    activity.startActivity(intent)
                    result.success(true)
                } catch (_: ActivityNotFoundException) {
                    result.success(false)
                }
            }
            "autofillAusschalten" -> {
                activity.getSystemService(AutofillManager::class.java)?.disableAutofillServices()
                result.success(null)
            }
            // Passkeys (Etappe 4c): Anbieter fuer Credential Manager, erst ab Android 14
            "passkeyStatus" -> {
                val aktiv = Build.VERSION.SDK_INT >= 34 && try {
                    activity.getSystemService(android.credentials.CredentialManager::class.java)
                        ?.isEnabledCredentialProviderService(ComponentName(activity, PasskeyAnbieter::class.java)) == true
                } catch (_: Exception) {
                    false
                }
                result.success(mapOf("unterstuetzt" to (Build.VERSION.SDK_INT >= 34), "aktiv" to aktiv))
            }
            "passkeyEinrichten" -> {
                // Systemeinstellung «Passwoerter, Passkeys und Konten» mit Rosenweg Passwort
                val ok = Build.VERSION.SDK_INT >= 34 && try {
                    activity.startActivity(Intent(Settings.ACTION_CREDENTIAL_PROVIDER, Uri.parse("package:${activity.packageName}")))
                    true
                } catch (_: ActivityNotFoundException) {
                    try {
                        // Rueckfall: die Einstellung, die Credential Manager selbst kennt
                        val opt = android.app.ActivityOptions.makeBasic()
                        @Suppress("DEPRECATION")
                        opt.setPendingIntentBackgroundActivityStartMode(android.app.ActivityOptions.MODE_BACKGROUND_ACTIVITY_START_ALLOWED)
                        CredentialManager.create(activity).createSettingsPendingIntent().send(activity, 0, null, null, null, null, opt.toBundle())
                        true
                    } catch (_: Exception) {
                        false
                    }
                }
                result.success(ok)
            }
            // Lokales Passkey-Verzeichnis (nur Metadaten, ohne Abfrage lesbar fuer den PasskeyAnbieter)
            "passkeyVerzeichnisSchreiben" -> geteiltAusfuehren(result) {
                // Darunter bietet Android keine Passkey-Anbieter an: nichts aufschreiben.
                if (Build.VERSION.SDK_INT >= 34) VerzeichnisDatei.schreiben(activity, call.argument<String>("json")!!) else Unit
            }
            "passkeyVerzeichnisLoeschen" -> geteiltAusfuehren(result) { VerzeichnisDatei.loeschen(activity) }
            // Geteilte Rosenweg-Telefone: Anlage-Provider nur, wenn er wirklich Rosenweg Geraet ist
            // (Paket und Signatur, achte Pruefung B-2); vor jeder Verbindung zum Provider.
            "anlageEcht" -> geteiltAusfuehren(result) { AnlagePruefung.echt(activity) }
            // Geteilte Rosenweg-Telefone (GeteiltTresor): PIN-Huelle im Keystore, ohne Abfrage
            "geteiltPin" -> result.success(geteilt.pinGesetzt())
            "geteiltVorhanden" -> geteiltAusfuehren(result) { geteilt.vorhanden(call.argument<String>("geraetId")!!) }
            "geteiltEinpacken" -> geteiltAusfuehren(result) {
                geteilt.einpacken(call.argument<String>("geraetId")!!, call.argument<ByteArray>("innen")!!, call.argument<ByteArray>("aad")!!)
            }
            "geteiltAuspacken" -> geteiltAusfuehren(result) {
                geteilt.auspacken(call.argument<String>("geraetId")!!, call.argument<ByteArray>("aussen")!!, call.argument<ByteArray>("aad")!!)
            }
            "geteiltVergessen" -> geteiltAusfuehren(result) { geteilt.vergessen(call.argument<String>("geraetId")!!) }
            else -> result.notImplemented()
        }
    }

    /** Keystore-Arbeit ausserhalb des UI-Threads (StrongBox braucht ein paar hundert ms). */
    private fun geteiltAusfuehren(result: MethodChannel.Result, arbeit: () -> Any?) {
        Thread {
            val antwort = try {
                Result.success(arbeit().takeUnless { it is Unit })
            } catch (e: Exception) {
                Result.failure(e)
            }
            activity.runOnUiThread {
                antwort.fold(
                    { result.success(it) },
                    { e -> result.error(if (e is javax.crypto.AEADBadTagException) "ungueltig" else "fehler", "${e.javaClass.simpleName} ${e.message ?: ""}".trim(), null) },
                )
            }
        }.start()
    }
}
