// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort.autofill

import android.app.Activity
import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.service.autofill.Dataset
import android.view.WindowManager
import android.view.autofill.AutofillManager
import android.view.autofill.AutofillValue
import android.widget.Toast
import ch.rosenweg4303.passwort.GeraetKanalHandler
import ch.rosenweg4303.passwort.R
import ch.rosenweg4303.passwort.Zwischenablage
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.Executors

/**
 * Ausfuellen und Speichern mit eigener Flutter-Oberflaeche (Einstieg autofillMain in
 * lib/main.dart): entsperren mit der Bildschirmsperre, passende Eintraege waehlen bzw.
 * neuen Login in einen Tresor speichern. Kanal "ch.rosenweg4303.passwort/autofill" fuer
 * lib/dienste/autofill_kanal.dart, dazu der gewoehnliche Geraete-Kanal.
 *
 * Immer FLAG_SECURE (keine Bildschirmfotos), Beruehrungen nur ohne fremdes Fenster
 * darueber, ab Android 12 fremde Overlays ausgeblendet.
 */
class AutofillActivity : FlutterFragmentActivity() {
    private var anfrage: Zwischenspeicher.Anfrage? = null
    private var modus: String? = null
    private val hintergrund = Executors.newSingleThreadExecutor()
    private val haupt = Handler(Looper.getMainLooper())

    override fun getDartEntrypointFunctionName(): String = "autofillMain"

    override fun onCreate(savedInstanceState: Bundle?) {
        modus = intent.getStringExtra(PasswortAutofillService.EXTRA_MODUS)
        anfrage = Zwischenspeicher.holen(intent.getStringExtra(PasswortAutofillService.EXTRA_SCHLUESSEL))
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        window.decorView.filterTouchesWhenObscured = true
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) window.setHideOverlayWindows(true)
        setResult(Activity.RESULT_CANCELED)
    }

    override fun onDestroy() {
        hintergrund.shutdownNow()
        anfrage = null
        super.onDestroy()
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val bote = flutterEngine.dartExecutor.binaryMessenger
        MethodChannel(bote, GeraetKanalHandler.NAME).setMethodCallHandler(GeraetKanalHandler(this))
        MethodChannel(bote, "ch.rosenweg4303.passwort/autofill").setMethodCallHandler { call, result ->
            when (call.method) {
                "anfrage" -> result.success(beschreiben())
                "verknuepft" -> {
                    val a = anfrage?.herkunft as? Herkunft.App
                    val domain = call.argument<String>("domain")
                    if (a == null || domain == null) return@setMethodCallHandler result.success(false)
                    hintergrund.execute {
                        val ok = AssetLinksPruefer.pruefen(domain, a.paket, a.zertifikate)
                        haupt.post { result.success(ok) }
                    }
                }
                "fuellen" -> {
                    fuellen(
                        call.argument<String>("benutzer") ?: "",
                        call.argument<String>("passwort") ?: "",
                        call.argument<String>("titel") ?: "",
                        call.argument<String>("einmalcode") ?: "",
                    )
                    result.success(null)
                }
                "schliessen" -> {
                    result.success(null)
                    finish()
                }
                else -> result.notImplemented()
            }
        }
    }

    /** Was Dart wissen muss; beim Speichern einmal mit Benutzer und Passwort (danach weg). */
    private fun beschreiben(): Map<String, Any?>? {
        val a = anfrage ?: return null
        val m = mutableMapOf<String, Any?>("modus" to modus)
        when (val h = a.herkunft) {
            is Herkunft.Web -> m += mapOf("art" to "web", "domain" to h.domain, "browser" to h.browserName, "schema" to h.schema)
            is Herkunft.App -> m += mapOf(
                "art" to "app",
                "paket" to h.paket,
                "appName" to Zertifikate.appName(this, h.paket),
                "zertifikate" to h.zertifikate,
            )
            is Herkunft.Abgelehnt -> return null
        }
        a.speichern?.let {
            m["benutzer"] = it.benutzer
            m["passwort"] = it.passwort
            anfrage = Zwischenspeicher.Anfrage(a.herkunft)
        }
        m["benutzerFeld"] = a.benutzerIds.isNotEmpty()
        m["passwortFeld"] = a.passwortIds.isNotEmpty()
        m["einmalcodeFeld"] = a.einmalcodeIds.isNotEmpty()
        return m
    }

    /**
     * Felder fuellen. Mit [einmalcode] (Eintrag hat TOTP) kommt der aktuelle Code danach
     * in die Zwischenablage (sensibel, nach 30 s geleert) und ein Hinweis erscheint: Die
     * meisten Anmeldungen fragen ihn erst auf der naechsten Seite ab.
     */
    private fun fuellen(benutzer: String, passwort: String, titel: String, einmalcode: String) {
        val a = anfrage
        if (a == null) return finish()
        if (modus == PasswortAutofillService.MODUS_EINMALCODE) return einmalcodeFuellen(a, titel, einmalcode)
        if (modus != PasswortAutofillService.MODUS_FUELLEN) return finish()
        @Suppress("DEPRECATION")
        val ds = Dataset.Builder(Darstellung.ansicht(this, titel, benutzer))
        var werte = 0
        if (benutzer.isNotEmpty()) {
            for (id in a.benutzerIds) {
                @Suppress("DEPRECATION")
                ds.setValue(id, AutofillValue.forText(benutzer))
                werte++
            }
        }
        if (passwort.isNotEmpty()) {
            for (id in a.passwortIds) {
                @Suppress("DEPRECATION")
                ds.setValue(id, AutofillValue.forText(passwort))
                werte++
            }
        }
        if (werte > 0) setResult(Activity.RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, ds.build()))
        // Rueckfall aus 4a: Die meisten Anmeldungen fragen den Code erst auf der naechsten Seite ab. Dort
        // bietet der Dienst den Vorschlag «Einmalcode» an; die Zwischenablage hilft, wo kein Feld erkannt wird.
        if (einmalcode.isNotEmpty()) {
            Zwischenablage.kopieren(applicationContext, einmalcode, 30)
            Toast.makeText(
                applicationContext,
                "Einmalcode kopiert – einfügen, wenn danach gefragt wird. Wird nach 30 Sekunden gelöscht.",
                Toast.LENGTH_LONG,
            ).show()
        }
        finish()
    }

    /**
     * Vorschlag «Einmalcode» (Etappe 4b): den aktuellen Code ins erkannte Codefeld. Hat die Seite je Ziffer
     * ein Kaestchen (so viele Felder wie Ziffern), kommt in jedes eine Ziffer. Keine Zwischenablage.
     */
    private fun einmalcodeFuellen(a: Zwischenspeicher.Anfrage, titel: String, code: String) {
        val ids = a.einmalcodeIds
        if (code.isNotEmpty() && ids.isNotEmpty()) {
            @Suppress("DEPRECATION")
            val ds = Dataset.Builder(Darstellung.ansicht(this, titel, getString(R.string.autofill_einmalcode)))
            val einzeln = ids.size > 1 && ids.size == code.length
            ids.forEachIndexed { i, id ->
                @Suppress("DEPRECATION")
                ds.setValue(id, AutofillValue.forText(if (einzeln) code[i].toString() else code))
            }
            setResult(Activity.RESULT_OK, Intent().putExtra(AutofillManager.EXTRA_AUTHENTICATION_RESULT, ds.build()))
        }
        finish()
    }
}
