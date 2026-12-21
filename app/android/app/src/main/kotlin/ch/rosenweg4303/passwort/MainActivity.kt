// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort

import android.content.Context
import android.content.Intent
import android.os.Build
import android.view.WindowManager
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

/**
 * FlutterFragmentActivity: die Abfrage der Bildschirmsperre (androidx.biometric) braucht
 * eine FragmentActivity. Kanal "ch.rosenweg4303.passwort/geraet" fuer
 * lib/dienste/geraet_kanal.dart: Geraeteschluessel, Bildschirmschutz, Zwischenablage,
 * Einstellungen und die Rueckkehr von authentik.
 */
class MainActivity : FlutterFragmentActivity() {
    private var kanal: MethodChannel? = null
    private var tresor: GeraeteTresor? = null

    /** Rueckkehr von authentik, die Dart noch nicht abgeholt hat (z. B. nach einem Neustart der App). */
    private var rueckkehr: String? = null

    private val werte by lazy { getSharedPreferences("rosenweg-passwort-werte", Context.MODE_PRIVATE) }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val t = GeraeteTresor(this)
        tresor = t
        rueckkehrMerken(intent)
        val k = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, "ch.rosenweg4303.passwort/geraet")
        kanal = k
        k.setMethodCallHandler { call, result ->
            when (call.method) {
                "geraet" -> result.success(
                    mapOf(
                        "name" to listOf(Build.MANUFACTURER.replaceFirstChar { it.uppercase() }, Build.MODEL)
                            .distinct().joinToString(" ").trim(),
                        "sdk" to Build.VERSION.SDK_INT,
                    ),
                )
                "verfuegbar" -> result.success(t.verfuegbar())
                "laden" -> result.success(t.laden())
                "einschliessen" -> t.einschliessen(
                    call.argument<String>("kontoId")!!,
                    call.argument<String>("geraetId")!!,
                    call.argument<ByteArray>("geheimnis")!!,
                    call.argument<String>("titel")!!,
                    call.argument<String>("text")!!,
                ) { f -> if (f == null) result.success(null) else result.error(f.code, f.message, null) }
                "aufschliessen" -> t.aufschliessen(
                    call.argument<String>("geraetId")!!,
                    call.argument<String>("titel")!!,
                    call.argument<String>("text")!!,
                ) { wert, f -> if (f == null) result.success(wert) else result.error(f.code, f.message, null) }
                "vergessen" -> {
                    t.vergessen()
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
                        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
                    } else {
                        window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
                    }
                    result.success(null)
                }
                "kopieren" -> {
                    Zwischenablage.kopieren(this, call.argument<String>("text")!!, (call.argument<Int>("sekunden") ?: 30).toLong())
                    result.success(null)
                }
                "ablageLeeren" -> {
                    Zwischenablage.leeren(this)
                    result.success(null)
                }
                "rueckkehrAbholen" -> {
                    result.success(rueckkehr)
                    rueckkehr = null
                }
                else -> result.notImplemented()
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        val k = kanal
        if (rueckkehrMerken(intent) && k != null) {
            k.invokeMethod("rueckkehr", rueckkehr)
            rueckkehr = null
        }
    }

    private fun rueckkehrMerken(intent: Intent?): Boolean {
        val daten = intent?.data ?: return false
        if (intent.action != Intent.ACTION_VIEW || daten.scheme != "ch.rosenweg4303.passwort.oidc") return false
        rueckkehr = daten.toString()
        // nur einmal auswerten (nicht nochmals nach einer Drehung)
        intent.data = null
        return true
    }
}
