// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort

import android.content.Intent
import android.os.Build
import android.os.Bundle
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

/**
 * FlutterFragmentActivity: die Abfrage der Bildschirmsperre (androidx.biometric) braucht
 * eine FragmentActivity. Kanal "ch.rosenweg4303.passwort/geraet" (GeraetKanalHandler) fuer
 * lib/dienste/geraet_kanal.dart, hier zusaetzlich mit der Rueckkehr von authentik.
 */
class MainActivity : FlutterFragmentActivity() {
    private var kanal: MethodChannel? = null

    /** Rueckkehr von authentik, die Dart noch nicht abgeholt hat (z. B. nach einem Neustart der App). */
    private var rueckkehr: String? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        // Android 12+: Fenster anderer Apps (Overlays) ausblenden, solange die App vorne ist.
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) window.setHideOverlayWindows(true)
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        rueckkehrMerken(intent)
        val k = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, GeraetKanalHandler.NAME)
        kanal = k
        k.setMethodCallHandler(GeraetKanalHandler(this) { rueckkehr.also { rueckkehr = null } })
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
