// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort.passkey

import android.app.Activity
import android.content.Intent
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.WindowManager
import androidx.annotation.RequiresApi
import androidx.credentials.CreatePublicKeyCredentialRequest
import androidx.credentials.CreatePublicKeyCredentialResponse
import androidx.credentials.GetCredentialResponse
import androidx.credentials.GetPublicKeyCredentialOption
import androidx.credentials.PublicKeyCredential
import androidx.credentials.exceptions.CreateCredentialCancellationException
import androidx.credentials.exceptions.CreateCredentialUnknownException
import androidx.credentials.exceptions.GetCredentialCancellationException
import androidx.credentials.exceptions.GetCredentialUnknownException
import androidx.credentials.exceptions.domerrors.InvalidStateError
import androidx.credentials.exceptions.publickeycredential.CreatePublicKeyCredentialDomException
import androidx.credentials.provider.CallingAppInfo
import androidx.credentials.provider.PendingIntentHandler
import androidx.credentials.provider.ProviderCreateCredentialRequest
import androidx.credentials.provider.ProviderGetCredentialRequest
import ch.rosenweg4303.passwort.Fensterschutz
import ch.rosenweg4303.passwort.GeraetKanalHandler
import ch.rosenweg4303.passwort.autofill.AssetLinksPruefer
import ch.rosenweg4303.passwort.autofill.Zertifikate
import io.flutter.embedding.android.FlutterFragmentActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel
import java.util.concurrent.Executors

/**
 * Passkey erstellen bzw. damit anmelden, mit eigener Flutter-Oberflaeche (Einstieg passkeyMain
 * in lib/main.dart). Kanal "ch.rosenweg4303.passwort/passkey" fuer lib/dienste/passkey_anbieter.dart.
 *
 * Hier (Kotlin) wird geprueft, wer fragt und ob die rpId zu ihm gehoert; erst danach bekommt Dart
 * die Anfrage. Der neue Schluessel entsteht hier und geht als PKCS#8 an Dart, das ihn im Eintrag
 * speichert, bevor die Antwort an die Seite geht. Beim Anmelden gibt Dart den gewaehlten Schluessel
 * zurueck, hier wird signiert. FLAG_SECURE, Beruehrungen nur ohne fremdes Fenster darueber.
 * Nur ab Android 14: gestartet wird sie ausschliesslich vom [PasskeyAnbieter].
 */
@RequiresApi(34)
class PasskeyActivity : FlutterFragmentActivity() {
    private var modus: String? = null
    private var erstellen: ProviderCreateCredentialRequest? = null
    private var anmelden: ProviderGetCredentialRequest? = null

    /** Nach der Pruefung: Aufrufer und gelesene Anfrage. */
    private var aufrufer: PasskeyAufrufer? = null
    private var erstellAnfrage: ErstellAnfrage? = null
    private var anmeldeAnfrage: AnmeldeAnfrage? = null
    private var anmeldeOption: GetPublicKeyCredentialOption? = null
    private var rpId: String? = null
    private var alg: Int? = null

    /** Beim Erstellen: der neue Schluessel, bis Dart ihn gespeichert hat. */
    private var erzeugt: Pair<ByteArray, PasskeySchluessel.Paar>? = null

    private val hintergrund = Executors.newSingleThreadExecutor()
    private val haupt = Handler(Looper.getMainLooper())

    override fun getDartEntrypointFunctionName(): String = "passkeyMain"

    override fun onCreate(savedInstanceState: Bundle?) {
        modus = intent.getStringExtra(PasskeyAnbieter.EXTRA_MODUS)
        try {
            when (modus) {
                PasskeyAnbieter.MODUS_ERSTELLEN -> erstellen = PendingIntentHandler.retrieveProviderCreateCredentialRequest(intent)
                PasskeyAnbieter.MODUS_ANMELDEN -> anmelden = PendingIntentHandler.retrieveProviderGetCredentialRequest(intent)
            }
        } catch (_: Exception) {
            // bleibt leer: Dart zeigt «abgelaufen»
        }
        super.onCreate(savedInstanceState)
        window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        Fensterschutz.anwenden(window)
        setResult(Activity.RESULT_CANCELED)
    }

    override fun onDestroy() {
        hintergrund.shutdownNow()
        erzeugt?.second?.pkcs8?.fill(0)
        erzeugt = null
        super.onDestroy()
    }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        val bote = flutterEngine.dartExecutor.binaryMessenger
        MethodChannel(bote, GeraetKanalHandler.NAME).setMethodCallHandler(GeraetKanalHandler(this))
        MethodChannel(bote, "ch.rosenweg4303.passwort/passkey").setMethodCallHandler { call, result ->
            try {
                when (call.method) {
                    // Pruefung mit Digital Asset Links braucht das Netz: im Hintergrund.
                    "anfrage" -> hintergrund.execute {
                        val m = try {
                            beschreiben()
                        } catch (e: Exception) {
                            mapOf("fehler" to "Die Anfrage liess sich nicht lesen (${e.javaClass.simpleName}).")
                        }
                        haupt.post { result.success(m) }
                    }
                    "erzeugen" -> result.success(erzeugen())
                    "registrieren" -> {
                        registrieren()
                        result.success(null)
                    }
                    "anmelden" -> {
                        anmeldenMit(
                            call.argument<String>("credentialId")!!,
                            call.argument<String>("benutzerId") ?: "",
                            call.argument<String>("schluessel")!!,
                            call.argument<Int>("alg")!!,
                            (call.argument<Number>("signCount") ?: 0).toLong(),
                        )
                        result.success(null)
                    }
                    "ablehnen" -> {
                        ablehnen(call.argument<String>("grund") ?: "", call.argument<String>("text") ?: "")
                        result.success(null)
                    }
                    "schliessen" -> {
                        result.success(null)
                        abbrechen()
                    }
                    else -> result.notImplemented()
                }
            } catch (e: Exception) {
                result.error("passkey", e.message ?: e.javaClass.simpleName, null)
            }
        }
    }

    private fun appInfo(): CallingAppInfo? = erstellen?.callingAppInfo ?: anmelden?.callingAppInfo

    /** Aufrufer und rpId pruefen; fuer Dart nur, was es zum Anzeigen und Suchen braucht. */
    private fun beschreiben(): Map<String, Any?>? {
        val info = appInfo() ?: return null
        val signierer = info.signingInfoCompat
        val zertifikate = signierer.apkContentsSigners.map { WebAuthn.sha256(it.toByteArray()) }
        val privilegiert = try {
            info.getOrigin(PasskeyHerkunft.allowlistJson())
        } catch (_: Exception) {
            null
        }
        val a = PasskeyHerkunft.pruefen(info.packageName, packageName, privilegiert, zertifikate, signierer.hasMultipleSigners)
        val m = mutableMapOf<String, Any?>("modus" to modus)
        when (a) {
            is PasskeyAufrufer.Abgelehnt -> return mapOf("fehler" to when (a.grund) {
                PasskeyAufrufer.Grund.FREMDER_BROWSER -> "Dieser Browser steht nicht auf der Liste der Browser, denen Rosenweg Passwort Webseiten glaubt."
                PasskeyAufrufer.Grund.UNGUELTIGER_ORIGIN -> "Passkeys gibt es nur für Seiten mit https."
                PasskeyAufrufer.Grund.MEHRERE_SIGNIERER, PasskeyAufrufer.Grund.KEINE_SIGNATUR -> "Die Signatur der App lässt sich nicht eindeutig prüfen."
                PasskeyAufrufer.Grund.EIGENE_APP -> "Rosenweg Passwort kann sich nicht selbst einen Passkey geben."
            })
            is PasskeyAufrufer.Browser -> m += mapOf("art" to "web", "browser" to a.name, "domain" to a.host)
            // zertifikate: SHA-256 des Signierzertifikats; Dart merkt es im Eintrag und ordnet
            // Eintraege mit gemerkter Signatur nur dieser App zu (achte Pruefung B-4).
            is PasskeyAufrufer.App -> m += mapOf("art" to "app", "paket" to a.paket, "appName" to Zertifikate.appName(this, a.paket), "zertifikate" to a.zertifikate)
        }
        val rp: String
        when (modus) {
            PasskeyAnbieter.MODUS_ERSTELLEN -> {
                val req = erstellen?.callingRequest as? CreatePublicKeyCredentialRequest ?: return null
                val e = Anfragen.erstellen(req.requestJson) ?: return mapOf("fehler" to "Die Anfrage der Seite ist unvollständig.")
                alg = PasskeySchluessel.algorithmusWaehlen(e.algorithmen)
                    ?: return mapOf("fehler" to "Die Seite verlangt ein Verfahren, das Rosenweg Passwort nicht kann.")
                rp = e.rpId
                erstellAnfrage = e
                m += mapOf(
                    "rpName" to e.rpName,
                    "benutzerId" to e.benutzerId,
                    "benutzerName" to e.benutzerName,
                    "anzeigeName" to e.anzeigeName,
                    "ausgeschlossen" to e.ausgeschlossen,
                )
            }
            PasskeyAnbieter.MODUS_ANMELDEN -> {
                val opt = anmelden?.credentialOptions?.filterIsInstance<GetPublicKeyCredentialOption>()?.firstOrNull() ?: return null
                val g = Anfragen.anmelden(opt.requestJson) ?: return mapOf("fehler" to "Die Anfrage der Seite ist unvollständig.")
                rp = PasskeyHerkunft.rpIdOderHost(g.rpId, a) ?: return mapOf("fehler" to "Die App hat keine Webseite (rpId) angegeben.")
                anmeldeAnfrage = g
                anmeldeOption = opt
                m["erlaubt"] = g.erlaubt
                // Im Auswahlblatt gewaehlt (lokales Verzeichnis): nur Vorauswahl, gesucht und
                // geprueft wird trotzdem im Tresor (rpId, allowCredentials).
                intent.getStringExtra(PasskeyAnbieter.EXTRA_CREDENTIAL_ID)?.let { B64.lesen(it) }?.takeIf { it.isNotEmpty() }
                    ?.let { m["gewaehlt"] = B64.url(it) }
            }
            else -> return null
        }
        val passt = when (a) {
            is PasskeyAufrufer.Browser -> PasskeyHerkunft.rpIdPasstZuOrigin(rp, a.origin)
            is PasskeyAufrufer.App -> AssetLinksPruefer.pruefen(rp, a.paket, a.zertifikate)
            else -> false
        }
        if (!passt) {
            return mapOf(
                "fehler" to when (a) {
                    is PasskeyAufrufer.Browser -> "Die Seite ${a.host} darf keinen Passkey für $rp verwenden."
                    else -> "Die Webseite $rp bestätigt diese App nicht als ihre (Digital Asset Links). Kein Passkey."
                },
            )
        }
        aufrufer = a
        rpId = rp
        m["rpId"] = rp
        return m
    }

    /** Neues Schluesselpaar und zufaellige credentialId (16 Byte); geht an Dart zum Speichern. */
    private fun erzeugen(): Map<String, Any?> {
        val a = alg
        check(erstellAnfrage != null && aufrufer != null && a != null) { "Keine geprüfte Anfrage." }
        val id = ByteArray(16).also { java.security.SecureRandom().nextBytes(it) }
        val paar = PasskeySchluessel.erzeugen(a)
        erzeugt = id to paar
        return mapOf("credentialId" to B64.url(id), "schluessel" to B64.url(paar.pkcs8), "format" to "pkcs8", "alg" to paar.alg)
    }

    /** Nachdem Dart den Passkey gespeichert hat: Antwort an die Seite. */
    private fun registrieren() {
        val e = erstellAnfrage ?: return abbrechen()
        val a = aufrufer ?: return abbrechen()
        val (id, paar) = erzeugt ?: return abbrechen()
        val req = erstellen?.callingRequest as? CreatePublicKeyCredentialRequest ?: return abbrechen()
        val client = WebAuthn.clientDaten("webauthn.create", e.challenge, a, req.clientDataHash)
        val auth = WebAuthn.authenticatorData(e.rpId, WebAuthn.FLAGS_ERSTELLEN, 0, WebAuthn.attestierteDaten(id, paar.cose))
        val antwort = Intent()
        PendingIntentHandler.setCreateCredentialResponse(antwort, CreatePublicKeyCredentialResponse(WebAuthn.registrierungJson(id, client, auth, paar)))
        setResult(Activity.RESULT_OK, antwort)
        paar.pkcs8.fill(0)
        erzeugt = null
        finish()
    }

    private fun anmeldenMit(credentialId: String, benutzerId: String, schluessel: String, alg: Int, signCount: Long) {
        val g = anmeldeAnfrage ?: return abbrechen()
        val a = aufrufer ?: return abbrechen()
        val rp = rpId ?: return abbrechen()
        val opt = anmeldeOption ?: return abbrechen()
        val id = B64.lesen(credentialId) ?: return abbrechen()
        // Dart waehlt nur aus erlaubten; hier nochmals, damit nie ein fremder Passkey signiert.
        if (g.erlaubt.isNotEmpty() && B64.url(id) !in g.erlaubt) return abbrechen()
        val pkcs8 = B64.lesen(schluessel) ?: return abbrechen()
        val client = WebAuthn.clientDaten("webauthn.get", g.challenge, a, opt.clientDataHash)
        val (auth, sig) = WebAuthn.anmelden(rp, signCount, client, alg, pkcs8)
        pkcs8.fill(0)
        val antwort = Intent()
        PendingIntentHandler.setGetCredentialResponse(
            antwort,
            GetCredentialResponse(PublicKeyCredential(WebAuthn.anmeldungJson(id, B64.lesen(benutzerId), client, auth, sig))),
        )
        setResult(Activity.RESULT_OK, antwort)
        finish()
    }

    /** [grund] «vorhanden»: Fuer dieses Konto gibt es schon einen Passkey (excludeCredentials). */
    private fun ablehnen(grund: String, text: String) {
        val antwort = Intent()
        if (modus == PasskeyAnbieter.MODUS_ERSTELLEN) {
            PendingIntentHandler.setCreateCredentialException(
                antwort,
                if (grund == "vorhanden") CreatePublicKeyCredentialDomException(InvalidStateError(), text) else CreateCredentialUnknownException(text),
            )
        } else {
            PendingIntentHandler.setGetCredentialException(antwort, GetCredentialUnknownException(text))
        }
        setResult(Activity.RESULT_OK, antwort)
        finish()
    }

    private fun abbrechen() {
        val antwort = Intent()
        if (modus == PasskeyAnbieter.MODUS_ERSTELLEN) {
            PendingIntentHandler.setCreateCredentialException(antwort, CreateCredentialCancellationException("Abgebrochen."))
        } else {
            PendingIntentHandler.setGetCredentialException(antwort, GetCredentialCancellationException("Abgebrochen."))
        }
        setResult(Activity.RESULT_OK, antwort)
        finish()
    }
}
