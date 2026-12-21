// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort

import android.app.KeyguardManager
import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.UserNotAuthenticatedException
import android.util.Base64
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_WEAK
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Geraeteschluessel der App im Android-Keystore.
 *
 * Ein AES-256-GCM-Schluessel, der den Keystore nie verlaesst und nur nach der
 * Bildschirmsperre (Fingerabdruck, Gesicht der Klasse 3 oder PIN/Muster/Passwort
 * des Handys) benutzt werden kann. Er schliesst den 32-Byte-Geraeteschluessel ein,
 * der beim Server den Umschlag des Kontogeheimnisses oeffnet (geraet.art = 'app').
 * Hier liegt nur der eingeschlossene Wert (IV + Chiffrat) in den SharedPreferences;
 * der Umschlag liegt nur beim Server. Wird das Geraet in der Geraeteliste
 * entfernt, ist der Wert hier wertlos.
 *
 * Android 11+ (API 30): Schluessel fuer jede einzelne Benutzung (CryptoObject).
 * Android 8-10: dort erlaubt androidx.biometric Biometrie plus PIN nicht zusammen mit
 * einem CryptoObject; der Schluessel gilt dann 15 s nach der Abfrage.
 */
class GeraeteTresor(private val activity: FragmentActivity) {
    companion object {
        private const val ALIAS = "rosenweg-passwort-geraet"
        private const val ABLAGE = "rosenweg-passwort-geraet"
        private const val GUELTIG_S = 15
        private const val TAG_BITS = 128
    }

    class Fehler(val code: String, message: String) : Exception(message)

    private val prefs = activity.getSharedPreferences(ABLAGE, Context.MODE_PRIVATE)

    /** Abfrage: Biometrie (stark) oder Geraete-PIN; Android 9/10 erlauben nur "schwach" zusammen mit der PIN. */
    private val erlaubt: Int
        get() = if (Build.VERSION.SDK_INT == Build.VERSION_CODES.P || Build.VERSION.SDK_INT == Build.VERSION_CODES.Q) {
            BIOMETRIC_WEAK or DEVICE_CREDENTIAL
        } else {
            BIOMETRIC_STRONG or DEVICE_CREDENTIAL
        }

    /** Hat das Handy eine Bildschirmsperre, mit der sich der Keystore-Schluessel schuetzen laesst? */
    fun verfuegbar(): Boolean {
        val km = activity.getSystemService(KeyguardManager::class.java) ?: return false
        if (!km.isDeviceSecure) return false
        return BiometricManager.from(activity).canAuthenticate(erlaubt) == BiometricManager.BIOMETRIC_SUCCESS
    }

    /** Welche Huelle liegt hier (ohne Abfrage)? */
    fun laden(): Map<String, String>? {
        val konto = prefs.getString("konto", null) ?: return null
        val geraet = prefs.getString("geraet", null) ?: return null
        if (prefs.getString("wert", null) == null || keystore().getKey(ALIAS, null) == null) return null
        return mapOf("kontoId" to konto, "geraetId" to geraet)
    }

    private fun keystore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun neuerSchluessel(): SecretKey {
        val b = KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            // Neuer Fingerabdruck macht den Schluessel nicht ungueltig: die PIN oeffnet ihn ohnehin.
            .setInvalidatedByBiometricEnrollment(false)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            b.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL)
        } else {
            @Suppress("DEPRECATION")
            b.setUserAuthenticationValidityDurationSeconds(GUELTIG_S)
        }
        val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        g.init(b.build())
        return g.generateKey()
    }

    private fun schluessel(): SecretKey =
        keystore().getKey(ALIAS, null) as? SecretKey ?: throw Fehler("fehlt", "Auf diesem Handy liegt kein Geräteschlüssel.")

    private fun cipher(modus: Int, key: SecretKey, iv: ByteArray?): Cipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
        if (iv == null) init(modus, key) else init(modus, key, GCMParameterSpec(TAG_BITS, iv))
    }

    private fun aad(konto: String, geraet: String) = "rwpw1|app-geraet|$konto|$geraet".toByteArray(Charsets.UTF_8)

    /**
     * Neuen Keystore-Schluessel erzeugen (ersetzt einen alten), nach der Abfrage [geheimnis]
     * einschliessen und ablegen. [fertig] bekommt null oder den Fehler.
     */
    fun einschliessen(konto: String, geraet: String, geheimnis: ByteArray, titel: String, text: String, fertig: (Fehler?) -> Unit) {
        try {
            vergessen()
            val key = neuerSchluessel()
            val vorab = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) cipher(Cipher.ENCRYPT_MODE, key, null) else null
            abfragen(titel, text, vorab) { c, f ->
                if (f != null) return@abfragen fertig(f)
                try {
                    val cc = c ?: cipher(Cipher.ENCRYPT_MODE, key, null)
                    cc.updateAAD(aad(konto, geraet))
                    val chiffrat = cc.doFinal(geheimnis)
                    val wert = Base64.encodeToString(cc.iv + chiffrat, Base64.NO_WRAP)
                    prefs.edit().putString("konto", konto).putString("geraet", geraet).putString("wert", wert).apply()
                    fertig(null)
                } catch (e: Exception) {
                    vergessen()
                    fertig(uebersetzen(e))
                } finally {
                    geheimnis.fill(0)
                }
            }
        } catch (e: Exception) {
            geheimnis.fill(0)
            vergessen()
            fertig(uebersetzen(e))
        }
    }

    /** Nach der Abfrage den eingeschlossenen Wert oeffnen. */
    fun aufschliessen(geraet: String, titel: String, text: String, fertig: (ByteArray?, Fehler?) -> Unit) {
        try {
            val konto = prefs.getString("konto", null)
            val roh = prefs.getString("wert", null)
            if (konto == null || roh == null || prefs.getString("geraet", null) != geraet) {
                return fertig(null, Fehler("fehlt", "Auf diesem Handy liegt kein passender Geräteschlüssel."))
            }
            val daten = Base64.decode(roh, Base64.NO_WRAP)
            val iv = daten.copyOfRange(0, 12)
            val chiffrat = daten.copyOfRange(12, daten.size)
            val key = schluessel()
            val vorab = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) cipher(Cipher.DECRYPT_MODE, key, iv) else null
            abfragen(titel, text, vorab) { c, f ->
                if (f != null) return@abfragen fertig(null, f)
                try {
                    val cc = c ?: cipher(Cipher.DECRYPT_MODE, key, iv)
                    cc.updateAAD(aad(konto, geraet))
                    fertig(cc.doFinal(chiffrat), null)
                } catch (e: Exception) {
                    fertig(null, uebersetzen(e))
                }
            }
        } catch (e: Exception) {
            fertig(null, uebersetzen(e))
        }
    }

    fun vergessen() {
        prefs.edit().remove("konto").remove("geraet").remove("wert").apply()
        try {
            keystore().deleteEntry(ALIAS)
        } catch (_: Exception) {
        }
    }

    private fun uebersetzen(e: Exception): Fehler = when (e) {
        is Fehler -> e
        // Bildschirmsperre entfernt oder zurueckgesetzt: Android hat den Schluessel geloescht.
        is KeyPermanentlyInvalidatedException ->
            Fehler("ungueltig", "Der Geräteschlüssel gilt nicht mehr (Bildschirmsperre geändert oder entfernt).")
        is UserNotAuthenticatedException ->
            Fehler("nicht_bestaetigt", "Die Bildschirmsperre wurde nicht bestätigt. Bitte nochmals versuchen.")
        is javax.crypto.AEADBadTagException ->
            Fehler("ungueltig", "Der Geräteschlüssel passt nicht mehr zu diesem Gerät.")
        else -> Fehler("fehler", "Der Geräteschlüssel funktioniert nicht: ${e.javaClass.simpleName} ${e.message ?: ""}".trim())
    }

    /** Bildschirmsperre abfragen; mit [cipher] (Android 11+) an genau diese Operation gebunden. */
    private fun abfragen(titel: String, text: String, cipher: Cipher?, weiter: (Cipher?, Fehler?) -> Unit) {
        var erledigt = false
        val rueckruf = object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                if (erledigt) return
                erledigt = true
                weiter(result.cryptoObject?.cipher, null)
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                if (erledigt) return
                erledigt = true
                val abgebrochen = errorCode == BiometricPrompt.ERROR_USER_CANCELED ||
                    errorCode == BiometricPrompt.ERROR_NEGATIVE_BUTTON || errorCode == BiometricPrompt.ERROR_CANCELED
                weiter(null, Fehler(if (abgebrochen) "abgebrochen" else "fehler", errString.toString()))
            }
        }
        val prompt = BiometricPrompt(activity, ContextCompat.getMainExecutor(activity), rueckruf)
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(titel)
            .setSubtitle(text)
            .setAllowedAuthenticators(erlaubt)
            .setConfirmationRequired(false)
            .build()
        if (cipher != null) prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher)) else prompt.authenticate(info)
    }
}
