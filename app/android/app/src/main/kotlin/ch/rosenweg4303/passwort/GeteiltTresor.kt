// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort

import android.app.KeyguardManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Geteilte Rosenweg-Telefone (Etappe 3e): aeussere Schicht der PIN-Huelle.
 *
 * Je Geraet (geraetId, also je Person auf diesem Telefon) ein AES-256-GCM-Schluessel im
 * Android-Keystore (wenn moeglich StrongBox). Er verlaesst das Telefon nie; ohne ihn ist
 * der Umschlag beim Server wertlos, auch mit PIN und Serverhaelfte. Keine Abfrage der
 * Bildschirmsperre: die PIN fragt die App selbst (Argon2id, Fehlversuche zaehlt der Server).
 * Die Bildschirmsperre ist hier die PIN der gerade angemeldeten Person (Rosenweg Geraet
 * setzt sie beim Anmelden und nimmt sie beim Abmelden weg) – sie wuerde den Schluessel
 * beim Wechsel ungueltig machen.
 *
 * Format: 1 ‖ IV (12) ‖ Chiffrat mit Tag; AAD vom Aufrufer ('rwpw1|geteilt-geraet|konto|geraet').
 * Siehe lib/dienste/geteilt.dart und docs/krypto.md.
 */
class GeteiltTresor(private val kontext: Context) {
    companion object {
        private const val PRAEFIX = "rosenweg-passwort-geteilt-"
        private const val TAG_BITS = 128
        private const val VERSION: Byte = 1
        private val ID = Regex("^[0-9a-f-]{36}$")
    }

    private fun alias(geraet: String): String {
        require(ID.matches(geraet)) { "geraetId ungültig" }
        return PRAEFIX + geraet
    }

    private fun keystore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    /** Hat die Person (in Rosenweg Geraet) eine PIN? Sie ist dann die Bildschirmsperre. */
    fun pinGesetzt(): Boolean = kontext.getSystemService(KeyguardManager::class.java)?.isDeviceSecure == true

    fun vorhanden(geraet: String): Boolean = keystore().getKey(alias(geraet), null) != null

    private fun neuerSchluessel(alias: String): SecretKey {
        fun erzeugen(strongBox: Boolean): SecretKey {
            val b = KeyGenParameterSpec.Builder(alias, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
            if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) b.setIsStrongBoxBacked(true)
            val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            g.init(b.build())
            return g.generateKey()
        }
        val strongBox = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            kontext.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        if (strongBox) {
            try {
                return erzeugen(true)
            } catch (_: StrongBoxUnavailableException) {
                // weiter ohne StrongBox (TEE)
            }
        }
        return erzeugen(false)
    }

    /** Neuen Schluessel fuer [geraet] (ersetzt einen alten) und [innen] einpacken. */
    fun einpacken(geraet: String, innen: ByteArray, aad: ByteArray): ByteArray {
        val a = alias(geraet)
        try {
            keystore().deleteEntry(a)
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.ENCRYPT_MODE, neuerSchluessel(a))
            c.updateAAD(aad)
            val chiffrat = c.doFinal(innen)
            return byteArrayOf(VERSION) + c.iv + chiffrat
        } catch (e: Exception) {
            vergessen(geraet)
            throw e
        } finally {
            innen.fill(0)
        }
    }

    /** Auspacken; null = Schluessel fehlt (App-Daten geloescht, anderes Telefon). */
    fun auspacken(geraet: String, aussen: ByteArray, aad: ByteArray): ByteArray? {
        val key = keystore().getKey(alias(geraet), null) as? SecretKey ?: return null
        require(aussen.size > 1 + 12 + 16 && aussen[0] == VERSION) { "Umschlag ungültig" }
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, aussen, 1, 12))
        c.updateAAD(aad)
        return c.doFinal(aussen, 13, aussen.size - 13)
    }

    fun vergessen(geraet: String) {
        try {
            keystore().deleteEntry(alias(geraet))
        } catch (_: Exception) {
        }
    }
}
