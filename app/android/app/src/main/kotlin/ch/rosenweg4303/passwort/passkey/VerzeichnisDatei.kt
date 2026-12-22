// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort.passkey

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.security.KeyStore
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/**
 * Lokales Passkey-Verzeichnis auf der Platte (Format und Auswahl: [PasskeyVerzeichnis] in
 * autofill-logik). Datei im App-Speicher (`files/passkey-verzeichnis.bin`, keine Sicherung:
 * `keine_sicherung.xml`), verschluesselt mit einem AES-256-GCM-Schluessel im Android-Keystore
 * **ohne** Benutzerbestaetigung: Der [PasskeyAnbieter] muss es lesen koennen, solange der Tresor
 * gesperrt ist. Der Schluessel bindet die Datei an dieses Geraet (nicht exportierbar); gegen
 * andere Apps schuetzt die App-Sandbox. Es enthaelt nur rpId, credentialId und Kontonamen.
 */
object VerzeichnisDatei {
    private const val ALIAS = "rosenweg-passwort-passkey-verzeichnis"
    private const val NAME = "passkey-verzeichnis.bin"
    private val sperre = Any()

    private fun datei(k: Context) = File(k.applicationContext.filesDir, NAME)
    private fun keystore(): KeyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun schluessel(neu: Boolean): SecretKey? {
        (keystore().getKey(ALIAS, null) as? SecretKey)?.let { return it }
        if (!neu) return null
        val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        g.init(
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                // Gewollt ohne Abfrage: nur Metadaten, gelesen vom Dienst bei gesperrtem Tresor.
                .setUserAuthenticationRequired(false)
                .build(),
        )
        return g.generateKey()
    }

    /** [json] von der App (lib/dienste/passkey_verzeichnis.dart) pruefen, verschluesseln, ersetzen. */
    fun schreiben(k: Context, json: String) {
        val liste = PasskeyVerzeichnis.ausJson(json) ?: throw IllegalArgumentException("Verzeichnis ungueltig")
        synchronized(sperre) {
            val daten = PasskeyVerzeichnis.verschluesseln(schluessel(neu = true)!!, liste)
            val ziel = datei(k)
            val neu = File(ziel.parentFile, "$NAME.neu")
            neu.writeBytes(daten)
            if (!neu.renameTo(ziel)) {
                neu.delete()
                throw java.io.IOException("Verzeichnis liess sich nicht ersetzen")
            }
        }
    }

    /**
     * null = es gibt kein (lesbares) Verzeichnis: dann bietet der Dienst wie bisher den allgemeinen
     * Eintrag an. Eine kaputte Datei oder ein fehlender Schluessel wird weggeraeumt.
     */
    fun lesen(k: Context): List<VerzeichnisEintrag>? = synchronized(sperre) {
        val d = datei(k)
        if (!d.isFile) return null
        val aus = try {
            schluessel(neu = false)?.let { PasskeyVerzeichnis.entschluesseln(it, d.readBytes()) }
        } catch (_: Exception) {
            null
        }
        if (aus == null) loeschenOhneSperre(k)
        aus
    }

    /** Datei und Schluessel weg (Abmelden, Konto zuruecksetzen, Geraet entfernt, geteiltes Telefon). */
    fun loeschen(k: Context) = synchronized(sperre) { loeschenOhneSperre(k) }

    private fun loeschenOhneSperre(k: Context) {
        datei(k).delete()
        File(datei(k).parentFile, "$NAME.neu").delete()
        try {
            keystore().deleteEntry(ALIAS)
        } catch (_: Exception) {
            // gibt es nicht: gut
        }
    }
}
