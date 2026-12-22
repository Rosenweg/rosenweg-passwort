// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort.passkey

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import kotlinx.serialization.json.put
import java.security.Key
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec

/** Ein Passkey im lokalen Verzeichnis: nur, was Android zum Anbieten braucht, kein Schluessel. */
data class VerzeichnisEintrag(
    val rpId: String,
    /** base64url ohne «=». */
    val credentialId: String,
    val benutzerName: String,
    val anzeigeName: String,
) {
    /** Fuer die Anzeige im Auswahlblatt von Android: Benutzername, sonst Anzeigename. */
    val konto: String get() = benutzerName.ifEmpty { anzeigeName.ifEmpty { "(ohne Namen)" } }
}

/**
 * Lokales Passkey-Verzeichnis (Folgearbeit Etappe 4c): Damit Android «Rosenweg Passwort» bei
 * gesperrtem Tresor nur anbietet, wenn ein passender Passkey existiert, schreibt die App beim
 * Entsperren und Synchronisieren eine Liste (rpId, credentialId, Kontoname) in den App-Speicher,
 * verschluesselt mit einem AES-GCM-Schluessel im Android-Keystore (ohne Abfrage, nur an das Geraet
 * gebunden). Hier: Format, Ver-/Entschluesseln mit einem gegebenen Schluessel und die Auswahl fuer
 * eine Anfrage – ohne Android, damit es JUnit pruefen kann.
 *
 * Datei: Version (1 Byte) ‖ IV (12 Byte) ‖ AES-256-GCM(JSON) mit [AAD].
 * JSON: {"v":1,"passkeys":[{"rpId","credentialId","userName","displayName"}]}
 */
object PasskeyVerzeichnis {
    const val VERSION = 1
    private const val IV_LAENGE = 12
    private const val TAG_BITS = 128
    private val AAD = "rosenweg-passwort/passkey-verzeichnis/1".toByteArray()

    /** Grenzen gegen Unsinn (das Verzeichnis kommt von der eigenen App, trotzdem). */
    const val MAX_EINTRAEGE = 5000
    const val MAX_TEXT = 256
    const val MAX_BYTES = 2 * 1024 * 1024

    private val json = Json { ignoreUnknownKeys = true }

    private fun JsonObject.text(k: String): String = (this[k] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull ?: ""

    /** Liest das JSON der App; ungueltige Eintraege fallen weg. null = kein Verzeichnis (kaputt, andere Version). */
    fun ausJson(text: String): List<VerzeichnisEintrag>? {
        if (text.length > MAX_BYTES) return null
        val o = try {
            json.parseToJsonElement(text) as? JsonObject
        } catch (_: Exception) {
            null
        } ?: return null
        if ((o["v"] as? JsonPrimitive)?.intOrNull != VERSION) return null
        val liste = o["passkeys"] as? JsonArray ?: return null
        val gesehen = HashSet<String>()
        val aus = ArrayList<VerzeichnisEintrag>()
        for (e in liste) {
            if (aus.size >= MAX_EINTRAEGE) break
            val p = e as? JsonObject ?: continue
            val rpId = Anfragen.rpIdLesen(p.text("rpId")) ?: continue
            val id = B64.lesen(p.text("credentialId"))?.takeIf { it.isNotEmpty() }?.let(B64::url) ?: continue
            if (!gesehen.add(id)) continue
            aus += VerzeichnisEintrag(rpId, id, p.text("userName").take(MAX_TEXT), p.text("displayName").take(MAX_TEXT))
        }
        return aus
    }

    fun zuJson(eintraege: List<VerzeichnisEintrag>): String = buildJsonObject {
        put("v", VERSION)
        put(
            "passkeys",
            buildJsonArray {
                for (e in eintraege) {
                    add(
                        buildJsonObject {
                            put("rpId", e.rpId)
                            put("credentialId", e.credentialId)
                            put("userName", e.benutzerName)
                            put("displayName", e.anzeigeName)
                        },
                    )
                }
            },
        )
    }.toString()

    /**
     * Mit [schluessel] (AES, Keystore oder in Tests ein gewoehnlicher) verschluesseln. Die IV waehlt
     * der Anbieter (Keystore verlangt zufaellige IVs).
     */
    fun verschluesseln(schluessel: Key, eintraege: List<VerzeichnisEintrag>): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, schluessel)
        c.updateAAD(AAD)
        val iv = c.iv
        check(iv.size == IV_LAENGE) { "Unerwartete IV-Laenge ${iv.size}" }
        val geheim = c.doFinal(zuJson(eintraege).toByteArray())
        return byteArrayOf(VERSION.toByte()) + iv + geheim
    }

    /** null, wenn die Datei kaputt, verändert oder mit einem anderen Schluessel ist. */
    fun entschluesseln(schluessel: Key, daten: ByteArray): List<VerzeichnisEintrag>? {
        if (daten.size < 1 + IV_LAENGE + TAG_BITS / 8 || daten.size > MAX_BYTES || daten[0].toInt() != VERSION) return null
        return try {
            val c = Cipher.getInstance("AES/GCM/NoPadding")
            c.init(Cipher.DECRYPT_MODE, schluessel, GCMParameterSpec(TAG_BITS, daten, 1, IV_LAENGE))
            c.updateAAD(AAD)
            ausJson(String(c.doFinal(daten, 1 + IV_LAENGE, daten.size - 1 - IV_LAENGE)))
        } catch (_: Exception) {
            null
        }
    }

    /**
     * Welche Passkeys fuer eine Anmelde-Anfrage ([requestJson] von Credential Manager) passen:
     * genau dieselbe rpId (wie in der App), bei allowCredentials nur die genannten.
     * null = laesst sich nicht entscheiden (keine rpId in der Anfrage, kaputte Anfrage): dann bietet
     * der Dienst wie bisher den allgemeinen Eintrag an. Ob der Aufrufer die rpId verwenden darf,
     * prueft erst die Passkey-Seite – das Verzeichnis entscheidet nur, was Android anzeigt.
     */
    fun passende(eintraege: List<VerzeichnisEintrag>, requestJson: String): List<VerzeichnisEintrag>? {
        val a = Anfragen.anmelden(requestJson) ?: return null
        val rp = a.rpId ?: return null
        return eintraege
            .filter { it.rpId == rp && (a.erlaubt.isEmpty() || it.credentialId in a.erlaubt) }
            .sortedBy { it.konto.lowercase() }
    }
}
