// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort.passkey

import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonObject
import java.nio.ByteBuffer
import java.security.MessageDigest

/**
 * Antworten des Authenticators (WebAuthn Level 3) – rein, ohne Android:
 * authenticatorData, clientDataJSON, attestationObject (Format «none») und das JSON fuer
 * Credential Manager (RegistrationResponseJSON / AuthenticationResponseJSON).
 */
object WebAuthn {
    /** AAGUID von Rosenweg Passwort (zufaellig gewaehlt, fest). Seiten koennen damit den Anbieter anzeigen. */
    val AAGUID: ByteArray = hex("b9a1ecd049cb4d92993c9ab141d098be")

    const val UP = 0x01 // Person anwesend
    const val UV = 0x04 // Person geprueft (Bildschirmsperre bzw. PIN)
    const val BE = 0x08 // darf gesichert werden (synchronisiert)
    const val BS = 0x10 // ist gesichert (liegt im Tresor, auf allen Geraeten)
    const val AT = 0x40 // mit Schluesseldaten (nur beim Erstellen)

    /** Flags beim Anmelden: Passkeys im Tresor sind immer synchronisiert, entsperrt wird immer mit Pruefung. */
    const val FLAGS_ANMELDEN = UP or UV or BE or BS
    const val FLAGS_ERSTELLEN = FLAGS_ANMELDEN or AT

    fun sha256(b: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(b)

    /** authenticatorData: SHA-256(rpId) ‖ Flags ‖ signCount (4 Byte, gross) ‖ [attestedCredentialData]. */
    fun authenticatorData(rpId: String, flags: Int, signCount: Long, attestiert: ByteArray? = null): ByteArray {
        require(signCount in 0..0xffffffffL) { "signCount ausserhalb" }
        require((flags and AT != 0) == (attestiert != null)) { "AT-Flag und Schluesseldaten passen nicht" }
        val rp = sha256(rpId.toByteArray(Charsets.UTF_8))
        val b = ByteBuffer.allocate(32 + 1 + 4 + (attestiert?.size ?: 0))
        b.put(rp).put(flags.toByte()).putInt(signCount.toInt())
        attestiert?.let { b.put(it) }
        return b.array()
    }

    /** attestedCredentialData: AAGUID ‖ Laenge der ID (2 Byte) ‖ ID ‖ COSE-Schluessel. */
    fun attestierteDaten(credentialId: ByteArray, cose: ByteArray, aaguid: ByteArray = AAGUID): ByteArray {
        require(credentialId.size in 16..1023) { "credentialId-Laenge" }
        return ByteBuffer.allocate(16 + 2 + credentialId.size + cose.size)
            .put(aaguid).putShort(credentialId.size.toShort()).put(credentialId).put(cose).array()
    }

    /** attestationObject im Format «none» (keine Attestierung: synchronisierte Passkeys haben keine). */
    fun attestationObject(authData: ByteArray): ByteArray =
        Cbor.kodieren(mapOf("fmt" to "none", "attStmt" to emptyMap<String, Any>(), "authData" to authData))

    /**
     * clientDataJSON, wie ein Browser es bildet (Reihenfolge type, challenge, origin, crossOrigin).
     * Fuer Apps zusaetzlich androidPackageName, wie Google es tut.
     */
    fun clientDataJson(typ: String, challenge: String, origin: String, androidPaket: String? = null): ByteArray {
        val o = buildJsonObject {
            put("type", typ)
            put("challenge", challenge)
            put("origin", origin)
            put("crossOrigin", false)
            if (androidPaket != null) put("androidPackageName", androidPaket)
        }
        return o.toString().toByteArray(Charsets.UTF_8)
    }

    /**
     * Zu signieren bzw. in die Antwort: Hat ein **geprüfter Browser** ([PasskeyAufrufer.Browser],
     * Allowlist mit Paket und Signatur) den Hash von clientDataJSON mitgegeben, zaehlt der – der
     * Browser bildet clientDataJSON selbst. Jede andere App kann einen clientDataHash ohne
     * Berechtigung setzen; uebernommen wuerde damit ein clientDataJSON mit beliebigem Origin
     * signiert (z. B. https://bank.ch statt des apk-Origins, achte Pruefung B-1). Fuer Apps bilden
     * wir clientDataJSON darum immer selbst (Origin `android:apk-key-hash:…`) und signieren dessen Hash.
     */
    class ClientDaten(val json: ByteArray, val hash: ByteArray)

    fun clientDaten(typ: String, challenge: String, aufrufer: PasskeyAufrufer, mitgegebenerHash: ByteArray?): ClientDaten {
        require(aufrufer !is PasskeyAufrufer.Abgelehnt) { "Abgelehnter Aufrufer" }
        val j = clientDataJson(typ, challenge, aufrufer.origin, (aufrufer as? PasskeyAufrufer.App)?.paket)
        val hash = if (aufrufer is PasskeyAufrufer.Browser) mitgegebenerHash?.takeIf { it.size == 32 } else null
        return ClientDaten(j, hash ?: sha256(j))
    }

    /** RegistrationResponseJSON fuer CreatePublicKeyCredentialResponse. */
    fun registrierungJson(credentialId: ByteArray, client: ClientDaten, authData: ByteArray, paar: PasskeySchluessel.Paar): String =
        buildJsonObject {
            put("id", B64.url(credentialId))
            put("rawId", B64.url(credentialId))
            put("type", "public-key")
            put("authenticatorAttachment", "platform")
            putJsonObject("response") {
                put("clientDataJSON", B64.url(client.json))
                put("attestationObject", B64.url(attestationObject(authData)))
                put("authenticatorData", B64.url(authData))
                put("transports", buildJsonArray { add(JsonPrimitive("internal")); add(JsonPrimitive("hybrid")) })
                put("publicKey", B64.url(paar.spki))
                put("publicKeyAlgorithm", paar.alg)
            }
            putJsonObject("clientExtensionResults") {
                putJsonObject("credProps") { put("rk", true) }
            }
        }.toString()

    /** AuthenticationResponseJSON fuer PublicKeyCredential. Signiert wird authenticatorData ‖ Hash(clientDataJSON). */
    fun anmeldungJson(credentialId: ByteArray, benutzerId: ByteArray?, client: ClientDaten, authData: ByteArray, signatur: ByteArray): String =
        buildJsonObject {
            put("id", B64.url(credentialId))
            put("rawId", B64.url(credentialId))
            put("type", "public-key")
            put("authenticatorAttachment", "platform")
            putJsonObject("response") {
                put("clientDataJSON", B64.url(client.json))
                put("authenticatorData", B64.url(authData))
                put("signature", B64.url(signatur))
                if (benutzerId != null && benutzerId.isNotEmpty()) put("userHandle", B64.url(benutzerId))
            }
            putJsonObject("clientExtensionResults") {}
        }.toString()

    /** Anmelden: authenticatorData bilden und signieren. */
    fun anmelden(rpId: String, signCount: Long, client: ClientDaten, alg: Int, pkcs8: ByteArray): Pair<ByteArray, ByteArray> {
        val authData = authenticatorData(rpId, FLAGS_ANMELDEN, signCount)
        return authData to PasskeySchluessel.signieren(alg, pkcs8, authData + client.hash)
    }

    fun hex(s: String): ByteArray = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }
}
