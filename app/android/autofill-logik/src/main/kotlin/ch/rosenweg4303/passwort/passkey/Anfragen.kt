// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort.passkey

import ch.rosenweg4303.passwort.autofill.Domains
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.intOrNull
import java.util.Base64

/** Base64url ohne Auffuellen, wie WebAuthn es im JSON verwendet. */
object B64 {
    private val kodierer = Base64.getUrlEncoder().withoutPadding()
    private val dekodierer = Base64.getUrlDecoder()

    fun url(b: ByteArray): String = kodierer.encodeToString(b)

    /** Liest base64url mit oder ohne «=»; null, wenn es keines ist. */
    fun lesen(s: String?): ByteArray? = try {
        if (s == null) null else dekodierer.decode(s.trim().trimEnd('='))
    } catch (_: IllegalArgumentException) {
        null
    }
}

/** navigator.credentials.create() – die Teile, die der Anbieter braucht (requestJson). */
data class ErstellAnfrage(
    val rpId: String,
    val rpName: String,
    /** user.id (base64url, kanonisch), «userHandle». */
    val benutzerId: String,
    val benutzerName: String,
    val anzeigeName: String,
    /** challenge, kanonisch base64url (so kommt sie in clientDataJSON). */
    val challenge: String,
    /** Algorithmen aus pubKeyCredParams in der Reihenfolge der Seite (leer = Vorgabe ES256). */
    val algorithmen: List<Int>,
    /** excludeCredentials (base64url): fuer diese Konten gibt es schon einen Passkey. */
    val ausgeschlossen: List<String>,
)

/** navigator.credentials.get(). [rpId] null: die Seite hat keine angegeben (dann der Rechnername des Origins). */
data class AnmeldeAnfrage(
    val rpId: String?,
    val challenge: String,
    /** allowCredentials (base64url); leer = jeder Passkey dieser rpId (auffindbare Passkeys). */
    val erlaubt: List<String>,
)

object Anfragen {
    private val json = Json { ignoreUnknownKeys = true }

    /** Groesste requestJson, die wir lesen. */
    const val MAX_ZEICHEN = 64 * 1024

    private fun objekt(text: String): JsonObject? = try {
        if (text.length > MAX_ZEICHEN) null else json.parseToJsonElement(text) as? JsonObject
    } catch (_: Exception) {
        null
    }

    private fun JsonObject.text(k: String): String? = (this[k] as? JsonPrimitive)?.takeIf { it.isString }?.contentOrNull

    /** base64url-Feld lesen und kanonisch zurueckgeben (ohne «=»); null wenn leer oder kaputt. */
    private fun kanonisch(s: String?): String? = B64.lesen(s)?.takeIf { it.isNotEmpty() }?.let(B64::url)

    private fun ids(a: Any?): List<String> = (a as? JsonArray)?.mapNotNull { e ->
        val o = e as? JsonObject ?: return@mapNotNull null
        if (o.text("type")?.let { it != "public-key" } == true) return@mapNotNull null
        kanonisch(o.text("id"))
    } ?: emptyList()

    /** rpId pruefen: Rechnername in Kleinbuchstaben (ASCII), sonst null. */
    fun rpIdLesen(s: String?): String? {
        if (s.isNullOrBlank()) return null
        val n = Domains.normalisieren(s) ?: return null
        // Nur ein reiner Rechnername (kein Schema, Pfad, Port) ist eine rpId.
        return if (n == s.trim().lowercase()) n else null
    }

    fun erstellen(text: String): ErstellAnfrage? {
        val o = objekt(text) ?: return null
        val rp = o["rp"] as? JsonObject ?: return null
        val user = o["user"] as? JsonObject ?: return null
        val rpId = rpIdLesen(rp.text("id")) ?: return null
        val benutzerId = B64.lesen(user.text("id")) ?: return null
        // WebAuthn: user.id 1..64 Bytes
        if (benutzerId.isEmpty() || benutzerId.size > 64) return null
        val challenge = kanonisch(o.text("challenge")) ?: return null
        val algorithmen = (o["pubKeyCredParams"] as? JsonArray)?.mapNotNull { e ->
            val p = e as? JsonObject ?: return@mapNotNull null
            if (p.text("type") != "public-key") return@mapNotNull null
            (p["alg"] as? JsonPrimitive)?.intOrNull
        } ?: emptyList()
        return ErstellAnfrage(
            rpId = rpId,
            rpName = rp.text("name") ?: rpId,
            benutzerId = B64.url(benutzerId),
            benutzerName = user.text("name") ?: "",
            anzeigeName = user.text("displayName") ?: "",
            challenge = challenge,
            algorithmen = algorithmen,
            ausgeschlossen = ids(o["excludeCredentials"]),
        )
    }

    fun anmelden(text: String): AnmeldeAnfrage? {
        val o = objekt(text) ?: return null
        val rohRpId = o.text("rpId")
        val rpId = if (rohRpId == null) null else rpIdLesen(rohRpId) ?: return null
        val challenge = kanonisch(o.text("challenge")) ?: return null
        return AnmeldeAnfrage(rpId, challenge, ids(o["allowCredentials"]))
    }
}
