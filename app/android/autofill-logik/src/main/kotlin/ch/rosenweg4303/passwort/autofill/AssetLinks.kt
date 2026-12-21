// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort.autofill

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.contentOrNull

/**
 * Digital Asset Links: Erklaert eine Webseite unter https://<domain>/.well-known/assetlinks.json,
 * dass eine App (Paket + Signierzertifikat) dieselben Anmeldedaten benutzen darf?
 *
 * Zaehlt nur mit der Beziehung «delegate_permission/common.get_login_creds» (Anmeldedaten teilen)
 * oder «delegate_permission/common.handle_all_urls» (die App oeffnet die Links der Seite; das setzt
 * voraus, dass die Seite die App kennt). «include»-Verweise auf andere Dateien folgen wir nicht.
 */
object AssetLinks {
    const val BEZIEHUNG_ANMELDEDATEN = "delegate_permission/common.get_login_creds"
    const val BEZIEHUNG_LINKS = "delegate_permission/common.handle_all_urls"

    /** Groesste Datei, die wir lesen. */
    const val MAX_BYTES = 128 * 1024

    private val json = Json { ignoreUnknownKeys = true }

    fun adresse(domain: String): String = "https://$domain/.well-known/assetlinks.json"

    /** true, wenn [inhalt] [paket] mit einem der [zertifikate] (SHA-256) fuer Anmeldedaten freigibt. */
    fun erlaubt(inhalt: String, paket: String, zertifikate: Collection<String>): Boolean {
        val eigene = zertifikate.map { Browserliste.normalisieren(it) }.filter { it.isNotEmpty() }.toSet()
        if (eigene.isEmpty() || inhalt.length > MAX_BYTES) return false
        val liste = try {
            json.parseToJsonElement(inhalt) as? JsonArray
        } catch (_: Exception) {
            null
        } ?: return false
        return liste.any { aussage ->
            val o = aussage as? JsonObject ?: return@any false
            val beziehungen = (o["relation"] as? JsonArray)?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull } ?: emptyList()
            if (BEZIEHUNG_ANMELDEDATEN !in beziehungen && BEZIEHUNG_LINKS !in beziehungen) return@any false
            val ziel = o["target"] as? JsonObject ?: return@any false
            if ((ziel["namespace"] as? JsonPrimitive)?.contentOrNull != "android_app") return@any false
            if ((ziel["package_name"] as? JsonPrimitive)?.contentOrNull != paket) return@any false
            val fp = (ziel["sha256_cert_fingerprints"] as? JsonArray)
                ?.mapNotNull { (it as? JsonPrimitive)?.contentOrNull?.let(Browserliste::normalisieren) } ?: emptyList()
            fp.any { it in eigene }
        }
    }
}
