// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort.passkey

import ch.rosenweg4303.passwort.autofill.Browserliste
import ch.rosenweg4303.passwort.autofill.Domains
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonArray
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import kotlinx.serialization.json.putJsonArray
import kotlinx.serialization.json.putJsonObject

/**
 * Wer einen Passkey will – massgebend dafuer, fuer welche rpId die App einen Passkey erstellen
 * oder verwenden darf (Schutz vor rpId-Spoofing).
 *
 * - **Browser** der [Browserliste] mit passender Signatur geben den Origin der Webseite mit
 *   (Credential Manager liefert ihn nur fuer Apps aus der Allowlist, die wir aus derselben Liste
 *   bauen). Die rpId muss der Rechnername des Origins oder ein Teil davon sein, nur ueber https.
 * - **Apps** haben den Origin `android:apk-key-hash:<SHA-256 des Signierzertifikats, base64url>`.
 *   Eine App darf nur eine rpId verwenden, deren Webseite sie per Digital Asset Links als ihre
 *   erklaert (Pruefung im Android-Teil, [verknuepfungNoetig]).
 */
sealed class PasskeyAufrufer {
    abstract val paket: String
    abstract val origin: String

    data class Browser(override val paket: String, val name: String, override val origin: String) : PasskeyAufrufer() {
        /** Rechnername der Webseite (aus dem Origin). */
        val host: String get() = PasskeyHerkunft.hostAusOrigin(origin) ?: ""
    }

    /** [zertifikate]: SHA-256 der Signierzertifikate (Hex, klein) fuer Digital Asset Links. */
    data class App(override val paket: String, override val origin: String, val zertifikate: List<String>) : PasskeyAufrufer()

    data class Abgelehnt(val grund: Grund) : PasskeyAufrufer() {
        override val paket: String get() = ""
        override val origin: String get() = ""
    }

    enum class Grund {
        EIGENE_APP,
        KEINE_SIGNATUR,

        /** Mehrere Signierer (selten): ein eindeutiger Origin laesst sich nicht bilden. */
        MEHRERE_SIGNIERER,

        /** Origin von einem Browser, der nicht auf der Liste steht oder falsch signiert ist. */
        FREMDER_BROWSER,
        UNGUELTIGER_ORIGIN,
    }
}

object PasskeyHerkunft {
    const val APK_ORIGIN = "android:apk-key-hash:"

    /** Origin einer App aus dem SHA-256 ihres (aktuellen) Signierzertifikats. */
    fun apkOrigin(zertifikatSha256: ByteArray): String = APK_ORIGIN + B64.url(zertifikatSha256)

    /**
     * Allowlist privilegierter Apps im Format von Google (gpm-passkeys-privileged-apps), gebaut
     * aus der [Browserliste]: Nur diese duerfen einen Webseiten-Origin mitgeben.
     */
    fun allowlistJson(): String = buildJsonObject {
        putJsonArray("apps") {
            for (b in Browserliste.alle) {
                add(buildJsonObject {
                    put("type", "android")
                    putJsonObject("info") {
                        put("package_name", b.paket)
                        put("signatures", buildJsonArray {
                            for (z in b.zertifikate.sorted()) {
                                add(buildJsonObject {
                                    put("build", "release")
                                    put("cert_fingerprint_sha256", JsonPrimitive(z.chunked(2).joinToString(":") { it.uppercase() }))
                                })
                            }
                        })
                    }
                })
            }
        }
    }.toString()

    /**
     * [privilegierterOrigin]: was CallingAppInfo.getOrigin(allowlist) liefert (null = keine privilegierte App),
     * [zertifikate]: SHA-256 der aktuellen Signierzertifikate (apkContentsSigners).
     */
    fun pruefen(
        paket: String,
        eigenesPaket: String,
        privilegierterOrigin: String?,
        zertifikate: List<ByteArray>,
        mehrereSignierer: Boolean = false,
    ): PasskeyAufrufer {
        if (paket == eigenesPaket) return PasskeyAufrufer.Abgelehnt(PasskeyAufrufer.Grund.EIGENE_APP)
        if (zertifikate.isEmpty()) return PasskeyAufrufer.Abgelehnt(PasskeyAufrufer.Grund.KEINE_SIGNATUR)
        val hex = zertifikate.map { z -> z.joinToString("") { "%02x".format(it) } }
        if (privilegierterOrigin != null) {
            // Doppelt geprueft: Android hat Paket und Signatur schon gegen die Allowlist verglichen.
            val browser = Browserliste.finden(paket) ?: return PasskeyAufrufer.Abgelehnt(PasskeyAufrufer.Grund.FREMDER_BROWSER)
            if (!browser.signaturPasst(hex)) return PasskeyAufrufer.Abgelehnt(PasskeyAufrufer.Grund.FREMDER_BROWSER)
            val origin = originNormalisieren(privilegierterOrigin) ?: return PasskeyAufrufer.Abgelehnt(PasskeyAufrufer.Grund.UNGUELTIGER_ORIGIN)
            return PasskeyAufrufer.Browser(paket, browser.name, origin)
        }
        if (mehrereSignierer || zertifikate.size != 1) return PasskeyAufrufer.Abgelehnt(PasskeyAufrufer.Grund.MEHRERE_SIGNIERER)
        return PasskeyAufrufer.App(paket, apkOrigin(zertifikate.single()), hex)
    }

    /** Nur https-Origins (`https://host[:port]`, ohne Pfad); Rechnername klein. Sonst null. */
    fun originNormalisieren(origin: String): String? {
        val o = origin.trim().trimEnd('/')
        if (!o.startsWith("https://", ignoreCase = true)) return null
        val rest = o.substring(8)
        if (rest.isEmpty() || rest.any { it == '/' || it == '?' || it == '#' || it == '@' }) return null
        val host = Domains.normalisieren(rest.substringBefore(':')) ?: return null
        val port = rest.substringAfter(':', "")
        if (port.isNotEmpty() && (port.length > 5 || !port.all(Char::isDigit))) return null
        return "https://$host" + if (port.isNotEmpty()) ":$port" else ""
    }

    fun hostAusOrigin(origin: String): String? = originNormalisieren(origin)?.substring(8)?.substringBefore(':')

    private val ipv4 = Regex("^\\d{1,3}(\\.\\d{1,3}){3}$")

    /**
     * Darf eine Webseite mit [origin] die [rpId] verwenden? Die rpId muss der Rechnername sein oder
     * eine Endung davon an einer Punktgrenze («login.example.ch» → «example.ch»), nie eine blosse
     * Endung ohne Punkt («ch»). Oeffentliche Endungen (co.uk, github.io) prueft zusaetzlich die App
     * mit der Public Suffix List; Browser pruefen das vorher selbst.
     */
    fun rpIdPasstZuOrigin(rpId: String, origin: String): Boolean {
        val host = hostAusOrigin(origin) ?: return false
        val rp = Anfragen.rpIdLesen(rpId) ?: return false
        if (!rp.contains('.')) return false
        if (ipv4.matches(host) || ipv4.matches(rp)) return host == rp
        return host == rp || host.endsWith(".$rp")
    }

    /** Muss die Webseite der rpId die App per Digital Asset Links bestaetigen? (nur Apps) */
    fun verknuepfungNoetig(a: PasskeyAufrufer): Boolean = a is PasskeyAufrufer.App

    /** rpId fuer eine Anmeldung ohne Angabe: der Rechnername des Browsers; Apps muessen sie angeben. */
    fun rpIdOderHost(rpId: String?, a: PasskeyAufrufer): String? = rpId ?: (a as? PasskeyAufrufer.Browser)?.host?.takeIf { it.isNotEmpty() }
}
