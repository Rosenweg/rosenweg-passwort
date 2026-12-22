// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort.autofill

import android.app.assist.AssistStructure
import android.content.Context
import android.content.pm.PackageManager
import android.content.pm.Signature
import android.os.Build
import android.view.View
import android.view.autofill.AutofillId
import java.net.HttpURLConnection
import java.net.URL
import java.security.MessageDigest
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import javax.net.ssl.HttpsURLConnection

/** ViewNode als [Knoten] fuer die Felderkennung (autofill-logik). */
class ViewKnoten(private val n: AssistStructure.ViewNode) : Knoten<AutofillId> {
    override val id: AutofillId? get() = n.autofillId
    override val textFeld: Boolean get() = n.autofillType == View.AUTOFILL_TYPE_TEXT
    override val hinweise: List<String> get() = n.autofillHints?.toList() ?: emptyList()
    override val eingabeTyp: Int get() = n.inputType
    override val htmlTag: String? get() = n.htmlInfo?.tag
    override val htmlAttribute: Map<String, String>
        get() = n.htmlInfo?.attributes?.associate { (it.first ?: "") to (it.second ?: "") } ?: emptyMap()
    override val idEintrag: String? get() = n.idEntry
    override val hinweisText: String? get() = n.hint
    override val webDomain: String? get() = n.webDomain
    override val webScheme: String? get() = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) n.webScheme else null
    override val sichtbar: Boolean get() = n.visibility == View.VISIBLE
    override val links: Int get() = n.left
    override val oben: Int get() = n.top
    override val breite: Int get() = n.width
    override val hoehe: Int get() = n.height
    override val scrollX: Int get() = n.scrollX
    override val scrollY: Int get() = n.scrollY
    override val deckkraft: Float get() = n.alpha
    override val ausgeschlossen: Boolean
        get() = n.importantForAutofill == View.IMPORTANT_FOR_AUTOFILL_NO ||
            n.importantForAutofill == View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS
    override val text: String? get() = n.autofillValue?.takeIf { it.isText }?.textValue?.toString()
    override val kinder: List<Knoten<AutofillId>> by lazy { (0 until n.childCount).map { ViewKnoten(n.getChildAt(it)) } }

    companion object {
        fun wurzeln(s: AssistStructure): List<Knoten<AutofillId>> =
            (0 until s.windowNodeCount).map { ViewKnoten(s.getWindowNodeAt(it).rootViewNode) }
    }
}

/** SHA-256 der Signierzertifikate einer installierten App (Hex, klein). Leer, wenn nicht lesbar. */
object Zertifikate {
    fun sha256(ctx: Context, paket: String): List<String> = try {
        val pm = ctx.packageManager
        val signaturen: Array<Signature> = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(paket, PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()))
            } else {
                pm.getPackageInfo(paket, PackageManager.GET_SIGNING_CERTIFICATES)
            }
            val s = info.signingInfo
            when {
                s == null -> emptyArray()
                s.hasMultipleSigners() -> s.apkContentsSigners
                else -> s.signingCertificateHistory
            } ?: emptyArray()
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(paket, PackageManager.GET_SIGNATURES).signatures ?: emptyArray()
        }
        signaturen.map { sig ->
            MessageDigest.getInstance("SHA-256").digest(sig.toByteArray()).joinToString("") { "%02x".format(it) }
        }.distinct()
    } catch (_: Exception) {
        emptyList()
    }

    /**
     * SHA-256 der **aktuellen** Signierzertifikate (ohne fruehere aus einem Schluesselwechsel):
     * Android 9+ apkContentsSigners (GET_SIGNING_CERTIFICATES), darunter GET_SIGNATURES. Leer,
     * wenn nicht lesbar.
     */
    fun aktuell(ctx: Context, paket: String): List<String> = try {
        val pm = ctx.packageManager
        val signaturen: Array<Signature> = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            val info = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                pm.getPackageInfo(paket, PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES.toLong()))
            } else {
                pm.getPackageInfo(paket, PackageManager.GET_SIGNING_CERTIFICATES)
            }
            info.signingInfo?.apkContentsSigners ?: emptyArray()
        } else {
            @Suppress("DEPRECATION")
            pm.getPackageInfo(paket, PackageManager.GET_SIGNATURES).signatures ?: emptyArray()
        }
        signaturen.map { sig ->
            MessageDigest.getInstance("SHA-256").digest(sig.toByteArray()).joinToString("") { "%02x".format(it) }
        }.distinct()
    } catch (_: Exception) {
        emptyList()
    }

    fun appName(ctx: Context, paket: String): String = try {
        val pm = ctx.packageManager
        pm.getApplicationLabel(pm.getApplicationInfo(paket, 0)).toString()
    } catch (_: Exception) {
        paket
    }
}

/**
 * Digital Asset Links einer Domain holen und pruefen (nur im Speicher gemerkt, 10 min).
 * Nur HTTPS, keine Weiterleitungen, hoechstens [AssetLinks.MAX_BYTES], kurze Zeitlimits.
 */
object AssetLinksPruefer {
    private const val GUELTIG_MS = 10 * 60 * 1000L
    private val gemerkt = ConcurrentHashMap<String, Pair<Long, Boolean>>()

    fun pruefen(domain: String, paket: String, zertifikate: List<String>): Boolean {
        val d = Domains.normalisieren(domain) ?: return false
        if (zertifikate.isEmpty()) return false
        val schluessel = "$d|$paket|${zertifikate.sorted().joinToString(",")}"
        gemerkt[schluessel]?.let { (zeit, wert) -> if (System.currentTimeMillis() - zeit < GUELTIG_MS) return wert }
        val wert = try {
            val c = URL(AssetLinks.adresse(d)).openConnection() as HttpsURLConnection
            try {
                c.instanceFollowRedirects = false
                c.useCaches = false
                c.connectTimeout = 4000
                c.readTimeout = 4000
                c.setRequestProperty("Accept", "application/json")
                if (c.responseCode != HttpURLConnection.HTTP_OK) {
                    false
                } else {
                    val bytes = c.inputStream.use { s -> lesen(s, AssetLinks.MAX_BYTES + 1) }
                    bytes.size <= AssetLinks.MAX_BYTES && AssetLinks.erlaubt(String(bytes, Charsets.UTF_8), paket, zertifikate)
                }
            } finally {
                c.disconnect()
            }
        } catch (_: Exception) {
            false
        }
        gemerkt[schluessel] = System.currentTimeMillis() to wert
        return wert
    }

    /** Hoechstens [max] Bytes lesen (InputStream.readNBytes gibt es erst ab Android 13). */
    private fun lesen(s: java.io.InputStream, max: Int): ByteArray {
        val aus = java.io.ByteArrayOutputStream()
        val puffer = ByteArray(8192)
        while (aus.size() < max) {
            val n = s.read(puffer, 0, minOf(puffer.size, max - aus.size()))
            if (n < 0) break
            aus.write(puffer, 0, n)
        }
        return aus.toByteArray()
    }
}

/**
 * Uebergabe vom Dienst an die AutofillActivity im selben Prozess, nur im Speicher:
 * Herkunft, Feld-IDs und – beim Speichern – Benutzer und Passwort. Im Intent steht nur
 * ein zufaelliger Schluessel. Gespeicherte Logins werden beim Abholen entfernt und
 * verfallen nach 10 Minuten.
 */
object Zwischenspeicher {
    private const val GUELTIG_MS = 10 * 60 * 1000L
    private const val HOECHSTENS = 20

    class Anfrage(
        val herkunft: Herkunft,
        val benutzerIds: List<AutofillId> = emptyList(),
        val passwortIds: List<AutofillId> = emptyList(),
        val speichern: Speicherwerte.Werte? = null,
        val einmalcodeIds: List<AutofillId> = emptyList(),
    ) {
        val zeit = System.currentTimeMillis()
    }

    private val anfragen = LinkedHashMap<String, Anfrage>()

    @Synchronized
    fun ablegen(a: Anfrage): String {
        aufraeumen()
        while (anfragen.size >= HOECHSTENS) anfragen.remove(anfragen.keys.first())
        val schluessel = UUID.randomUUID().toString()
        anfragen[schluessel] = a
        return schluessel
    }

    /** Ausfuellen: bleibt liegen (die Person kann den Vorschlag nochmals antippen). Speichern: wird entfernt. */
    @Synchronized
    fun holen(schluessel: String?): Anfrage? {
        aufraeumen()
        val a = anfragen[schluessel ?: return null] ?: return null
        if (a.speichern != null) anfragen.remove(schluessel)
        return a
    }

    @Synchronized
    private fun aufraeumen() {
        val jetzt = System.currentTimeMillis()
        anfragen.entries.removeAll { jetzt - it.value.zeit > GUELTIG_MS }
    }
}
