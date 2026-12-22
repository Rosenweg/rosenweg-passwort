// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort.autofill

/** Woher eine Autofill-Anfrage kommt – massgebend dafuer, welche Eintraege passen duerfen. */
sealed class Herkunft {
    /**
     * Webseite in einem Browser der [Browserliste] (Signatur geprueft). [schema]: «https», «http»
     * oder null (unbekannt, vor Android 9). Nur bei https darf die App frei vorschlagen; sonst nur
     * Eintraege, die genau diese http-Adresse gespeichert haben.
     */
    data class Web(val domain: String, val browserPaket: String, val browserName: String, val schema: String? = null) : Herkunft() {
        val sicher: Boolean get() = schema == "https"
    }

    /** Native App: zaehlt der Paketname, bestaetigt durch die Signierzertifikate (SHA-256, Hex). */
    data class App(val paket: String, val zertifikate: List<String>) : Herkunft()

    /** Kein Vorschlag und kein Speichern. */
    data class Abgelehnt(val grund: Grund) : Herkunft()

    enum class Grund {
        /** Die Passwort-App selbst. */
        EIGENE_APP,

        /** Webseite in einer App, die nicht auf der Browserliste steht (auch WebView in Apps). */
        FREMDER_BROWSER,

        /** Paketname eines bekannten Browsers, aber nicht mit dessen Schluessel signiert. */
        BROWSER_SIGNATUR,

        /** webDomain laesst sich nicht als Rechnername lesen. */
        UNGUELTIGE_DOMAIN,
    }
}

object Herkunftspruefung {
    /**
     * [webDomain] ist die Domain der Felder, die gefuellt werden sollen (null bei nativen Ansichten),
     * [zertifikate] die SHA-256 der Signierzertifikate der anfragenden App.
     */
    fun pruefen(paket: String, webDomain: String?, zertifikate: List<String>, eigenesPaket: String, webScheme: String? = null): Herkunft {
        if (paket == eigenesPaket) return Herkunft.Abgelehnt(Herkunft.Grund.EIGENE_APP)
        val z = zertifikate.map { Browserliste.normalisieren(it) }.filter { it.isNotEmpty() }.distinct()
        if (webDomain.isNullOrBlank()) return Herkunft.App(paket, z)
        val browser = Browserliste.finden(paket) ?: return Herkunft.Abgelehnt(Herkunft.Grund.FREMDER_BROWSER)
        if (!browser.signaturPasst(z)) return Herkunft.Abgelehnt(Herkunft.Grund.BROWSER_SIGNATUR)
        val domain = Domains.normalisieren(webDomain) ?: return Herkunft.Abgelehnt(Herkunft.Grund.UNGUELTIGE_DOMAIN)
        val schema = webScheme?.trim()?.lowercase()?.takeIf { it == "https" || it == "http" }
        return Herkunft.Web(domain, paket, browser.name, schema)
    }
}

object Domains {
    private val erlaubt = Regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)*$")

    /**
     * Rechnername aus webDomain bzw. einer Adresse: Kleinbuchstaben, ohne Schema, Pfad, Port,
     * Benutzer und Schlusspunkt. Nur ASCII (Punycode); sonst null. IPv6 wird nicht unterstuetzt.
     */
    fun normalisieren(eingabe: String): String? {
        var s = eingabe.trim().lowercase()
        s = s.substringAfter("://", s)
        s = s.substringBefore('/').substringBefore('?').substringBefore('#')
        s = s.substringAfterLast('@')
        if (s.startsWith("[")) return null
        s = s.substringBefore(':').trimEnd('.')
        if (s.isEmpty() || s.length > 253 || !erlaubt.matches(s)) return null
        if (s.split('.').any { it.length > 63 }) return null
        return s
    }
}
