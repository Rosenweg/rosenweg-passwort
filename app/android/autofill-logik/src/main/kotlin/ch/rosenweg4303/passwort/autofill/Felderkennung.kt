// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort.autofill

/**
 * Eine Ansicht aus der AssistStructure, ohne Android-Typen (damit die Erkennung
 * auf der JVM testbar ist). Der Dienst uebersetzt ViewNode in diese Schnittstelle.
 */
interface Knoten<I> {
    /** AutofillId (im Test etwas Beliebiges); null = laesst sich nicht fuellen. */
    val id: I?

    /** autofillType == AUTOFILL_TYPE_TEXT */
    val textFeld: Boolean

    /** autofillHints (z. B. «password», «username», «emailAddress»; Chrome: autocomplete-Werte) */
    val hinweise: List<String>

    /** android.text.InputType */
    val eingabeTyp: Int

    /** HTML: Tag und Attribute (type, name, id, autocomplete …); bei nativen Ansichten leer. */
    val htmlTag: String?
    val htmlAttribute: Map<String, String>

    /** Name der Ressourcen-ID (z. B. «edit_password»). */
    val idEintrag: String?

    /** Hinweistext im leeren Feld. */
    val hinweisText: String?

    /** Domain der Webseite, falls diese Ansicht (bzw. ihr Teilbaum) Webinhalt ist. */
    val webDomain: String?

    /** Schema der Webseite («https», «http»; Android 9+), sonst null = unbekannt. */
    val webScheme: String? get() = null

    val sichtbar: Boolean

    /**
     * Lage und Groesse (ViewNode left/top/width/height, scrollX/scrollY, alpha) fuer die Erkennung
     * per CSS versteckter Felder (T4). Lage relativ zum Elternknoten; Groesse -1 = unbekannt.
     */
    val links: Int get() = 0
    val oben: Int get() = 0
    val breite: Int get() = -1
    val hoehe: Int get() = -1
    val scrollX: Int get() = 0
    val scrollY: Int get() = 0
    val deckkraft: Float get() = 1f

    /** importantForAutofill «no»: Die App will nicht gefuellt werden. */
    val ausgeschlossen: Boolean

    /** Aktueller Text (nur beim Speichern gebraucht). */
    val text: String?

    val kinder: List<Knoten<I>>
}

/**
 * Was in einem Bildschirm zu fuellen ist. Alle Felder stammen aus derselben Domain ([webDomain]);
 * [webScheme] ist deren Schema (null = unbekannt oder native App).
 * [einmalcode]: Felder fuer einen Einmalcode (TOTP), meist allein auf der zweiten Seite einer Anmeldung.
 */
data class Formular<I>(
    val benutzer: List<Knoten<I>>,
    val passwort: List<Knoten<I>>,
    val webDomain: String?,
    val webScheme: String? = null,
    val einmalcode: List<Knoten<I>> = emptyList(),
) {
    val leer: Boolean get() = benutzer.isEmpty() && passwort.isEmpty() && einmalcode.isEmpty()
    val ids: List<I> get() = (benutzer + passwort + einmalcode).mapNotNull { it.id }
}

object Felderkennung {
    // android.text.InputType
    private const val KLASSE = 0x0000000f
    private const val VARIANTE = 0x00000ff0
    private const val KLASSE_TEXT = 0x00000001
    private const val KLASSE_ZAHL = 0x00000002
    private const val TEXT_PASSWORT = 0x00000080
    private const val TEXT_PASSWORT_SICHTBAR = 0x00000090
    private const val TEXT_WEB_PASSWORT = 0x000000e0
    private const val TEXT_EMAIL = 0x00000020
    private const val TEXT_WEB_EMAIL = 0x000000d0
    private const val ZAHL_PASSWORT = 0x00000010

    private val passwortHinweise = setOf("password", "current-password", "new-password", "newpassword")
    private val benutzerHinweise = setOf("username", "emailaddress", "email", "newusername", "phone-or-email")
    private val benutzerWoerter = Regex("user|login|benutzer|anmelde|account|konto|e-?mail|identifier")
    private val passwortWoerter = Regex("passw|kennwort|pwd")
    private val nie = Regex("search|suche|captcha|coupon|gutschein|promo|voucher|rabatt")

    // Einmalcode (Etappe 4b): autocomplete="one-time-code" (Chrome reicht es als Hinweis durch),
    // Android-Hinweise (androidx HintConstants: smsOTPCode, 2faAppOTPCode, emailOTPCode …) und Feldnamen.
    private val einmalcodeHinweise = Regex("^(one-time-code|otp|totp|2fa|mfa|smsotpcode|2faappotpcode|emailotpcode|smsotp|otpcode)$")
    private val einmalcodeHinweisTeile = Regex("otp|one-?time")
    private val einmalcodeWoerter = Regex(
        "otp|totp|2fa|mfa|one.?time|einmal|verification.?code|verif.?code|auth.?code|security.?code|sicherheitscode|" +
            "best(ae|ä)tigungscode|authenticator|token.?code",
    )

    /** «code» allein: nur als eigenes Wort und nicht Postleitzahl, Land, Gutschein, Vorwahl usw. */
    private val codeWort = Regex("(^|[^a-z])code([^a-z]|$)|^code|code$")
    private val keinEinmalcode = Regex("post|zip|plz|country|land|area|vorwahl|promo|coupon|gutschein|voucher|rabatt|gift|discount|qr|bar.?code|captcha|invite|einladung|referral|ref.?code")

    private enum class Art { PASSWORT, BENUTZER, TEXT, EINMALCODE }

    private class Feld<I>(val knoten: Knoten<I>, val domain: String?, val art: Art, val ausdruecklich: Boolean, val schema: String? = null)

    /**
     * Felder fuer Benutzername und Passwort in den Fenstern [wurzeln] finden. Zum Fuellen
     * zaehlen nur sichtbare Felder (samt sichtbaren Vorfahren): Ein verstecktes Feld
     * koennte eine Seite sonst unbemerkt mitlesen. Beim Speichern ([nurSichtbare] = false)
     * sind die Felder nach dem Absenden oft schon versteckt.
     */
    fun <I> erkennen(wurzeln: List<Knoten<I>>, nurSichtbare: Boolean = true): Formular<I> {
        val felder = mutableListOf<Feld<I>>()
        fun gehen(k: Knoten<I>, domain: String?, schema: String?, x: Int, y: Int) {
            if (nurSichtbare && (!k.sichtbar || k.deckkraft <= 0.01f || cssVersteckt(k))) return
            val neueDomain = k.webDomain?.takeIf { it.isNotBlank() }
            val d = neueDomain ?: domain
            // Das Schema gehoert zur Domain, an der es steht (iframe mit eigener Domain: eigenes Schema).
            val s = if (neueDomain != null) k.webScheme?.lowercase() else (k.webScheme?.lowercase() ?: schema)
            val kx = x + k.links
            val ky = y + k.oben
            if (!nurSichtbare || !winzigOderDraussen(k, kx)) {
                einordnen(k, d)?.let { felder += Feld(it.knoten, it.domain, it.art, it.ausdruecklich, s) }
            }
            k.kinder.forEach { gehen(it, d, s, kx - k.scrollX, ky - k.scrollY) }
        }
        wurzeln.forEach { gehen(it, null, null, 0, 0) }

        val codes = felder.filter { it.art == Art.EINMALCODE }
        val passwoerter = felder.filter { it.art == Art.PASSWORT }
        if (passwoerter.isNotEmpty()) {
            // Domain des ersten Passwortfelds; Felder aus anderen Rahmen (fremde iframes) bleiben aussen vor.
            val domain = passwoerter.first().domain
            val pw = passwoerter.filter { it.domain == domain }
            var benutzer = felder.filter { it.art == Art.BENUTZER && it.domain == domain }
            if (benutzer.isEmpty()) {
                // Sonst das letzte gewoehnliche Textfeld vor dem ersten Passwortfeld.
                val vorher = felder.subList(0, felder.indexOf(pw.first()))
                benutzer = listOfNotNull(vorher.lastOrNull { it.art == Art.TEXT && it.domain == domain && it.knoten.sichtbar })
            }
            return Formular(benutzer.map { it.knoten }, pw.map { it.knoten }, domain, pw.first().schema, codes.filter { it.domain == domain }.map { it.knoten })
        }
        // Nur Einmalcode (zweiter Schritt der Anmeldung): ein Feld oder je Ziffer eines (sechs Kaestchen).
        if (codes.isNotEmpty()) {
            val domain = codes.first().domain
            return Formular(emptyList(), emptyList(), domain, codes.first().schema, codes.filter { it.domain == domain }.map { it.knoten })
        }
        // Nur Benutzername (erster Schritt einer Anmeldung in zwei Schritten): nur ausdrueckliche Felder.
        val ausdruecklich = felder.filter { it.art == Art.BENUTZER && it.ausdruecklich }
        if (ausdruecklich.isEmpty()) return Formular(emptyList(), emptyList(), null)
        val domain = ausdruecklich.first().domain
        return Formular(ausdruecklich.filter { it.domain == domain }.map { it.knoten }, emptyList(), domain, ausdruecklich.first().schema)
    }

    /**
     * Ist das ein Feld fuer einen Einmalcode? Ausdrueckliche Hinweise zaehlen vor allem anderen; Feldnamen
     * nur, wenn nichts dagegen spricht. Ein Passwortfeld, das nur «Code» heisst (Zugangscode), bleibt Passwort.
     */
    private fun einmalcode(hinweise: List<String>, namen: String, htmlTyp: String?, passwortTyp: Boolean): Boolean {
        if (hinweise.any { einmalcodeHinweise.matches(it.replace("_", "")) || einmalcodeHinweisTeile.containsMatchIn(it) }) return true
        if (hinweise.any { it in passwortHinweise || it in benutzerHinweise }) return false
        if (htmlTyp == "email" || htmlTyp == "url") return false
        if (keinEinmalcode.containsMatchIn(namen)) return false
        if (einmalcodeWoerter.containsMatchIn(namen)) return true
        if (passwortTyp || passwortWoerter.containsMatchIn(namen) || benutzerWoerter.containsMatchIn(namen)) return false
        return codeWort.containsMatchIn(namen)
    }

    private val cssUnsichtbar = Regex("display\\s*:\\s*none|visibility\\s*:\\s*(hidden|collapse)|opacity\\s*:\\s*0*(\\.0+)?\\s*(;|!|$)")

    /**
     * T4 (Pruefung 12/2026): per HTML/CSS versteckt, soweit Chrome bzw. die WebView die Attribute
     * weitergibt (hidden, aria-hidden, style). Klassen aus Stylesheets sieht der Dienst nicht.
     */
    private fun <I> cssVersteckt(k: Knoten<I>): Boolean {
        if (k.htmlAttribute.isEmpty()) return false
        val html = k.htmlAttribute.mapKeys { it.key.lowercase() }
        if ("hidden" in html) return true
        if (html["aria-hidden"]?.trim()?.lowercase() == "true") return true
        val style = html["style"]?.lowercase() ?: return false
        return cssUnsichtbar.containsMatchIn(style)
    }

    /** Hoechstens 1 Pixel breit oder hoch, oder ganz links ausserhalb (left: -9999px). Nur bei bekannter Groesse. */
    private fun <I> winzigOderDraussen(k: Knoten<I>, x: Int): Boolean {
        if (k.breite in 0..1 || k.hoehe in 0..1) return true
        return k.breite > 1 && x + k.breite <= 0
    }

    private fun <I> einordnen(k: Knoten<I>, domain: String?): Feld<I>? {
        if (k.id == null || !k.textFeld || k.ausgeschlossen) return null
        val html = k.htmlAttribute.mapKeys { it.key.lowercase() }
        if (k.htmlTag != null && !k.htmlTag.equals("input", ignoreCase = true)) return null
        val htmlTyp = html["type"]?.lowercase()
        if (htmlTyp in setOf("hidden", "submit", "button", "checkbox", "radio", "search", "file", "image", "reset")) return null
        val hinweise = (k.hinweise + (html["autocomplete"]?.split(' ') ?: emptyList())).map { it.lowercase().trim() }
        val namen = listOfNotNull(k.idEintrag, k.hinweisText, html["name"], html["id"], html["placeholder"], html["aria-label"])
            .joinToString(" ").lowercase()
        if (nie.containsMatchIn(namen)) return null

        val klasse = k.eingabeTyp and KLASSE
        val variante = k.eingabeTyp and VARIANTE
        val passwortTyp = (klasse == KLASSE_TEXT && variante in setOf(TEXT_PASSWORT, TEXT_PASSWORT_SICHTBAR, TEXT_WEB_PASSWORT)) ||
            (klasse == KLASSE_ZAHL && variante == ZAHL_PASSWORT) || htmlTyp == "password"
        if (einmalcode(hinweise, namen, htmlTyp, passwortTyp)) return Feld(k, domain, Art.EINMALCODE, ausdruecklich = true)
        if (passwortTyp || hinweise.any { it in passwortHinweise }) {
            return Feld(k, domain, Art.PASSWORT, ausdruecklich = true)
        }
        if (hinweise.any { it in benutzerHinweise }) return Feld(k, domain, Art.BENUTZER, ausdruecklich = true)
        val emailTyp = (klasse == KLASSE_TEXT && (variante == TEXT_EMAIL || variante == TEXT_WEB_EMAIL)) || htmlTyp == "email"
        if (benutzerWoerter.containsMatchIn(namen) && !passwortWoerter.containsMatchIn(namen)) {
            return Feld(k, domain, Art.BENUTZER, ausdruecklich = true)
        }
        if (emailTyp) return Feld(k, domain, Art.BENUTZER, ausdruecklich = false)
        if (htmlTyp == "tel" || htmlTyp == "number") return null
        if (klasse != KLASSE_TEXT && k.htmlTag == null && k.eingabeTyp != 0) return null
        return Feld(k, domain, Art.TEXT, ausdruecklich = false)
    }
}

/** Was beim Speichern ankommt: aus allen Bildschirmen der Anmeldung (auch zweistufig). */
object Speicherwerte {
    data class Werte(val benutzer: String, val passwort: String, val webDomain: String?, val webScheme: String? = null)

    /**
     * [formulare] in der Reihenfolge der Bildschirme. Passwort: das letzte nicht leere Passwortfeld
     * (bei «Passwort aendern» das neue), Benutzer: das letzte nicht leere Benutzerfeld.
     * null, wenn kein Passwort dabei ist.
     */
    fun <I> aus(formulare: List<Formular<I>>): Werte? {
        val mitPasswort = formulare.lastOrNull { f -> f.passwort.any { !it.text.isNullOrEmpty() } } ?: return null
        val passwort = mitPasswort.passwort.last { !it.text.isNullOrEmpty() }.text!!
        val benutzer = formulare.flatMap { f -> f.benutzer.filter { f.webDomain == mitPasswort.webDomain } }
            .lastOrNull { !it.text.isNullOrBlank() }?.text?.trim() ?: ""
        return Werte(benutzer, passwort, mitPasswort.webDomain, mitPasswort.webScheme)
    }
}
