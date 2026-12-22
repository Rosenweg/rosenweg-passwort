// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort.autofill

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class HerkunftTest {
    private val eigen = "ch.rosenweg4303.passwort"
    private val chrome = "F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83"
    private val fremdesZertifikat = "aa".repeat(32)

    @Test
    fun `Webseite in Chrome mit echter Signatur`() {
        val h = Herkunftspruefung.pruefen("com.android.chrome", "Login.Example.COM.", listOf(chrome), eigen)
        assertEquals(Herkunft.Web("login.example.com", "com.android.chrome", "Chrome"), h)
    }

    @Test
    fun `Signatur ohne Doppelpunkte und in Kleinbuchstaben gilt auch`() {
        val h = Herkunftspruefung.pruefen("com.android.chrome", "example.com", listOf(chrome.replace(":", "").lowercase()), eigen)
        assertTrue(h is Herkunft.Web)
    }

    @Test
    fun `nachgebauter Chrome mit fremdem Schluessel wird abgelehnt`() {
        val h = Herkunftspruefung.pruefen("com.android.chrome", "bank.ch", listOf(fremdesZertifikat), eigen)
        assertEquals(Herkunft.Abgelehnt(Herkunft.Grund.BROWSER_SIGNATUR), h)
        val ohne = Herkunftspruefung.pruefen("com.android.chrome", "bank.ch", emptyList(), eigen)
        assertEquals(Herkunft.Abgelehnt(Herkunft.Grund.BROWSER_SIGNATUR), ohne)
    }

    @Test
    fun `Webseite in einer App, die kein bekannter Browser ist (WebView), bekommt nichts`() {
        val h = Herkunftspruefung.pruefen("com.boese.app", "bank.ch", listOf(fremdesZertifikat), eigen)
        assertEquals(Herkunft.Abgelehnt(Herkunft.Grund.FREMDER_BROWSER), h)
    }

    @Test
    fun `native App zaehlt mit Paketname und Zertifikaten`() {
        val h = Herkunftspruefung.pruefen("ch.postfinance.android", null, listOf("AB:CD", "ab:cd", ""), eigen)
        assertEquals(Herkunft.App("ch.postfinance.android", listOf("abcd")), h)
        // native Felder eines Browsers (z. B. dessen eigene Anmeldung) sind eine App
        assertTrue(Herkunftspruefung.pruefen("com.android.chrome", " ", listOf(chrome), eigen) is Herkunft.App)
    }

    @Test
    fun `die Passwort-App fuellt sich nicht selbst`() {
        assertEquals(Herkunft.Abgelehnt(Herkunft.Grund.EIGENE_APP), Herkunftspruefung.pruefen(eigen, null, emptyList(), eigen))
    }

    @Test
    fun `ungueltige Domain wird abgelehnt`() {
        val h = Herkunftspruefung.pruefen("com.android.chrome", "bank.ch\u0000evil", listOf(chrome), eigen)
        assertEquals(Herkunft.Abgelehnt(Herkunft.Grund.UNGUELTIGE_DOMAIN), h)
    }

    @Test
    fun `Domains normalisieren`() {
        assertEquals("example.com", Domains.normalisieren("https://user:pw@Example.com:8443/pfad?x=1#y"))
        assertEquals("www.example.com", Domains.normalisieren("www.example.com."))
        assertEquals("xn--bcher-kva.ch", Domains.normalisieren("xn--bcher-kva.ch"))
        assertEquals("192.168.1.1", Domains.normalisieren("192.168.1.1"))
        assertNull(Domains.normalisieren("bücher.ch"), "nur Punycode")
        assertNull(Domains.normalisieren("[::1]"))
        assertNull(Domains.normalisieren(""))
        assertNull(Domains.normalisieren("-boese.ch"))
        assertNull(Domains.normalisieren("a..b"))
    }

    @Test
    fun `Browserliste kennt die verbreiteten Browser und nur Release-Signaturen`() {
        for (p in listOf("com.android.chrome", "org.mozilla.firefox", "com.sec.android.app.sbrowser", "com.brave.browser", "com.microsoft.emmx")) {
            val b = Browserliste.finden(p)
            assertTrue(b != null && b.zertifikate.isNotEmpty(), p)
            assertTrue(b!!.zertifikate.all { it.length == 64 }, p)
        }
        assertNull(Browserliste.finden("com.google.android.gms"), "kein Browser")
        assertFalse(Browserliste.finden("com.android.chrome")!!.signaturPasst(listOf("19:75:B2:F1:71:77:BC:89:A5:DF:F3:1F:9E:64:A6:CA:E2:81:A5:3D:C1:D1:D5:9B:1D:14:7F:E1:C8:2A:FA:00")),
            "userdebug-Schluessel gilt nicht")
    }

    @Test
    fun `T4 - nur https gilt als sicher`() {
        val https = Herkunftspruefung.pruefen("com.android.chrome", "bank.ch", listOf(chrome), eigen, "https") as Herkunft.Web
        assertTrue(https.sicher)
        val http = Herkunftspruefung.pruefen("com.android.chrome", "bank.ch", listOf(chrome), eigen, "http") as Herkunft.Web
        assertEquals("http", http.schema)
        assertFalse(http.sicher)
        val unbekannt = Herkunftspruefung.pruefen("com.android.chrome", "bank.ch", listOf(chrome), eigen) as Herkunft.Web
        assertFalse(unbekannt.sicher, "ohne Schema (vor Android 9) nicht sicher")
        val komisch = Herkunftspruefung.pruefen("com.android.chrome", "bank.ch", listOf(chrome), eigen, "javascript") as Herkunft.Web
        assertNull(komisch.schema)
    }
}
