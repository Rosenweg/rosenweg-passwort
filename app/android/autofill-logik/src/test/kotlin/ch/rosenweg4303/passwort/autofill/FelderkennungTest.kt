// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort.autofill

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/** Ansicht im Speicher; id = Name. */
private data class K(
    override val id: String?,
    override val textFeld: Boolean = true,
    override val hinweise: List<String> = emptyList(),
    override val eingabeTyp: Int = 0x1,
    override val htmlTag: String? = null,
    override val htmlAttribute: Map<String, String> = emptyMap(),
    override val idEintrag: String? = null,
    override val hinweisText: String? = null,
    override val webDomain: String? = null,
    override val webScheme: String? = null,
    override val sichtbar: Boolean = true,
    override val ausgeschlossen: Boolean = false,
    override val text: String? = null,
    override val kinder: List<Knoten<String>> = emptyList(),
) : Knoten<String>

private fun gruppe(vararg kinder: Knoten<String>, domain: String? = null, schema: String? = null, sichtbar: Boolean = true) =
    K(null, textFeld = false, webDomain = domain, webScheme = schema, sichtbar = sichtbar, kinder = kinder.toList())

private fun html(id: String, typ: String, name: String = "", autocomplete: String? = null, text: String? = null) =
    K(id, htmlTag = "input", htmlAttribute = buildMap {
        put("type", typ)
        put("name", name)
        if (autocomplete != null) put("autocomplete", autocomplete)
    }, text = text)

class FelderkennungTest {
    private val textPasswort = 0x1 or 0x80
    private val textEmail = 0x1 or 0x20
    private val zahlPasswort = 0x2 or 0x10

    @Test
    fun `native Anmeldung mit Hinweisen`() {
        val f = Felderkennung.erkennen(listOf(gruppe(
            K("titel", textFeld = false),
            K("user", hinweise = listOf("username")),
            K("pw", hinweise = listOf("password")),
        )))
        assertEquals(listOf("user"), f.benutzer.map { it.id })
        assertEquals(listOf("pw"), f.passwort.map { it.id })
        assertNull(f.webDomain)
    }

    @Test
    fun `native Anmeldung nur ueber Eingabetyp und Ressourcen-ID`() {
        val f = Felderkennung.erkennen(listOf(gruppe(
            K("suche", idEintrag = "search_box"),
            K("mail", eingabeTyp = textEmail),
            K("pin", eingabeTyp = zahlPasswort),
        )))
        assertEquals(listOf("mail"), f.benutzer.mapNotNull { it.id })
        assertEquals(listOf("pin"), f.passwort.mapNotNull { it.id })
    }

    @Test
    fun `ohne Benutzerfeld das Textfeld vor dem Passwort`() {
        val f = Felderkennung.erkennen(listOf(gruppe(
            K("a"),
            K("b"),
            K("pw", eingabeTyp = textPasswort),
            K("c"),
        )))
        assertEquals(listOf("b"), f.benutzer.mapNotNull { it.id })
        assertEquals(listOf("pw"), f.passwort.mapNotNull { it.id })
    }

    @Test
    fun `Webformular in Chrome mit Domain vom Vorfahren`() {
        val f = Felderkennung.erkennen(listOf(gruppe(
            gruppe(
                html("u", "email", name = "login"),
                html("p", "password", name = "pass"),
                html("knopf", "submit"),
                domain = "login.example.com",
            ),
        )))
        assertEquals("login.example.com", f.webDomain)
        assertEquals(listOf("u", "p"), f.ids)
    }

    @Test
    fun `Felder aus einem fremden iframe zaehlen nicht`() {
        val f = Felderkennung.erkennen(listOf(gruppe(
            html("u-fremd", "text", name = "username"),
            gruppe(html("p", "password"), domain = "bank.ch"),
            domain = "boese.example",
        )))
        assertEquals("bank.ch", f.webDomain)
        assertEquals(listOf("p"), f.ids, "Benutzerfeld der fremden Seite bleibt leer")
    }

    @Test
    fun `nur Benutzername (zweistufig) nur bei ausdruecklichen Feldern`() {
        val f = Felderkennung.erkennen(listOf(gruppe(html("id", "email", autocomplete = "username"), domain = "accounts.example.com")))
        assertEquals(listOf("id"), f.benutzer.mapNotNull { it.id })
        assertTrue(f.passwort.isEmpty())
        val newsletter = Felderkennung.erkennen(listOf(gruppe(K("mail", eingabeTyp = textEmail), K("name"))))
        assertTrue(newsletter.leer, "ein E-Mail-Feld allein ist keine Anmeldung")
    }

    @Test
    fun `Suchfelder, Einmalcodes, ausgeschlossene und nicht fuellbare Felder bleiben weg`() {
        val f = Felderkennung.erkennen(listOf(gruppe(
            K("q", hinweisText = "Suche"),
            K("otp", hinweise = listOf("one-time-code")),
            K("aus", eingabeTyp = textPasswort, ausgeschlossen = true),
            K(null, eingabeTyp = textPasswort),
            K("bild", textFeld = false, eingabeTyp = textPasswort),
        )))
        assertTrue(f.leer)
    }

    @Test
    fun `Passwort aendern - alle Passwortfelder, gespeichert wird das letzte`() {
        val f = Felderkennung.erkennen(listOf(gruppe(
            html("u", "text", autocomplete = "username", text = "anna"),
            html("alt", "password", autocomplete = "current-password", text = "alt"),
            html("neu", "password", autocomplete = "new-password", text = "neu"),
            html("neu2", "password", autocomplete = "new-password", text = "neu"),
            domain = "example.com",
        )))
        assertEquals(3, f.passwort.size)
        assertEquals(Speicherwerte.Werte("anna", "neu", "example.com"), Speicherwerte.aus(listOf(f)))
    }

    @Test
    fun `Speichern ueber zwei Bildschirme`() {
        val schritt1 = Felderkennung.erkennen(listOf(gruppe(html("id", "email", autocomplete = "username", text = " anna@example.com "), domain = "example.com")))
        val schritt2 = Felderkennung.erkennen(listOf(gruppe(html("pw", "password", text = "geheim"), domain = "example.com")))
        assertEquals(Speicherwerte.Werte("anna@example.com", "geheim", "example.com"), Speicherwerte.aus(listOf(schritt1, schritt2)))
        // ohne Passwort nichts zu speichern
        assertNull(Speicherwerte.aus(listOf(schritt1)))
        // Benutzer von einer anderen Domain wird nicht uebernommen
        val fremd = Felderkennung.erkennen(listOf(gruppe(html("id", "email", autocomplete = "username", text = "x"), domain = "boese.example")))
        assertEquals("", Speicherwerte.aus(listOf(fremd, schritt2))!!.benutzer)
    }

    @Test
    fun `T4 - versteckte Felder und versteckte Teilbaeume werden nicht gefuellt`() {
        val f = Felderkennung.erkennen(listOf(gruppe(
            html("u", "email", name = "login"),
            html("p", "password", name = "pass"),
            gruppe(html("p-versteckt", "password", name = "pass2"), sichtbar = false),
            K("u-versteckt", htmlTag = "input", htmlAttribute = mapOf("type" to "text", "name" to "username"), sichtbar = false),
            domain = "bank.ch",
            schema = "https",
        )))
        assertEquals(listOf("u", "p"), f.ids)
        // Nur ein verstecktes Passwortfeld: nichts zu fuellen
        val nurVersteckt = Felderkennung.erkennen(listOf(gruppe(
            K("p", htmlTag = "input", htmlAttribute = mapOf("type" to "password"), sichtbar = false),
            domain = "boese.example",
        )))
        assertTrue(nurVersteckt.leer)
        // Beim Speichern zaehlen auch versteckte (nach dem Absenden versteckt)
        val speichern = Felderkennung.erkennen(listOf(gruppe(
            K("p", htmlTag = "input", htmlAttribute = mapOf("type" to "password"), sichtbar = false, text = "geheim"),
            domain = "bank.ch",
        )), nurSichtbare = false)
        assertEquals(listOf("p"), speichern.ids)
    }

    @Test
    fun `T4 - Schema der Seite gehoert zur Domain der Passwortfelder`() {
        val f = Felderkennung.erkennen(listOf(gruppe(gruppe(html("p", "password"), domain = "bank.ch", schema = "http"), domain = "start.example", schema = "https")))
        assertEquals("bank.ch", f.webDomain)
        assertEquals("http", f.webScheme)
        val g = Felderkennung.erkennen(listOf(gruppe(gruppe(html("p", "password")), domain = "bank.ch", schema = "HTTPS")))
        assertEquals("https", g.webScheme)
        assertNull(Felderkennung.erkennen(listOf(gruppe(html("p", "password"), domain = "bank.ch"))).webScheme, "unbekannt")
    }
}
