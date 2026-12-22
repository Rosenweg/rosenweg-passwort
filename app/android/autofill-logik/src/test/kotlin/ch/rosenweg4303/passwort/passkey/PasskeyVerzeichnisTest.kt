// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort.passkey

import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

class PasskeyVerzeichnisTest {
    private val anna = VerzeichnisEintrag("webauthn.io", "AQIDBAUGBwgJCgsMDQ4PEA", "anna", "Anna Muster")
    private val beat = VerzeichnisEintrag("webauthn.io", "EBESExQVFhcYGRobHB0eHw", "", "Beat")
    private val bank = VerzeichnisEintrag("bank.example.ch", "ICEiIyQlJicoKSorLC0uLw", "anna@bank", "")
    private val alle = listOf(anna, beat, bank)

    private fun schluessel(): SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

    private fun anfrage(rpId: String?, vararg erlaubt: String): String {
        val rp = if (rpId == null) "" else "\"rpId\":\"$rpId\","
        val ids = erlaubt.joinToString(",") { "{\"type\":\"public-key\",\"id\":\"$it\"}" }
        return "{$rp\"challenge\":\"dGVzdA\",\"allowCredentials\":[$ids],\"userVerification\":\"preferred\"}"
    }

    @Test
    fun `JSON hin und zurueck`() {
        assertEquals(alle, PasskeyVerzeichnis.ausJson(PasskeyVerzeichnis.zuJson(alle)))
        assertEquals(emptyList<VerzeichnisEintrag>(), PasskeyVerzeichnis.ausJson(PasskeyVerzeichnis.zuJson(emptyList())))
    }

    @Test
    fun `JSON der App – Ungueltiges faellt weg, kanonische IDs, keine Doppelten`() {
        val text = """
            {"v":1,"passkeys":[
              {"rpId":"WebAuthn.io","credentialId":"AQIDBAUGBwgJCgsMDQ4PEA==","userName":"anna","displayName":"Anna Muster","schluessel":"geht-nicht-hierher"},
              {"rpId":"webauthn.io","credentialId":"AQIDBAUGBwgJCgsMDQ4PEA","userName":"doppelt"},
              {"rpId":"https://boese.example","credentialId":"AQID"},
              {"rpId":"webauthn.io","credentialId":""},
              {"rpId":"webauthn.io","credentialId":"kein base64!"},
              "kein Objekt"
            ]}
        """.trimIndent()
        assertEquals(listOf(anna), PasskeyVerzeichnis.ausJson(text))
        assertFalse(PasskeyVerzeichnis.zuJson(PasskeyVerzeichnis.ausJson(text)!!).contains("schluessel"), "unbekannte Felder fallen weg")
    }

    @Test
    fun `JSON – andere Version oder kaputt ist kein Verzeichnis`() {
        assertNull(PasskeyVerzeichnis.ausJson("""{"v":2,"passkeys":[]}"""))
        assertNull(PasskeyVerzeichnis.ausJson("""{"passkeys":[]}"""))
        assertNull(PasskeyVerzeichnis.ausJson("kein json"))
        assertNull(PasskeyVerzeichnis.ausJson("[]"))
    }

    @Test
    fun `Verschluesseln – Rundlauf`() {
        val k = schluessel()
        val d = PasskeyVerzeichnis.verschluesseln(k, alle)
        assertEquals(PasskeyVerzeichnis.VERSION, d[0].toInt())
        assertEquals(alle, PasskeyVerzeichnis.entschluesseln(k, d))
        assertFalse(String(d, Charsets.ISO_8859_1).contains("webauthn.io"), "kein Klartext in der Datei")
    }

    @Test
    fun `Verschluesseln – jedes Mal andere IV`() {
        val k = schluessel()
        val a = PasskeyVerzeichnis.verschluesseln(k, alle)
        val b = PasskeyVerzeichnis.verschluesseln(k, alle)
        assertNotEquals(a.copyOfRange(1, 13).toList(), b.copyOfRange(1, 13).toList())
    }

    @Test
    fun `Entschluesseln – falscher Schluessel, veraendert, abgeschnitten`() {
        val k = schluessel()
        val d = PasskeyVerzeichnis.verschluesseln(k, alle)
        assertNull(PasskeyVerzeichnis.entschluesseln(schluessel(), d))
        for (i in listOf(0, 1, 13, d.size - 1)) {
            val v = d.copyOf()
            v[i] = (v[i].toInt() xor 1).toByte()
            assertNull(PasskeyVerzeichnis.entschluesseln(k, v), "Byte $i veraendert")
        }
        assertNull(PasskeyVerzeichnis.entschluesseln(k, d.copyOf(d.size - 1)))
        assertNull(PasskeyVerzeichnis.entschluesseln(k, ByteArray(0)))
        assertArrayEquals(d, d.copyOf(), "Eingabe bleibt unveraendert")
    }

    @Test
    fun `Passende – gleiche rpId, nach Konto sortiert`() {
        assertEquals(listOf(anna, beat), PasskeyVerzeichnis.passende(alle, anfrage("webauthn.io")))
        assertEquals(listOf(bank), PasskeyVerzeichnis.passende(alle, anfrage("bank.example.ch")))
    }

    @Test
    fun `Passende – keine Unterseiten und keine Endungen`() {
        assertEquals(emptyList<VerzeichnisEintrag>(), PasskeyVerzeichnis.passende(alle, anfrage("example.ch")))
        assertEquals(emptyList<VerzeichnisEintrag>(), PasskeyVerzeichnis.passende(alle, anfrage("login.bank.example.ch")))
        assertEquals(emptyList<VerzeichnisEintrag>(), PasskeyVerzeichnis.passende(alle, anfrage("andere.example")))
    }

    @Test
    fun `Passende – allowCredentials`() {
        assertEquals(listOf(beat), PasskeyVerzeichnis.passende(alle, anfrage("webauthn.io", "EBESExQVFhcYGRobHB0eHw")))
        assertEquals(listOf(anna), PasskeyVerzeichnis.passende(alle, anfrage("webauthn.io", "AQIDBAUGBwgJCgsMDQ4PEA==")), "mit = gleich")
        assertEquals(
            emptyList<VerzeichnisEintrag>(),
            PasskeyVerzeichnis.passende(alle, anfrage("webauthn.io", "ICEiIyQlJicoKSorLC0uLw")),
            "erlaubte ID einer anderen Seite",
        )
    }

    @Test
    fun `Passende – nicht entscheidbar ohne rpId oder bei kaputter Anfrage`() {
        assertNull(PasskeyVerzeichnis.passende(alle, anfrage(null)))
        assertNull(PasskeyVerzeichnis.passende(alle, "kein json"))
        assertNull(PasskeyVerzeichnis.passende(alle, anfrage("https://webauthn.io")))
    }

    @Test
    fun `Konto fuer die Anzeige`() {
        assertEquals("anna", anna.konto)
        assertEquals("Beat", beat.konto)
        assertTrue(VerzeichnisEintrag("x.ch", "AQ", "", "").konto.isNotEmpty())
    }
}
