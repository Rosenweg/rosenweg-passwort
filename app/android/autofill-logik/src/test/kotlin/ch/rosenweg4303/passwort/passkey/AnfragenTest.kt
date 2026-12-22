// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort.passkey

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Test

class AnfragenTest {
    // wie Chrome es an Credential Manager gibt (gekuerzt)
    private val erstellen = """
        {"challenge":"dGVzdC1jaGFsbGVuZ2U=","rp":{"id":"webauthn.io","name":"webauthn.io"},
         "user":{"id":"YW5uYQ","name":"anna","displayName":"Anna Muster"},
         "pubKeyCredParams":[{"type":"public-key","alg":-8},{"type":"public-key","alg":-7},{"type":"public-key","alg":-257}],
         "timeout":60000,"excludeCredentials":[{"id":"AQIDBAUGBwgJCgsMDQ4PEA","type":"public-key"},{"id":"","type":"public-key"}],
         "authenticatorSelection":{"residentKey":"required","userVerification":"preferred"},"attestation":"none"}
    """.trimIndent()

    @Test
    fun `Erstellen lesen`() {
        val a = Anfragen.erstellen(erstellen)!!
        assertEquals("webauthn.io", a.rpId)
        assertEquals("YW5uYQ", a.benutzerId)
        assertEquals("anna", a.benutzerName)
        assertEquals("Anna Muster", a.anzeigeName)
        assertEquals("dGVzdC1jaGFsbGVuZ2U", a.challenge, "kanonisch ohne =")
        assertEquals(listOf(-8, -7, -257), a.algorithmen)
        assertEquals(listOf("AQIDBAUGBwgJCgsMDQ4PEA"), a.ausgeschlossen)
    }

    @Test
    fun `Erstellen – kaputte Anfragen`() {
        assertNull(Anfragen.erstellen("kein json"))
        assertNull(Anfragen.erstellen(erstellen.replace("\"id\":\"webauthn.io\"", "\"id\":\"https://webauthn.io\"")))
        assertNull(Anfragen.erstellen(erstellen.replace("\"id\":\"YW5uYQ\"", "\"id\":\"\"")))
        assertNull(Anfragen.erstellen(erstellen.replace("dGVzdC1jaGFsbGVuZ2U=", "")))
        assertNull(Anfragen.erstellen("{" + "\"x\":\"" + "a".repeat(Anfragen.MAX_ZEICHEN) + "\"}"))
    }

    @Test
    fun `Anmelden lesen`() {
        val a = Anfragen.anmelden("""{"challenge":"YWJj","rpId":"WebAuthn.io","allowCredentials":[{"type":"public-key","id":"AQID"}],"userVerification":"required"}""")!!
        assertEquals(AnmeldeAnfrage("webauthn.io", "YWJj", listOf("AQID")), a)
        assertEquals(AnmeldeAnfrage(null, "YWJj", emptyList()), Anfragen.anmelden("""{"challenge":"YWJj"}"""))
        assertNull(Anfragen.anmelden("""{"challenge":"YWJj","rpId":"a.ch/x"}"""))
        assertNull(Anfragen.anmelden("""{"rpId":"a.ch"}"""))
    }
}
