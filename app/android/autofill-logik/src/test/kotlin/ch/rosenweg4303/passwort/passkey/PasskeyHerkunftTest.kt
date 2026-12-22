// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort.passkey

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class PasskeyHerkunftTest {
    private val chrome = WebAuthn.hex("F0FD6C5B410F25CB25C3B53346C8972FAE30F8EE7411DF910480AD6B2D60DB83".lowercase())
    private val fremd = ByteArray(32) { 1 }

    @Test
    fun `Browser mit Origin, richtiger Signatur und https`() {
        val a = PasskeyHerkunft.pruefen("com.android.chrome", "ch.rosenweg4303.passwort", "https://Login.Example.CH/", listOf(chrome))
        assertEquals(PasskeyAufrufer.Browser("com.android.chrome", "Chrome", "https://login.example.ch"), a)
        assertEquals("login.example.ch", (a as PasskeyAufrufer.Browser).host)
        assertFalse(PasskeyHerkunft.verknuepfungNoetig(a))
    }

    @Test
    fun `Origin nur von Browsern der Liste mit deren Signatur`() {
        assertEquals(
            PasskeyAufrufer.Abgelehnt(PasskeyAufrufer.Grund.FREMDER_BROWSER),
            PasskeyHerkunft.pruefen("com.android.chrome", "x", "https://bank.ch", listOf(fremd)),
        )
        assertEquals(
            PasskeyAufrufer.Abgelehnt(PasskeyAufrufer.Grund.FREMDER_BROWSER),
            PasskeyHerkunft.pruefen("com.boese.browser", "x", "https://bank.ch", listOf(chrome)),
        )
        for (o in listOf("http://bank.ch", "https://bank.ch/pfad", "https://a@bank.ch", "android:apk-key-hash:xyz", "https://", "https://bank.ch:abc")) {
            assertEquals(
                PasskeyAufrufer.Abgelehnt(PasskeyAufrufer.Grund.UNGUELTIGER_ORIGIN),
                PasskeyHerkunft.pruefen("com.android.chrome", "x", o, listOf(chrome)),
                o,
            )
        }
    }

    @Test
    fun `App – Origin aus dem Signierzertifikat, Asset Links noetig`() {
        val z = WebAuthn.sha256("zertifikat".toByteArray())
        val a = PasskeyHerkunft.pruefen("ch.bank.app", "ch.rosenweg4303.passwort", null, listOf(z))
        a as PasskeyAufrufer.App
        assertEquals("android:apk-key-hash:" + B64.url(z), a.origin)
        assertEquals(listOf(z.joinToString("") { "%02x".format(it) }), a.zertifikate)
        assertTrue(PasskeyHerkunft.verknuepfungNoetig(a))
        // Browser ohne Origin = ruft fuer sich selbst als App
        assertTrue(PasskeyHerkunft.pruefen("com.android.chrome", "x", null, listOf(chrome)) is PasskeyAufrufer.App)
    }

    @Test
    fun `Abgelehnt – eigene App, ohne oder mit mehreren Signierern`() {
        assertEquals(PasskeyAufrufer.Grund.EIGENE_APP, (PasskeyHerkunft.pruefen("p", "p", null, listOf(fremd)) as PasskeyAufrufer.Abgelehnt).grund)
        assertEquals(PasskeyAufrufer.Grund.KEINE_SIGNATUR, (PasskeyHerkunft.pruefen("a", "p", null, emptyList()) as PasskeyAufrufer.Abgelehnt).grund)
        assertEquals(PasskeyAufrufer.Grund.MEHRERE_SIGNIERER, (PasskeyHerkunft.pruefen("a", "p", null, listOf(fremd, chrome)) as PasskeyAufrufer.Abgelehnt).grund)
        assertEquals(
            PasskeyAufrufer.Grund.MEHRERE_SIGNIERER,
            (PasskeyHerkunft.pruefen("a", "p", null, listOf(fremd), mehrereSignierer = true) as PasskeyAufrufer.Abgelehnt).grund,
        )
    }

    @Test
    fun `rpId zum Origin – nur Rechnername oder Endung an der Punktgrenze`() {
        assertTrue(PasskeyHerkunft.rpIdPasstZuOrigin("example.ch", "https://example.ch"))
        assertTrue(PasskeyHerkunft.rpIdPasstZuOrigin("example.ch", "https://login.example.ch"))
        assertTrue(PasskeyHerkunft.rpIdPasstZuOrigin("login.example.ch", "https://login.example.ch:8443"))
        assertFalse(PasskeyHerkunft.rpIdPasstZuOrigin("login.example.ch", "https://example.ch"), "nie nach unten")
        assertFalse(PasskeyHerkunft.rpIdPasstZuOrigin("example.ch", "https://boese-example.ch"), "Punktgrenze")
        assertFalse(PasskeyHerkunft.rpIdPasstZuOrigin("example.ch", "https://example.ch.boese.io"))
        assertFalse(PasskeyHerkunft.rpIdPasstZuOrigin("ch", "https://example.ch"), "blosse Endung")
        assertFalse(PasskeyHerkunft.rpIdPasstZuOrigin("example.ch", "http://example.ch"), "nur https")
        assertFalse(PasskeyHerkunft.rpIdPasstZuOrigin("https://example.ch", "https://example.ch"), "rpId ohne Schema")
        assertFalse(PasskeyHerkunft.rpIdPasstZuOrigin("0.0.1", "https://10.0.0.1"), "IP nur genau")
        assertTrue(PasskeyHerkunft.rpIdPasstZuOrigin("10.0.0.1", "https://10.0.0.1"))
    }

    @Test
    fun `rpId fuer Anmeldung ohne Angabe`() {
        val b = PasskeyAufrufer.Browser("com.android.chrome", "Chrome", "https://a.example.ch")
        assertEquals("a.example.ch", PasskeyHerkunft.rpIdOderHost(null, b))
        assertEquals("example.ch", PasskeyHerkunft.rpIdOderHost("example.ch", b))
        assertNull(PasskeyHerkunft.rpIdOderHost(null, PasskeyAufrufer.App("a", "android:apk-key-hash:x", emptyList())))
    }

    @Test
    fun `Allowlist im Format von Google aus der Browserliste`() {
        val j = Json.parseToJsonElement(PasskeyHerkunft.allowlistJson()) as JsonObject
        val apps = j["apps"] as JsonArray
        val c = apps.map { it as JsonObject }.single { ((it["info"] as JsonObject)["package_name"])!!.jsonPrimitive.content == "com.android.chrome" }
        assertEquals("android", c["type"]!!.jsonPrimitive.content)
        val sig = ((c["info"] as JsonObject)["signatures"] as JsonArray).single() as JsonObject
        assertEquals("release", sig["build"]!!.jsonPrimitive.content)
        assertEquals(
            "F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83",
            sig["cert_fingerprint_sha256"]!!.jsonPrimitive.content,
        )
        assertEquals(ch.rosenweg4303.passwort.autofill.Browserliste.alle.size, apps.size)
    }
}
