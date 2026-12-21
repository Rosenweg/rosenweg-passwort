// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort.autofill

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class AssetLinksTest {
    private val fp = "14:6D:E9:83:C5:73:06:50:D8:EE:B9:95:2F:34:FC:64:16:A0:83:42:E6:1D:BE:A8:8A:04:96:B2:3F:CF:44:E5"

    private fun datei(beziehung: String = AssetLinks.BEZIEHUNG_ANMELDEDATEN, paket: String = "ch.example.app", namespace: String = "android_app") = """
        [{
          "relation": ["$beziehung"],
          "target": {"namespace": "$namespace", "package_name": "$paket", "sha256_cert_fingerprints": ["$fp"]}
        },
        {"relation": ["delegate_permission/common.get_login_creds"], "target": {"namespace": "web", "site": "https://example.ch"}}]
    """.trimIndent()

    @Test
    fun `App mit passender Signatur darf die Anmeldedaten der Seite nutzen`() {
        assertTrue(AssetLinks.erlaubt(datei(), "ch.example.app", listOf(fp.replace(":", "").lowercase())))
        assertTrue(AssetLinks.erlaubt(datei(AssetLinks.BEZIEHUNG_LINKS), "ch.example.app", listOf(fp)))
    }

    @Test
    fun `anderes Paket, andere Signatur, andere Beziehung oder Namensraum gelten nicht`() {
        assertFalse(AssetLinks.erlaubt(datei(), "ch.example.fake", listOf(fp)))
        assertFalse(AssetLinks.erlaubt(datei(), "ch.example.app", listOf("00".repeat(32))))
        assertFalse(AssetLinks.erlaubt(datei(), "ch.example.app", emptyList()))
        assertFalse(AssetLinks.erlaubt(datei("delegate_permission/common.use_as_origin"), "ch.example.app", listOf(fp)))
        assertFalse(AssetLinks.erlaubt(datei(namespace = "web"), "ch.example.app", listOf(fp)))
    }

    @Test
    fun `kaputte oder zu grosse Dateien gelten nicht`() {
        assertFalse(AssetLinks.erlaubt("<html>", "ch.example.app", listOf(fp)))
        assertFalse(AssetLinks.erlaubt("{}", "ch.example.app", listOf(fp)))
        assertFalse(AssetLinks.erlaubt("[1, \"x\", {\"relation\": 5}]", "ch.example.app", listOf(fp)))
        assertFalse(AssetLinks.erlaubt(" ".repeat(AssetLinks.MAX_BYTES + 1) + datei(), "ch.example.app", listOf(fp)))
    }

    @Test
    fun adresse() {
        assertEquals("https://example.ch/.well-known/assetlinks.json", AssetLinks.adresse("example.ch"))
    }
}
