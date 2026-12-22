// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort.passkey

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import org.junit.jupiter.api.assertThrows
import java.math.BigInteger
import java.security.AlgorithmParameters
import java.security.KeyFactory
import java.security.PublicKey
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.spec.X509EncodedKeySpec

class WebAuthnTest {
    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }
    private fun h(s: String) = WebAuthn.hex(s)
    private val browser = PasskeyAufrufer.Browser("com.android.chrome", "Chrome", "https://example.ch")

    // Mit openssl erzeugt (P-256): privat PKCS#8, oeffentlich SPKI, und eine Signatur von openssl ueber
    // authenticatorData(webauthn.io, UP|UV|BE|BS, 0) ‖ SHA-256('{"type":"webauthn.get"}').
    private val esPrivat = h(
        "308187020100301306072a8648ce3d020106082a8648ce3d030107046d306b020101042065f5ffb12c45f2c44ec1174ff8c9dc216da668a02b265694d9a5be3a02e9554e" +
            "a144034200047187bf32a98d73e7f4bb82ec463ba74c5577859cba6edb8c2818c52f36f6acd676dfb097c5a753edec0da6184ef51489a5d99985962d225e21a2f1be207f65b9",
    )
    private val esOeffentlich = h(
        "3059301306072a8648ce3d020106082a8648ce3d030107034200047187bf32a98d73e7f4bb82ec463ba74c5577859cba6edb8c2818c52f36f6acd6" +
            "76dfb097c5a753edec0da6184ef51489a5d99985962d225e21a2f1be207f65b9",
    )
    private val esX = "7187bf32a98d73e7f4bb82ec463ba74c5577859cba6edb8c2818c52f36f6acd6"
    private val esY = "76dfb097c5a753edec0da6184ef51489a5d99985962d225e21a2f1be207f65b9"
    private val opensslDaten = h(
        "74a6ea9213c99c2f74b22492b320cf40262a94c1a950a0397f29250b60841ef01d00000000" +
            "0fbcf5f3474f8296a87cc6804a0dc77a055e4a1f051f6abf2a3e3cd41f7cf597",
    )
    private val opensslSignatur = h(
        "3045022062a078807f9357ce4266b7c96413f7f6a978ad88edd8b6fa1f99067fde76ee8e022100d3d41592fd6ff75881f217d84e3e62225158589c7b8711389513ff0e7d3876d4",
    )

    private fun ecSchluessel(x: ByteArray, y: ByteArray): PublicKey {
        val p = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
        val spec = ECPublicKeySpec(ECPoint(BigInteger(1, x), BigInteger(1, y)), p.getParameterSpec(ECParameterSpec::class.java))
        return KeyFactory.getInstance("EC").generatePublic(spec)
    }

    private fun pruefen(alg: String, pub: PublicKey, daten: ByteArray, sig: ByteArray) =
        Signature.getInstance(alg).run {
            initVerify(pub)
            update(daten)
            verify(sig)
        }

    @Test
    fun `authenticatorData beim Anmelden – Testvektor webauthn io`() {
        val a = WebAuthn.authenticatorData("webauthn.io", WebAuthn.FLAGS_ANMELDEN, 0)
        assertEquals("74a6ea9213c99c2f74b22492b320cf40262a94c1a950a0397f29250b60841ef0" + "1d" + "00000000", hex(a))
        // UP, UV, BE, BS gesetzt; AT nicht
        assertEquals(0x1d, a[32].toInt())
        val b = WebAuthn.authenticatorData("webauthn.io", WebAuthn.UP, 0x01020304L)
        assertEquals("01" + "01020304", hex(b).substring(64))
        assertEquals("ffffffff", hex(WebAuthn.authenticatorData("a.ch", WebAuthn.UP, 0xffffffffL)).substring(66))
        assertThrows<IllegalArgumentException> { WebAuthn.authenticatorData("a.ch", WebAuthn.UP, -1) }
        assertThrows<IllegalArgumentException> { WebAuthn.authenticatorData("a.ch", WebAuthn.FLAGS_ERSTELLEN, 0) }
    }

    @Test
    fun `ES256 – Signatur von openssl passt zum COSE-Schluessel, eigene Signatur zu openssl-Schluessel`() {
        val pub = KeyFactory.getInstance("EC").generatePublic(X509EncodedKeySpec(esOeffentlich)) as java.security.interfaces.ECPublicKey
        val cose = CborLeser(PasskeySchluessel.coseEs256(pub)).lesen() as Map<*, *>
        assertEquals(listOf(1L, 3L, -1L, -2L, -3L), cose.keys.toList())
        assertEquals(2L, cose[1L])
        assertEquals(-7L, cose[3L])
        assertEquals(1L, cose[-1L])
        assertEquals(esX, hex(cose[-2L] as ByteArray))
        assertEquals(esY, hex(cose[-3L] as ByteArray))
        val ausCose = ecSchluessel(cose[-2L] as ByteArray, cose[-3L] as ByteArray)
        assertTrue(pruefen("SHA256withECDSA", ausCose, opensslDaten, opensslSignatur), "openssl-Testvektor")

        val client = WebAuthn.ClientDaten("{\"type\":\"webauthn.get\"}".toByteArray(), WebAuthn.sha256("{\"type\":\"webauthn.get\"}".toByteArray()))
        val (authData, sig) = WebAuthn.anmelden("webauthn.io", 0, client, PasskeySchluessel.ES256, esPrivat)
        assertArrayEquals(opensslDaten, authData + client.hash)
        assertTrue(pruefen("SHA256withECDSA", pub, authData + client.hash, sig))
        assertEquals(0x30, sig[0].toInt(), "DER-kodiert")
        assertFalse(pruefen("SHA256withECDSA", pub, authData + ByteArray(32), sig))
    }

    @Test
    fun `Ed25519 – RFC 8032 Testvektor 2`() {
        val seed = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"
        val pkcs8 = h("302e020100300506032b657004220420$seed")
        val sig = PasskeySchluessel.signieren(PasskeySchluessel.EDDSA, pkcs8, byteArrayOf(0x72))
        assertEquals(
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            hex(sig),
        )
        val spki = h("302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        val cose = CborLeser(PasskeySchluessel.coseEd25519(spki)).lesen() as Map<*, *>
        assertEquals(mapOf(1L to 1L, 3L to -8L, -1L to 6L), cose.filterKeys { it != -2L })
        assertEquals("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", hex(cose[-2L] as ByteArray))
    }

    @Test
    fun `Algorithmus waehlen`() {
        assertEquals(-7, PasskeySchluessel.algorithmusWaehlen(emptyList()))
        assertEquals(-7, PasskeySchluessel.algorithmusWaehlen(listOf(-8, -7, -257)))
        assertEquals(-8, PasskeySchluessel.algorithmusWaehlen(listOf(-8), edMoeglich = true))
        assertNull(PasskeySchluessel.algorithmusWaehlen(listOf(-8), edMoeglich = false))
        assertNull(PasskeySchluessel.algorithmusWaehlen(listOf(-257)))
    }

    @Test
    fun `Erstellen – attestationObject, Schluesseldaten und Anmeldung mit demselben Schluessel`() {
        for (alg in listOf(PasskeySchluessel.ES256, PasskeySchluessel.EDDSA)) {
            val paar = PasskeySchluessel.erzeugen(alg)
            val id = ByteArray(16) { it.toByte() }
            val auth = WebAuthn.authenticatorData("example.ch", WebAuthn.FLAGS_ERSTELLEN, 0, WebAuthn.attestierteDaten(id, paar.cose))
            val client = WebAuthn.clientDaten("webauthn.create", "Y2hhbA", browser, null)
            val json = Json.parseToJsonElement(WebAuthn.registrierungJson(id, client, auth, paar)).jsonObject
            assertEquals(B64.url(id), json["id"]!!.jsonPrimitive.content)
            val antwort = json["response"] as JsonObject
            assertEquals("$alg", antwort["publicKeyAlgorithm"]!!.jsonPrimitive.content)
            val att = CborLeser(B64.lesen(antwort["attestationObject"]!!.jsonPrimitive.content)!!).lesen() as Map<*, *>
            assertEquals("none", att["fmt"])
            assertEquals(emptyMap<Any, Any>(), att["attStmt"])
            val ad = att["authData"] as ByteArray
            assertArrayEquals(auth, ad)
            assertArrayEquals(WebAuthn.sha256("example.ch".toByteArray()), ad.copyOfRange(0, 32))
            assertEquals(0x5d, ad[32].toInt(), "UP UV BE BS AT")
            assertEquals("00000000", hex(ad.copyOfRange(33, 37)))
            assertArrayEquals(WebAuthn.AAGUID, ad.copyOfRange(37, 53))
            assertEquals(16, ((ad[53].toInt() and 0xff) shl 8) or (ad[54].toInt() and 0xff))
            assertArrayEquals(id, ad.copyOfRange(55, 71))
            val leser = CborLeser(ad, 71)
            val cose = leser.lesen() as Map<*, *>
            assertEquals(ad.size, leser.position, "nichts nach dem COSE-Schluessel")
            assertEquals(alg.toLong(), cose[3L])
            val cd = Json.parseToJsonElement(String(B64.lesen(antwort["clientDataJSON"]!!.jsonPrimitive.content)!!)).jsonObject
            assertEquals("webauthn.create", cd["type"]!!.jsonPrimitive.content)
            assertEquals("https://example.ch", cd["origin"]!!.jsonPrimitive.content)

            // Anmelden mit dem gespeicherten PKCS#8, pruefen mit dem oeffentlichen Schluessel aus der Registrierung
            val get = WebAuthn.clientDaten("webauthn.get", "bmV1", browser, null)
            val (authGet, sig) = WebAuthn.anmelden("example.ch", 0, get, alg, paar.pkcs8)
            val pub = KeyFactory.getInstance(if (alg == -7) "EC" else "Ed25519")
                .generatePublic(X509EncodedKeySpec(B64.lesen(antwort["publicKey"]!!.jsonPrimitive.content)))
            assertTrue(pruefen(if (alg == -7) "SHA256withECDSA" else "Ed25519", pub, authGet + get.hash, sig))
            val aj = Json.parseToJsonElement(WebAuthn.anmeldungJson(id, byteArrayOf(9, 9), get, authGet, sig)).jsonObject
            assertEquals(B64.url(byteArrayOf(9, 9)), (aj["response"] as JsonObject)["userHandle"]!!.jsonPrimitive.content)
        }
    }

    @Test
    fun `clientDataJSON – vom Browser mitgegebener Hash zaehlt, sonst eigener`() {
        val hash = ByteArray(32) { 7 }
        assertArrayEquals(hash, WebAuthn.clientDaten("webauthn.get", "YQ", PasskeyAufrufer.Browser("com.android.chrome", "Chrome", "https://a.ch"), hash).hash)
        val app = PasskeyAufrufer.App("ch.bank.app", "android:apk-key-hash:abc", listOf("ab"))
        val eigen = WebAuthn.clientDaten("webauthn.get", "YQ", app, null)
        assertEquals(
            "{\"type\":\"webauthn.get\",\"challenge\":\"YQ\",\"origin\":\"android:apk-key-hash:abc\",\"crossOrigin\":false,\"androidPackageName\":\"ch.bank.app\"}",
            String(eigen.json),
        )
        assertArrayEquals(WebAuthn.sha256(eigen.json), eigen.hash)
        // falsche Laenge: nicht uebernehmen
        val b = PasskeyAufrufer.Browser("com.android.chrome", "Chrome", "https://a.ch")
        val kurz = WebAuthn.clientDaten("webauthn.get", "YQ", b, ByteArray(5))
        assertArrayEquals(WebAuthn.sha256(kurz.json), kurz.hash)
    }

    @Test
    fun `B-1 – clientDataHash einer App (nicht Browser) wird nie uebernommen`() {
        // Skizze der achten Pruefung: App waehlt den Hash eines clientDataJSON mit Web-Origin
        val fremd = WebAuthn.sha256("{\"type\":\"webauthn.get\",\"challenge\":\"YQ\",\"origin\":\"https://rp.example\"}".toByteArray())
        val app = PasskeyAufrufer.App("com.example.boese", "android:apk-key-hash:abc", listOf("ab"))
        val c = WebAuthn.clientDaten("webauthn.get", "YQ", app, fremd)
        assertFalse(c.hash.contentEquals(fremd))
        assertArrayEquals(WebAuthn.sha256(c.json), c.hash)
        assertTrue(String(c.json).contains("\"origin\":\"android:apk-key-hash:abc\""))
        // auch beim Erstellen
        val e = WebAuthn.clientDaten("webauthn.create", "YQ", app, fremd)
        assertArrayEquals(WebAuthn.sha256(e.json), e.hash)
        // signiert wird authData ‖ eigener Hash, nie der fremde
        val paar = PasskeySchluessel.erzeugen(-7)
        val (auth, sig) = WebAuthn.anmelden("rp.example", 0, c, -7, paar.pkcs8)
        val pub = java.security.KeyFactory.getInstance("EC").generatePublic(java.security.spec.X509EncodedKeySpec(paar.spki))
        assertFalse(pruefen("SHA256withECDSA", pub, auth + fremd, sig))
        assertTrue(pruefen("SHA256withECDSA", pub, auth + WebAuthn.sha256(c.json), sig))
    }

    @Test
    fun `B-1 – abgelehnter Aufrufer bekommt keine clientDaten`() {
        assertThrows<IllegalArgumentException> {
            WebAuthn.clientDaten("webauthn.get", "YQ", PasskeyAufrufer.Abgelehnt(PasskeyAufrufer.Grund.FREMDER_BROWSER), null)
        }
    }
}
