// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort.passkey

import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Test

class CborTest {
    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    @Test
    fun `Zahlen und Ketten nach RFC 8949 Anhang A`() {
        assertEquals("00", hex(Cbor.kodieren(0)))
        assertEquals("17", hex(Cbor.kodieren(23)))
        assertEquals("1818", hex(Cbor.kodieren(24)))
        assertEquals("1903e8", hex(Cbor.kodieren(1000)))
        assertEquals("1a000f4240", hex(Cbor.kodieren(1000000)))
        assertEquals("20", hex(Cbor.kodieren(-1)))
        assertEquals("26", hex(Cbor.kodieren(-7)))
        assertEquals("27", hex(Cbor.kodieren(-8)))
        assertEquals("3863", hex(Cbor.kodieren(-100)))
        assertEquals("4401020304", hex(Cbor.kodieren(byteArrayOf(1, 2, 3, 4))))
        assertEquals("6449455446", hex(Cbor.kodieren("IETF")))
        assertEquals("a0", hex(Cbor.kodieren(emptyMap<String, Any>())))
        assertEquals("83010203", hex(Cbor.kodieren(listOf(1, 2, 3))))
    }

    @Test
    fun `Maps kanonisch nach CTAP2`() {
        // COSE-Reihenfolge 1, 3, -1, -2, -3 unabhaengig von der Eingabe
        val m = Cbor.kodieren(mapOf(-3 to 0, -1 to 0, 3 to 0, -2 to 0, 1 to 0))
        assertEquals("a5010003002000210022" + "00", hex(m))
        // attestationObject: fmt, attStmt, authData (nach Laenge)
        val a = Cbor.kodieren(mapOf("authData" to byteArrayOf(), "fmt" to "none", "attStmt" to emptyMap<String, Any>()))
        assertEquals(listOf("fmt", "attStmt", "authData"), (CborLeser(a).lesen() as Map<*, *>).keys.toList())
    }
}
