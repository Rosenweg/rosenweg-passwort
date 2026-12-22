// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort.passkey

import java.io.ByteArrayOutputStream

/**
 * Kleinster CBOR-Kodierer (RFC 8949) fuer WebAuthn: ganze Zahlen, Byte- und Textketten, Listen,
 * Maps und Wahrheitswerte. Maps kommen in der kanonischen Reihenfolge von CTAP2 heraus
 * (kuerzerer kodierter Schluessel zuerst, dann byteweise), wie es COSE-Schluessel und das
 * attestationObject verlangen.
 */
object Cbor {
    fun kodieren(wert: Any?): ByteArray = ByteArrayOutputStream().also { schreiben(it, wert) }.toByteArray()

    private fun schreiben(aus: ByteArrayOutputStream, wert: Any?) {
        when (wert) {
            is Int -> zahl(aus, wert.toLong())
            is Long -> zahl(aus, wert)
            is ByteArray -> {
                kopf(aus, 2, wert.size.toLong())
                aus.write(wert)
            }
            is String -> {
                val b = wert.toByteArray(Charsets.UTF_8)
                kopf(aus, 3, b.size.toLong())
                aus.write(b)
            }
            is List<*> -> {
                kopf(aus, 4, wert.size.toLong())
                wert.forEach { schreiben(aus, it) }
            }
            is Map<*, *> -> {
                val paare = wert.entries.map { kodieren(it.key) to kodieren(it.value) }.sortedWith { a, b -> vergleichen(a.first, b.first) }
                for (i in 1 until paare.size) require(vergleichen(paare[i - 1].first, paare[i].first) != 0) { "doppelter Schluessel" }
                kopf(aus, 5, paare.size.toLong())
                paare.forEach { (k, v) ->
                    aus.write(k)
                    aus.write(v)
                }
            }
            is Boolean -> aus.write(if (wert) 0xf5 else 0xf4)
            null -> aus.write(0xf6)
            else -> throw IllegalArgumentException("CBOR: ${wert.javaClass.simpleName} nicht unterstuetzt")
        }
    }

    private fun zahl(aus: ByteArrayOutputStream, n: Long) = if (n >= 0) kopf(aus, 0, n) else kopf(aus, 1, -1 - n)

    private fun kopf(aus: ByteArrayOutputStream, art: Int, n: Long) {
        val a = art shl 5
        when {
            n < 24 -> aus.write(a or n.toInt())
            n < 0x100 -> {
                aus.write(a or 24)
                aus.write(n.toInt())
            }
            n < 0x10000 -> {
                aus.write(a or 25)
                for (s in 8 downTo 0 step 8) aus.write((n shr s).toInt() and 0xff)
            }
            n < 0x100000000L -> {
                aus.write(a or 26)
                for (s in 24 downTo 0 step 8) aus.write((n shr s).toInt() and 0xff)
            }
            else -> {
                aus.write(a or 27)
                for (s in 56 downTo 0 step 8) aus.write((n shr s).toInt() and 0xff)
            }
        }
    }

    /** CTAP2-kanonisch: kuerzer zuerst, sonst byteweise (ohne Vorzeichen). */
    private fun vergleichen(a: ByteArray, b: ByteArray): Int {
        if (a.size != b.size) return a.size - b.size
        for (i in a.indices) {
            val d = (a[i].toInt() and 0xff) - (b[i].toInt() and 0xff)
            if (d != 0) return d
        }
        return 0
    }
}
