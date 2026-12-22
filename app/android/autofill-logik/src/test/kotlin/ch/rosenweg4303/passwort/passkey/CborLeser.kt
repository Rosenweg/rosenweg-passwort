// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort.passkey

/** Kleiner CBOR-Leser nur fuer die Tests (prueft die Ausgabe des Kodierers unabhaengig). */
class CborLeser(private val b: ByteArray, private var i: Int = 0) {
    val position: Int get() = i

    private fun u8() = b[i++].toInt() and 0xff

    private fun laenge(info: Int): Long = when {
        info < 24 -> info.toLong()
        info == 24 -> u8().toLong()
        info == 25 -> ((u8() shl 8) or u8()).toLong()
        info == 26 -> (0 until 4).fold(0L) { a, _ -> (a shl 8) or u8().toLong() }
        info == 27 -> (0 until 8).fold(0L) { a, _ -> (a shl 8) or u8().toLong() }
        else -> error("unbestimmte Laenge")
    }

    fun lesen(): Any? {
        val k = u8()
        val art = k shr 5
        val info = k and 0x1f
        return when (art) {
            0 -> laenge(info)
            1 -> -1 - laenge(info)
            2 -> laenge(info).toInt().let { n -> b.copyOfRange(i, i + n).also { i += n } }
            3 -> laenge(info).toInt().let { n -> String(b, i, n, Charsets.UTF_8).also { i += n } }
            4 -> List(laenge(info).toInt()) { lesen() }
            5 -> LinkedHashMap<Any?, Any?>().apply { repeat(laenge(info).toInt()) { put(lesen(), lesen()) } }
            7 -> when (info) {
                20 -> false
                21 -> true
                22 -> null
                else -> error("einfacher Wert $info")
            }
            else -> error("Art $art")
        }
    }
}
