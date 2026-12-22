// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort.geteilt

import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class AnlageHerkunftTest {
    private val rosenweg = "7b3bac26e82b6103546b96861dcf1bb89b3239424ff11fdf684975cf78c5a5ae"
    private val fremd = "00".repeat(32)

    @Test
    fun `echte Rosenweg-Telefon-App mit derselben Signatur`() {
        assertTrue(AnlageHerkunft.echt("ch.rosenweg4303.telefon", listOf(rosenweg), listOf(rosenweg)))
        // Schreibweise mit Doppelpunkten und gross
        assertTrue(AnlageHerkunft.echt("ch.rosenweg4303.telefon", listOf(rosenweg.chunked(2).joinToString(":").uppercase()), listOf(rosenweg)))
    }

    @Test
    fun `B-2 – fremde App belegt die Authority (anderes Paket)`() {
        // Skizze der achten Pruefung: com.example.falschesgeraet meldet ch.rosenweg4303.telefon.anlage an
        assertFalse(AnlageHerkunft.echt("com.example.falschesgeraet", listOf(fremd), listOf(rosenweg)))
        // auch mit (unmoeglicher) gleicher Signatur zaehlt nur das Paket von Rosenweg Geraet
        assertFalse(AnlageHerkunft.echt("com.example.falschesgeraet", listOf(rosenweg), listOf(rosenweg)))
        assertFalse(AnlageHerkunft.echt(null, listOf(rosenweg), listOf(rosenweg)))
    }

    @Test
    fun `B-2 – nachgebaute Telefon-App mit gleichem Paketnamen, aber fremder Signatur`() {
        assertFalse(AnlageHerkunft.echt("ch.rosenweg4303.telefon", listOf(fremd), listOf(rosenweg)))
        assertFalse(AnlageHerkunft.echt("ch.rosenweg4303.telefon", listOf(fremd, rosenweg), listOf(rosenweg)))
    }

    @Test
    fun `B-2 – ohne lesbare Signatur nie echt`() {
        assertFalse(AnlageHerkunft.echt("ch.rosenweg4303.telefon", emptyList(), listOf(rosenweg)))
        assertFalse(AnlageHerkunft.echt("ch.rosenweg4303.telefon", listOf(rosenweg), emptyList()))
        assertFalse(AnlageHerkunft.echt("ch.rosenweg4303.telefon", listOf("abc"), listOf("abc")))
    }
}
