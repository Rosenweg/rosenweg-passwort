// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort.geteilt

/**
 * Ist der Anlage-Provider (`content://ch.rosenweg4303.telefon.anlage`) wirklich Rosenweg Geraet?
 *
 * Achte Pruefung (B-2): Eine Authority kann jede App anmelden, die zuerst installiert ist. Auf
 * einem persoenlichen Handy (ohne Rosenweg Geraet) koennte eine fremde App sie belegen und
 * Rosenweg Passwort in den Modus «geteiltes Telefon» schalten (Token, Personenwechsel und
 * Fehlermeldungen kaemen dann von ihr). Darum zaehlt der Provider nur, wenn
 *
 * - er zum Paket der Rosenweg-Telefon-App ([PAKET]) gehoert und
 * - deren aktuelle Signierzertifikate genau die von Rosenweg Passwort sind (Rosenweg-
 *   Signierschluessel; Rosenweg Geraet verlangt umgekehrt dasselbe: `AnlageProvider` gibt
 *   `passwort_token` nur an Apps mit derselben Signatur).
 *
 * Rein, ohne Android: die Zertifikate (SHA-256, Hex) liest der Android-Teil
 * (`AnlagePruefung.kt`), Android 9+ mit GET_SIGNING_CERTIFICATES, darunter GET_SIGNATURES.
 */
object AnlageHerkunft {
    const val AUTHORITY = "ch.rosenweg4303.telefon.anlage"

    /** applicationId von Rosenweg Geraet (Repo android-sip-rosenweg). */
    const val PAKET = "ch.rosenweg4303.telefon"

    /**
     * [providerPaket]: Paket, zu dem Android die Authority aufloest (null = keins),
     * [providerZertifikate] bzw. [eigeneZertifikate]: SHA-256 der aktuellen Signierzertifikate.
     */
    fun echt(providerPaket: String?, providerZertifikate: List<String>, eigeneZertifikate: List<String>): Boolean {
        if (providerPaket != PAKET) return false
        val fremd = providerZertifikate.map { normalisieren(it) }.toSet()
        val eigen = eigeneZertifikate.map { normalisieren(it) }.toSet()
        if (fremd.isEmpty() || eigen.isEmpty() || fremd.any { it.length != 64 }) return false
        return fremd == eigen
    }

    private fun normalisieren(z: String) = z.replace(":", "").lowercase()
}
