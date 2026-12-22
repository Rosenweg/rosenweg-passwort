// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort

import android.content.Context
import android.content.pm.PackageManager
import ch.rosenweg4303.passwort.autofill.Zertifikate
import ch.rosenweg4303.passwort.geteilt.AnlageHerkunft

/**
 * Ist der Anlage-Provider wirklich Rosenweg Geraet (Paket und Signatur, achte Pruefung B-2)?
 * Erst danach gilt das Telefon als geteiltes Rosenweg-Telefon und erst danach geht ein Aufruf
 * (ContentResolver.call ueber rosenweg_basis) an den Provider. Regeln: [AnlageHerkunft].
 */
object AnlagePruefung {
    fun echt(c: Context): Boolean = try {
        val pm = c.packageManager
        @Suppress("DEPRECATION")
        val info = pm.resolveContentProvider(AnlageHerkunft.AUTHORITY, 0)
        info != null &&
            AnlageHerkunft.echt(info.packageName, Zertifikate.aktuell(c, info.packageName), Zertifikate.aktuell(c, c.packageName)) &&
            // zusaetzlich Androids eigener Vergleich (beruecksichtigt ab Android 9 auch Schluesselwechsel)
            pm.checkSignatures(c.packageName, info.packageName) == PackageManager.SIGNATURE_MATCH
    } catch (_: Exception) {
        false
    }
}
