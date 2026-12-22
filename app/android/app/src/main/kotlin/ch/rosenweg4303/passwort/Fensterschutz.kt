// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort

import android.os.Build
import android.view.Window

/**
 * Schutz vor Tapjacking (fremdes Fenster ueber der App, das Beruehrungen «durchreicht»):
 * Beruehrungen, waehrend ein fremdes Fenster darueber liegt, verwirft das decorView
 * (`filterTouchesWhenObscured`, wirkt fuer alle Kinder, also auch die Flutter-Oberflaeche);
 * ab Android 12 blendet Android Overlays anderer Apps aus (`setHideOverlayWindows`, Berechtigung
 * HIDE_OVERLAY_WINDOWS). Fuer MainActivity, AutofillActivity und PasskeyActivity (achte Pruefung B-6).
 */
object Fensterschutz {
    fun anwenden(window: Window) {
        window.decorView.filterTouchesWhenObscured = true
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) window.setHideOverlayWindows(true)
    }
}
