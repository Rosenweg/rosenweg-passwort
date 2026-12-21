// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort.autofill

/**
 * Browser, deren Angabe der Webseite (webDomain) der Autofill-Dienst glaubt.
 *
 * Eine App kann in ihre Ansichten jede beliebige webDomain schreiben. Nur bei
 * diesen Browsern stammt sie aus der Adressleiste, und nur wenn die App mit dem
 * Schluessel des Herstellers signiert ist (ein nachgebauter «Chrome» mit demselben
 * Paketnamen faellt so heraus). Apps mit eingebetteter Webseite (WebView) stehen
 * nicht auf der Liste: Sie bekommen fuer Webseiten nichts vorgeschlagen.
 *
 * Quelle der Zertifikate: Liste der privilegierten Browser von Google
 * (https://www.gstatic.com/gpm-passkeys-privileged-apps/apps.json), nur
 * Release-Signaturen, Stand 21.12.2026. Neue Browser hier nachtragen.
 */
object Browserliste {
    data class Browser(val paket: String, val name: String, val zertifikate: Set<String>) {
        /** Ist mindestens eines der Signierzertifikate der installierten App eines des Herstellers? */
        fun signaturPasst(installiert: Collection<String>): Boolean = installiert.any { normalisieren(it) in zertifikate }
    }

    private fun b(paket: String, name: String, vararg sha256: String) =
        Browser(paket, name, sha256.map { normalisieren(it) }.toSet())

    private const val CHROME_GEMEINSAM = "3D:7A:12:23:01:9A:A3:9D:9E:A0:E3:43:6A:B7:C0:89:6B:FB:4F:B6:79:F4:DE:5F:E7:C2:3F:32:6C:8F:99:4A"
    private const val FIREFOX = "A7:8B:62:A5:16:5B:44:94:B2:FE:AD:9E:76:A2:80:D2:2D:93:7F:EE:62:51:AE:CE:59:94:46:B2:EA:31:9B:04"
    private const val FOCUS = "62:03:A4:73:BE:36:D6:4E:E3:7F:87:FA:50:0E:DB:C7:9E:AB:93:06:10:AB:9B:9F:A4:CA:7D:5C:1F:1B:4F:FC"
    private const val EDGE = "01:E1:99:97:10:A8:2C:27:49:B4:D5:0C:44:5D:C8:5D:67:0B:61:36:08:9D:0A:76:6A:73:82:7C:82:A1:EA:C9"
    private const val BRAVE = "9C:2D:B7:05:13:51:5F:DB:FB:BC:58:5B:3E:DF:3D:71:23:D4:DC:67:C9:4F:FD:30:63:61:C1:D7:9B:BF:18:AC"
    private const val VANADIUM = "C6:AD:B8:B8:3C:6D:4C:17:D2:92:AF:DE:56:FD:48:8A:51:D3:16:FF:8F:2C:11:C5:41:02:23:BF:F8:A7:DB:B3"
    private const val SAMSUNG = "34:DF:0E:7A:9F:1C:F1:89:2E:45:C0:56:B4:97:3C:D8:1C:CF:14:8A:40:50:D1:1A:EA:4A:C5:A6:5F:90:0A:42"
    private const val OPERA = "5D:6A:FB:F8:7F:65:2A:F0:46:47:AD:A0:DF:63:4C:F2:23:70:90:0B:16:4B:09:D5:0B:D2:3A:A2:CB:52:85:B8"

    val alle: List<Browser> = listOf(
        b("com.android.chrome", "Chrome", "F0:FD:6C:5B:41:0F:25:CB:25:C3:B5:33:46:C8:97:2F:AE:30:F8:EE:74:11:DF:91:04:80:AD:6B:2D:60:DB:83"),
        b("com.chrome.beta", "Chrome Beta", "DA:63:3D:34:B6:9E:63:AE:21:03:B4:9D:53:CE:05:2F:C5:F7:F3:C5:3A:AB:94:FD:C2:A2:08:BD:FD:14:24:9C", CHROME_GEMEINSAM),
        b("com.chrome.dev", "Chrome Dev", "90:44:EE:5F:EE:4B:BC:5E:21:DD:44:66:54:31:C4:EB:1F:1F:71:A3:27:16:A0:BC:92:7B:CB:B3:92:33:CA:BF", CHROME_GEMEINSAM),
        b("com.chrome.canary", "Chrome Canary", "20:19:DF:A1:FB:23:EF:BF:70:C5:BC:D1:44:3C:5B:EA:B0:4F:3F:2F:F4:36:6E:9A:C1:E3:45:76:39:A2:4C:FC"),
        b("org.chromium.chrome", "Chromium", VANADIUM),
        b("app.vanadium.browser", "Vanadium", VANADIUM),
        b("org.mozilla.firefox", "Firefox", FIREFOX),
        b("org.mozilla.firefox_beta", "Firefox Beta", FIREFOX),
        b("org.mozilla.fenix", "Firefox Nightly", "50:04:77:90:88:E7:F9:88:D5:BC:5C:C5:F8:79:8F:EB:F4:F8:CD:08:4A:1B:2A:46:EF:D4:C8:EE:4A:EA:F2:11"),
        b("org.mozilla.focus", "Firefox Focus", FOCUS),
        b("org.mozilla.klar", "Firefox Klar", FOCUS),
        b("com.microsoft.emmx", "Edge", EDGE),
        b("com.microsoft.emmx.beta", "Edge Beta", EDGE),
        b("com.brave.browser", "Brave", BRAVE),
        b("com.brave.browser_beta", "Brave Beta", BRAVE),
        b("com.vivaldi.browser", "Vivaldi", "E8:A7:85:44:65:5B:A8:C0:98:17:F7:32:76:8F:56:89:B1:66:2E:C4:B2:BC:5A:0B:C0:EC:13:8D:33:CA:3D:1E"),
        b("com.sec.android.app.sbrowser", "Samsung Internet", SAMSUNG),
        b("com.sec.android.app.sbrowser.beta", "Samsung Internet Beta", SAMSUNG),
        b("com.duckduckgo.mobile.android", "DuckDuckGo", "BB:7B:B3:1C:57:3C:46:A1:DA:7F:C5:C5:28:A6:AC:F4:32:10:84:56:FE:EC:50:81:0C:7F:33:69:4E:B3:D2:D4"),
        b("com.opera.browser", "Opera", OPERA),
        b("com.opera.browser.beta", "Opera Beta", OPERA),
        b("com.opera.mini.native", "Opera Mini", "57:AC:BC:52:5F:1B:2E:BD:19:19:6C:D6:F0:14:39:7C:C9:10:FD:18:84:1E:0A:E8:50:FE:BC:3E:1E:59:3F:F2"),
        b("net.waterfox.android.release", "Waterfox", "29:39:99:7A:2D:8F:07:30:3C:EB:37:AD:68:10:AF:EF:0B:DA:71:0B:E2:11:64:76:E3:52:5A:73:79:EC:2E:1A"),
    )

    private val nachPaket = alle.associateBy { it.paket }

    fun finden(paket: String): Browser? = nachPaket[paket]

    /** SHA-256 eines Zertifikats als Kleinbuchstaben-Hex ohne Doppelpunkte («AB:CD…» und «abcd…» sind gleich). */
    fun normalisieren(sha256: String): String = sha256.filter { it.isLetterOrDigit() }.lowercase()
}
