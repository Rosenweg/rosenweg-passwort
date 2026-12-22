// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort.autofill

import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.Build
import android.os.CancellationSignal
import android.service.autofill.AutofillService
import android.service.autofill.Dataset
import android.service.autofill.FillCallback
import android.service.autofill.FillRequest
import android.service.autofill.FillResponse
import android.service.autofill.InlinePresentation
import android.service.autofill.SaveCallback
import android.service.autofill.SaveInfo
import android.service.autofill.SaveRequest
import android.view.autofill.AutofillId
import android.widget.RemoteViews
import android.widget.inline.InlinePresentationSpec
import androidx.annotation.RequiresApi
import androidx.autofill.inline.UiVersions
import androidx.autofill.inline.v1.InlineSuggestionUi
import ch.rosenweg4303.passwort.MainActivity
import ch.rosenweg4303.passwort.R
import java.util.concurrent.atomic.AtomicInteger

/**
 * Autofill-Dienst von Rosenweg Passwort.
 *
 * Der Dienst selbst sieht nie ein Passwort aus dem Tresor: Er erkennt die Felder und die
 * Herkunft (Webseite in einem Browser der Liste oder App mit Signatur) und bietet einen
 * Vorschlag «Rosenweg Passwort» an. Erst wer ihn antippt, kommt in die AutofillActivity:
 * Dort entsperrt die Bildschirmsperre den Tresor (derselbe Keystore-Schluessel wie in der
 * App), passende Eintraege werden gesucht und der gewaehlte gefuellt. Gespeichert wird
 * nach dem Absenden eines Formulars ueber die SaveInfo (onSaveRequest), wieder in der
 * AutofillActivity. Nichts davon kommt auf die Platte.
 */
class PasswortAutofillService : AutofillService() {
    companion object {
        const val EXTRA_MODUS = "ch.rosenweg4303.passwort.autofill.MODUS"
        const val EXTRA_SCHLUESSEL = "ch.rosenweg4303.passwort.autofill.SCHLUESSEL"
        const val MODUS_FUELLEN = "fuellen"
        const val MODUS_SPEICHERN = "speichern"
        const val MODUS_EINMALCODE = "einmalcode"

        private val nummer = AtomicInteger(1)
    }

    override fun onFillRequest(request: FillRequest, cancellationSignal: CancellationSignal, callback: FillCallback) {
        val antwort = try {
            antworten(request)
        } catch (_: Exception) {
            null
        }
        callback.onSuccess(antwort)
    }

    private fun antworten(request: FillRequest): FillResponse? {
        val struktur = request.fillContexts.lastOrNull()?.structure ?: return null
        val paket = struktur.activityComponent.packageName
        if (paket == packageName) return null
        val formular = Felderkennung.erkennen(ViewKnoten.wurzeln(struktur))
        if (formular.leer) return null
        val herkunft = Herkunftspruefung.pruefen(paket, formular.webDomain, Zertifikate.sha256(this, paket), packageName, formular.webScheme)
        if (herkunft is Herkunft.Abgelehnt) return null

        val benutzerIds = formular.benutzer.mapNotNull { it.id }
        val passwortIds = formular.passwort.mapNotNull { it.id }
        val einmalcodeIds = formular.einmalcode.mapNotNull { it.id }
        val schluessel = Zwischenspeicher.ablegen(Zwischenspeicher.Anfrage(herkunft, benutzerIds, passwortIds, einmalcodeIds = einmalcodeIds))

        val untertitel = when (herkunft) {
            is Herkunft.Web -> if (herkunft.sicher) herkunft.domain else "${herkunft.domain} (ohne https)"
            is Herkunft.App -> Zertifikate.appName(this, herkunft.paket)
            else -> ""
        }
        val specs = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) request.inlineSuggestionsRequest?.inlinePresentationSpecs.orEmpty() else emptyList()

        /** Ein Vorschlag, der erst nach dem Entsperren in der AutofillActivity gefuellt wird. */
        fun vorschlag(modus: String, titel: String, ids: List<AutofillId>, nr: Int): Dataset {
            val intent = Intent(this, AutofillActivity::class.java)
                .putExtra(EXTRA_MODUS, modus)
                .putExtra(EXTRA_SCHLUESSEL, schluessel)
            // Android ergaenzt den Intent (Struktur, Client-Zustand): ab Android 12 ausdruecklich veraenderbar.
            val flags = PendingIntent.FLAG_CANCEL_CURRENT or (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) PendingIntent.FLAG_MUTABLE else 0)
            val pi = PendingIntent.getActivity(this, nummer.getAndIncrement(), intent, flags)
            @Suppress("DEPRECATION")
            val ds = Dataset.Builder(Darstellung.ansicht(this, titel, untertitel))
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && specs.isNotEmpty()) {
                // Je Vorschlag eine Vorgabe der Tastatur; gibt es weniger, gilt die letzte.
                Darstellung.inline(this, specs[minOf(nr, specs.size - 1)], titel, untertitel)?.let {
                    @Suppress("DEPRECATION")
                    ds.setInlinePresentation(it)
                }
            }
            for (id in ids) {
                @Suppress("DEPRECATION")
                ds.setValue(id, null)
            }
            ds.setAuthentication(pi.intentSender)
            return ds.build()
        }

        val r = FillResponse.Builder()
        var nr = 0
        // Benutzer und Passwort (die Codefelder nicht: dort erscheint nur der Vorschlag «Einmalcode»).
        if (benutzerIds.isNotEmpty() || passwortIds.isNotEmpty()) {
            r.addDataset(vorschlag(MODUS_FUELLEN, getString(R.string.autofill_vorschlag), benutzerIds + passwortIds, nr++))
        }
        // Etappe 4b: Codefeld erkannt → eigener Vorschlag mit dem aktuellen Einmalcode des passenden Eintrags.
        if (einmalcodeIds.isNotEmpty()) {
            r.addDataset(vorschlag(MODUS_EINMALCODE, getString(R.string.autofill_einmalcode), einmalcodeIds, nr))
        }
        if (passwortIds.isNotEmpty()) {
            val typ = SaveInfo.SAVE_DATA_TYPE_PASSWORD or (if (benutzerIds.isNotEmpty()) SaveInfo.SAVE_DATA_TYPE_USERNAME else 0)
            val si = SaveInfo.Builder(typ, passwortIds.toTypedArray())
                // Webseiten und Apps, die nach der Anmeldung im selben Fenster bleiben
                .setFlags(SaveInfo.FLAG_SAVE_ON_ALL_VIEWS_INVISIBLE)
            if (benutzerIds.isNotEmpty()) si.setOptionalIds(benutzerIds.toTypedArray())
            r.setSaveInfo(si.build())
        }
        return r.build()
    }

    override fun onSaveRequest(request: SaveRequest, callback: SaveCallback) {
        try {
            val formulare = request.fillContexts.map { Felderkennung.erkennen(ViewKnoten.wurzeln(it.structure), nurSichtbare = false) }
            val werte = Speicherwerte.aus(formulare)
            val paket = request.fillContexts.lastOrNull()?.structure?.activityComponent?.packageName
            if (werte == null || paket == null) return callback.onSuccess()
            val herkunft = Herkunftspruefung.pruefen(paket, werte.webDomain, Zertifikate.sha256(this, paket), packageName, werte.webScheme)
            if (herkunft is Herkunft.Abgelehnt) return callback.onSuccess()
            val schluessel = Zwischenspeicher.ablegen(Zwischenspeicher.Anfrage(herkunft, speichern = werte))
            val intent = Intent(this, AutofillActivity::class.java)
                .putExtra(EXTRA_MODUS, MODUS_SPEICHERN)
                .putExtra(EXTRA_SCHLUESSEL, schluessel)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                // Android 9+: Android startet die Seite selbst (aus dem Dienst darf man nicht mehr starten).
                val pi = PendingIntent.getActivity(this, nummer.getAndIncrement(), intent, PendingIntent.FLAG_CANCEL_CURRENT or PendingIntent.FLAG_IMMUTABLE)
                callback.onSuccess(pi.intentSender)
            } else {
                startActivity(intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
                callback.onSuccess()
            }
        } catch (_: Exception) {
            callback.onFailure(getString(R.string.autofill_speichern_fehler))
        }
    }
}

/** Wie der Vorschlag aussieht: Liste unter dem Feld und (Android 11+) in der Tastatur. */
object Darstellung {
    fun ansicht(ctx: Context, titel: String, untertitel: String): RemoteViews =
        RemoteViews(ctx.packageName, R.layout.autofill_eintrag).apply {
            setTextViewText(R.id.autofill_titel, titel)
            setTextViewText(R.id.autofill_untertitel, untertitel)
        }

    @RequiresApi(Build.VERSION_CODES.R)
    fun inline(ctx: Context, spec: InlinePresentationSpec, titel: String, untertitel: String): InlinePresentation? {
        if (!UiVersions.getVersions(spec.style).contains(UiVersions.INLINE_UI_VERSION_1)) return null
        // Langes Antippen des Vorschlags zeigt, woher er kommt: oeffnet die App.
        val herkunft = PendingIntent.getActivity(ctx, 0, Intent(ctx, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val inhalt = InlineSuggestionUi.newContentBuilder(herkunft)
            .setTitle(titel)
            .setSubtitle(untertitel)
            .setStartIcon(Icon.createWithResource(ctx, R.drawable.ic_autofill_schluessel))
            .setContentDescription("$titel – $untertitel")
            .build()
        return InlinePresentation(inhalt.slice, spec, false)
    }
}
