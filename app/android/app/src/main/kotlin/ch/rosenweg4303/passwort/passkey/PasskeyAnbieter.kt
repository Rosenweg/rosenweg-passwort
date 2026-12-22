// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort.passkey

import android.app.PendingIntent
import android.content.Intent
import android.graphics.drawable.Icon
import android.os.CancellationSignal
import android.os.OutcomeReceiver
import androidx.annotation.RequiresApi
import androidx.credentials.exceptions.ClearCredentialException
import androidx.credentials.exceptions.CreateCredentialException
import androidx.credentials.exceptions.CreateCredentialUnsupportedException
import androidx.credentials.exceptions.GetCredentialException
import androidx.credentials.provider.BeginCreateCredentialRequest
import androidx.credentials.provider.BeginCreateCredentialResponse
import androidx.credentials.provider.BeginCreatePublicKeyCredentialRequest
import androidx.credentials.provider.BeginGetCredentialRequest
import androidx.credentials.provider.BeginGetCredentialResponse
import androidx.credentials.provider.BeginGetPublicKeyCredentialOption
import androidx.credentials.provider.CreateEntry
import androidx.credentials.provider.CredentialProviderService
import androidx.credentials.provider.ProviderClearCredentialStateRequest
import androidx.credentials.provider.PublicKeyCredentialEntry
import ch.rosenweg4303.passwort.R
import java.util.concurrent.atomic.AtomicInteger

/**
 * Passkey-Anbieter von Rosenweg Passwort (Credential Manager, ab Android 14; darunter ist der
 * Dienst im Manifest aus).
 *
 * Wie beim Autofill sieht der Dienst selbst nichts aus dem Tresor: Er bietet beim Erstellen
 * «Rosenweg Passwort» als Ort an. Beim Anmelden liest er das lokale Passkey-Verzeichnis
 * ([VerzeichnisDatei]: rpId, credentialId, Kontoname, keine Schluessel) und bietet nur passende
 * Passkeys an, mit dem Kontonamen – passt keiner, nichts. Ohne Verzeichnis (geteiltes Telefon,
 * noch nie entsperrt, abgemeldet) wie bisher einen Eintrag «Passkey aus dem Tresor». Wer waehlt,
 * kommt in die [PasskeyActivity]: Dort prueft der Kotlin-Teil Herkunft und rpId, die
 * Bildschirmsperre (bzw. PIN am geteilten Telefon) entsperrt den Tresor, und erst dann wird
 * signiert. Das Verzeichnis entscheidet nur, was Android anzeigt, nie, wer signieren darf.
 */
@RequiresApi(34)
class PasskeyAnbieter : CredentialProviderService() {
    companion object {
        const val EXTRA_MODUS = "ch.rosenweg4303.passwort.passkey.MODUS"
        const val MODUS_ERSTELLEN = "erstellen"
        const val MODUS_ANMELDEN = "anmelden"

        /** Im Auswahlblatt von Android gewaehlter Passkey (credentialId, base64url). */
        const val EXTRA_CREDENTIAL_ID = "ch.rosenweg4303.passwort.passkey.CREDENTIAL_ID"

        private val nummer = AtomicInteger(1)
    }

    private fun absicht(modus: String, credentialId: String? = null): PendingIntent {
        val i = Intent(this, PasskeyActivity::class.java).putExtra(EXTRA_MODUS, modus).setPackage(packageName)
        if (credentialId != null) i.putExtra(EXTRA_CREDENTIAL_ID, credentialId)
        // FLAG_MUTABLE: Android haengt die eigentliche Anfrage (mit Aufrufer) an.
        return PendingIntent.getActivity(this, nummer.getAndIncrement(), i, PendingIntent.FLAG_MUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    }

    private fun symbol(): Icon = Icon.createWithResource(this, R.drawable.ic_autofill_schluessel)

    override fun onBeginCreateCredentialRequest(
        request: BeginCreateCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginCreateCredentialResponse, CreateCredentialException>,
    ) {
        if (request !is BeginCreatePublicKeyCredentialRequest || request.callingAppInfo?.packageName == packageName) {
            callback.onError(CreateCredentialUnsupportedException("Rosenweg Passwort speichert hier nur Passkeys."))
            return
        }
        val eintrag = CreateEntry.Builder(getString(R.string.passkey_erstellen_titel), absicht(MODUS_ERSTELLEN))
            .setDescription(getString(R.string.passkey_erstellen_beschreibung))
            .setIcon(symbol())
            .build()
        callback.onResult(BeginCreateCredentialResponse.Builder().addCreateEntry(eintrag).build())
    }

    override fun onBeginGetCredentialRequest(
        request: BeginGetCredentialRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<BeginGetCredentialResponse, GetCredentialException>,
    ) {
        if (request.callingAppInfo?.packageName == packageName) {
            callback.onResult(BeginGetCredentialResponse.Builder().build())
            return
        }
        // Keystore und Datei nicht auf dem Hauptthread
        Thread {
            val antwort = BeginGetCredentialResponse.Builder()
            val verzeichnis = try {
                VerzeichnisDatei.lesen(this)
            } catch (_: Exception) {
                null
            }
            for (o in request.beginGetCredentialOptions.filterIsInstance<BeginGetPublicKeyCredentialOption>()) {
                val passend = verzeichnis?.let { PasskeyVerzeichnis.passende(it, o.requestJson) }
                if (passend == null) {
                    // Kein Verzeichnis bzw. nicht entscheidbar: welche Passkeys passen, weiss erst der entsperrte Tresor.
                    antwort.addCredentialEntry(
                        PublicKeyCredentialEntry.Builder(this, getString(R.string.passkey_anmelden_titel), absicht(MODUS_ANMELDEN), o)
                            .setDisplayName(getString(R.string.passkey_anmelden_text))
                            .setIcon(symbol())
                            .build(),
                    )
                    continue
                }
                for (p in passend) {
                    antwort.addCredentialEntry(
                        PublicKeyCredentialEntry.Builder(this, p.konto, absicht(MODUS_ANMELDEN, p.credentialId), o)
                            .setDisplayName(p.anzeigeName.takeIf { it.isNotEmpty() && it != p.konto })
                            .setIcon(symbol())
                            .build(),
                    )
                }
            }
            if (!cancellationSignal.isCanceled) callback.onResult(antwort.build())
        }.start()
    }

    override fun onClearCredentialStateRequest(
        request: ProviderClearCredentialStateRequest,
        cancellationSignal: CancellationSignal,
        callback: OutcomeReceiver<Void?, ClearCredentialException>,
    ) {
        // Nichts zu vergessen: der Dienst merkt sich keine Sitzungen.
        callback.onResult(null)
    }
}
