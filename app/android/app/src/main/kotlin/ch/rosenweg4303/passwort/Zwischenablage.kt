// SPDX-License-Identifier: GPL-3.0-or-later
package ch.rosenweg4303.passwort

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import androidx.work.Worker
import androidx.work.WorkerParameters
import java.util.concurrent.TimeUnit

/**
 * Passwoerter in die Zwischenablage: als «sensibel» markiert (Android 13 zeigt dann
 * keine Vorschau) und nach [sekunden] wieder geleert - ueber WorkManager, damit das
 * auch klappt, wenn Android die App im Hintergrund eingefroren hat.
 */
object Zwischenablage {
    private const val ARBEIT = "rosenweg-passwort-zwischenablage"

    fun kopieren(ctx: Context, text: String, sekunden: Long) {
        val cm = ctx.getSystemService(ClipboardManager::class.java) ?: return
        val clip = ClipData.newPlainText("Rosenweg Passwort", text)
        clip.description.extras = PersistableBundle().apply {
            // ClipDescription.EXTRA_IS_SENSITIVE gibt es erst ab Android 13; der Text ist derselbe.
            putBoolean(if (Build.VERSION.SDK_INT >= 33) ClipDescription.EXTRA_IS_SENSITIVE else "android.content.extra.IS_SENSITIVE", true)
        }
        cm.setPrimaryClip(clip)
        val arbeit = OneTimeWorkRequestBuilder<Leeren>().setInitialDelay(sekunden, TimeUnit.SECONDS).build()
        WorkManager.getInstance(ctx).enqueueUniqueWork(ARBEIT, ExistingWorkPolicy.REPLACE, arbeit)
    }

    fun leeren(ctx: Context) {
        val cm = ctx.getSystemService(ClipboardManager::class.java) ?: return
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            cm.clearPrimaryClip()
        } else {
            cm.setPrimaryClip(ClipData.newPlainText("", ""))
        }
        WorkManager.getInstance(ctx).cancelUniqueWork(ARBEIT)
    }

    class Leeren(ctx: Context, params: WorkerParameters) : Worker(ctx, params) {
        override fun doWork(): Result {
            val cm = applicationContext.getSystemService(ClipboardManager::class.java) ?: return Result.success()
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                cm.clearPrimaryClip()
            } else {
                cm.setPrimaryClip(ClipData.newPlainText("", ""))
            }
            return Result.success()
        }
    }
}
