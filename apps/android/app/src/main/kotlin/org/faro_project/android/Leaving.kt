package org.faro_project.android

import android.app.Activity
import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.Context
import android.hardware.biometrics.BiometricManager
import android.hardware.biometrics.BiometricPrompt
import android.os.CancellationSignal
import android.util.Log
import org.faro_project.core.LeaveOutcome

/**
 * Leave Faro on purpose (docs/ANDROID.md §13): the core tells the allies with an urgent goodbye and
 * clears the enrollment, then Faro gives up being a device admin itself, so the app can be
 * uninstalled. Leaving is always allowed and never silent: when the instance can't be reached,
 * nothing changes and monitoring goes on.
 */
object Leaving {
    private const val PREFS = "leaving"
    private const val KEY_LEFT = "left"

    /** What [leave] came to, for the screen. */
    sealed class Result {
        data class Left(val outcome: LeaveOutcome) : Result()
        /** Nothing changed: monitoring goes on. [error] says why. */
        data class NotNow(val error: ErrorText) : Result()
    }

    /** Blocks for up to about half a minute: call from a worker thread. */
    fun leave(context: Context): Result {
        val app = context.applicationContext
        val outcome = try {
            FaroCore.get(app).leave()
        } catch (e: Exception) {
            return Result.NotNow(ErrorText.of(app, e))
        }
        if (outcome != LeaveOutcome.NOT_ENROLLED) {
            // Our own removal of the admin is not tamper: the receiver checks this first.
            markLeft(app)
            try {
                val dpm = app.getSystemService(DevicePolicyManager::class.java)
                val admin = Permissions.adminComponent(app)
                if (dpm.isAdminActive(admin)) dpm.removeActiveAdmin(admin)
            } catch (e: SecurityException) {
                Log.w("FaroLeave", "could not remove the device admin: ${e.javaClass.simpleName}")
            }
        }
        return Result.Left(outcome)
    }

    /** The member left (and hasn't enrolled again): the device admin going away is expected. */
    fun hasLeft(context: Context): Boolean =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(KEY_LEFT, false)

    /** A new enrollment: protection counts again. */
    fun clear(context: Context) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().remove(KEY_LEFT).apply()

    private fun markLeft(context: Context) =
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean(KEY_LEFT, true).commit()
}

/**
 * Asks for the phone's screen lock (PIN, pattern, password or a strong biometric) through the system
 * prompt, before Faro creates this phone's key (docs/ANDROID.md §10): the person holding the phone
 * is the one who owns it. A phone with no screen lock goes on, and the caller says so.
 */
object CredentialCheck {
    fun hasScreenLock(context: Context): Boolean =
        context.getSystemService(KeyguardManager::class.java).isDeviceSecure

    fun confirm(activity: Activity, title: String, subtitle: String, onConfirmed: () -> Unit, onCancelled: () -> Unit) {
        if (!hasScreenLock(activity)) {
            onConfirmed()
            return
        }
        val prompt = BiometricPrompt.Builder(activity)
            .setTitle(title)
            .setSubtitle(subtitle)
            .setAllowedAuthenticators(
                BiometricManager.Authenticators.BIOMETRIC_STRONG or BiometricManager.Authenticators.DEVICE_CREDENTIAL,
            )
            .build()
        prompt.authenticate(
            CancellationSignal(),
            activity.mainExecutor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) = onConfirmed()
                override fun onAuthenticationError(errorCode: Int, errString: CharSequence) = onCancelled()
            },
        )
    }
}

/** What the screen says once the member has left. */
object LeaveText {
    fun body(outcome: LeaveOutcome): Int = when (outcome) {
        LeaveOutcome.TOLD -> R.string.leave_done_told
        LeaveOutcome.NOT_CONFIRMED -> R.string.leave_done_not_confirmed
        LeaveOutcome.NOT_APPROVED -> R.string.leave_done_not_approved
        LeaveOutcome.ALREADY_REMOVED -> R.string.leave_done_already_removed
        LeaveOutcome.NOT_ENROLLED -> R.string.leave_done_not_enrolled
    }
}
