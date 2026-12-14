package org.faro_project.android

import android.content.Context
import org.faro_project.core.AndroidTamper

/**
 * The kind and time of the last tamper signals the app raised, for the problem report (PARITY.md
 * §6.2, `tamper.txt`). Only the kind: never the app named in a hidden-window signal. Kept in the
 * app's private preferences, which backups leave out, and cut to the last [MAX] entries.
 */
object TamperLog {
    private const val PREFS = "tamper_log"
    private const val KEY = "entries"
    private const val MAX = 30

    /** A signal's kind in words, with nothing about what caused it beyond that. */
    fun kind(signal: AndroidTamper): String = when (signal) {
        AndroidTamper.AccessibilityDisabled -> "accessibility service turned off"
        AndroidTamper.DeviceAdminDisableRequested -> "device protection being turned off"
        is AndroidTamper.DeviceAdminInactive ->
            if (signal.neverGranted) "device protection never turned on" else "device protection off"
        is AndroidTamper.SecureWindow -> "a window that blocks screenshots"
        AndroidTamper.BatteryOptimizationOn -> "battery saving on for Faro"
        AndroidTamper.UsbDebuggingOn -> "USB debugging on"
        is AndroidTamper.FilterOff -> "web filter off (${signal.cause.name.lowercase()})"
        AndroidTamper.FilterOn -> "web filter on again"
    }

    @Synchronized
    fun record(context: Context, signal: AndroidTamper, now: Long = System.currentTimeMillis()) {
        val all = (entries(context) + (now to kind(signal))).takeLast(MAX)
        prefs(context).edit().putString(KEY, all.joinToString("\n") { "${it.first}|${it.second}" }).apply()
    }

    @Synchronized
    fun entries(context: Context): List<Pair<Long, String>> =
        prefs(context).getString(KEY, null)?.lineSequence()?.mapNotNull { line ->
            val at = line.substringBefore('|').toLongOrNull() ?: return@mapNotNull null
            at to line.substringAfter('|')
        }?.toList() ?: emptyList()

    private fun prefs(context: Context) = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
}
