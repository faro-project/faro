package org.faro_project.android

import android.content.Context
import android.os.SystemClock
import android.provider.Settings
import org.faro_project.core.BootReading

/**
 * The boot clock the unblock delay runs on (docs/BLOCKING.md §7 "Clock"). Time is
 * `SystemClock.elapsedRealtime()`: it starts at zero when the phone boots, counts deep sleep, and
 * can't be set by the member. The boot id is `Settings.Global.BOOT_COUNT`, so two readings from one
 * boot are known to be from one boot. When the phone won't say its boot count the id is null, and
 * the core counts every reading as a possible restart, so a delay is credited less, never more.
 */
object BootClock {
    fun read(context: Context): BootReading = BootReading(
        bootId = bootId(bootCount(context)),
        bootMs = SystemClock.elapsedRealtime().coerceAtLeast(0L).toULong(),
    )

    /** The id for a boot count; null when it can't be read (so, no id rather than a made-up one). */
    fun bootId(count: Int?): String? = count?.takeIf { it >= 0 }?.let { "boot-$it" }

    private fun bootCount(context: Context): Int? = try {
        val resolver = context.contentResolver
        // Missing is not the same as zero: a phone without the setting has no boot id.
        if (Settings.Global.getString(resolver, Settings.Global.BOOT_COUNT) == null) {
            null
        } else {
            Settings.Global.getInt(resolver, Settings.Global.BOOT_COUNT)
        }
    } catch (_: Exception) {
        null
    }
}
