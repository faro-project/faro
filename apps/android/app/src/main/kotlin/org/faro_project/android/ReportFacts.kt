package org.faro_project.android

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.os.PowerManager
import android.os.StatFs
import android.provider.Settings
import androidx.core.app.NotificationManagerCompat
import org.faro_project.core.ReportFacts
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import java.util.TimeZone

/** What the phone reports about the settings Faro depends on (`permissions.txt`). */
data class PermissionFacts(
    val accessibilityOn: Boolean,
    val accessibilityConnected: Boolean,
    val deviceAdmin: Boolean,
    val batteryExempt: Boolean,
    val notificationsAllowed: Boolean,
    val notificationsEnabled: Boolean,
    val usbDebugging: Boolean,
    /** `off`, `opportunistic`, `hostname` or null when unreadable. Never the provider's name. */
    val privateDns: String?,
    /** Null when it can't be read. */
    val vpnActive: Boolean?,
)

/** What the phone reports about itself (`system.txt`). Nothing that names it or its owner. */
data class SystemFacts(
    val release: String,
    val apiLevel: Int,
    val model: String,
    val freeBytes: Long?,
    val batterySaver: Boolean,
    /** `Wi-Fi`, `mobile data`, `none` or `other`, or null when unreadable. */
    val network: String?,
)

/**
 * The facts the app gathers for a problem report (PARITY.md §5, §6.2): text the core can't see.
 * The formatting is plain functions so it can be tested; [gather] reads the system. Each fact is a
 * yes, a no or a number, never a site, an app's name or a window title, and the core redacts the
 * whole report again before anything is shown.
 */
object ReportFactsGatherer {
    fun permissionsText(f: PermissionFacts): String = buildString {
        fun line(label: String, value: String) = append(label).append(": ").append(value).append('\n')
        fun onOff(on: Boolean) = if (on) "on" else "off"
        line(
            "accessibility service",
            when {
                f.accessibilityConnected -> "on, connected"
                f.accessibilityOn -> "on, not connected yet"
                else -> "off"
            },
        )
        line("device protection (device admin)", onOff(f.deviceAdmin))
        line("battery saving for Faro", if (f.batteryExempt) "off (Faro is exempt)" else "on (Android may stop Faro)")
        line(
            "notifications",
            when {
                f.notificationsAllowed && f.notificationsEnabled -> "allowed"
                f.notificationsAllowed -> "turned off for Faro in Settings"
                else -> "not allowed"
            },
        )
        line("USB debugging", onOff(f.usbDebugging))
        line(
            "private DNS",
            when (f.privateDns) {
                "off" -> "off"
                "opportunistic" -> "automatic"
                "hostname" -> "set to a provider's name"
                null -> "unknown"
                else -> "other"
            },
        )
        line("VPN", f.vpnActive?.let { if (it) "a VPN is on" else "none" } ?: "unknown")
    }

    fun systemText(f: SystemFacts): String = buildString {
        append("Android: ").append(f.release).append(" (API ").append(f.apiLevel).append(")\n")
        append("phone model: ").append(f.model).append('\n')
        append("free storage: ")
            .append(f.freeBytes?.let { String.format(Locale.ROOT, "%.1f GB", it / 1e9) } ?: "unknown")
            .append('\n')
        append("battery saver: ").append(if (f.batterySaver) "on" else "off").append('\n')
        append("network: ").append(f.network ?: "unknown").append('\n')
    }

    fun tamperText(entries: List<Pair<Long, String>>): String {
        if (entries.isEmpty()) return ""
        val format = SimpleDateFormat("yyyy-MM-dd HH:mm:ss'Z'", Locale.ROOT).apply { timeZone = TimeZone.getTimeZone("UTC") }
        return entries.joinToString("") { (at, kind) -> "${format.format(Date(at))}  $kind\n" }
    }

    /** What the status screen shows, in words: whatever is still to fix and each protection. Blocks on nothing. */
    fun screenText(setup: SetupState): String = buildString {
        val step = setup.nextStep()
        append("to fix: ").append(step?.name?.lowercase(Locale.ROOT)?.replace('_', ' ') ?: "nothing").append('\n')
        append("accessibility: ").append(setup.accessibility).append('\n')
        append("device protection: ").append(setup.deviceAdmin).append('\n')
        append("notifications: ").append(setup.notifications).append('\n')
        append("battery exempt: ").append(setup.batteryExempt).append('\n')
    }

    /** Reads the system. Cheap, but call it from a worker thread (it reads storage). */
    fun gather(context: Context): ReportFacts {
        val app = context.applicationContext
        val setup = Permissions.state(app)
        return ReportFacts(
            appVersion = BuildConfigVersion.name(app),
            status = screenText(setup),
            permissions = permissionsText(permissions(app, setup)),
            system = systemText(system(app)),
            tamper = tamperText(TamperLog.entries(app)),
            // The app doesn't know the member's name: the web app does, and it never reaches the
            // phone. The core removes the phone's own name itself.
            privatePeople = emptyList(),
        )
    }

    private fun permissions(context: Context, setup: SetupState): PermissionFacts {
        val allowed = Build.VERSION.SDK_INT < 33 ||
            context.checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED
        return PermissionFacts(
            accessibilityOn = setup.accessibility,
            accessibilityConnected = FaroAccessibilityService.instance != null,
            deviceAdmin = setup.deviceAdmin,
            batteryExempt = setup.batteryExempt,
            notificationsAllowed = allowed,
            notificationsEnabled = NotificationManagerCompat.from(context).areNotificationsEnabled(),
            usbDebugging = Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1,
            // The mode only. The provider's host name in `private_dns_specifier` is never read.
            privateDns = try {
                Settings.Global.getString(context.contentResolver, "private_dns_mode")
            } catch (_: SecurityException) {
                null
            },
            vpnActive = capabilities(context)?.hasTransport(NetworkCapabilities.TRANSPORT_VPN),
        )
    }

    private fun system(context: Context): SystemFacts {
        val caps = capabilities(context)
        val network = when {
            caps == null -> null
            caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) -> "Wi-Fi"
            caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR) -> "mobile data"
            else -> "other"
        }
        return SystemFacts(
            release = Build.VERSION.RELEASE,
            apiLevel = Build.VERSION.SDK_INT,
            // The model identifier ("Pixel 8"), not the name the owner gave the phone.
            model = Build.MODEL,
            freeBytes = try {
                StatFs(context.noBackupFilesDir.path).availableBytes
            } catch (_: IllegalArgumentException) {
                null
            },
            batterySaver = context.getSystemService(PowerManager::class.java).isPowerSaveMode,
            network = network ?: if (caps == null && hasNetworkAccess(context)) "none" else null,
        )
    }

    private fun hasNetworkAccess(context: Context) =
        context.checkSelfPermission(Manifest.permission.ACCESS_NETWORK_STATE) == PackageManager.PERMISSION_GRANTED

    /** The active network's capabilities, or null with none (or no permission to look). */
    private fun capabilities(context: Context): NetworkCapabilities? = try {
        val cm = context.getSystemService(ConnectivityManager::class.java)
        cm.activeNetwork?.let { cm.getNetworkCapabilities(it) }
    } catch (_: SecurityException) {
        null
    }
}
