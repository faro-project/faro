package org.faro_project.android

import android.app.KeyguardManager
import android.content.Context
import android.os.PowerManager
import android.os.SystemClock
import android.provider.Settings
import org.faro_project.core.AndroidPlatform
import org.faro_project.core.AndroidTamper
import org.faro_project.core.BootReading
import org.faro_project.core.BrowserTab
import org.faro_project.core.CaptureException
import org.faro_project.core.CapturedFrame
import org.faro_project.core.ForegroundApp
import org.faro_project.core.PermissionState
import org.faro_project.core.SecretOpened
import org.faro_project.core.VisibleWindow
import java.util.concurrent.Executors
import java.util.concurrent.TimeUnit

/**
 * What the Rust core asks of the phone. Every call arrives on a Rust worker thread, never the main
 * thread, so blocking on the accessibility service is fine.
 */
class AndroidPlatformBridge(private val context: Context) : AndroidPlatform {
    private val keyguard = context.getSystemService(KeyguardManager::class.java)
    private val power = context.getSystemService(PowerManager::class.java)
    private val tamper = TamperQueue<AndroidTamper>()
    private val startedAt = SystemClock.elapsedRealtime()
    private var missingSince = 0L
    /** A `FilterOff` was raised and not every cause has cleared since. */
    private var filterOffRaised = false

    // A frame's array is zeroed shortly after it has been handed over (the generated code copies it
    // into Rust memory before the call returns), so no pixels linger on the Kotlin heap.
    private val zeroer = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "faro-zero").apply { isDaemon = true }
    }

    override fun captureScreen(): CapturedFrame {
        val service = FaroAccessibilityService.instance ?: throw CaptureException.PermissionDenied()
        if (keyguard.isKeyguardLocked) throw CaptureException.Unavailable("screen locked")
        return when (val outcome = service.capture()) {
            is CaptureOutcome.Frame -> {
                zeroer.schedule({ outcome.rgba.fill(0) }, ZERO_AFTER_MS, TimeUnit.MILLISECONDS)
                CapturedFrame(outcome.width.toUInt(), outcome.height.toUInt(), outcome.rgba)
            }
            // The core decides whom to name: never the system's own UI while another app is visible.
            is CaptureOutcome.Secure -> throw CaptureException.SecureWindow(
                outcome.windows.map { VisibleWindow(it.pkg, it.active, it.activity) },
            )
            CaptureOutcome.Denied -> throw CaptureException.PermissionDenied()
            is CaptureOutcome.Unavailable -> throw CaptureException.Unavailable(outcome.reason)
        }
    }

    override fun permissionState(): PermissionState = when {
        FaroAccessibilityService.instance != null -> PermissionState.GRANTED
        // Switched on in Settings but not connected yet (just booted or restarted).
        Permissions.isAccessibilityEnabled(context) -> PermissionState.NOT_DETERMINED
        else -> PermissionState.DENIED
    }

    override fun foregroundApp(): ForegroundApp? {
        val service = FaroAccessibilityService.instance ?: return null
        val pkg = service.foregroundPackage() ?: return null
        return ForegroundApp(pkg, service.labelFor(pkg))
    }

    override fun browser(): BrowserTab? {
        val tab = FaroAccessibilityService.instance?.browserTab() ?: return null
        return BrowserTab(tab.browserPackage, tab.origin, tab.incognito)
    }

    override fun idleSecs(): ULong {
        val service = FaroAccessibilityService.instance ?: return 0uL
        // The accessibility events only see taps and scrolls, and a phone that is awake and
        // unlocked is nearly always playing something, so it is never idle. (The Rust side
        // only slows down on idle; it no longer pauses.)
        if (power.isInteractive && !keyguard.isKeyguardLocked) return 0uL
        return (service.idleMillis() / 1000).coerceAtLeast(0).toULong()
    }

    override fun isLocked(): Boolean = keyguard.isKeyguardLocked

    override fun displayAsleep(): Boolean = !power.isInteractive

    override fun pollTamper(): List<AndroidTamper> {
        val now = SystemClock.elapsedRealtime()
        // Right after a boot or an update the service takes a moment to connect: don't call that tamper.
        val connected = FaroAccessibilityService.instance != null
        if (connected) {
            missingSince = 0L
            markAccessibilitySeen()
        } else if (missingSince == 0L) {
            missingSince = maxOf(now, startedAt)
        }
        // Only a service that was on and went off is "turned off". One that was never switched on
        // (setup not finished yet) is the core's to report: it raises `permission_revoked` with
        // `never_granted` once captures keep failing, as on desktop (ARCHITECTURE.md §3.7).
        val off = !connected && accessibilitySeen() && now - missingSince >= ACCESSIBILITY_GRACE_MS
        tamper.level("accessibility", off, AndroidTamper.AccessibilityDisabled)

        // Device protection (device admin). Turned off: the receiver reports it at once; this also
        // covers a removal it didn't hear. Never turned on: reported once the member has had
        // ADMIN_GRACE_MS to finish setup, since uninstalling would otherwise be silent.
        val admin = Permissions.isAdminActive(context)
        val wall = System.currentTimeMillis()
        if (admin) {
            markSeen(KEY_ADMIN_SEEN)
            prefs().edit().remove(KEY_ADMIN_MISSING_SINCE).apply()
        } else if (prefs().getLong(KEY_ADMIN_MISSING_SINCE, 0L) == 0L) {
            prefs().edit().putLong(KEY_ADMIN_MISSING_SINCE, wall).apply()
        }
        val adminSeen = seen(KEY_ADMIN_SEEN)
        val missingFor = wall - prefs().getLong(KEY_ADMIN_MISSING_SINCE, wall)
        val adminOff = !admin && !Leaving.hasLeft(context) && (adminSeen || missingFor >= ADMIN_GRACE_MS)
        tamper.level("device_admin", adminOff, AndroidTamper.DeviceAdminInactive(!adminSeen))

        val batteryOptimised = !Permissions.isBatteryExempt(context)
        tamper.level("battery", batteryOptimised, AndroidTamper.BatteryOptimizationOn)

        val adb = Settings.Global.getInt(context.contentResolver, Settings.Global.ADB_ENABLED, 0) == 1
        tamper.level("usb", adb, AndroidTamper.UsbDebuggingOn)

        // The VPN (BLOCKING.md §10): each cause is one signal until it clears.
        val vpn = VpnWatch.decide(VpnWatch.snapshot(context))
        for (cause in VpnWatch.Cause.values()) {
            tamper.level("vpn:${cause.key}", cause in vpn, AndroidTamper.FilterOff(cause.reason))
        }
        // Every cause cleared after one was raised: the filter is on again, and the allies' alert can
        // say since when (a `restored` event, PROTOCOL.md §3.7). Not while any cause still holds.
        if (vpn.isNotEmpty()) {
            filterOffRaised = true
        } else if (filterOffRaised) {
            filterOffRaised = false
            tamper.offer(AndroidTamper.FilterOn)
        }

        return tamper.drain().also { signals -> signals.forEach { TamperLog.record(context, it) } }
    }

    private fun prefs() = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    private fun seen(key: String): Boolean = prefs().getBoolean(key, false)

    private fun markSeen(key: String) {
        if (!seen(key)) prefs().edit().putBoolean(key, true).apply()
    }

    private fun accessibilitySeen(): Boolean = seen(KEY_ACCESSIBILITY_SEEN)

    private fun markAccessibilitySeen() = markSeen(KEY_ACCESSIBILITY_SEEN)

    override fun showNotice(text: String) {
        NoticeStore.show(context, text)
    }

    private val keystore = KeystoreWrap(context)

    override fun wrapSecret(plain: ByteArray): ByteArray? = keystore.wrap(plain)

    override fun unwrapSecret(wrapped: ByteArray): SecretOpened = when (val r = keystore.unwrap(wrapped)) {
        is KeystoreWrap.Opened.Plain -> SecretOpened.Opened(r.bytes)
        KeystoreWrap.Opened.KeyGone -> SecretOpened.KeyGone
        KeystoreWrap.Opened.Failed -> SecretOpened.Failed
    }

    // Never throws: Rust calls this from a worker and has no way to recover from an exception.
    override fun bootClock(): BootReading = BootClock.read(context)

    private companion object {
        const val ZERO_AFTER_MS = 2_000L
        const val ACCESSIBILITY_GRACE_MS = 20_000L
        const val PREFS = "bridge"
        // Set the first time Faro's accessibility service is seen connected; kept across restarts,
        // so a service that is off after a reboot still counts as turned off.
        const val KEY_ACCESSIBILITY_SEEN = "accessibility_seen"
        // The same for device protection, and since when it has been off (wall clock, ms).
        const val KEY_ADMIN_SEEN = "device_admin_seen"
        const val KEY_ADMIN_MISSING_SINCE = "device_admin_missing_since"
        const val ADMIN_GRACE_MS = 15 * 60_000L
    }
}
