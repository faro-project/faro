package org.faro_project.android

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.SystemClock
import android.provider.Settings
import org.faro_project.core.FilterOffReason

/**
 * What Faro knows about its own VPN, and the tamper rows that follow from it (docs/BLOCKING.md §10,
 * ANDROID.md §8): the VPN switched off or replaced by another, Always-on VPN turned off, and Private
 * DNS set to a provider's name. Each is reported as `FilterOff` with its cause, once, until the
 * condition clears. [decide] is pure so the rules are tested on the JVM.
 *
 * Nothing is expected until the tunnel has run once (before that, setup isn't finished). Then a tunnel
 * that isn't up after [GRACE_MS] (a boot or an update takes a moment), or one the system revoked, counts.
 */
object VpnWatch {
    /** The causes the allies are told, as the Rust core names them. */
    enum class Cause(val reason: FilterOffReason, val key: String) {
        VPN_DISCONNECTED(FilterOffReason.VPN_DISCONNECTED, "vpn_disconnected"),
        OTHER_VPN(FilterOffReason.OTHER_VPN, "other_vpn"),
        ALWAYS_ON_OFF(FilterOffReason.ON_DEMAND_OFF, "on_demand_off"),
        ENCRYPTED_DNS(FilterOffReason.ENCRYPTED_DNS, "encrypted_dns"),
    }

    data class Snapshot(
        /** The tunnel has run before, so it is expected to be up. */
        val expected: Boolean,
        val tunnelUp: Boolean,
        /** The system took the VPN from Faro (`onRevoke`) and it hasn't come back. */
        val revoked: Boolean,
        /** The active network is a VPN that isn't Faro's. */
        val otherVpnActive: Boolean,
        val alwaysOnSeen: Boolean,
        val alwaysOn: Boolean,
        /** Private DNS names a provider (`private_dns_mode` is `hostname`). */
        val privateDnsProvider: Boolean,
        /** Long enough since the app started that "not up yet" means "not up". */
        val graceOver: Boolean,
    )

    fun decide(s: Snapshot): Set<Cause> = buildSet {
        val down = s.expected && !s.tunnelUp && (s.revoked || s.graceOver)
        if (down && s.otherVpnActive) add(Cause.OTHER_VPN)
        if (down && !s.otherVpnActive) add(Cause.VPN_DISCONNECTED)
        if (s.expected && s.tunnelUp && s.alwaysOnSeen && !s.alwaysOn) add(Cause.ALWAYS_ON_OFF)
        if (s.privateDnsProvider) add(Cause.ENCRYPTED_DNS)
    }

    private const val PREFS = "vpn_watch"
    private const val KEY_RAN = "tunnel_ran"
    private const val KEY_ALWAYS_ON_SEEN = "always_on_seen"
    private const val KEY_ALWAYS_ON = "always_on"
    private const val KEY_LOCKDOWN = "lockdown"
    private const val GRACE_MS = 90_000L
    /** When this process started, on the clock [SystemClock.elapsedRealtime] reads; looked up when first needed. */
    private val startedAt: Long by lazy { android.os.Process.getStartElapsedRealtime() }

    @Volatile private var up = false
    @Volatile private var revoked = false

    /** The block list the running filter was last given (its version, `null` for none yet). */
    @Volatile var appliedList: Long? = null
        private set

    /** The running filter couldn't use its block list, and blocks only the always-blocked names. */
    @Volatile var appliedRefused: Boolean = false
        private set

    /** Whether the tunnel is established now, in this process. */
    val isUp: Boolean get() = up

    private fun prefs(c: Context) = c.getSharedPreferences(PREFS, Context.MODE_PRIVATE)

    /** The tunnel is established (or closed). Called by the VPN service. */
    fun tunnelUp(context: Context, isUp: Boolean) {
        up = isUp
        if (isUp) {
            revoked = false
            prefs(context).edit().putBoolean(KEY_RAN, true).apply()
        }
    }

    /** The system took the VPN away: another VPN, or the member turning it off. */
    fun revoked(context: Context) {
        up = false
        revoked = true
    }

    /** Whether Android restarts the VPN by itself ("Always-on VPN"), as the service sees it now. */
    fun alwaysOn(context: Context, on: Boolean) {
        val e = prefs(context).edit().putBoolean(KEY_ALWAYS_ON, on)
        if (on) e.putBoolean(KEY_ALWAYS_ON_SEEN, true)
        e.apply()
    }

    /**
     * Whether Android blocks every connection outside the VPN ("Block connections without VPN"), as
     * the service sees it now. Returns true when that changed, so the caller can tell the member.
     */
    fun lockdown(context: Context, on: Boolean): Boolean {
        val p = prefs(context)
        val changed = p.getBoolean(KEY_LOCKDOWN, false) != on
        if (changed) p.edit().putBoolean(KEY_LOCKDOWN, on).apply()
        return changed
    }

    /** Lockdown, as the service last saw it. */
    fun isLockdown(context: Context): Boolean = prefs(context).getBoolean(KEY_LOCKDOWN, false)

    /** The running filter took the block list [version] ([refused] if it couldn't use it). */
    fun applied(version: ULong?, refused: Boolean) {
        appliedList = version?.toLong()
        appliedRefused = refused
    }

    /** Whether Always-on VPN has been seen on at least once. */
    fun alwaysOnSeen(context: Context): Boolean = prefs(context).getBoolean(KEY_ALWAYS_ON_SEEN, false)

    fun snapshot(context: Context): Snapshot {
        val p = prefs(context)
        val cm = context.getSystemService(ConnectivityManager::class.java)
        val vpnActive = try {
            cm.activeNetwork?.let { cm.getNetworkCapabilities(it) }?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
        } catch (_: SecurityException) {
            false
        }
        val mode = try {
            Settings.Global.getString(context.contentResolver, "private_dns_mode")
        } catch (_: SecurityException) {
            null
        }
        return Snapshot(
            expected = p.getBoolean(KEY_RAN, false),
            tunnelUp = up,
            revoked = revoked,
            otherVpnActive = vpnActive && !up,
            alwaysOnSeen = p.getBoolean(KEY_ALWAYS_ON_SEEN, false),
            alwaysOn = p.getBoolean(KEY_ALWAYS_ON, false),
            privateDnsProvider = mode == "hostname",
            graceOver = SystemClock.elapsedRealtime() - startedAt >= GRACE_MS,
        )
    }
}
