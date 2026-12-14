package org.faro_project.android

/**
 * What the member must still switch on for Faro to work, in the order the setup flow asks. The one
 * exception is [VPN_LOCKDOWN]: "Block connections without VPN", which cuts the phone off with Faro's
 * DNS-only VPN, so it must be switched off (docs/BLOCKING.md §10).
 */
enum class SetupStep { NOTIFICATIONS, ACCESSIBILITY, DEVICE_ADMIN, BATTERY, VPN, VPN_LOCKDOWN }

/** Which permissions Faro has right now. */
data class SetupState(
    val notifications: Boolean,
    val accessibility: Boolean,
    val deviceAdmin: Boolean,
    val batteryExempt: Boolean,
    /** The member agreed to Faro's DNS-only VPN (website blocking's first layer). */
    val vpn: Boolean = true,
    /** Android blocks every connection outside Faro's VPN ("Block connections without VPN"). */
    val vpnLockdown: Boolean = false,
) {
    /** The first thing still missing, or null when setup is complete. */
    fun nextStep(): SetupStep? = when {
        !notifications -> SetupStep.NOTIFICATIONS
        !accessibility -> SetupStep.ACCESSIBILITY
        !deviceAdmin -> SetupStep.DEVICE_ADMIN
        !batteryExempt -> SetupStep.BATTERY
        !vpn -> SetupStep.VPN
        vpnLockdown -> SetupStep.VPN_LOCKDOWN
        else -> null
    }
}

/** The button the status screen shows for a problem. It only ever fixes something. */
sealed class Fix {
    data object Enroll : Fix()
    data class Setup(val step: SetupStep) : Fix()
}

object FixChooser {
    /** Not enrolled: enroll. Enrolled: the first missing permission. Otherwise nothing. */
    fun fixFor(enrolled: Boolean, state: SetupState): Fix? =
        if (!enrolled) Fix.Enroll else state.nextStep()?.let { Fix.Setup(it) }
}
