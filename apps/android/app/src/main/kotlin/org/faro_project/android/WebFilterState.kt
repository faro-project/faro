package org.faro_project.android

/**
 * What the status screen says about website blocking (docs/BLOCKING.md §10): the web filter (the
 * DNS-only VPN, layer 1) and the block screen (layer 2). Each state is a different cause, so a person
 * looking at the phone can tell "no block list has reached this phone" from "the filter hasn't taken
 * it up" from "the VPN isn't connected". Pure, so the rules are tested on the JVM.
 */
object WebFilterState {
    enum class Filter(val on: Boolean) {
        /** The member hasn't allowed Faro's VPN. */
        NO_CONSENT(false),
        /** "Block connections without VPN" is on: the phone can't reach anything but DNS. */
        LOCKDOWN(false),
        /** Allowed, but the tunnel isn't established. */
        NOT_CONNECTED(false),
        /** Private DNS names a provider, so lookups go around the tunnel. */
        PRIVATE_DNS(false),
        /** Running, and no block list has reached this phone: nothing to block. */
        NO_LIST(true),
        /** Running with an older list than the core has (or none). */
        NOT_APPLIED(false),
        /** Running, and it refused its list: only the always-blocked names are blocked. */
        REFUSED(false),
        ON(true),
    }

    data class Facts(
        val consent: Boolean,
        val tunnelUp: Boolean,
        val lockdown: Boolean,
        val privateDnsProvider: Boolean,
        /** The version of the block list in force in the core, `null` before the first. */
        val coreList: Long?,
        /** The version the running filter was last given. */
        val appliedList: Long?,
        val refused: Boolean,
    )

    fun filter(f: Facts): Filter = when {
        !f.consent -> Filter.NO_CONSENT
        f.lockdown -> Filter.LOCKDOWN
        !f.tunnelUp -> Filter.NOT_CONNECTED
        f.privateDnsProvider -> Filter.PRIVATE_DNS
        f.coreList == null -> Filter.NO_LIST
        f.appliedList != f.coreList -> Filter.NOT_APPLIED
        f.refused -> Filter.REFUSED
        else -> Filter.ON
    }

    enum class Screen(val on: Boolean) {
        /** Accessibility is off, so nothing reads the address bar or draws over it. */
        OFF(false),
        /** Ready, with nothing to cover until a block list arrives. */
        NO_LIST(true),
        ON(true),
    }

    /**
     * The block screen needs only the accessibility service and a block list. It doesn't wait for the
     * web filter: it covers a blocked site whether or not the filter stopped it.
     */
    fun screen(accessibility: Boolean, coreList: Long?): Screen = when {
        !accessibility -> Screen.OFF
        coreList == null -> Screen.NO_LIST
        else -> Screen.ON
    }
}
