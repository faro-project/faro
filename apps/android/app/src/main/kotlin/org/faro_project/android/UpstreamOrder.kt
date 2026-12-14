package org.faro_project.android

import java.net.Inet6Address
import java.net.InetAddress

/**
 * Which of the phone's networks the DNS filter asks first, and how it names a resolver to the Rust
 * core. Pure, so it is unit-tested on the JVM.
 */
object UpstreamOrder {
    /**
     * Lower is asked first: a network Android has checked reaches the internet before one it hasn't,
     * and Wi-Fi or Ethernet before mobile data, which stays up beside Wi-Fi on most phones. Android
     * prefers the same, so the first resolver is usually the default network's own.
     */
    fun rank(validated: Boolean, cellular: Boolean): Int = (if (validated) 0 else 2) + (if (cellular) 1 else 0)

    /**
     * The address as the core reads it: `192.168.1.1`, `2001:db8::1`, or `fe80::1%4` with the
     * interface's number. [InetAddress.getHostAddress] can name the interface (`%wlan0`), which the
     * core can't use, so a link-local resolver would be left out.
     */
    fun address(a: InetAddress): String {
        val host = a.hostAddress?.substringBefore('%') ?: ""
        val scope = scope(a)
        return if (scope != 0) "$host%$scope" else host
    }

    /** The interface number of a scoped IPv6 address, else 0. */
    fun scope(a: InetAddress): Int = (a as? Inet6Address)?.scopeId ?: 0
}
