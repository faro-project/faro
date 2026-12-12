package org.faro_project.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ReportFactsTest {
    private val permissions = PermissionFacts(
        accessibilityOn = true, accessibilityConnected = true, deviceAdmin = true, batteryExempt = false,
        notificationsAllowed = true, notificationsEnabled = true, usbDebugging = false,
        privateDns = "hostname", vpnActive = null,
    )

    @Test fun permissionsAreOneFactPerLine() {
        val text = ReportFactsGatherer.permissionsText(permissions)
        assertTrue(text.contains("accessibility service: on, connected\n"))
        assertTrue(text.contains("battery saving for Faro: on (Android may stop Faro)\n"))
        assertTrue(text.contains("USB debugging: off\n"))
        assertTrue(text.contains("VPN: unknown\n"))
    }

    @Test fun privateDnsNeverNamesTheProvider() {
        val text = ReportFactsGatherer.permissionsText(permissions)
        assertTrue(text.contains("private DNS: set to a provider's name\n"))
        assertFalse(ReportFactsGatherer.permissionsText(permissions.copy(privateDns = "other")).contains("hostname"))
    }

    @Test fun accessibilityNotConnectedYet() {
        val text = ReportFactsGatherer.permissionsText(permissions.copy(accessibilityConnected = false))
        assertTrue(text.contains("accessibility service: on, not connected yet\n"))
        val off = ReportFactsGatherer.permissionsText(permissions.copy(accessibilityConnected = false, accessibilityOn = false))
        assertTrue(off.contains("accessibility service: off\n"))
    }

    @Test fun systemFacts() {
        val text = ReportFactsGatherer.systemText(SystemFacts("15", 35, "Pixel 8", 12_340_000_000L, true, "Wi-Fi"))
        assertEquals(
            "Android: 15 (API 35)\nphone model: Pixel 8\nfree storage: 12.3 GB\nbattery saver: on\nnetwork: Wi-Fi\n",
            text,
        )
        assertTrue(ReportFactsGatherer.systemText(SystemFacts("15", 35, "Pixel 8", null, false, null)).contains("free storage: unknown"))
    }

    @Test fun tamperTimesAreUtc() {
        assertEquals("", ReportFactsGatherer.tamperText(emptyList()))
        assertEquals(
            "1970-01-01 00:01:00Z  USB debugging on\n",
            ReportFactsGatherer.tamperText(listOf(60_000L to "USB debugging on")),
        )
    }
}

class BootClockTest {
    @Test fun theBootIdIsTheBootCount() {
        assertEquals("boot-12", BootClock.bootId(12))
        assertEquals("boot-0", BootClock.bootId(0))
    }

    @Test fun anUnreadableBootCountIsNoId() {
        assertEquals(null, BootClock.bootId(null))
        assertEquals(null, BootClock.bootId(-1))
    }
}

class ReportFilesTest {
    @Test fun onlyAPlainReportNameIsUsed() {
        assertEquals("faro-report-20261212-101500Z.zip", ReportFiles.safeName("faro-report-20261212-101500Z.zip"))
        assertEquals("faro-report.zip", ReportFiles.safeName("../../databases/faro.db"))
        assertEquals("faro-report.zip", ReportFiles.safeName("faro-report-1/../x.zip"))
    }

    @Test fun staleAfterAnHour() {
        val hour = 60 * 60 * 1000L
        assertFalse(ReportFiles.isStale(1_000, 1_000 + hour))
        assertTrue(ReportFiles.isStale(1_000, 1_001 + hour))
    }
}
