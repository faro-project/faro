package org.faro_project.android

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FrameMathTest {
    @Test fun smallFramesAreKept() {
        assertEquals(400 to 700, FrameMath.targetSize(400, 700))
        assertEquals(768 to 768, FrameMath.targetSize(768, 768))
    }

    @Test fun longestSideBecomes768() {
        assertEquals(346 to 768, FrameMath.targetSize(1080, 2400))
        assertEquals(768 to 346, FrameMath.targetSize(2400, 1080))
        assertEquals(768 to 1, FrameMath.targetSize(100000, 100))
    }

    @Test fun blankDetection() {
        val black = ByteArray(10 * 10 * 4) // only colour is checked, not alpha
        assertTrue(FrameMath.looksBlank(black, 10, 10))
        val lit = ByteArray(10 * 10 * 4) { 200.toByte() }
        assertFalse(FrameMath.looksBlank(lit, 10, 10))
        assertFalse(FrameMath.looksBlank(ByteArray(3), 10, 10)) // too short is never "blank"
    }
}

class EnrollQrTest {
    @Test fun onlyAnEnrollLinkIsAccepted() {
        val link = "faro://enroll?i=https%3A%2F%2Ffaro.example&c=7Q2K-M9XD"
        assertEquals(link, EnrollLink.fromQr(link))
        assertEquals(link, EnrollLink.fromQr("  $link\n"))
        // With the member key and the link's secret, whole.
        val full = "$link&m=0123456789abcdef&s=" + "aB3-_".repeat(15)
        assertEquals(full, EnrollLink.fromQr(full))
        assertEquals(null, EnrollLink.fromQr("https://faro.example/enroll"))
        assertEquals(null, EnrollLink.fromQr("faro://other?x=1"))
        assertEquals(null, EnrollLink.fromQr("faro://enroll?i=a b"))
        assertEquals(null, EnrollLink.fromQr(""))
    }
}

class BrowserAddressBarsTest {
    @Test fun knownBrowsers() {
        assertEquals(listOf("com.android.chrome:id/url_bar"), BrowserAddressBars.viewIds("com.android.chrome"))
        assertEquals(listOf("com.brave.browser:id/url_bar"), BrowserAddressBars.viewIds("com.brave.browser"))
        assertTrue(BrowserAddressBars.viewIds("org.mozilla.fenix").first().startsWith("org.mozilla.fenix:id/"))
        assertTrue(BrowserAddressBars.isBrowser("com.sec.android.app.sbrowser"))
        assertTrue(BrowserAddressBars.isBrowser("com.duckduckgo.mobile.android"))
    }

    @Test fun samsungInternetIsReadWhereverItKeepsTheAddress() {
        assertEquals(
            listOf("com.sec.android.app.sbrowser:id/location_bar_edit_text", "com.sec.android.app.sbrowser:id/url_bar"),
            BrowserAddressBars.viewIds("com.sec.android.app.sbrowser"),
        )
    }

    @Test fun unknownAppsHaveNoAddressBar() {
        assertFalse(BrowserAddressBars.isBrowser("com.example.game"))
        assertEquals(emptyList<String>(), BrowserAddressBars.viewIds("com.example.game"))
    }

    @Test fun privateTabWords() {
        assertTrue(BrowserAddressBars.looksPrivate("Incognito tab"))
        assertTrue(BrowserAddressBars.looksPrivate("InPrivate"))
        assertTrue(BrowserAddressBars.looksPrivate("Private browsing"))
        assertFalse(BrowserAddressBars.looksPrivate("Home"))
        assertFalse(BrowserAddressBars.looksPrivate(null))
    }
}

class TamperQueueTest {
    @Test fun oneOffSignalsAreDrainedOnceAndNotDuplicated() {
        val q = TamperQueue<String>()
        q.offer("a"); q.offer("a"); q.offer("b")
        assertEquals(listOf("a", "b"), q.drain())
        assertEquals(emptyList<String>(), q.drain())
    }

    @Test fun levelFiresOnTheEdgeOnly() {
        val q = TamperQueue<String>()
        q.level("usb", true, "usb")
        assertEquals(listOf("usb"), q.drain())
        q.level("usb", true, "usb")
        assertEquals(emptyList<String>(), q.drain())
        q.level("usb", false, "usb")
        q.level("usb", true, "usb")
        assertEquals(listOf("usb"), q.drain())
    }
}

class SetupStepsTest {
    private val all = SetupState(true, true, true, true)

    @Test fun nothingMissing() {
        assertNull(all.nextStep())
        assertNull(FixChooser.fixFor(true, all))
    }

    @Test fun asksInOrder() {
        assertEquals(SetupStep.NOTIFICATIONS, all.copy(notifications = false, accessibility = false).nextStep())
        assertEquals(SetupStep.ACCESSIBILITY, all.copy(accessibility = false, deviceAdmin = false).nextStep())
        assertEquals(SetupStep.DEVICE_ADMIN, all.copy(deviceAdmin = false, batteryExempt = false).nextStep())
        assertEquals(SetupStep.BATTERY, all.copy(batteryExempt = false).nextStep())
        assertEquals(SetupStep.VPN, all.copy(vpn = false, vpnLockdown = true).nextStep())
    }

    @Test fun lockdownIsAskedToBeTurnedOff() {
        assertEquals(SetupStep.VPN_LOCKDOWN, all.copy(vpnLockdown = true).nextStep())
        assertEquals(Fix.Setup(SetupStep.VPN_LOCKDOWN), FixChooser.fixFor(true, all.copy(vpnLockdown = true)))
    }

    @Test fun notEnrolledFixIsEnroll() {
        assertEquals(Fix.Enroll, FixChooser.fixFor(false, all))
        assertEquals(Fix.Setup(SetupStep.BATTERY), FixChooser.fixFor(true, all.copy(batteryExempt = false)))
    }
}

class EnrollLinkTest {
    @Test fun aLinkIsPassedThrough() {
        assertEquals(
            EnrollLink.Built.Link("faro://enroll?i=x&c=y"),
            EnrollLink.build(" faro://enroll?i=x&c=y ", ""),
        )
        val full = "faro://enroll?i=x&c=y&m=0123456789abcdef&s=" + "aB3-_".repeat(15)
        assertEquals(EnrollLink.Built.Link(full), EnrollLink.build(full, ""))
    }

    @Test fun addressAndCodeMakeALink() {
        assertEquals(
            EnrollLink.Built.Link("faro://enroll?i=https%3A%2F%2Ffaro.example.org&c=7Q2K-M9XD"),
            EnrollLink.build("faro.example.org/", "7q2k-m9xd"),
        )
        assertEquals(
            EnrollLink.Built.Link("faro://enroll?i=http%3A%2F%2F10.0.0.2%3A8080&c=ABCD-1234"),
            EnrollLink.build("http://10.0.0.2:8080", "ABCD-1234"),
        )
    }

    @Test fun missingPieces() {
        assertEquals(EnrollLink.Built.NeedLink, EnrollLink.build("  ", "x"))
        assertEquals(EnrollLink.Built.NeedCode, EnrollLink.build("faro.example.org", " "))
    }
}

class VpnWatchTest {
    private val quiet = VpnWatch.Snapshot(
        expected = true, tunnelUp = true, revoked = false, otherVpnActive = false,
        alwaysOnSeen = false, alwaysOn = false, privateDnsProvider = false, graceOver = true,
    )

    @Test fun aRunningTunnelSaysNothing() {
        assertEquals(emptySet<VpnWatch.Cause>(), VpnWatch.decide(quiet))
    }

    @Test fun nothingIsExpectedBeforeTheTunnelHasRun() {
        assertEquals(emptySet<VpnWatch.Cause>(), VpnWatch.decide(quiet.copy(expected = false, tunnelUp = false)))
    }

    @Test fun aTunnelThatIsNotUpYetGetsItsGraceUnlessTheSystemTookIt() {
        val down = quiet.copy(tunnelUp = false, graceOver = false)
        assertEquals(emptySet<VpnWatch.Cause>(), VpnWatch.decide(down))
        assertEquals(setOf(VpnWatch.Cause.VPN_DISCONNECTED), VpnWatch.decide(down.copy(graceOver = true)))
        assertEquals(setOf(VpnWatch.Cause.VPN_DISCONNECTED), VpnWatch.decide(down.copy(revoked = true)))
    }

    @Test fun anotherVpnInItsPlaceIsNamed() {
        val down = quiet.copy(tunnelUp = false, revoked = true, otherVpnActive = true)
        assertEquals(setOf(VpnWatch.Cause.OTHER_VPN), VpnWatch.decide(down))
    }

    @Test fun alwaysOnTurnedOffOnlyCountsOnceItWasSeenOn() {
        assertEquals(emptySet<VpnWatch.Cause>(), VpnWatch.decide(quiet.copy(alwaysOnSeen = false, alwaysOn = false)))
        assertEquals(setOf(VpnWatch.Cause.ALWAYS_ON_OFF), VpnWatch.decide(quiet.copy(alwaysOnSeen = true, alwaysOn = false)))
        assertEquals(emptySet<VpnWatch.Cause>(), VpnWatch.decide(quiet.copy(alwaysOnSeen = true, alwaysOn = true)))
    }

    @Test fun aPrivateDnsProviderIsEncryptedDns() {
        assertEquals(setOf(VpnWatch.Cause.ENCRYPTED_DNS), VpnWatch.decide(quiet.copy(privateDnsProvider = true)))
    }
}

class BlockScreenHostTest {
    @Test fun theHostComesFromTheReducedOrigin() {
        assertEquals("example.com", BlockScreen.hostOf("https://Example.com/"))
        assertEquals("example.com", BlockScreen.hostOf("http://example.com:8080/"))
        assertNull(BlockScreen.hostOf("example.com"))
        assertNull(BlockScreen.hostOf("https:///"))
    }
}

class WebFilterStateTest {
    private val on = WebFilterState.Facts(
        consent = true, tunnelUp = true, lockdown = false, privateDnsProvider = false,
        coreList = 3, appliedList = 3, refused = false,
    )

    private fun filter(f: WebFilterState.Facts) = WebFilterState.filter(f)

    @Test fun runningWithTheListIsOn() {
        assertEquals(WebFilterState.Filter.ON, filter(on))
        assertTrue(WebFilterState.Filter.ON.on)
    }

    @Test fun eachCauseIsToldApart() {
        assertEquals(WebFilterState.Filter.NO_CONSENT, filter(on.copy(consent = false, lockdown = true)))
        assertEquals(WebFilterState.Filter.LOCKDOWN, filter(on.copy(lockdown = true)))
        assertEquals(WebFilterState.Filter.NOT_CONNECTED, filter(on.copy(tunnelUp = false)))
        assertEquals(WebFilterState.Filter.PRIVATE_DNS, filter(on.copy(privateDnsProvider = true)))
        assertEquals(WebFilterState.Filter.REFUSED, filter(on.copy(refused = true)))
    }

    @Test fun aListThatHasntReachedThePhoneIsNotOneTheFilterHasntTakenUp() {
        assertEquals(WebFilterState.Filter.NO_LIST, filter(on.copy(coreList = null, appliedList = null)))
        assertEquals(WebFilterState.Filter.NOT_APPLIED, filter(on.copy(appliedList = null)))
        assertEquals(WebFilterState.Filter.NOT_APPLIED, filter(on.copy(appliedList = 2)))
        assertFalse(WebFilterState.Filter.NOT_APPLIED.on)
    }

    @Test fun theBlockScreenNeedsAccessibilityAndAList() {
        assertEquals(WebFilterState.Screen.OFF, WebFilterState.screen(false, 3))
        assertEquals(WebFilterState.Screen.NO_LIST, WebFilterState.screen(true, null))
        assertEquals(WebFilterState.Screen.ON, WebFilterState.screen(true, 3))
    }
}

class UpstreamOrderTest {
    @Test fun checkedWifiComesFirstAndMobileDataAfterIt() {
        val ranks = listOf(
            "cell" to UpstreamOrder.rank(validated = true, cellular = true),
            "wifi" to UpstreamOrder.rank(validated = true, cellular = false),
            "portal" to UpstreamOrder.rank(validated = false, cellular = false),
        )
        assertEquals(listOf("wifi", "cell", "portal"), ranks.sortedBy { it.second }.map { it.first })
    }

    @Test fun addressesAreWrittenAsTheCoreReadsThem() {
        assertEquals("192.0.2.1", UpstreamOrder.address(java.net.InetAddress.getByName("192.0.2.1")))
        assertEquals("2001:db8:0:0:0:0:0:1", UpstreamOrder.address(java.net.InetAddress.getByName("2001:db8::1")))
        val bytes = java.net.InetAddress.getByName("fe80::1").address
        val scoped = java.net.Inet6Address.getByAddress(null, bytes, 4)
        assertEquals("fe80:0:0:0:0:0:0:1%4", UpstreamOrder.address(scoped))
        assertEquals(4, UpstreamOrder.scope(scoped))
    }
}

class BlockScreenLayoutTest {
    // At 2.625 px per dp (a 360 × 640 dp phone at 945 × 1680 px), the bounds Faro uses.
    private val min = 252 // 96 dp
    private val max = 630 // 240 dp

    @Test fun thePictureTakesTheRoomTheWordsLeaveUpToTheCap() {
        assertEquals(400, BlockScreenLayout.pictureHeight(leftover = 400, min = min, max = max, landscape = false))
        assertEquals(max, BlockScreenLayout.pictureHeight(leftover = 2000, min = min, max = max, landscape = false))
        assertEquals(min, BlockScreenLayout.pictureHeight(leftover = min, min = min, max = max, landscape = false))
    }

    @Test fun noPictureWhenTheWordsNeedTheRoomOrTheScreenIsWide() {
        // A long passage leaves less than the smallest picture: the words win.
        assertNull(BlockScreenLayout.pictureHeight(leftover = min - 1, min = min, max = max, landscape = false))
        assertNull(BlockScreenLayout.pictureHeight(leftover = -500, min = min, max = max, landscape = false))
        // Landscape, or a split screen side by side: never, however much room.
        assertNull(BlockScreenLayout.pictureHeight(leftover = 2000, min = min, max = max, landscape = true))
    }

    @Test fun thePicturesAreThreeByFourPortrait() {
        assertEquals(189, BlockScreenLayout.pictureWidth(252))
        assertEquals(540, BlockScreenLayout.pictureWidth(720))
    }
}
