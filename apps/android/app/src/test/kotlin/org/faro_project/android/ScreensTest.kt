package org.faro_project.android

import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Box
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import app.cash.paparazzi.DeviceConfig
import app.cash.paparazzi.Paparazzi
import com.android.resources.NightMode
import org.faro_project.android.ui.EnrollScreen
import org.faro_project.android.ui.EnrollUi
import org.faro_project.android.ui.EnrollActions
import org.faro_project.android.ui.FaroTheme
import org.faro_project.android.ui.FixUi
import org.faro_project.android.ui.LeaveUi
import org.faro_project.android.ui.NoticeScreen
import org.faro_project.android.ui.ProtectionRow
import org.faro_project.android.ui.ReachOutUi
import org.faro_project.android.ui.ReportActions
import org.faro_project.android.ui.ReportScreen
import org.faro_project.android.ui.ReportUi
import org.faro_project.android.ui.SettingsActions
import org.faro_project.android.ui.SettingsScreen
import org.faro_project.android.ui.SetupScreen
import org.faro_project.android.ui.SetupStepActions
import org.faro_project.android.ui.StatusActions
import org.faro_project.android.ui.StatusScreen
import org.faro_project.android.ui.StatusUi
import org.junit.Rule
import org.junit.Test

/**
 * Pictures of every screen, light and dark, rendered on the JVM by Paparazzi. `testDebugUnitTest`
 * writes them to app/build/reports/paparazzi/debug/images (and an index.html beside them); CI keeps
 * them as the `faro-android-screens` artifact. Nothing is compared: they are for looking at.
 */
class ScreensTest {
    // A tall Pixel 5, so a whole scrolling page fits in one picture.
    private val device = DeviceConfig.PIXEL_5.copy(screenHeight = 4200, softButtons = false)

    @get:Rule
    val paparazzi = Paparazzi(deviceConfig = device, maxPercentDifference = 100.0)

    private fun both(content: @Composable () -> Unit) {
        for (dark in listOf(false, true)) {
            paparazzi.unsafeUpdateConfig(
                deviceConfig = device.copy(nightMode = if (dark) NightMode.NIGHT else NightMode.NOTNIGHT),
            )
            paparazzi.snapshot(if (dark) "dark" else "light") { FaroTheme(dark = dark) { content() } }
        }
    }

    private val protection = listOf(
        ProtectionRow("Accessibility", true, "On. Faro can see the screen."),
        ProtectionRow("Device protection", true, "On. Faro can't be uninstalled without your allies being told first."),
        ProtectionRow("Notifications", true, "On. The notice that this phone is monitored is shown."),
        ProtectionRow("Battery saving", true, "Off for Faro. Android won't stop it to save battery."),
    )

    @Test
    fun statusMonitoring() = both {
        StatusScreen(
            StatusUi(
                headline = "Monitoring", detail = null, problem = null, enrolled = true, approved = true,
                healthy = true, offerEnroll = false, protection = protection,
                reachOut = ReachOutUi(sending = false, answer = "Sent. Your 2 allies were told you're reaching out.", answerOk = true, offerWeb = true),
            ),
            StatusActions(),
        )
    }

    @Test
    fun statusNeedsAFix() = both {
        StatusScreen(
            StatusUi(
                headline = "Accessibility is off",
                detail = "Faro can't see the screen, and your allies are told. Open Settings → Accessibility → Faro and switch it on.",
                problem = null, enrolled = true, approved = true, healthy = false, offerEnroll = false,
                fix = FixUi(
                    "Accessibility is off for Faro, so Faro can't see the screen, and your allies are told. Open Accessibility settings, choose Faro and switch it on.",
                    "Open Accessibility settings",
                ),
                protection = protection.mapIndexed { i, r ->
                    if (i == 0) r.copy(on = false, detail = "Off. Faro can't see the screen, and your allies are told.") else r
                },
                reachOut = ReachOutUi(sending = false),
            ),
            StatusActions(),
        )
    }

    @Test
    fun statusNotEnrolled() = both {
        StatusScreen(
            StatusUi(
                headline = "Not enrolled",
                detail = "Faro monitors nothing on this phone yet. Create an enrollment code on the Computers page of your Faro web app, then open the link on this phone.",
                problem = null, enrolled = false, approved = false, healthy = false, offerEnroll = true,
            ),
            StatusActions(),
        )
    }

    @Test
    fun enrollLink() = both {
        EnrollScreen(EnrollUi.Input(link = "", code = ""), EnrollActions())
    }

    /** The scanner over a still (a pale wall above a darker desk) in place of the camera. */
    @Test
    fun enrollScanning() {
        val phone = DeviceConfig.PIXEL_5.copy(softButtons = false)
        paparazzi.unsafeUpdateConfig(deviceConfig = phone)
        paparazzi.snapshot {
            FaroTheme(dark = false) {
                EnrollScreen(EnrollUi.Scanning, EnrollActions()) { modifier ->
                    Box(modifier.background(Brush.verticalGradient(listOf(Color(0xFFDDDAD3), Color(0xFF8E8A82)))))
                }
            }
        }
    }

    @Test
    fun enrollCertificateFailure() = both {
        EnrollScreen(
            EnrollUi.Failed(
                ErrorText(
                    "Couldn't verify this instance's certificate",
                    "The address answered, but with a certificate this phone doesn't trust, so Faro sent nothing to it. If the address is right, tell your instance's operator: the certificate may have expired, or be for another name.",
                    "couldn't verify the instance's certificate (invalid peer certificate: UnknownIssuer)",
                ),
            ),
            EnrollActions(),
        )
    }

    @Test
    fun enrollConfirm() = both {
        EnrollScreen(
            EnrollUi.Confirm("Home", "https://faro.example.org/", "7Q2KM9XD4H3PJW8C", noScreenLock = false),
            EnrollActions(),
        )
    }

    @Test
    fun enrollWaiting() = both {
        EnrollScreen(EnrollUi.Waiting("3F9A21CE77B05D4E"), EnrollActions())
    }

    @Test
    fun enrollWaitingWithLinkProof() = both {
        EnrollScreen(EnrollUi.Waiting("3F9A21CE77B05D4E", linkProofSent = true), EnrollActions())
    }

    @Test
    fun setupAccessibility() = both {
        SetupScreen(SetupStep.ACCESSIBILITY, SetupStepActions())
    }

    @Test
    fun setupDone() = both {
        SetupScreen(null, SetupStepActions())
    }

    @Test
    fun settings() = both {
        SettingsScreen("0.8.2-beta.1", LeaveUi.Idle, null, SettingsActions())
    }

    @Test
    fun settingsLeaveFailed() = both {
        SettingsScreen(
            "0.8.2-beta.1",
            LeaveUi.Failed(
                ErrorText(
                    "Couldn't reach your instance",
                    "Check that this phone is online and that the address is right, then try again.",
                    "network error talking to the instance: error sending request: dns error",
                ),
            ),
            null,
            SettingsActions(),
        )
    }

    @Test
    fun leftFaro() = both {
        SettingsScreen(
            "0.8.2-beta.1",
            LeaveUi.Done("Your allies were told, and Faro's device protection is off on this phone."),
            null,
            SettingsActions(),
        )
    }

    @Test
    fun notice() = both {
        NoticeScreen(
            listOf("Faro is on this phone. It reports to 2 allies: Sam and Alex. You can change them in the web app at any time."),
        ) {}
    }

    @Test
    fun reportReady() = both {
        ReportScreen(
            ReportUi.Ready(
                summary = "README.txt  412 B  what this is\nstatus.txt  300 B  what Faro shows\npermissions.txt  380 B  settings Faro depends on\nTaken out: 2 addresses, 1 name",
                fullText = "== permissions.txt ==\naccessibility service: on, connected\nVPN: none\n",
                fileName = "faro-report-20261212-101500Z.zip",
                showAll = true,
            ),
            ReportActions(),
        )
    }

    @Test
    fun reportBuilding() = both { ReportScreen(ReportUi.Building, ReportActions()) }
}
