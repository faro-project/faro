package org.faro_project.android

import android.content.Intent
import android.os.Build
import android.os.Bundle
import android.view.HapticFeedbackConstants
import androidx.activity.ComponentActivity
import androidx.activity.compose.BackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import org.faro_project.android.ui.EnrollActions
import org.faro_project.android.ui.EnrollScreen
import org.faro_project.android.ui.EnrollUi
import org.faro_project.android.ui.FaroTheme
import org.faro_project.core.ApprovalState
import org.faro_project.core.EnrollPreview
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit

/**
 * Enrolls this phone: a `faro://enroll?...` link (tapped, or pasted with an address and code), the
 * instance's name for the member to confirm, the screen lock, then waiting for approval in the web app,
 * which needs the device's fingerprint compared only when the link carried no secret (PROTOCOL.md §5.3).
 * A QR code the web app shows can be scanned instead of pasting the link.
 *
 * The Rust core does the work (`preview_enrollment`, `enroll`, `poll_approval`); these calls use the
 * network, so they run on a worker thread.
 */
class EnrollActivity : ComponentActivity() {
    private val worker = Executors.newSingleThreadScheduledExecutor { r ->
        Thread(r, "faro-enroll").apply { isDaemon = true }
    }
    private var polling: ScheduledFuture<*>? = null
    private var ui by mutableStateOf<EnrollUi>(EnrollUi.Input())

    /** The link being enrolled with, once the member has pasted or opened one. */
    private var link: String? = null
    private var preview: EnrollPreview? = null

    /** The camera permission is asked for only when the member taps Scan the QR code. */
    private val cameraPermission = registerForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        ui = if (granted) {
            EnrollUi.Scanning
        } else {
            EnrollUi.Input(error = getString(R.string.enroll_scan_denied))
        }
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        val actions = EnrollActions(
            scan = { if (ui is EnrollUi.Input) cameraPermission.launch(android.Manifest.permission.CAMERA) },
            // Only a faro://enroll link enrolls: the same preview as a pasted link, which asks the
            // member to confirm the instance before anything is sent.
            scanned = { text ->
                runOnUiThread {
                    if (ui is EnrollUi.Scanning) {
                        val link = EnrollLink.fromQr(text)
                        // A tick in the hand: the code was read, before the screen changes.
                        if (link != null) window.decorView.performHapticFeedback(HapticFeedbackConstants.CONFIRM)
                        if (link != null) preview(link) else ui = EnrollUi.Input(error = getString(R.string.enroll_scan_not_faro))
                    }
                }
            },
            scanFailed = {
                runOnUiThread {
                    if (ui is EnrollUi.Scanning) ui = EnrollUi.Input(error = getString(R.string.enroll_scan_no_camera))
                }
            },
            link = { v -> (ui as? EnrollUi.Input)?.let { ui = it.copy(link = v, error = null) } },
            code = { v -> (ui as? EnrollUi.Input)?.let { ui = it.copy(code = v, error = null) } },
            submit = { submit() },
            confirm = { confirm() },
            cancel = { finish() },
            startOver = {
                polling?.cancel(false)
                ui = EnrollUi.Input()
            },
            setup = {
                startActivity(SetupActivity.intent(this))
                finish()
            },
        )
        setContent {
            FaroTheme {
                // Back from the camera is back to the link, not out of enrolling.
                BackHandler(enabled = ui is EnrollUi.Scanning) { actions.startOver() }
                EnrollScreen(ui, actions)
            }
        }
        intent?.data?.takeIf { it.scheme == "faro" }?.toString()?.let { preview(it) }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        intent.data?.takeIf { it.scheme == "faro" }?.toString()?.let {
            polling?.cancel(false)
            preview(it)
        }
    }

    override fun onDestroy() {
        polling?.cancel(false)
        worker.shutdownNow()
        super.onDestroy()
    }

    private fun submit() {
        val input = ui as? EnrollUi.Input ?: return
        when (val built = EnrollLink.build(input.link, input.code)) {
            is EnrollLink.Built.Link -> preview(built.link)
            EnrollLink.Built.NeedLink -> ui = input.copy(error = getString(R.string.enroll_need_link))
            EnrollLink.Built.NeedCode -> ui = input.copy(error = getString(R.string.enroll_need_code))
        }
    }

    private fun preview(link: String) {
        this.link = link
        ui = EnrollUi.Checking
        worker.execute {
            try {
                val p = FaroCore.get(this).previewEnrollment(link)
                runOnUiThread {
                    if (isDestroyed) return@runOnUiThread
                    preview = p
                    ui = EnrollUi.Confirm(p.instanceName, p.instanceUrl, p.memberFingerprint, !CredentialCheck.hasScreenLock(this))
                }
            } catch (e: Exception) {
                runOnUiThread { if (!isDestroyed) ui = EnrollUi.Failed(ErrorText.of(this, e)) }
            }
        }
    }

    /** The screen lock first: the person holding the phone is the one who owns it. */
    private fun confirm() {
        val p = preview ?: return
        CredentialCheck.confirm(
            this,
            getString(R.string.enroll_credential_title),
            getString(R.string.enroll_credential_subtitle, p.instanceName),
            onConfirmed = { enroll() },
            onCancelled = {},
        )
    }

    private fun enroll() {
        val link = link ?: return
        ui = EnrollUi.Enrolling
        val name = listOf(Build.MANUFACTURER, Build.MODEL).filter { it.isNotBlank() }.joinToString(" ")
        worker.execute {
            try {
                val device = FaroCore.get(this).enroll(link, name)
                Leaving.clear(this)
                MonitorService.start(this)
                runOnUiThread {
                    if (!isDestroyed) {
                        ui = EnrollUi.Waiting(device.deviceFingerprint, linkProofSent = device.linkProofSent)
                    }
                }
                startPolling()
            } catch (e: Exception) {
                runOnUiThread { if (!isDestroyed) ui = EnrollUi.Failed(ErrorText.of(this, e)) }
            }
        }
    }

    private fun startPolling() {
        polling?.cancel(false)
        var failures = 0
        polling = worker.scheduleWithFixedDelay({
            try {
                val core = FaroCore.get(this)
                when (core.pollApproval()) {
                    ApprovalState.ACTIVE -> {
                        polling?.cancel(false)
                        MonitorService.start(this)
                        runOnUiThread { if (!isDestroyed) ui = EnrollUi.Approved }
                    }
                    ApprovalState.REFUSED -> {
                        polling?.cancel(false)
                        runOnUiThread { if (!isDestroyed) ui = EnrollUi.Refused }
                    }
                    else -> {
                        failures = 0
                        val clock = core.status().clockWarning
                        runOnUiThread { waiting { it.copy(clock = clock, failing = null) } }
                    }
                }
            } catch (e: Exception) {
                // Try again at the next poll; the instance may be briefly unreachable. A failure
                // that lasts is shown, so waiting never looks like it works when it doesn't.
                failures++
                if (failures >= FAILURES_SHOWN) {
                    val text = ErrorText.of(this, e)
                    runOnUiThread { waiting { it.copy(failing = text) } }
                }
            }
        }, POLL_SECONDS, POLL_SECONDS, TimeUnit.SECONDS)
    }

    /** Changes the waiting screen, if it is still the one shown. */
    private fun waiting(change: (EnrollUi.Waiting) -> EnrollUi.Waiting) {
        if (isDestroyed) return
        (ui as? EnrollUi.Waiting)?.let { ui = change(it) }
    }

    private companion object {
        const val POLL_SECONDS = 3L
        /** About ten seconds of failed checks in a row. */
        const val FAILURES_SHOWN = 3
    }
}
