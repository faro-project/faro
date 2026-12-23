package org.faro_project.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.unit.dp
import org.faro_project.android.ErrorText
import org.faro_project.android.QrScannerView
import org.faro_project.android.R

/**
 * Where enrollment is, one screen per step as on the iPhone: the link, the instance to confirm,
 * waiting for approval in the web app, and then setup (SetupScreen) on the same progress bar.
 */
sealed class EnrollUi {
    data class Input(val link: String = "", val code: String = "", val error: String? = null) : EnrollUi()
    /** The camera is open, looking for the enrollment QR code. */
    data object Scanning : EnrollUi()
    data object Checking : EnrollUi()
    data class Confirm(
        val instanceName: String,
        val instanceUrl: String,
        val memberFingerprint: String?,
        val noScreenLock: Boolean,
    ) : EnrollUi()
    data object Enrolling : EnrollUi()
    data class Waiting(
        val fingerprint: String,
        /** The core's words when this phone's clock is far off the instance's (it keeps working). */
        val clock: String? = null,
        /** Several checks in a row failed: the last one's error. Checking goes on. */
        val failing: ErrorText? = null,
        /** The link carried a secret: the web app approves the phone without a comparison. */
        val linkProofSent: Boolean = false,
    ) : EnrollUi()
    data object Approved : EnrollUi()
    data object Refused : EnrollUi()
    data class Failed(val error: ErrorText) : EnrollUi()
}

class EnrollActions(
    val scan: () -> Unit = {},
    val scanned: (String) -> Unit = {},
    val scanFailed: () -> Unit = {},
    val link: (String) -> Unit = {},
    val code: (String) -> Unit = {},
    val submit: () -> Unit = {},
    val confirm: () -> Unit = {},
    val cancel: () -> Unit = {},
    val startOver: () -> Unit = {},
    val setup: () -> Unit = {},
)

/** The steps a person sees from the link to the end of setup (enrolling shows as confirming). */
const val ONBOARDING_STEPS = 8

@Composable
fun StepLabel(index: Int) = stringResource(R.string.step_label, index + 1, ONBOARDING_STEPS)

/** A page of the flow: the progress bar, the title, then the step's content. */
@Composable
fun StepPage(title: String, index: Int, onBack: (() -> Unit)? = null, content: @Composable () -> Unit) {
    FaroPage(title = stringResource(R.string.enroll_title), onBack = onBack) {
        Column(verticalArrangement = Arrangement.spacedBy(14.dp)) {
            StepProgress(index, ONBOARDING_STEPS, StepLabel(index))
            PageTitle(title)
        }
        content()
    }
}

/** [camera] draws the scanner's picture; the screenshot tests, which have no camera, give a still. */
@Composable
fun EnrollScreen(
    ui: EnrollUi,
    actions: EnrollActions,
    camera: @Composable (Modifier) -> Unit = { QrScannerView(it, onLink = actions.scanned, onError = actions.scanFailed) },
) {
    when (ui) {
        is EnrollUi.Input -> StepPage(stringResource(R.string.enroll_link_title), 0, onBack = actions.cancel) {
            Prose(stringResource(R.string.enroll_intro))
            ui.error?.let { Notice(NoticeKind.ERROR, it) }
            FaroTextField(
                ui.link,
                actions.link,
                label = stringResource(R.string.enroll_link_label),
                placeholder = stringResource(R.string.enroll_link_hint),
                url = true,
            )
            FaroTextField(
                ui.code,
                actions.code,
                label = stringResource(R.string.enroll_code_label),
                placeholder = stringResource(R.string.enroll_code_hint),
                capitals = true,
            )
            FaroButton(stringResource(R.string.enroll_continue), actions.submit, enabled = ui.link.isNotBlank())
            FaroButton(stringResource(R.string.enroll_scan), actions.scan, kind = ButtonKind.SECONDARY)
        }
        EnrollUi.Scanning -> ScanScreen(onBack = actions.startOver, camera = camera)
        EnrollUi.Checking -> StepPage(stringResource(R.string.enroll_confirm_heading), 1) {
            Working(stringResource(R.string.enroll_checking))
        }
        is EnrollUi.Confirm -> StepPage(stringResource(R.string.enroll_confirm_heading), 1, onBack = actions.startOver) {
            FaroCard {
                Fact(stringResource(R.string.fact_name), ui.instanceName)
                RowDivider()
                Fact(stringResource(R.string.fact_address), ui.instanceUrl)
            }
            Prose(stringResource(R.string.enroll_confirm_body))
            if (ui.memberFingerprint != null) {
                CodeBox(ui.memberFingerprint, label = stringResource(R.string.enroll_member_fingerprint))
                Prose(stringResource(R.string.enroll_member_fingerprint_hint), muted = true, small = true)
            } else {
                Notice(NoticeKind.INFO, stringResource(R.string.enroll_no_member_key))
            }
            if (ui.noScreenLock) Notice(NoticeKind.WARN, stringResource(R.string.enroll_no_screen_lock))
            FaroButton(stringResource(R.string.enroll_confirm_yes), actions.confirm)
            LinkButton(stringResource(R.string.enroll_use_another_link), actions.startOver)
        }
        EnrollUi.Enrolling -> StepPage(stringResource(R.string.enroll_confirm_heading), 1) {
            Working(stringResource(R.string.enroll_enrolling))
        }
        is EnrollUi.Waiting -> StepPage(
            stringResource(if (ui.linkProofSent) R.string.enroll_waiting_proof_title else R.string.enroll_waiting_title),
            2,
        ) {
            Prose(stringResource(if (ui.linkProofSent) R.string.enroll_waiting_proof_body else R.string.enroll_waiting_body))
            ui.clock?.let { Notice(NoticeKind.WARN, it) }
            ui.failing?.let { Notice(NoticeKind.WARN, it.body, detail = it.detail, title = it.title) }
            CodeBox(ui.fingerprint, label = stringResource(R.string.enroll_fingerprint_label))
            Prose(
                stringResource(if (ui.linkProofSent) R.string.enroll_waiting_proof_compare else R.string.enroll_waiting_compare),
                muted = true,
                small = true,
            )
            Working(stringResource(R.string.enroll_waiting_checking))
        }
        EnrollUi.Approved -> StepPage(stringResource(R.string.enroll_approved_title), 3) {
            Notice(NoticeKind.OK, stringResource(R.string.enroll_approved_notice))
            Prose(stringResource(R.string.enroll_approved_body))
            FaroButton(stringResource(R.string.enroll_continue_setup), actions.setup)
        }
        EnrollUi.Refused -> StepPage(stringResource(R.string.enroll_refused_title), 2) {
            Notice(NoticeKind.WARN, stringResource(R.string.enroll_refused_body))
            FaroButton(stringResource(R.string.enroll_try_again), actions.startOver)
        }
        is EnrollUi.Failed -> StepPage(stringResource(R.string.enroll_link_title), 0, onBack = actions.cancel) {
            Notice(NoticeKind.ERROR, ui.error.body, detail = ui.error.detail, title = ui.error.title)
            FaroButton(stringResource(R.string.enroll_try_again), actions.startOver)
        }
    }
}
