package org.faro_project.android.ui

import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import org.faro_project.android.R
import org.faro_project.android.SetupStep

class SetupStepActions(
    val primary: () -> Unit = {},
    val secondary: () -> Unit = {},
    val done: () -> Unit = {},
)

/** One missing permission at a time, with what it is for. Each step only turns something on. */
@Composable
fun SetupScreen(step: SetupStep?, actions: SetupStepActions) {
    if (step == null) {
        StepPage(stringResource(R.string.setup_done_title), ONBOARDING_STEPS - 1) {
            Notice(NoticeKind.OK, stringResource(R.string.setup_done_notice))
            Prose(stringResource(R.string.setup_done_body))
            FaroButton(stringResource(R.string.setup_done_button), actions.done)
        }
        return
    }
    // The setup steps follow the link, the instance and the approval (3 steps). Turning lockdown off
    // is part of the VPN's step.
    val index = 3 + minOf(step.ordinal, SetupStep.VPN.ordinal)
    when (step) {
        SetupStep.NOTIFICATIONS -> StepPage(stringResource(R.string.setup_notifications_title), index) {
            Prose(stringResource(R.string.setup_notifications_body))
            FaroButton(stringResource(R.string.setup_notifications_button), actions.primary)
            LinkButton(stringResource(R.string.setup_notifications_settings), actions.secondary)
        }
        SetupStep.ACCESSIBILITY -> StepPage(stringResource(R.string.setup_accessibility_title), index) {
            Prose(stringResource(R.string.setup_accessibility_body))
            Subheading(stringResource(R.string.setup_accessibility_restricted_title))
            Prose(stringResource(R.string.setup_accessibility_restricted_body))
            FaroButton(stringResource(R.string.setup_accessibility_settings), actions.primary)
            FaroButton(stringResource(R.string.setup_accessibility_app_info), actions.secondary, kind = ButtonKind.SECONDARY)
        }
        SetupStep.DEVICE_ADMIN -> StepPage(stringResource(R.string.setup_admin_title), index) {
            Prose(stringResource(R.string.setup_admin_body))
            Notice(NoticeKind.INFO, stringResource(R.string.setup_admin_notice))
            FaroButton(stringResource(R.string.setup_admin_button), actions.primary)
        }
        SetupStep.BATTERY -> StepPage(stringResource(R.string.setup_battery_title), index) {
            Prose(stringResource(R.string.setup_battery_body))
            FaroButton(stringResource(R.string.setup_battery_button), actions.primary)
        }
        SetupStep.VPN -> StepPage(stringResource(R.string.setup_vpn_title), index) {
            Prose(stringResource(R.string.setup_vpn_body))
            Notice(NoticeKind.INFO, stringResource(R.string.setup_vpn_notice))
            FaroButton(stringResource(R.string.setup_vpn_button), actions.primary)
            Prose(stringResource(R.string.setup_vpn_always_on), muted = true, small = true)
            FaroButton(stringResource(R.string.setup_vpn_settings), actions.secondary, kind = ButtonKind.SECONDARY)
        }
        SetupStep.VPN_LOCKDOWN -> StepPage(stringResource(R.string.setup_lockdown_title), index) {
            Prose(stringResource(R.string.setup_lockdown_body))
            Notice(NoticeKind.WARN, stringResource(R.string.setup_lockdown_notice))
            FaroButton(stringResource(R.string.setup_vpn_settings), actions.primary)
        }
    }
}
