package org.faro_project.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import androidx.compose.ui.Modifier
import org.faro_project.android.R

/** What the status screen shows. Built from the core's status and the phone's permissions. */
data class StatusUi(
    val headline: String,
    val detail: String?,
    /** The core's problem text, when it says more than [detail]. */
    val problem: String?,
    val enrolled: Boolean,
    /** Approved by the member: the phone can reach out for them. */
    val approved: Boolean,
    /** Everything is on and working: the headline reads as good news. */
    val healthy: Boolean,
    /** Not enrolled: the Enroll button. */
    val offerEnroll: Boolean,
    /** The first thing setup still needs, if any. */
    val fix: FixUi? = null,
    /** What Faro needs on this phone, once it is enrolled. */
    val protection: List<ProtectionRow> = emptyList(),
    val reachOut: ReachOutUi? = null,
    val unreadNotice: Boolean = false,
)

data class FixUi(val text: String, val label: String)

data class ProtectionRow(val title: String, val on: Boolean, val detail: String)

data class ReachOutUi(
    val sending: Boolean,
    /** The answer to the last tap, if any. */
    val answer: String? = null,
    val answerOk: Boolean = false,
    val offerWeb: Boolean = false,
    /** The confirmation is open. */
    val confirming: Boolean = false,
)

class StatusActions(
    val enroll: () -> Unit = {},
    val fix: () -> Unit = {},
    val reachOut: () -> Unit = {},
    val confirmReachOut: () -> Unit = {},
    val chooseOnWeb: () -> Unit = {},
    val cancelReachOut: () -> Unit = {},
    val openWeb: () -> Unit = {},
    val readNotice: () -> Unit = {},
    val settings: () -> Unit = {},
)

/** The launcher screen: what Faro is doing, and the fix for a problem. Nothing here stops monitoring. */
@Composable
fun StatusScreen(ui: StatusUi?, actions: StatusActions) {
    FaroPage(title = stringResource(R.string.app_name)) {
        if (ui == null) {
            PageTitle(stringResource(R.string.status_unavailable_title))
            Prose(stringResource(R.string.status_unavailable_detail), muted = true)
            Footer(actions)
            return@FaroPage
        }
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Eyebrow(stringResource(R.string.status_this_phone))
            PageTitle(ui.headline)
            ui.detail?.let { Prose(it, muted = true) }
        }
        ui.problem?.let { Notice(NoticeKind.WARN, it) }
        if (ui.offerEnroll) FaroButton(stringResource(R.string.status_enroll), actions.enroll)
        ui.fix?.let {
            Notice(NoticeKind.WARN, it.text)
            FaroButton(it.label, actions.fix)
        }
        if (ui.healthy && ui.fix == null) Notice(NoticeKind.OK, stringResource(R.string.status_nothing_to_do))

        if (ui.protection.isNotEmpty()) {
            Eyebrow(stringResource(R.string.status_protection))
            FaroCard {
                ui.protection.forEachIndexed { i, row ->
                    if (i > 0) RowDivider()
                    StatusRow(row.title, row.detail, row.on)
                }
            }
            Prose(stringResource(R.string.status_protection_footer), muted = true, small = true)
        }

        ui.reachOut?.let { ReachOut(it, actions) }

        if (ui.unreadNotice) {
            Notice(NoticeKind.INFO, stringResource(R.string.status_unread_notice))
            FaroButton(stringResource(R.string.status_read_notice), actions.readNotice, kind = ButtonKind.SECONDARY)
        }
        Footer(actions)
    }
}

@Composable
private fun ReachOut(r: ReachOutUi, actions: StatusActions) {
    Eyebrow(stringResource(R.string.reach_out_heading))
    FaroCard {
        Prose(stringResource(R.string.reach_out_intro), muted = true, small = true)
        FaroButton(
            stringResource(if (r.sending) R.string.reach_out_sending else R.string.reach_out_button),
            actions.reachOut,
            enabled = !r.sending,
            busy = r.sending,
        )
        r.answer?.let {
            Column(Modifier.semantics { liveRegion = LiveRegionMode.Polite }) {
                Notice(if (r.answerOk) NoticeKind.OK else NoticeKind.WARN, it)
            }
        }
        if (r.offerWeb) {
            Prose(stringResource(R.string.reach_out_sent_more), muted = true, small = true)
            LinkButton(stringResource(R.string.reach_out_open_web), actions.openWeb)
        }
    }
    if (r.confirming) {
        AlertDialog(
            onDismissRequest = actions.cancelReachOut,
            title = { Text(stringResource(R.string.reach_out_confirm_title), style = MaterialTheme.typography.titleLarge) },
            text = { Text(stringResource(R.string.reach_out_confirm_message), style = MaterialTheme.typography.bodyMedium) },
            confirmButton = {
                Column(horizontalAlignment = androidx.compose.ui.Alignment.End) {
                    LinkButton(stringResource(R.string.reach_out_confirm_send), actions.confirmReachOut)
                    LinkButton(stringResource(R.string.reach_out_confirm_choose), actions.chooseOnWeb)
                    LinkButton(stringResource(R.string.reach_out_confirm_cancel), actions.cancelReachOut, color = Faro.colors.muted)
                }
            },
            containerColor = Faro.colors.surface,
            shape = androidx.compose.foundation.shape.RoundedCornerShape(FaroDimens.radius),
        )
    }
}

@Composable
private fun Footer(actions: StatusActions) {
    Eyebrow(stringResource(R.string.app_name))
    FaroButton(stringResource(R.string.settings_title), actions.settings, kind = ButtonKind.SECONDARY)
    Prose(stringResource(R.string.status_state_only), muted = true, small = true)
}
