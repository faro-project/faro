package org.faro_project.android.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import org.faro_project.android.ErrorText
import org.faro_project.android.R

/** Leave Faro, step by step (iOS LeaveViews). */
sealed class LeaveUi {
    data object Idle : LeaveUi()
    data object Confirming : LeaveUi()
    data object Working : LeaveUi()
    /** [body] says what happened to the goodbye. */
    data class Done(val body: String) : LeaveUi()
    data class Failed(val error: ErrorText) : LeaveUi()
}

class SettingsActions(
    val back: () -> Unit = {},
    val leave: () -> Unit = {},
    val confirmLeave: () -> Unit = {},
    val stay: () -> Unit = {},
    val licences: () -> Unit = {},
    val notices: () -> Unit = {},
    val report: () -> Unit = {},
)

/** Faro's settings: Leave Faro, and what Faro is made of (iOS SettingsView and LicencesView). */
@Composable
fun SettingsScreen(
    version: String,
    leave: LeaveUi,
    notices: String?,
    actions: SettingsActions,
) {
    FaroPage(title = stringResource(R.string.settings_title), onBack = actions.back.takeIf { leave !is LeaveUi.Done }) {
        when (leave) {
            is LeaveUi.Done -> {
                PageTitle(stringResource(R.string.leave_done_title))
                Notice(NoticeKind.OK, leave.body)
                Prose(stringResource(R.string.leave_done_uninstall))
                return@FaroPage
            }
            LeaveUi.Working -> {
                PageTitle(stringResource(R.string.leave_heading))
                Working(stringResource(R.string.leave_working))
                return@FaroPage
            }
            else -> Unit
        }
        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Eyebrow(stringResource(R.string.about_heading))
            PageTitle(stringResource(R.string.settings_title))
        }
        Prose(stringResource(R.string.about_body))
        FaroCard {
            Fact(stringResource(R.string.fact_version), version)
        }

        Eyebrow(stringResource(R.string.settings_report_heading))
        FaroCard {
            Prose(stringResource(R.string.settings_report_intro), small = true)
            FaroButton(stringResource(R.string.settings_report_button), actions.report, kind = ButtonKind.SECONDARY)
        }

        Eyebrow(stringResource(R.string.leave_heading))
        FaroCard {
            Prose(stringResource(R.string.leave_intro), small = true)
            if (leave is LeaveUi.Failed) {
                Notice(NoticeKind.ERROR, leave.error.body, detail = leave.error.detail, title = stringResource(R.string.leave_failed_title))
                Prose(stringResource(R.string.leave_failed_body), muted = true, small = true)
            }
            FaroButton(
                stringResource(if (leave is LeaveUi.Failed) R.string.enroll_try_again else R.string.leave_button),
                actions.leave,
                kind = ButtonKind.DANGER,
            )
        }

        Eyebrow(stringResource(R.string.about_licences_heading))
        FaroButton(stringResource(R.string.about_licences), actions.licences, kind = ButtonKind.SECONDARY)
        if (notices == null) {
            FaroButton(stringResource(R.string.about_notices), actions.notices, kind = ButtonKind.SECONDARY)
        } else {
            FaroCard {
                SelectionContainer {
                    Text(
                        notices,
                        style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Normal),
                        color = Faro.colors.muted,
                    )
                }
            }
        }
    }
    if (leave is LeaveUi.Confirming) {
        AlertDialog(
            onDismissRequest = actions.stay,
            title = { Text(stringResource(R.string.leave_confirm_title), style = MaterialTheme.typography.titleLarge) },
            text = { Text(stringResource(R.string.leave_confirm_message), style = MaterialTheme.typography.bodyMedium) },
            confirmButton = { LinkButton(stringResource(R.string.leave_confirm_yes), actions.confirmLeave, color = Faro.colors.danger) },
            dismissButton = { LinkButton(stringResource(R.string.leave_confirm_stay), actions.stay) },
            containerColor = Faro.colors.surface,
            shape = androidx.compose.foundation.shape.RoundedCornerShape(FaroDimens.radius),
        )
    }
}

/** A notice from Faro (`show_notice`), such as the monthly list of allies, with OK. */
@Composable
fun NoticeScreen(notices: List<String>, onOk: () -> Unit) {
    FaroPage(title = stringResource(R.string.notice_title)) {
        Eyebrow(stringResource(R.string.notice_eyebrow))
        notices.forEach { text ->
            FaroCard { Prose(text) }
        }
        FaroButton(stringResource(R.string.notice_ok), onOk)
    }
}
