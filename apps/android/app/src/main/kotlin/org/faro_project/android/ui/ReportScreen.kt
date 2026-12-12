package org.faro_project.android.ui

import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.font.FontWeight
import org.faro_project.android.ErrorText
import org.faro_project.android.R

/** The problem report screen's state (iOS has the same screen, PARITY.md §6.1). */
sealed class ReportUi {
    data object Building : ReportUi()
    data class Failed(val error: ErrorText) : ReportUi()

    /** [summary] lists the files; [fullText] is everything that would be sent. */
    data class Ready(
        val summary: String,
        val fullText: String,
        val fileName: String,
        val showAll: Boolean,
        val sharing: Boolean = false,
        val shareFailed: Boolean = false,
    ) : ReportUi()
}

class ReportActions(
    val back: () -> Unit = {},
    val showEverything: () -> Unit = {},
    val share: () -> Unit = {},
    val retry: () -> Unit = {},
)

/** What a report holds, shown before anything is written, with Show everything and Save and share. */
@Composable
fun ReportScreen(ui: ReportUi, actions: ReportActions) {
    FaroPage(title = stringResource(R.string.report_title), onBack = actions.back) {
        Eyebrow(stringResource(R.string.report_eyebrow))
        PageTitle(stringResource(R.string.report_title))
        when (ui) {
            ReportUi.Building -> Working(stringResource(R.string.report_building))
            is ReportUi.Failed -> {
                Notice(NoticeKind.ERROR, ui.error.body, detail = ui.error.detail, title = stringResource(R.string.report_failed_title))
                FaroButton(stringResource(R.string.enroll_try_again), actions.retry, kind = ButtonKind.SECONDARY)
            }
            is ReportUi.Ready -> {
                Prose(stringResource(R.string.report_intro))
                FaroCard {
                    SelectionContainer { Mono(ui.summary) }
                }
                if (ui.showAll) {
                    Eyebrow(stringResource(R.string.report_everything))
                    FaroCard {
                        SelectionContainer { Mono(ui.fullText) }
                    }
                }
                FaroButton(
                    stringResource(if (ui.showAll) R.string.report_hide_everything else R.string.report_show_everything),
                    actions.showEverything,
                    kind = ButtonKind.SECONDARY,
                )
                if (ui.shareFailed) {
                    Notice(NoticeKind.ERROR, stringResource(R.string.report_share_failed))
                }
                FaroButton(
                    stringResource(R.string.report_share),
                    actions.share,
                    enabled = !ui.sharing,
                    busy = ui.sharing,
                )
                Prose(stringResource(R.string.report_share_note, ui.fileName), muted = true, small = true)
            }
        }
    }
}

@Composable
private fun Mono(text: String) {
    Text(
        text,
        style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Normal),
        color = Faro.colors.text,
    )
}
