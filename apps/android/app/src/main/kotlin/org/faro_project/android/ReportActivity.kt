package org.faro_project.android

import android.content.ActivityNotFoundException
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import org.faro_project.android.ui.FaroTheme
import org.faro_project.android.ui.ReportActions
import org.faro_project.android.ui.ReportScreen
import org.faro_project.android.ui.ReportUi
import org.faro_project.core.ProblemReport
import java.io.File
import java.util.concurrent.Executors

/**
 * Report a problem (PARITY.md §6): shows what a report would hold, builds nothing on disk, and
 * writes the zip only when the member chooses to share it. Faro never sends it: the member picks
 * where it goes in the system share sheet.
 */
class ReportActivity : ComponentActivity() {
    private val worker = Executors.newSingleThreadExecutor { r -> Thread(r, "faro-report").apply { isDaemon = true } }
    private var ui by mutableStateOf<ReportUi>(ReportUi.Building)
    private var report: ProblemReport? = null

    /** The file handed to the share sheet; removed when the member comes back. */
    private var shared: File? = null
    private var sharing = false

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        val actions = ReportActions(
            back = { finish() },
            showEverything = { (ui as? ReportUi.Ready)?.let { ui = it.copy(showAll = !it.showAll) } },
            share = { share() },
            retry = { build() },
        )
        setContent { FaroTheme { ReportScreen(ui, actions) } }
        build()
    }

    override fun onResume() {
        super.onResume()
        // The share sheet is closed: the file has done its job.
        if (sharing) {
            sharing = false
            val f = shared
            shared = null
            worker.execute { f?.delete() }
        }
    }

    override fun onDestroy() {
        worker.shutdownNow()
        super.onDestroy()
    }

    private fun build() {
        ui = ReportUi.Building
        worker.execute {
            val result = try {
                val built = FaroCore.get(this).problemReport(ReportFactsGatherer.gather(this))
                report = built
                ReportUi.Ready(built.summary, built.fullText, built.fileName, showAll = false)
            } catch (e: Exception) {
                ReportUi.Failed(ErrorText.of(this, e))
            }
            runOnUiThread { if (!isDestroyed) ui = result }
        }
    }

    private fun share() {
        val built = report ?: return
        val current = ui as? ReportUi.Ready ?: return
        if (current.sharing) return
        ui = current.copy(sharing = true, shareFailed = false)
        worker.execute {
            val file = try {
                ReportFiles.write(this, built)
            } catch (e: Exception) {
                null
            }
            runOnUiThread {
                if (isDestroyed) return@runOnUiThread
                val now = ui as? ReportUi.Ready ?: return@runOnUiThread
                if (file == null) {
                    ui = now.copy(sharing = false, shareFailed = true)
                    return@runOnUiThread
                }
                try {
                    shared = file
                    sharing = true
                    startActivity(ReportFiles.shareIntent(this, file, getString(R.string.report_share_title)))
                    ui = now.copy(sharing = false, shareFailed = false)
                } catch (e: ActivityNotFoundException) {
                    sharing = false
                    shared = null
                    worker.execute { file.delete() }
                    ui = now.copy(sharing = false, shareFailed = true)
                }
            }
        }
    }
}
