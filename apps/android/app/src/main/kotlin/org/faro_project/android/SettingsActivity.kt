package org.faro_project.android

import android.content.ActivityNotFoundException
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import org.faro_project.android.ui.FaroTheme
import org.faro_project.android.ui.LeaveUi
import org.faro_project.android.ui.SettingsActions
import org.faro_project.android.ui.SettingsScreen
import java.util.concurrent.Executors

/**
 * Faro's settings (iOS SettingsView): Leave Faro, the version, and the licences of what Faro is made
 * of. Leaving tells the allies first, and never happens on one tap.
 */
class SettingsActivity : ComponentActivity() {
    private val worker = Executors.newSingleThreadExecutor { r -> Thread(r, "faro-settings").apply { isDaemon = true } }
    private var leave by mutableStateOf<LeaveUi>(LeaveUi.Idle)
    private var notices by mutableStateOf<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        val version = BuildConfigVersion.name(this)
        val actions = SettingsActions(
            back = { finish() },
            leave = { leave = LeaveUi.Confirming },
            confirmLeave = { leaveNow() },
            stay = { leave = LeaveUi.Idle },
            report = { startActivity(Intent(this, ReportActivity::class.java)) },
            licences = {
                try {
                    startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(getString(R.string.about_licences_url))))
                } catch (_: ActivityNotFoundException) {
                    // No browser installed: nothing to open.
                }
            },
            // ONNX Runtime's licence and notices, the model's, the domain list's and Fira Code's.
            notices = { notices = NoticeAssets.text(this).ifEmpty { getString(R.string.about_no_notices) } },
        )
        setContent { FaroTheme { SettingsScreen(version, leave, notices, actions) } }
    }

    override fun onDestroy() {
        worker.shutdownNow()
        super.onDestroy()
    }

    private fun leaveNow() {
        leave = LeaveUi.Working
        worker.execute {
            val result = Leaving.leave(this)
            runOnUiThread {
                if (isDestroyed) return@runOnUiThread
                leave = when (result) {
                    is Leaving.Result.Left -> {
                        stopService(Intent(this, MonitorService::class.java))
                        LeaveUi.Done(getString(LeaveText.body(result.outcome)))
                    }
                    is Leaving.Result.NotNow -> LeaveUi.Failed(result.error)
                }
            }
        }
    }
}

/** The app's version name, from the package (BuildConfig is off to keep the build simple). */
object BuildConfigVersion {
    fun name(context: Context): String = try {
        context.packageManager.getPackageInfo(context.packageName, 0).versionName ?: "?"
    } catch (_: PackageManager.NameNotFoundException) {
        "?"
    }
}
