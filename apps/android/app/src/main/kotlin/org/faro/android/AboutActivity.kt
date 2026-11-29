package org.faro.android

import android.app.Activity
import android.app.AlertDialog
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import java.util.concurrent.Executors

/** The version, what Faro is, and a link to the licences and the source. */
class AboutActivity : Activity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val screen = Screen(this)
        screen.title(getString(R.string.about_title))
        screen.small(getString(R.string.about_version, BuildConfigVersion.name(this)))
        screen.body(getString(R.string.about_body))
        screen.button(getString(R.string.about_licences)) {
            try {
                startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(getString(R.string.about_licences_url))))
            } catch (_: android.content.ActivityNotFoundException) {
                // No browser installed: nothing to open.
            }
        }
        addLeave(screen)
        // ONNX Runtime's licence and notices, and the image model's, when the build packaged them.
        val notices = NoticeAssets.text(this)
        if (notices.isNotEmpty()) {
            var shown = false
            screen.button(getString(R.string.about_notices)) {
                if (!shown) {
                    shown = true
                    screen.small(notices)
                }
            }
        }
    }
}

/** Leave Faro: confirm, tell the allies, give up device protection, then say what happened. */
private fun AboutActivity.addLeave(screen: Screen) {
    screen.section(getString(R.string.leave_heading))
    screen.body(getString(R.string.leave_intro))
    screen.button(getString(R.string.leave_button)) {
        AlertDialog.Builder(this)
            .setTitle(R.string.leave_confirm_title)
            .setMessage(R.string.leave_confirm_message)
            .setPositiveButton(R.string.leave_confirm_yes) { _, _ ->
                screen.clear()
                screen.title(getString(R.string.leave_working))
                Executors.newSingleThreadExecutor().execute {
                    val result = Leaving.leave(this)
                    runOnUiThread {
                        if (isDestroyed) return@runOnUiThread
                        screen.clear()
                        when (result) {
                            is Leaving.Result.Left -> {
                                screen.title(getString(R.string.leave_done_title))
                                screen.body(getString(LeaveText.body(result.outcome)))
                                screen.body(getString(R.string.leave_done_uninstall))
                            }
                            is Leaving.Result.NotNow -> {
                                screen.title(getString(R.string.leave_failed_title))
                                screen.body(result.error.toString())
                                result.error.detail?.let { screen.small(it) }
                                screen.body(getString(R.string.leave_failed_body))
                            }
                        }
                    }
                }
            }
            .setNegativeButton(R.string.leave_confirm_stay, null)
            .show()
    }
}

/** The app's version name, from the package (BuildConfig is off to keep the build simple). */
object BuildConfigVersion {
    fun name(context: android.content.Context): String = try {
        context.packageManager.getPackageInfo(context.packageName, 0).versionName ?: "?"
    } catch (_: android.content.pm.PackageManager.NameNotFoundException) {
        "?"
    }
}
