package org.faro.android

import android.app.Activity
import android.app.AlertDialog
import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.view.View
import android.widget.Toast
import org.faro.core.ReachOutResult
import java.util.concurrent.Executors

/**
 * The launcher screen: what Faro is doing, and the fix for a problem. State only, like the desktop
 * status menu. Nothing here stops, pauses or hides monitoring.
 */
class StatusActivity : Activity() {
    private lateinit var screen: Screen
    private val worker = Executors.newSingleThreadExecutor { r -> Thread(r, "faro-status").apply { isDaemon = true } }

    private class Snapshot(
        val headline: String,
        val detail: String?,
        val enrolled: Boolean,
        /** Approved by the member: the phone can reach out for them. */
        val approved: Boolean,
        val coreProblem: String?,
        val setup: SetupState,
    )

    /** A reach out request is in flight (one tap, one request: it is never retried). */
    private var sending = false
    private var reachOutAnswer: ReachOutAnswer? = null
    private var confirm: AlertDialog? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        screen = Screen(this)
        screen.title(getString(R.string.status_loading))
        MonitorService.start(this)
    }

    override fun onResume() {
        super.onResume()
        refresh()
    }

    override fun onDestroy() {
        confirm?.dismiss()
        worker.shutdownNow()
        super.onDestroy()
    }

    private fun refresh() {
        worker.execute {
            val snapshot = try {
                val s = FaroCore.get(this).status()
                Snapshot(s.headline, s.detail, s.enrolled, s.active, s.problem, Permissions.state(this))
            } catch (e: Exception) {
                null
            }
            runOnUiThread { if (!isDestroyed) render(snapshot) }
        }
    }

    private fun render(s: Snapshot?) {
        screen.clear()
        if (s == null) {
            screen.title(getString(R.string.status_unavailable_title))
            screen.body(getString(R.string.status_unavailable_detail))
            addFooter()
            return
        }
        screen.title(s.headline)
        if (s.enrolled && s.approved) addReachOut()
        val fix = FixChooser.fixFor(s.enrolled, s.setup)
        screen.body(s.detail ?: s.coreProblem ?: getString(R.string.status_nothing_to_do))
        if (s.enrolled && s.coreProblem != null && s.detail != null) screen.body(s.coreProblem)

        when (fix) {
            Fix.Enroll -> screen.button(getString(R.string.status_enroll)) {
                startActivity(Intent(this, EnrollActivity::class.java))
            }
            is Fix.Setup -> {
                screen.body(SetupActions.problemText(this, fix.step))
                screen.button(SetupActions.fixLabel(this, fix.step)) { SetupActions.launch(this, fix.step) }
            }
            null -> Unit
        }

        if (NoticeStore.pending(this).isNotEmpty()) {
            screen.body(getString(R.string.status_unread_notice))
            screen.button(getString(R.string.status_read_notice)) {
                startActivity(Notifications.noticeIntent(this))
            }
        }
        addFooter()
    }

    private fun addReachOut() {
        screen.section(getString(R.string.reach_out_heading))
        screen.body(getString(R.string.reach_out_intro))
        val button = screen.button(getString(if (sending) R.string.reach_out_sending else R.string.reach_out_button)) {
            confirmReachOut()
        }
        button.isEnabled = !sending
        reachOutAnswer?.let { answer ->
            val message = ReachOutMessages.of(answer)
            val text = if (message.quantity) {
                resources.getQuantityString(message.resId, message.count, message.count)
            } else {
                getString(message.resId)
            }
            val result = screen.body(text)
            result.accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
            if (message.offerWebApp) {
                screen.body(getString(R.string.reach_out_sent_more))
                screen.button(getString(R.string.reach_out_open_web)) { openWebReachOut() }
            }
        }
    }

    /** An urgent alert must not go out on a stray tap: ask first. */
    private fun confirmReachOut() {
        if (sending) return
        confirm?.dismiss()
        confirm = AlertDialog.Builder(this)
            .setTitle(R.string.reach_out_confirm_title)
            .setMessage(R.string.reach_out_confirm_message)
            .setPositiveButton(R.string.reach_out_confirm_send) { _, _ -> sendReachOut() }
            .setNeutralButton(R.string.reach_out_confirm_choose) { _, _ -> openWebReachOut() }
            .setNegativeButton(R.string.reach_out_confirm_cancel, null)
            .show()
    }

    private fun sendReachOut() {
        if (sending) return
        sending = true
        reachOutAnswer = null
        refresh()
        worker.execute {
            // Once: no retry here or in the core, so a lost answer can't alert everyone twice.
            val answer = try {
                when (val r = FaroCore.get(this).reachOut()) {
                    is ReachOutResult.Sent -> ReachOutAnswer.Sent(r.recipients.toInt())
                    ReachOutResult.NoAllies -> ReachOutAnswer.NoAllies
                    ReachOutResult.TooMany -> ReachOutAnswer.TooMany
                    ReachOutResult.NotApproved -> ReachOutAnswer.NotApproved
                    ReachOutResult.NotAllowed -> ReachOutAnswer.NotAllowed
                    ReachOutResult.Unreachable -> ReachOutAnswer.Unreachable
                }
            } catch (e: Exception) {
                ReachOutAnswer.Unreachable
            }
            runOnUiThread {
                if (isDestroyed) return@runOnUiThread
                sending = false
                reachOutAnswer = answer
                refresh()
                val message = ReachOutMessages.of(answer)
                val text = if (message.quantity) {
                    resources.getQuantityString(message.resId, message.count, message.count)
                } else {
                    getString(message.resId)
                }
                // TalkBack: say the result even though focus stays on the button.
                window.decorView.announceForAccessibility(text)
            }
        }
    }

    /** The web app's Reach out dialog (choose who, write a message). Sends nothing from here. */
    private fun openWebReachOut() {
        worker.execute {
            val link = try {
                FaroCore.get(this).webReachOutLink()
            } catch (e: Exception) {
                null
            }
            runOnUiThread {
                if (isDestroyed) return@runOnUiThread
                try {
                    if (link == null) throw ActivityNotFoundException()
                    startActivity(Intent(Intent.ACTION_VIEW, Uri.parse(link)))
                } catch (e: ActivityNotFoundException) {
                    Toast.makeText(this, R.string.reach_out_no_browser, Toast.LENGTH_LONG).show()
                }
            }
        }
    }

    private fun addFooter() {
        screen.small(getString(R.string.status_state_only))
        screen.button(getString(R.string.status_about)) { startActivity(Intent(this, AboutActivity::class.java)) }
    }
}
