package org.faro_project.android

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.res.stringResource
import org.faro_project.android.ui.FaroPage
import org.faro_project.android.ui.FaroTheme
import org.faro_project.android.ui.ProtectionRow
import org.faro_project.android.ui.ReachOutUi
import org.faro_project.android.ui.StatusActions
import org.faro_project.android.ui.StatusScreen
import org.faro_project.android.ui.StatusUi
import org.faro_project.android.ui.Working
import org.faro_project.core.AndroidStatus
import org.faro_project.core.ReachOutResult
import java.util.concurrent.Executors

/**
 * The launcher screen: what Faro is doing, and the fix for a problem. State only, like the desktop
 * status menu. Nothing here stops, pauses or hides monitoring.
 */
class StatusActivity : ComponentActivity() {
    private val worker = Executors.newSingleThreadExecutor { r -> Thread(r, "faro-status").apply { isDaemon = true } }

    /** Null until the first status arrives; then [ui] (null if the core couldn't be read). */
    private var loaded by mutableStateOf(false)
    private var ui by mutableStateOf<StatusUi?>(null)
    private var fix: Fix? = null

    /** A reach out request is in flight (one tap, one request: it is never retried). */
    private var sending by mutableStateOf(false)
    private var confirming by mutableStateOf(false)
    private var answer by mutableStateOf<ReachOutAnswer?>(null)
    private val vpnConsent = SetupActions.vpnConsent(this) { refresh() }

    override fun onCreate(savedInstanceState: Bundle?) {
        enableEdgeToEdge()
        super.onCreate(savedInstanceState)
        val actions = StatusActions(
            enroll = { startActivity(Intent(this, EnrollActivity::class.java)) },
            fix = { (fix as? Fix.Setup)?.let { SetupActions.launch(this, it.step, vpnConsent) } },
            reachOut = { if (!sending) confirming = true },
            confirmReachOut = { confirming = false; sendReachOut() },
            chooseOnWeb = { confirming = false; openWebReachOut() },
            cancelReachOut = { confirming = false },
            openWeb = { openWebReachOut() },
            readNotice = { startActivity(Notifications.noticeIntent(this)) },
            settings = { startActivity(Intent(this, SettingsActivity::class.java)) },
        )
        setContent {
            FaroTheme {
                if (!loaded) {
                    FaroPage(stringResource(R.string.app_name)) { Working(stringResource(R.string.status_loading)) }
                } else {
                    StatusScreen(ui?.withReachOut(), actions)
                }
            }
        }
        MonitorService.start(this)
    }

    override fun onResume() {
        super.onResume()
        refresh()
    }

    override fun onDestroy() {
        worker.shutdownNow()
        super.onDestroy()
    }

    private fun StatusUi.withReachOut(): StatusUi {
        if (reachOut == null) return this
        val message = answer?.let { ReachOutMessages.of(it) }
        val text = message?.let {
            if (it.quantity) resources.getQuantityString(it.resId, it.count, it.count) else getString(it.resId)
        }
        return copy(
            reachOut = ReachOutUi(
                sending = sending,
                answer = text,
                answerOk = answer is ReachOutAnswer.Sent,
                offerWeb = message?.offerWebApp == true,
                confirming = confirming,
            ),
        )
    }

    private fun refresh() {
        worker.execute {
            val built = try {
                val core = FaroCore.get(this)
                val s = core.status()
                build(s, Permissions.state(this), core.blockFilter().listVersion?.toLong())
            } catch (e: Exception) {
                null
            }
            runOnUiThread {
                if (isDestroyed) return@runOnUiThread
                fix = built?.second
                ui = built?.first
                loaded = true
            }
        }
    }

    private fun build(s: AndroidStatus, setup: SetupState, list: Long?): Pair<StatusUi, Fix?> {
        val fix = FixChooser.fixFor(s.enrolled, setup)
        val step = (fix as? Fix.Setup)?.step
        val ui = StatusUi(
            headline = s.headline,
            detail = s.detail,
            problem = s.clockWarning,
            enrolled = s.enrolled,
            approved = s.active,
            healthy = s.enrolled && s.active && s.problem == null && s.detail == null && s.clockWarning == null && step == null,
            offerEnroll = fix == Fix.Enroll,
            fix = step?.let { org.faro_project.android.ui.FixUi(SetupActions.problemText(this, it), SetupActions.fixLabel(this, it)) },
            protection = if (s.enrolled) protection(setup, list) else emptyList(),
            reachOut = if (s.enrolled && s.active) ReachOutUi(sending = false) else null,
            unreadNotice = NoticeStore.pending(this).isNotEmpty(),
        )
        return ui to fix
    }

    private fun protection(p: SetupState, list: Long?) = listOf(
        ProtectionRow(
            getString(R.string.protection_accessibility),
            p.accessibility,
            getString(if (p.accessibility) R.string.protection_accessibility_on else R.string.protection_accessibility_off),
        ),
        ProtectionRow(
            getString(R.string.protection_admin),
            p.deviceAdmin,
            getString(if (p.deviceAdmin) R.string.protection_admin_on else R.string.protection_admin_off),
        ),
        ProtectionRow(
            getString(R.string.protection_notifications),
            p.notifications,
            getString(if (p.notifications) R.string.protection_notifications_on else R.string.protection_notifications_off),
        ),
        ProtectionRow(
            getString(R.string.protection_battery),
            p.batteryExempt,
            getString(if (p.batteryExempt) R.string.protection_battery_on else R.string.protection_battery_off),
        ),
        webFilterRow(p, list),
        blockScreenRow(p, list),
    )

    /** The web filter as it is now, not only whether the VPN was allowed (WebFilterState). */
    private fun webFilterRow(p: SetupState, list: Long?): ProtectionRow {
        val state = WebFilterState.filter(
            WebFilterState.Facts(
                consent = p.vpn,
                tunnelUp = VpnWatch.isUp,
                lockdown = p.vpnLockdown,
                privateDnsProvider = VpnWatch.snapshot(this).privateDnsProvider,
                coreList = list,
                appliedList = VpnWatch.appliedList,
                refused = VpnWatch.appliedRefused,
            ),
        )
        val detail = when (state) {
            WebFilterState.Filter.NO_CONSENT -> R.string.protection_vpn_off
            WebFilterState.Filter.LOCKDOWN -> R.string.protection_vpn_lockdown
            WebFilterState.Filter.NOT_CONNECTED -> R.string.protection_vpn_not_connected
            WebFilterState.Filter.PRIVATE_DNS -> R.string.protection_vpn_private_dns
            WebFilterState.Filter.NO_LIST -> R.string.protection_vpn_no_list
            WebFilterState.Filter.NOT_APPLIED -> R.string.protection_vpn_not_applied
            WebFilterState.Filter.REFUSED -> R.string.protection_vpn_refused
            WebFilterState.Filter.ON -> R.string.protection_vpn_on
        }
        return ProtectionRow(getString(R.string.protection_vpn), state.on, getString(detail))
    }

    /** Layer 2: the "Blocked by Faro" page over a blocked website in a browser. */
    private fun blockScreenRow(p: SetupState, list: Long?): ProtectionRow {
        val state = WebFilterState.screen(p.accessibility, list)
        val detail = when (state) {
            WebFilterState.Screen.OFF -> R.string.protection_block_screen_off
            WebFilterState.Screen.NO_LIST -> R.string.protection_block_screen_no_list
            WebFilterState.Screen.ON -> R.string.protection_block_screen_on
        }
        return ProtectionRow(getString(R.string.protection_block_screen), state.on, getString(detail))
    }

    private fun sendReachOut() {
        if (sending) return
        sending = true
        answer = null
        worker.execute {
            // Once: no retry here or in the core, so a lost answer can't alert everyone twice.
            val result = try {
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
                answer = result
                val message = ReachOutMessages.of(result)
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
}
