package org.faro_project.android

import android.accessibilityservice.AccessibilityService
import android.content.res.Configuration
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import androidx.compose.ui.graphics.toArgb
import androidx.core.content.res.ResourcesCompat
import org.faro_project.android.ui.DarkColors
import org.faro_project.android.ui.FaroColors
import org.faro_project.android.ui.LightColors
import java.util.concurrent.Executors

/**
 * Layer 2 of website blocking (docs/BLOCKING.md §9, §10): a window over the browser that says
 * "Blocked by Faro. You chose to block example.com." It is an accessibility overlay, always an
 * ordinary window that a screenshot sees, in Faro's look. **Go back** is the system Back, and
 * **Reach out to my allies…** asks before it sends anything, as the computers' block screen does.
 *
 * Plain views, not Compose: a service has no lifecycle owner for a ComposeView. Everything here runs
 * on the main thread except the reach out, which goes to a worker. The host shown is the one the
 * member chose to block; nothing is logged.
 */
class BlockScreen(private val service: AccessibilityService, private val onGoBack: () -> Unit) {
    private val windows = service.getSystemService(WindowManager::class.java)
    private val worker = Executors.newSingleThreadExecutor { r -> Thread(r, "faro-block-reach").apply { isDaemon = true } }
    private var view: View? = null

    /** The host the screen is showing, or null when it isn't. */
    var host: String? = null
        private set

    val isShowing: Boolean get() = view != null

    /** Shows the screen for [host], or updates it if another host is already shown. */
    fun show(host: String) {
        if (this.host == host && view != null) return
        hide()
        this.host = host
        val v = build(host)
        val params = WindowManager.LayoutParams(
            WindowManager.LayoutParams.MATCH_PARENT,
            WindowManager.LayoutParams.MATCH_PARENT,
            WindowManager.LayoutParams.TYPE_ACCESSIBILITY_OVERLAY,
            WindowManager.LayoutParams.FLAG_LAYOUT_IN_SCREEN or WindowManager.LayoutParams.FLAG_LAYOUT_NO_LIMITS,
            PixelFormat.OPAQUE,
        )
        try {
            windows.addView(v, params)
            view = v
        } catch (_: RuntimeException) {
            // The window can't be added (the service is going away): nothing to show.
            this.host = null
        }
    }

    fun hide() {
        view?.let {
            try {
                windows.removeView(it)
            } catch (_: RuntimeException) {
            }
        }
        view = null
        host = null
    }

    fun destroy() {
        hide()
        worker.shutdownNow()
    }

    private fun colors(): FaroColors {
        val night = service.resources.configuration.uiMode and Configuration.UI_MODE_NIGHT_MASK
        return if (night == Configuration.UI_MODE_NIGHT_YES) DarkColors else LightColors
    }

    private fun dp(v: Int) = TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v.toFloat(), service.resources.displayMetrics).toInt()

    private fun font(weight: Int): Typeface? = try {
        ResourcesCompat.getFont(
            service,
            when (weight) {
                600 -> R.font.fira_code_semibold
                500 -> R.font.fira_code_medium
                else -> R.font.fira_code_regular
            },
        )
    } catch (_: Exception) {
        null
    }

    private fun text(s: String, sp: Float, color: Int, weight: Int = 400) = TextView(service).apply {
        text = s
        setTextSize(TypedValue.COMPLEX_UNIT_SP, sp)
        setTextColor(color)
        font(weight)?.let { typeface = it }
        gravity = Gravity.START
    }

    private fun button(label: String, primary: Boolean, c: FaroColors, onClick: () -> Unit) = Button(service).apply {
        text = label
        isAllCaps = false
        setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
        font(500)?.let { typeface = it }
        minHeight = dp(48)
        setTextColor((if (primary) c.accentText else c.text).toArgb())
        background = GradientDrawable().apply {
            cornerRadius = dp(8).toFloat()
            setColor((if (primary) c.accent else c.surface).toArgb())
            if (!primary) setStroke(dp(1), c.borderStrong.toArgb())
        }
        setOnClickListener { onClick() }
    }

    private fun build(host: String): View {
        val c = colors()
        val column = LinearLayout(service).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(48), dp(24), dp(32))
        }
        val gap = { LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(16) } }
        val title = text(service.getString(R.string.block_title), 24f, c.text.toArgb(), 600).apply {
            accessibilityPaneTitle = service.getString(R.string.block_title)
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        column.addView(title, gap().apply { topMargin = 0 })
        column.addView(text(service.getString(R.string.block_body, host), 16f, c.text.toArgb()), gap())
        column.addView(text(service.getString(R.string.block_hint), 13f, c.muted.toArgb()), gap())

        // The actions are swapped for the reach out's question and then its answer, in this box.
        val actions = LinearLayout(service).apply { orientation = LinearLayout.VERTICAL }
        column.addView(actions, gap().apply { topMargin = dp(32) })
        showActions(actions, c)

        return ScrollView(service).apply {
            setBackgroundColor(c.bg.toArgb())
            isFillViewport = true
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_YES
            addView(column, ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        }
    }

    private fun showActions(box: LinearLayout, c: FaroColors) {
        box.removeAllViews()
        val gap = { LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(12) } }
        box.addView(button(service.getString(R.string.block_go_back), true, c) { goBack() }, gap().apply { topMargin = 0 })
        box.addView(button(service.getString(R.string.block_reach_out), false, c) { askReachOut(box, c) }, gap())
    }

    /** Never sends on the first tap: asks, says what is sent and to whom, and waits. */
    private fun askReachOut(box: LinearLayout, c: FaroColors) {
        box.removeAllViews()
        val gap = { LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(12) } }
        box.addView(text(service.getString(R.string.reach_out_confirm_title), 18f, c.text.toArgb(), 600), gap().apply { topMargin = 0 })
        box.addView(text(service.getString(R.string.reach_out_confirm_message), 14f, c.muted.toArgb()), gap())
        box.addView(button(service.getString(R.string.reach_out_confirm_send), true, c) { sendReachOut(box, c) }, gap())
        box.addView(button(service.getString(R.string.reach_out_confirm_cancel), false, c) { showActions(box, c) }, gap())
    }

    /** Once: no retry here or in the core, so a lost answer can't alert everyone twice. */
    private fun sendReachOut(box: LinearLayout, c: FaroColors) {
        box.removeAllViews()
        box.addView(text(service.getString(R.string.reach_out_sending), 15f, c.text.toArgb()))
        worker.execute {
            val answer = try {
                when (val r = FaroCore.get(service).reachOut()) {
                    is org.faro_project.core.ReachOutResult.Sent -> ReachOutAnswer.Sent(r.recipients.toInt())
                    org.faro_project.core.ReachOutResult.NoAllies -> ReachOutAnswer.NoAllies
                    org.faro_project.core.ReachOutResult.TooMany -> ReachOutAnswer.TooMany
                    org.faro_project.core.ReachOutResult.NotApproved -> ReachOutAnswer.NotApproved
                    org.faro_project.core.ReachOutResult.NotAllowed -> ReachOutAnswer.NotAllowed
                    org.faro_project.core.ReachOutResult.Unreachable -> ReachOutAnswer.Unreachable
                }
            } catch (_: Exception) {
                ReachOutAnswer.Unreachable
            }
            val m = ReachOutMessages.of(answer)
            val words = if (m.quantity) service.resources.getQuantityString(m.resId, m.count, m.count) else service.getString(m.resId)
            box.post {
                if (view == null) return@post
                box.removeAllViews()
                val gap = LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(12) }
                box.addView(text(words, 15f, c.text.toArgb()).apply { accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE })
                box.addView(button(service.getString(R.string.block_go_back), true, c) { goBack() }, gap)
            }
        }
    }

    private fun goBack() {
        onGoBack()
        service.performGlobalAction(AccessibilityService.GLOBAL_ACTION_BACK)
        hide()
    }

    companion object {
        /** `example.com` from the origin Kotlin reduced (`https://example.com/`), or null. */
        fun hostOf(origin: String): String? {
            val rest = origin.substringAfter("://", "")
            val host = rest.substringBefore('/').substringBefore(':').trim().lowercase()
            return host.takeIf { it.isNotEmpty() && it.none { c -> c.isWhitespace() } }
        }
    }
}
