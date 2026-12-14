package org.faro_project.android

import android.accessibilityservice.AccessibilityService
import android.content.res.Configuration
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.PixelFormat
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.util.TypedValue
import android.view.Gravity
import android.view.View
import android.view.ViewGroup
import android.view.WindowManager
import android.widget.Button
import android.widget.FrameLayout
import android.widget.ImageView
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
 *
 * When the member chose words (and a picture) for this moment (docs/BLOCKING.md §9.1), they are
 * drawn under the hint: "Words you chose for this moment", the passage in the system serif face and
 * the reference and source under it, with the day's picture above them on a graphite plate. The
 * buttons then sit at the foot of the screen and the words scroll between, so a long passage never
 * pushes them off it, and the picture takes only the room the words leave ([BlockScreenLayout]):
 * none in landscape or a short window. The words are never logged. Without words the screen is
 * exactly the plain one.
 */
class BlockScreen(private val service: AccessibilityService, private val onGoBack: () -> Unit) {
    private val windows = service.getSystemService(WindowManager::class.java)
    private val worker = Executors.newSingleThreadExecutor { r -> Thread(r, "faro-block-reach").apply { isDaemon = true } }
    private var view: View? = null

    /** The host the screen is showing, or null when it isn't. */
    var host: String? = null
        private set

    val isShowing: Boolean get() = view != null

    /** What the member chose to see here: the core's words, with the day's picture decoded. */
    class Words(
        val passage: String,
        val attribution: String,
        val picture: Bitmap?,
        val caption: String,
        val alt: String,
    )

    /** Shows the screen for [host], or updates it if another host is already shown. */
    fun show(host: String, words: Words? = null) {
        if (this.host == host && view != null) return
        hide()
        this.host = host
        val v = if (words == null) build(host) else buildWithWords(host, words)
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
        header(column, host, c, gap)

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

    private fun header(column: LinearLayout, host: String, c: FaroColors, gap: () -> LinearLayout.LayoutParams) {
        val title = text(service.getString(R.string.block_title), 24f, c.text.toArgb(), 600).apply {
            accessibilityPaneTitle = service.getString(R.string.block_title)
            accessibilityLiveRegion = View.ACCESSIBILITY_LIVE_REGION_POLITE
        }
        column.addView(title, gap().apply { topMargin = 0 })
        column.addView(text(service.getString(R.string.block_body, host), 16f, c.text.toArgb()), gap())
        column.addView(text(service.getString(R.string.block_hint), 13f, c.muted.toArgb()), gap())
    }

    /**
     * The block screen with the member's words: the header as on the plain one, then the words in a
     * scrolling area that takes the room left, then the buttons at the foot, always on screen.
     */
    private fun buildWithWords(host: String, words: Words): View {
        val c = colors()
        val root = LinearLayout(service).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(24), dp(48), dp(24), dp(32))
            setBackgroundColor(c.bg.toArgb())
            importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_YES
        }
        val gap = { LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(16) } }
        header(root, host, c, gap)

        val middle = LinearLayout(service).apply { orientation = LinearLayout.VERTICAL }
        val scroll = ScrollView(service).apply {
            isFillViewport = true
            addView(middle, ViewGroup.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
        }
        root.addView(scroll, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f).apply { topMargin = dp(20) })

        // The day's picture, above the words, on a graphite plate in light and dark alike.
        var plate: LinearLayout? = null
        var image: ImageView? = null
        if (words.picture != null) {
            val img = ImageView(service).apply {
                setImageBitmap(words.picture)
                scaleType = ImageView.ScaleType.FIT_CENTER
                adjustViewBounds = true
                contentDescription = words.alt
                importantForAccessibility = View.IMPORTANT_FOR_ACCESSIBILITY_YES
            }
            val frame = FrameLayout(service).apply {
                setBackgroundColor(PLATE)
                setPadding(dp(6), dp(6), dp(6), dp(6))
                addView(img, FrameLayout.LayoutParams(dp(MIN_PICTURE_DP) * 3 / 4, dp(MIN_PICTURE_DP)))
            }
            val p = LinearLayout(service).apply {
                orientation = LinearLayout.VERTICAL
                gravity = Gravity.CENTER_HORIZONTAL
                addView(frame, LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT))
                addView(
                    text(words.caption, 11f, c.muted.toArgb()).apply { gravity = Gravity.CENTER_HORIZONTAL },
                    LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(6) },
                )
            }
            middle.addView(p, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT))
            plate = p
            image = img
        }

        val wordsBox = LinearLayout(service).apply { orientation = LinearLayout.VERTICAL }
        val small = { LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = dp(6) } }
        wordsBox.addView(text(service.getString(R.string.block_words_label), 12f, c.muted.toArgb(), 500), small().apply { topMargin = 0 })
        if (words.passage.isNotEmpty()) {
            wordsBox.addView(
                TextView(service).apply {
                    text = words.passage
                    setTextSize(TypedValue.COMPLEX_UNIT_SP, 17f)
                    setTextColor(c.text.toArgb())
                    typeface = Typeface.SERIF
                    setLineSpacing(0f, 1.2f)
                },
                small(),
            )
        }
        if (words.attribution.isNotEmpty()) {
            wordsBox.addView(text(words.attribution, 13f, c.muted.toArgb()), small())
        }
        middle.addView(wordsBox, LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT).apply { topMargin = if (plate != null) dp(16) else 0 })

        val actions = LinearLayout(service).apply { orientation = LinearLayout.VERTICAL }
        root.addView(actions, gap().apply { topMargin = dp(20) })
        showActions(actions, c)

        // Once the words are laid out, the picture gets the room they leave, or goes.
        val plateView = plate
        val imageView = image
        if (plateView != null && imageView != null) {
            var lastRoom = -1
            var around = -1 // the caption, the plate's edge and the gap under it, measured once
            scroll.addOnLayoutChangeListener { _, _, top, _, bottom, _, _, _, _ ->
                val room = bottom - top
                if (room == lastRoom) return@addOnLayoutChangeListener
                lastRoom = room
                if (around < 0 && plateView.visibility == View.VISIBLE) {
                    around = plateView.height - imageView.height + dp(16)
                }
                val metrics = service.resources.displayMetrics
                val height = BlockScreenLayout.pictureHeight(
                    leftover = room - wordsBox.height - around.coerceAtLeast(0),
                    min = dp(MIN_PICTURE_DP),
                    max = dp(MAX_PICTURE_DP),
                    landscape = metrics.widthPixels > metrics.heightPixels,
                )
                scroll.post {
                    if (height == null) {
                        plateView.visibility = View.GONE
                    } else {
                        plateView.visibility = View.VISIBLE
                        imageView.layoutParams = FrameLayout.LayoutParams(BlockScreenLayout.pictureWidth(height), height)
                    }
                }
            }
        }
        return root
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
        /** The plate the pictures stand on, in light and dark themes alike (they are amber on graphite). */
        private const val PLATE = 0xFF181818.toInt()

        /** The picture's height, in dp, when the words leave it room: at least this, or none. */
        const val MIN_PICTURE_DP = 96

        /** And at most this: a modest picture, the words come first. */
        const val MAX_PICTURE_DP = 240

        /**
         * The core's words for the block screen, with the day's picture decoded, or null for the plain
         * block screen. Decoding takes a few milliseconds: call it off the main thread.
         */
        fun wordsOf(w: org.faro_project.core.BlockScreenWords?): Words? {
            if (w == null) return null
            val picture = w.picture
            val bitmap = picture?.let {
                try {
                    BitmapFactory.decodeByteArray(it.jpeg, 0, it.jpeg.size)
                } catch (_: RuntimeException) {
                    null
                }
            }
            if (w.passage.isEmpty() && bitmap == null) return null
            return Words(
                passage = w.passage,
                attribution = w.attribution,
                picture = bitmap,
                caption = picture?.caption ?: "",
                alt = picture?.alt ?: "",
            )
        }

        /** `example.com` from the origin Kotlin reduced (`https://example.com/`), or null. */
        fun hostOf(origin: String): String? {
            val rest = origin.substringAfter("://", "")
            val host = rest.substringBefore('/').substringBefore(':').trim().lowercase()
            return host.takeIf { it.isNotEmpty() && it.none { c -> c.isWhitespace() } }
        }
    }
}

/**
 * How much of the block screen the day's picture may take (docs/BLOCKING.md §9.1): the words and the
 * buttons come first. Pure, so the JVM tests reach it.
 */
object BlockScreenLayout {
    /**
     * The picture's height in pixels, given the room the words leave in the scrolling area
     * ([leftover]), or null to leave it out: in landscape (a split screen side by side counts: it is
     * wider than tall), or when less than [min] is left. Never more than [max].
     */
    fun pictureHeight(leftover: Int, min: Int, max: Int, landscape: Boolean): Int? {
        if (landscape || leftover < min) return null
        return leftover.coerceAtMost(max)
    }

    /** The pictures are 3:4 portrait. */
    fun pictureWidth(height: Int): Int = height * 3 / 4
}
