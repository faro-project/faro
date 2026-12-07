package org.faro_project.android.ui

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.IntrinsicSize
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.LocalContentColor
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.drawBehind
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.PathEffect
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.vector.ImageVector
import androidx.compose.ui.graphics.vector.addPathNodes
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.LiveRegionMode
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.liveRegion
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardCapitalization
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import org.faro_project.android.R

/*
 * The pieces every screen is made of, each the Android twin of a web class (app.css) and an iOS
 * view (Theme.swift): FaroPage (`.page-head`, StepPage), Eyebrow (`.eyebrow`), FaroCard (`.card`),
 * Notice (`.notice`), CodeBox (`.code-display`, CodeBox), StatusRow (`.rows > li` with a dot),
 * Fact (LabeledContent `.fact`), and the buttons (`button.primary`, `.secondary`, `.danger`, link).
 */

/**
 * A screen: Faro's bar (the brand mark and the screen's name, with Back when there is somewhere to
 * go back to) over a scrolling column on the page background.
 */
@Composable
fun FaroPage(
    title: String,
    onBack: (() -> Unit)? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    val c = Faro.colors
    Column(
        Modifier
            .fillMaxSize()
            .background(c.bg)
            .windowInsetsPadding(WindowInsets.safeDrawing),
    ) {
        Row(
            Modifier
                .fillMaxWidth()
                .heightIn(min = 56.dp)
                .padding(horizontal = if (onBack != null) 4.dp else FaroDimens.gutter),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            if (onBack != null) {
                IconButton(onClick = onBack) {
                    Icon(BackArrow, contentDescription = stringResource(R.string.action_back), tint = c.text)
                }
            }
            Image(
                painterResource(R.drawable.faro_mark),
                contentDescription = null,
                modifier = Modifier.size(22.dp),
            )
            Spacer(Modifier.width(10.dp))
            Text(
                title,
                style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold, fontSize = 16.sp),
                color = c.text,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.semantics { heading() },
            )
        }
        HorizontalDivider(color = c.border, thickness = 1.dp)
        Column(
            Modifier
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(start = FaroDimens.gutter, end = FaroDimens.gutter, top = 20.dp, bottom = 28.dp),
            verticalArrangement = Arrangement.spacedBy(FaroDimens.gap),
            content = content,
        )
    }
}

/** A page's title (`h1`). */
@Composable
fun PageTitle(text: String) {
    Text(
        text,
        style = MaterialTheme.typography.headlineMedium,
        color = Faro.colors.text,
        modifier = Modifier.semantics { heading() },
    )
}

/** A heading within a page (`h2`). */
@Composable
fun Subheading(text: String, modifier: Modifier = Modifier) {
    Text(
        text,
        style = MaterialTheme.typography.titleLarge,
        color = Faro.colors.text,
        modifier = modifier
            .padding(top = 8.dp)
            .semantics { heading() },
    )
}

/** Prose in the body of a page. */
@Composable
fun Prose(text: String, muted: Boolean = false, small: Boolean = false, modifier: Modifier = Modifier) {
    Text(
        text,
        style = if (small) MaterialTheme.typography.bodySmall else MaterialTheme.typography.bodyLarge,
        color = if (muted) Faro.colors.muted else Faro.colors.text,
        modifier = modifier,
    )
}

/** A small, letter-spaced label over a group of things (`.eyebrow`). */
@Composable
fun Eyebrow(text: String, modifier: Modifier = Modifier) {
    Text(
        text.uppercase(),
        style = MaterialTheme.typography.labelSmall,
        color = Faro.colors.muted,
        modifier = modifier
            .padding(top = 8.dp)
            .semantics { heading() },
    )
}

/** A raised box with a hairline border (`.card`). */
@Composable
fun FaroCard(
    modifier: Modifier = Modifier,
    padding: PaddingValues = PaddingValues(FaroDimens.cardPadding),
    spacing: Dp = 14.dp,
    content: @Composable ColumnScope.() -> Unit,
) {
    val c = Faro.colors
    Column(
        modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(FaroDimens.radius))
            .background(c.surface)
            .border(1.dp, c.border, RoundedCornerShape(FaroDimens.radius))
            .padding(padding),
        verticalArrangement = Arrangement.spacedBy(spacing),
        content = content,
    )
}

/** A hairline between the rows of a card (`.rows > li` borders). */
@Composable
fun RowDivider() = HorizontalDivider(color = Faro.colors.border, thickness = 1.dp)

enum class NoticeKind { INFO, OK, WARN, ERROR }

/**
 * A tinted panel with a rule on the left and an icon (`.notice`), with the same icons as the web
 * app's. [detail] is the small print under it (the core's own words for a failure).
 */
@Composable
fun Notice(kind: NoticeKind, text: String, detail: String? = null, title: String? = null) {
    val c = Faro.colors
    val tone = when (kind) {
        NoticeKind.INFO -> c.accent
        NoticeKind.OK -> c.ok
        NoticeKind.WARN -> c.warn
        NoticeKind.ERROR -> c.danger
    }
    val shape = RoundedCornerShape(FaroDimens.radiusSmall)
    Row(
        Modifier
            .fillMaxWidth()
            .clip(shape)
            .background(lerp(c.surface, tone, if (kind == NoticeKind.ERROR) 0.08f else 0.07f))
            .border(1.dp, lerp(c.border, tone, 0.22f), shape)
            .height(IntrinsicSize.Min)
            .semantics(mergeDescendants = true) {},
    ) {
        Box(Modifier.width(2.dp).fillMaxHeight().background(tone))
        Row(Modifier.padding(start = 10.dp, end = 12.dp, top = 11.dp, bottom = 11.dp)) {
            Icon(
                noticeIcon(kind),
                contentDescription = null,
                tint = tone,
                modifier = Modifier.padding(top = 3.dp).size(16.dp),
            )
            Spacer(Modifier.width(10.dp))
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                if (title != null) {
                    Text(title, style = MaterialTheme.typography.titleSmall, color = c.text)
                }
                Text(text, style = MaterialTheme.typography.bodyMedium, color = c.text)
                if (detail != null) {
                    SelectionContainer {
                        Text(
                            detail,
                            style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Normal),
                            color = c.muted,
                        )
                    }
                }
            }
        }
    }
}

/** A code people read aloud or compare: the phone's fingerprint (`.code-display`, iOS CodeBox). */
@Composable
fun CodeBox(code: String, label: String? = null) {
    val c = Faro.colors
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        if (label != null) {
            Text(label, style = MaterialTheme.typography.labelMedium, color = c.muted)
        }
        Box(
            Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(FaroDimens.radiusSmall))
                .background(c.surface2)
                .dashedBorder(c.borderStrong, FaroDimens.radiusSmall)
                .padding(horizontal = 14.dp, vertical = 12.dp),
        ) {
            SelectionContainer {
                Text(
                    code,
                    style = MaterialTheme.typography.titleMedium.copy(fontSize = 16.sp, letterSpacing = 0.06.em),
                    color = c.text,
                )
            }
        }
    }
}

/** A 1 dp dashed outline (4 on, 3 off), as iOS CodeBox draws it. */
private fun Modifier.dashedBorder(color: Color, radius: Dp): Modifier = drawBehind {
    val r = radius.toPx()
    val w = 1.dp.toPx()
    drawRoundRect(
        color = color,
        topLeft = androidx.compose.ui.geometry.Offset(w / 2, w / 2),
        size = androidx.compose.ui.geometry.Size(size.width - w, size.height - w),
        cornerRadius = CornerRadius(r, r),
        style = Stroke(width = w, pathEffect = PathEffect.dashPathEffect(floatArrayOf(4.dp.toPx(), 3.dp.toPx()))),
    )
}

/** One thing Faro needs, with a dot for on or off (iOS StatusView's rows). */
@Composable
fun StatusRow(title: String, detail: String, on: Boolean, modifier: Modifier = Modifier) {
    val c = Faro.colors
    Row(modifier.semantics(mergeDescendants = true) {}, verticalAlignment = Alignment.Top) {
        Canvas(Modifier.padding(top = 7.dp).size(7.dp)) {
            drawCircle(if (on) c.ok else c.danger)
        }
        Spacer(Modifier.width(10.dp))
        Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
            Text(title, style = MaterialTheme.typography.titleMedium, color = c.text)
            Text(detail, style = MaterialTheme.typography.bodySmall, color = c.muted)
        }
    }
}

/** A key and its value, the key small and muted, both in the code face (iOS `.fact`). */
@Composable
fun Fact(label: String, value: String) {
    val c = Faro.colors
    Row(Modifier.fillMaxWidth().semantics(mergeDescendants = true) {}, verticalAlignment = Alignment.Top) {
        Text(
            label,
            style = MaterialTheme.typography.labelMedium.copy(fontWeight = FontWeight.Normal),
            color = c.muted,
            modifier = Modifier.padding(top = 2.dp),
        )
        Spacer(Modifier.width(12.dp))
        SelectionContainer(Modifier.weight(1f)) {
            Text(
                value,
                style = MaterialTheme.typography.titleSmall.copy(fontWeight = FontWeight.Normal),
                color = c.text,
                textAlign = androidx.compose.ui.text.style.TextAlign.End,
                modifier = Modifier.fillMaxWidth(),
            )
        }
    }
}

enum class ButtonKind { PRIMARY, SECONDARY, DANGER }

/** Faro's buttons: the code face, a small radius, filled or outlined, the width of the page. */
@Composable
fun FaroButton(
    text: String,
    onClick: () -> Unit,
    kind: ButtonKind = ButtonKind.PRIMARY,
    enabled: Boolean = true,
    busy: Boolean = false,
) {
    val c = Faro.colors
    val shape = RoundedCornerShape(FaroDimens.radius)
    val padding = PaddingValues(horizontal = 18.dp, vertical = 13.dp)
    val modifier = Modifier.fillMaxWidth().heightIn(min = 48.dp)
    val label: @Composable () -> Unit = {
        if (busy) {
            CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp, color = LocalContentColor.current)
            Spacer(Modifier.width(10.dp))
        }
        Text(text, style = MaterialTheme.typography.labelLarge)
    }
    when (kind) {
        ButtonKind.SECONDARY -> OutlinedButton(
            onClick = onClick,
            enabled = enabled,
            shape = shape,
            contentPadding = padding,
            modifier = modifier,
            border = BorderStroke(1.dp, if (enabled) c.borderStrong else c.border),
            colors = ButtonDefaults.outlinedButtonColors(
                containerColor = c.surface,
                contentColor = c.text,
                disabledContainerColor = c.surface2,
                disabledContentColor = c.muted,
            ),
        ) { label() }
        else -> Button(
            onClick = onClick,
            enabled = enabled,
            shape = shape,
            contentPadding = padding,
            modifier = modifier,
            colors = ButtonDefaults.buttonColors(
                containerColor = if (kind == ButtonKind.DANGER) c.danger else c.accent,
                contentColor = if (kind == ButtonKind.DANGER) c.surface else c.accentText,
                disabledContainerColor = c.surface2,
                disabledContentColor = c.muted,
            ),
        ) { label() }
    }
}

/** A quiet text button in the code face, for "Back", "Cancel", "Open app info" (iOS `.faroLink`). */
@Composable
fun LinkButton(text: String, onClick: () -> Unit, modifier: Modifier = Modifier, color: Color? = null) {
    TextButton(onClick = onClick, modifier = modifier.heightIn(min = 48.dp)) {
        Text(
            text,
            style = MaterialTheme.typography.titleSmall,
            color = color ?: Faro.colors.accent,
        )
    }
}

/** A text field in the code face on a hairline box (`input`, iOS FaroFieldStyle). */
@Composable
fun FaroTextField(
    value: String,
    onValueChange: (String) -> Unit,
    label: String,
    placeholder: String? = null,
    url: Boolean = false,
    capitals: Boolean = false,
    enabled: Boolean = true,
) {
    val c = Faro.colors
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(label, style = MaterialTheme.typography.labelMedium, color = c.text)
        OutlinedTextField(
            value = value,
            onValueChange = onValueChange,
            enabled = enabled,
            singleLine = true,
            placeholder = placeholder?.let { { Text(it, style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Normal), color = c.muted.copy(alpha = 0.75f)) } },
            textStyle = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.Normal, color = c.text),
            shape = RoundedCornerShape(FaroDimens.radiusSmall),
            keyboardOptions = KeyboardOptions(
                keyboardType = if (url) KeyboardType.Uri else KeyboardType.Text,
                capitalization = if (capitals) KeyboardCapitalization.Characters else KeyboardCapitalization.None,
                autoCorrectEnabled = false,
            ),
            colors = OutlinedTextFieldDefaults.colors(
                focusedContainerColor = c.inputBg,
                unfocusedContainerColor = c.inputBg,
                disabledContainerColor = c.surface2,
                focusedBorderColor = c.focus,
                unfocusedBorderColor = c.borderStrong,
                cursorColor = c.accent,
            ),
            modifier = Modifier.fillMaxWidth(),
        )
    }
}

/** Something is happening: a small spinner and what it is. Announced to TalkBack. */
@Composable
fun Working(text: String) {
    val c = Faro.colors
    Row(
        Modifier.semantics(mergeDescendants = true) { liveRegion = LiveRegionMode.Polite },
        verticalAlignment = Alignment.CenterVertically,
    ) {
        CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp, color = c.accent, trackColor = c.border)
        Spacer(Modifier.width(12.dp))
        Text(text, style = MaterialTheme.typography.bodyMedium, color = c.muted)
    }
}

/** One segment per step: done and current in amber, the rest grey (iOS SetupProgress). */
@Composable
fun StepProgress(index: Int, count: Int, label: String) {
    val c = Faro.colors
    Row(
        Modifier.fillMaxWidth().semantics { contentDescription = label },
        horizontalArrangement = Arrangement.spacedBy(4.dp),
    ) {
        for (i in 0 until count) {
            val color = when {
                i < index -> c.brand.copy(alpha = 0.45f)
                i == index -> c.brand
                else -> c.border
            }
            Box(Modifier.weight(1f).height(3.dp).clip(RoundedCornerShape(2.dp)).background(color))
        }
    }
}

/** The web app's wordmark, for the top of the first screen. */
@Composable
fun Wordmark(modifier: Modifier = Modifier) {
    Image(
        painterResource(R.drawable.faro_wordmark),
        contentDescription = stringResource(R.string.app_name),
        modifier = modifier.height(28.dp),
    )
}

private fun lerp(a: Color, b: Color, t: Float) = Color(
    red = a.red + (b.red - a.red) * t,
    green = a.green + (b.green - a.green) * t,
    blue = a.blue + (b.blue - a.blue) * t,
    alpha = 1f,
)

// The web app's notice icons (app.css `--notice-icon`), drawn from the same 24-unit paths.
private fun strokeIcon(name: String, vararg d: String) = ImageVector.Builder(
    name = name, defaultWidth = 24.dp, defaultHeight = 24.dp, viewportWidth = 24f, viewportHeight = 24f,
).apply {
    for (p in d) {
        addPath(
            pathData = addPathNodes(p),
            fill = null,
            stroke = SolidColor(Color.Black),
            strokeLineWidth = 2f,
            strokeLineCap = StrokeCap.Round,
            strokeLineJoin = StrokeJoin.Round,
        )
    }
}.build()

private const val CIRCLE = "M21 12a9 9 0 1 1-18 0a9 9 0 1 1 18 0"
private val InfoIcon = strokeIcon("info", CIRCLE, "M12 11v5.5M12 7.6v.01")
private val OkIcon = strokeIcon("ok", CIRCLE, "M8 12.4l2.8 2.8L16.2 9.8")
private val WarnIcon = strokeIcon(
    "warn",
    "M10.3 4.2 2.7 17.6A2 2 0 0 0 4.4 20.6h15.2a2 2 0 0 0 1.7-3L13.7 4.2a2 2 0 0 0-3.4 0Z",
    "M12 9.5v4M12 16.9v.01",
)
private val ErrorIcon = strokeIcon("error", CIRCLE, "M12 7.5v5.5M12 16.4v.01")
val BackArrow = strokeIcon("back", "M19 12H5", "M11 18l-6-6 6-6")

private fun noticeIcon(kind: NoticeKind) = when (kind) {
    NoticeKind.INFO -> InfoIcon
    NoticeKind.OK -> OkIcon
    NoticeKind.WARN -> WarnIcon
    NoticeKind.ERROR -> ErrorIcon
}
