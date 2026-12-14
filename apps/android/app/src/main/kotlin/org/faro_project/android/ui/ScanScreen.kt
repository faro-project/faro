package org.faro_project.android.ui

import android.app.Activity
import android.content.Context
import android.content.ContextWrapper
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.WindowInsetsSides
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.only
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.layout.windowInsetsPadding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.CornerRadius
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.geometry.Rect
import androidx.compose.ui.geometry.RoundRect
import androidx.compose.ui.geometry.Size
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.PathFillType
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.DrawScope
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalView
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.semantics.heading
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.view.WindowCompat
import org.faro_project.android.R

/** What lies over the camera's picture outside the frame: dark enough for white text to read on. */
private val Scrim = Color.Black.copy(alpha = 0.64f)
private val OnCamera = Color.White
private val OnCameraMuted = Color.White.copy(alpha = 0.74f)

/**
 * The enrollment scanner (AND-5): the camera's picture from edge to edge, darkened everywhere but a
 * square frame with Faro's amber at its corners, and under it what to do and the way back to pasting
 * the link. It is dark whatever the theme, as the iPhone's scanner is. [camera] draws the picture
 * (QrScannerView in the app, a still in the screenshot tests).
 *
 * The frame only shows where to aim: the whole picture is searched for the code.
 */
@Composable
fun ScanScreen(onBack: () -> Unit, camera: @Composable (Modifier) -> Unit) {
    LightSystemBarIcons()
    val brand = Faro.colors.brand
    val sides = WindowInsets.safeDrawing.only(WindowInsetsSides.Horizontal)
    Box(Modifier.fillMaxSize().background(Color.Black)) {
        camera(Modifier.fillMaxSize())
        // Three bands, each drawing its own part of the scrim, so the frame's place follows from the
        // layout: the bar, the frame in what room is left, and the words.
        Column(Modifier.fillMaxSize()) {
            Row(
                Modifier
                    .fillMaxWidth()
                    .background(Scrim)
                    .windowInsetsPadding(sides)
                    .windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Top))
                    .heightIn(min = 56.dp)
                    .padding(start = 4.dp, end = FaroDimens.gutter),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                IconButton(onClick = onBack) {
                    Icon(BackArrow, contentDescription = stringResource(R.string.action_back), tint = OnCamera)
                }
                Text(
                    stringResource(R.string.enroll_scan_title),
                    style = MaterialTheme.typography.titleMedium.copy(fontWeight = FontWeight.SemiBold, fontSize = 16.sp),
                    color = OnCamera,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.semantics { heading() },
                )
            }
            Canvas(Modifier.fillMaxWidth().weight(1f)) { viewfinder(brand) }
            Column(
                Modifier
                    .fillMaxWidth()
                    .background(Scrim)
                    .windowInsetsPadding(sides)
                    .windowInsetsPadding(WindowInsets.safeDrawing.only(WindowInsetsSides.Bottom))
                    .padding(start = FaroDimens.gutter, end = FaroDimens.gutter, top = 4.dp, bottom = 20.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    stringResource(R.string.enroll_scan_body),
                    style = MaterialTheme.typography.bodyLarge,
                    color = OnCamera,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.widthIn(max = 420.dp),
                )
                Text(
                    stringResource(R.string.enroll_scan_privacy),
                    style = MaterialTheme.typography.bodySmall,
                    color = OnCameraMuted,
                    textAlign = TextAlign.Center,
                    modifier = Modifier.widthIn(max = 420.dp),
                )
                OutlinedButton(
                    onClick = onBack,
                    shape = RoundedCornerShape(FaroDimens.radius),
                    contentPadding = PaddingValues(horizontal = 18.dp, vertical = 13.dp),
                    border = BorderStroke(1.dp, Color.White.copy(alpha = 0.42f)),
                    colors = ButtonDefaults.outlinedButtonColors(
                        containerColor = Color.White.copy(alpha = 0.08f),
                        contentColor = OnCamera,
                    ),
                    modifier = Modifier.padding(top = 10.dp).widthIn(max = 420.dp).fillMaxWidth().heightIn(min = 48.dp),
                ) {
                    Text(
                        stringResource(R.string.enroll_scan_cancel),
                        style = MaterialTheme.typography.labelLarge,
                        textAlign = TextAlign.Center,
                    )
                }
            }
        }
    }
}

/**
 * The band the frame is in: the scrim with a clear, rounded square in its middle, a hairline round
 * the square, and a bracket in [brand] at each corner.
 */
private fun DrawScope.viewfinder(brand: Color) {
    val side = minOf(size.width - 64.dp.toPx(), size.height - 24.dp.toPx(), 300.dp.toPx())
    if (side < 48.dp.toPx()) {
        // No room for a frame (a very short window): the camera still reads the code.
        drawRect(Scrim)
        return
    }
    val left = ((size.width - side) / 2).toInt().toFloat()
    val top = ((size.height - side) / 2).toInt().toFloat()
    val right = left + side
    val bottom = top + side
    val r = 14.dp.toPx()
    val frame = RoundRect(Rect(left, top, right, bottom), CornerRadius(r, r))
    drawPath(
        Path().apply {
            fillType = PathFillType.EvenOdd
            addRect(Rect(Offset.Zero, size))
            addRoundRect(frame)
        },
        Scrim,
    )
    drawRoundRect(
        color = Color.White.copy(alpha = 0.26f),
        topLeft = Offset(left, top),
        size = Size(side, side),
        cornerRadius = CornerRadius(r, r),
        style = Stroke(width = 1.dp.toPx()),
    )
    val arm = minOf(30.dp.toPx(), side / 4)
    val d = 2 * r
    val brackets = Path().apply {
        moveTo(left, top + arm)
        lineTo(left, top + r)
        arcTo(Rect(left, top, left + d, top + d), 180f, 90f, false)
        lineTo(left + arm, top)

        moveTo(right - arm, top)
        lineTo(right - r, top)
        arcTo(Rect(right - d, top, right, top + d), 270f, 90f, false)
        lineTo(right, top + arm)

        moveTo(right, bottom - arm)
        lineTo(right, bottom - r)
        arcTo(Rect(right - d, bottom - d, right, bottom), 0f, 90f, false)
        lineTo(right - arm, bottom)

        moveTo(left + arm, bottom)
        lineTo(left + r, bottom)
        arcTo(Rect(left, bottom - d, left + d, bottom), 90f, 90f, false)
        lineTo(left, bottom - arm)
    }
    drawPath(brackets, brand, style = Stroke(width = 3.dp.toPx(), cap = StrokeCap.Round, join = StrokeJoin.Round))
}

/**
 * White status and navigation bar icons while the scanner is up (its top is dark in the light theme
 * too), and the theme's own again when it leaves.
 */
@Composable
private fun LightSystemBarIcons() {
    val view = LocalView.current
    DisposableEffect(view) {
        val window = view.context.activity()?.window
        val bars = window?.let { WindowCompat.getInsetsController(it, view) }
        val status = bars?.isAppearanceLightStatusBars
        val navigation = bars?.isAppearanceLightNavigationBars
        bars?.isAppearanceLightStatusBars = false
        bars?.isAppearanceLightNavigationBars = false
        onDispose {
            if (status != null) bars?.isAppearanceLightStatusBars = status
            if (navigation != null) bars?.isAppearanceLightNavigationBars = navigation
        }
    }
}

private tailrec fun Context.activity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.activity()
    else -> null
}
