package org.faro_project.android.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.Typography
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.runtime.Immutable
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.em
import androidx.compose.ui.unit.sp
import org.faro_project.android.R

/**
 * Faro's look on Android, the same as the web app's (web/src/app.css) and the iPhone app's
 * (apps/ios/Faro/Theme.swift): quiet surfaces, hairline borders, small radii, a neutral graphite
 * dark theme, and two type families. Fira Code sets the interface itself (titles, labels, buttons,
 * codes); the system sans sets prose. Material 3 stays underneath, with these tokens as its colour
 * scheme, type scale and shapes. apps/android/README.md ("The look") maps each token to the web and
 * iOS names.
 */
@Immutable
data class FaroColors(
    val bg: Color,
    val surface: Color,
    val surface2: Color,
    val inputBg: Color,
    val text: Color,
    val muted: Color,
    val border: Color,
    val borderStrong: Color,
    /** Text and controls. The brand amber is too light on white, so light uses a darker shade. */
    val accent: Color,
    val accentHover: Color,
    val accentText: Color,
    val accentSoft: Color,
    /** Faro amber and beam orange, for marks that aren't text. */
    val brand: Color,
    val beam: Color,
    val ok: Color,
    val okBg: Color,
    val warn: Color,
    val warnBg: Color,
    val danger: Color,
    val dangerBg: Color,
    val focus: Color,
    val dark: Boolean,
)

/** `:root` in app.css. */
val LightColors = FaroColors(
    bg = Color(0xFFF7F7F5),
    surface = Color(0xFFFFFFFF),
    surface2 = Color(0xFFF2F1EE),
    inputBg = Color(0xFFFFFFFF),
    text = Color(0xFF1B1A18),
    muted = Color(0xFF5F5C56),
    border = Color(0xFFE5E3DE),
    borderStrong = Color(0xFFCFCCC4),
    accent = Color(0xFFA14A0C),
    accentHover = Color(0xFF843B07),
    accentText = Color(0xFFFFFFFF),
    accentSoft = Color(0xFFFCF1E5),
    brand = Color(0xFFF19E4B),
    beam = Color(0xFFED7043),
    ok = Color(0xFF2C7146),
    okBg = Color(0xFFEBF5EE),
    warn = Color(0xFF8A5300),
    warnBg = Color(0xFFFDF4E1),
    danger = Color(0xFFB02A23),
    dangerBg = Color(0xFFFCECEA),
    focus = Color(0xFFC25A12),
    dark = false,
)

/** The graphite dark theme in app.css (`prefers-color-scheme: dark`). */
val DarkColors = FaroColors(
    bg = Color(0xFF181818),
    surface = Color(0xFF202020),
    surface2 = Color(0xFF292929),
    inputBg = Color(0xFF1B1B1B),
    text = Color(0xFFECECEC),
    muted = Color(0xFFA3A3A3),
    border = Color(0xFF2F2F2F),
    borderStrong = Color(0xFF444444),
    accent = Color(0xFFF19E4B),
    accentHover = Color(0xFFF6B779),
    accentText = Color(0xFF1A1006),
    accentSoft = Color(0xFF2D2218),
    brand = Color(0xFFF19E4B),
    beam = Color(0xFFED7043),
    ok = Color(0xFF7CD19B),
    okBg = Color(0xFF18261C),
    warn = Color(0xFFF0C060),
    warnBg = Color(0xFF2B2414),
    danger = Color(0xFFFF8A80),
    dangerBg = Color(0xFF311B19),
    focus = Color(0xFFF6B779),
    dark = true,
)

/** Radii and spacing: `--radius`, `--radius-sm`, and the iPhone app's page and card padding. */
object FaroDimens {
    val radius = 6.dp
    val radiusSmall = 4.dp
    /** The page's side gutter. */
    val gutter = 20.dp
    val cardPadding = 16.dp
    /** Between the blocks of a page. */
    val gap = 16.dp
}

/** `--mono`: the interface face. */
val FiraCode = FontFamily(
    Font(R.font.fira_code_regular, FontWeight.Normal),
    Font(R.font.fira_code_medium, FontWeight.Medium),
    Font(R.font.fira_code_semibold, FontWeight.SemiBold),
)

/** `--font`: prose, the system sans. */
val Sans = FontFamily.Default

/**
 * The type scale. The web's sizes are rem at a 15 px root; Fira Code runs wider than the sans, so
 * as on iOS its sizes are a little smaller than the sans's for the same role.
 */
private val FaroTypography = Typography(
    // A page's title (`h1`, iOS StepPage's title).
    headlineMedium = TextStyle(fontFamily = FiraCode, fontWeight = FontWeight.SemiBold, fontSize = 26.sp, lineHeight = 32.sp, letterSpacing = (-0.03).em),
    // A heading within a page (`h2`, iOS Subheading).
    titleLarge = TextStyle(fontFamily = FiraCode, fontWeight = FontWeight.SemiBold, fontSize = 18.sp, lineHeight = 24.sp, letterSpacing = (-0.02).em),
    // A row's or card's title (`.row-title strong`).
    titleMedium = TextStyle(fontFamily = FiraCode, fontWeight = FontWeight.Medium, fontSize = 15.sp, lineHeight = 20.sp, letterSpacing = (-0.01).em),
    titleSmall = TextStyle(fontFamily = FiraCode, fontWeight = FontWeight.Medium, fontSize = 14.sp, lineHeight = 20.sp),
    // Prose.
    bodyLarge = TextStyle(fontFamily = Sans, fontWeight = FontWeight.Normal, fontSize = 16.sp, lineHeight = 24.sp),
    bodyMedium = TextStyle(fontFamily = Sans, fontWeight = FontWeight.Normal, fontSize = 15.sp, lineHeight = 23.sp),
    // `.hint`, `.row-meta`, footers.
    bodySmall = TextStyle(fontFamily = Sans, fontWeight = FontWeight.Normal, fontSize = 13.5.sp, lineHeight = 20.sp),
    // Buttons.
    labelLarge = TextStyle(fontFamily = FiraCode, fontWeight = FontWeight.Medium, fontSize = 15.sp, lineHeight = 20.sp, letterSpacing = (-0.01).em),
    // Field labels, facts.
    labelMedium = TextStyle(fontFamily = FiraCode, fontWeight = FontWeight.Medium, fontSize = 12.5.sp, lineHeight = 16.sp),
    // `.eyebrow`: small, letter-spaced, upper case.
    labelSmall = TextStyle(fontFamily = FiraCode, fontWeight = FontWeight.Medium, fontSize = 11.sp, lineHeight = 14.sp, letterSpacing = 0.08.em),
)

private val FaroShapes = Shapes(
    extraSmall = RoundedCornerShape(FaroDimens.radiusSmall),
    small = RoundedCornerShape(FaroDimens.radiusSmall),
    medium = RoundedCornerShape(FaroDimens.radius),
    large = RoundedCornerShape(FaroDimens.radius),
    extraLarge = RoundedCornerShape(FaroDimens.radius),
)

val LocalFaroColors = staticCompositionLocalOf { LightColors }

/** The tokens of the theme in use. */
object Faro {
    val colors: FaroColors
        @Composable get() = LocalFaroColors.current
}

private fun scheme(c: FaroColors) = if (c.dark) {
    darkColorScheme(
        primary = c.accent, onPrimary = c.accentText, primaryContainer = c.accentSoft, onPrimaryContainer = c.text,
        secondary = c.muted, onSecondary = c.bg, secondaryContainer = c.surface2, onSecondaryContainer = c.text,
        tertiary = c.beam, onTertiary = c.accentText,
        background = c.bg, onBackground = c.text, surface = c.surface, onSurface = c.text,
        surfaceVariant = c.surface2, onSurfaceVariant = c.muted, surfaceTint = Color.Transparent,
        surfaceContainerLowest = c.bg, surfaceContainerLow = c.surface, surfaceContainer = c.surface,
        surfaceContainerHigh = c.surface2, surfaceContainerHighest = c.surface2,
        outline = c.borderStrong, outlineVariant = c.border,
        error = c.danger, onError = c.surface, errorContainer = c.dangerBg, onErrorContainer = c.text,
        inverseSurface = c.text, inverseOnSurface = c.bg, inversePrimary = LightColors.accent, scrim = Color.Black,
    )
} else {
    lightColorScheme(
        primary = c.accent, onPrimary = c.accentText, primaryContainer = c.accentSoft, onPrimaryContainer = c.text,
        secondary = c.muted, onSecondary = c.surface, secondaryContainer = c.surface2, onSecondaryContainer = c.text,
        tertiary = c.beam, onTertiary = c.accentText,
        background = c.bg, onBackground = c.text, surface = c.surface, onSurface = c.text,
        surfaceVariant = c.surface2, onSurfaceVariant = c.muted, surfaceTint = Color.Transparent,
        surfaceContainerLowest = c.surface, surfaceContainerLow = c.surface, surfaceContainer = c.surface,
        surfaceContainerHigh = c.surface2, surfaceContainerHighest = c.surface2,
        outline = c.borderStrong, outlineVariant = c.border,
        error = c.danger, onError = c.surface, errorContainer = c.dangerBg, onErrorContainer = c.text,
        inverseSurface = c.text, inverseOnSurface = c.bg, inversePrimary = DarkColors.accent, scrim = Color.Black,
    )
}

/** Material 3 with Faro's tokens. Follows the system's light or dark setting, as the web app does. */
@Composable
fun FaroTheme(dark: Boolean = isSystemInDarkTheme(), content: @Composable () -> Unit) {
    val colors = if (dark) DarkColors else LightColors
    CompositionLocalProvider(LocalFaroColors provides colors) {
        MaterialTheme(colorScheme = scheme(colors), typography = FaroTypography, shapes = FaroShapes, content = content)
    }
}
