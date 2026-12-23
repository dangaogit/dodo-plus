package app.dodoplus.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

/**
 * Canonical mobile tokens from DESIGN_APP.md (Stitch Design System assets/9ce5e46ef61d4d38b0c796cfec3897ae).
 * Governed exclusively by DESIGN_APP.md (Android / iOS / mobile apps), independent of desktop DESIGN.md.
 */
object Tokens {
    val margin = 16.dp
    val gap = 12.dp
    val inset = 16.dp
    val panel = RoundedCornerShape(16.dp)
    val sheetShape = RoundedCornerShape(topStart = 24.dp, topEnd = 24.dp)

    // Domain semantic accents from DESIGN_APP.md §2.3
    val connectedLight = Color(0xFF16A34A)
    val connectedContainerLight = Color(0xFFECFDF3)
    val holdingLight = Color(0xFFD97706)
    val holdingBorderLight = Color(0xFFF59E0B)
    val holdingContainerLight = Color(0xFFFFFBEB)

    val light = lightColorScheme(
        primary = Color(0xFF5E6AD2),
        onPrimary = Color(0xFFFFFFFF),
        primaryContainer = Color(0xFFEAEDFF),
        onPrimaryContainer = Color(0xFF2E3AA2),
        secondary = Color(0xFF16A34A),
        onSecondary = Color(0xFFFFFFFF),
        secondaryContainer = Color(0xFFECFDF3),
        onSecondaryContainer = Color(0xFF006E2D),
        tertiary = Color(0xFFD97706),
        onTertiary = Color(0xFFFFFFFF),
        tertiaryContainer = Color(0xFFFFFBEB),
        onTertiaryContainer = Color(0xFF78350F),
        error = Color(0xFFDC2626),
        onError = Color(0xFFFFFFFF),
        errorContainer = Color(0xFFFEF2F2),
        onErrorContainer = Color(0xFF93000A),
        background = Color(0xFFF6F7FB),
        onBackground = Color(0xFF0F172A),
        surface = Color(0xFFFFFFFF),
        onSurface = Color(0xFF0F172A),
        surfaceVariant = Color(0xFFF2F3FF),
        onSurfaceVariant = Color(0xFF64748B),
        surfaceContainerLowest = Color(0xFFFFFFFF),
        surfaceContainerLow = Color(0xFFF2F3FF),
        surfaceContainer = Color(0xFFEAEDFF),
        surfaceContainerHigh = Color(0xFFE2E7FF),
        outline = Color(0xFF767684),
        outlineVariant = Color(0xFFE2E5EE),
    )

    val dark = darkColorScheme(
        primary = Color(0xFF6E7AE6),
        onPrimary = Color(0xFFFFFFFF),
        primaryContainer = Color(0xFF262E5C),
        onPrimaryContainer = Color(0xFFDFE0FF),
        secondary = Color(0xFF22C55E),
        onSecondary = Color(0xFF003915),
        secondaryContainer = Color(0xFF0D2618),
        onSecondaryContainer = Color(0xFF86EFAC),
        tertiary = Color(0xFFFBBF24),
        onTertiary = Color(0xFF422006),
        tertiaryContainer = Color(0xFF271B09),
        onTertiaryContainer = Color(0xFFFDE68A),
        error = Color(0xFFF87171),
        onError = Color(0xFF450A0A),
        errorContainer = Color(0xFF311216),
        onErrorContainer = Color(0xFFFFDAD6),
        background = Color(0xFF0B0D13),
        onBackground = Color(0xFFF1F5F9),
        surface = Color(0xFF131722),
        onSurface = Color(0xFFF1F5F9),
        surfaceVariant = Color(0xFF191E2B),
        onSurfaceVariant = Color(0xFF94A3B8),
        surfaceContainerLowest = Color(0xFF131722),
        surfaceContainerLow = Color(0xFF191E2B),
        surfaceContainer = Color(0xFF202637),
        surfaceContainerHigh = Color(0xFF283044),
        outline = Color(0xFF646D82),
        outlineVariant = Color(0xFF262C3D),
    )

    val typography = Typography(
        headlineMedium = TextStyle(letterSpacing = (-0.33).sp, fontSize = 22.sp, lineHeight = 28.sp, fontWeight = FontWeight.SemiBold),
        headlineSmall = TextStyle(letterSpacing = (-0.18).sp, fontSize = 18.sp, lineHeight = 24.sp, fontWeight = FontWeight.SemiBold),
        titleMedium = TextStyle(fontSize = 16.sp, lineHeight = 24.sp, fontWeight = FontWeight.Medium),
        bodyLarge = TextStyle(fontSize = 16.sp, lineHeight = 24.sp, fontWeight = FontWeight.Normal),
        bodyMedium = TextStyle(fontSize = 14.sp, lineHeight = 20.sp, fontWeight = FontWeight.Normal),
        bodySmall = TextStyle(fontSize = 12.sp, lineHeight = 16.sp, fontWeight = FontWeight.Normal),
        labelLarge = TextStyle(fontSize = 14.sp, lineHeight = 20.sp, fontWeight = FontWeight.SemiBold),
        labelMedium = TextStyle(
            fontSize = 12.sp,
            lineHeight = 16.sp,
            fontWeight = FontWeight.Medium,
            fontFeatureSettings = "tnum",
        ),
        labelSmall = TextStyle(
            fontFamily = FontFamily.Monospace,
            fontSize = 12.sp,
            lineHeight = 16.sp,
            fontWeight = FontWeight.Medium,
            fontFeatureSettings = "tnum",
        ),
    )
}

@Composable
fun DodoTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (isSystemInDarkTheme()) Tokens.dark else Tokens.light,
        typography = Tokens.typography,
        content = content,
    )
}
