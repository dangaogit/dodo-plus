package app.dodoplus.ui

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.size
import androidx.compose.material3.LocalContentColor
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.StrokeJoin
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.drawscope.scale
import androidx.compose.ui.graphics.vector.PathParser
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

// Rounded strokes on the same 24-unit grid across navigation, actions and status wells.
internal enum class Mark(data: String) {
    Home("M4 10L12 3L20 10V21H15V14H9V21H4Z"),
    Routes("M3 4H21V10H3Z M3 14H21V20H3Z M7 7h.1 M7 17h.1"),
    Chart("M3 15L10 8L14 12L21 4 M4 20V19 M9 20V15 M14 20V17 M20 20V11"),
    Settings("M10 3h4l.6 2.6 2 1.1 2.6-.7 2 3.5-2 2v1l2 2-2 3.5-2.6-.7-2 1.1L14 21h-4l-.6-2.6-2-1.1-2.6.7-2-3.5 2-2v-1l-2-2 2-3.5 2.6.7 2-1.1Z M15 12a3 3 0 1 1-6 0a3 3 0 1 1 6 0"),
    Tune("M3 6H8M12 6H21M9 3V9 M3 12H13M17 12H21M16 9V15 M3 18H6M10 18H21M7 15V21"),
    Shield("M4 6L12 3L20 6V11Q20 18 12 21Q4 18 4 11Z"),
    Alert("M4 6L12 3L20 6V11Q20 18 12 21Q4 18 4 11Z M12 8V12 M12 16h.1"),
    Info("M22 12a10 10 0 1 1-20 0a10 10 0 1 1 20 0 M12 11v5 M12 7h.1"),
    Terminal("M3 5H21V19H3Z M7 9l3 3-3 3 M13 15H17"),
    Plus("M5 12H19 M12 5V19"),
    More("M5 12h.3 M12 12h.3 M19 12h.3"),
    Right("M9 6l6 6-6 6"),
    Down("M6 9l6 6 6-6"),
    Check("M4 12l5 5 11-11"),
    Trash("M4 6H20 M10 3H14 M6 6V21H18V6 M10 10V17 M14 10V17"),
    Speed("M5 19Q2 17 2 13a10 10 0 0 1 16-8 M21 9Q24 15 19 19H5 M12 14L19 6L11 13Z"),
    Folder("M3 19V5H10L12 7H20 M3 19H19L22 10H6Z"),
    Paste("M8 5H4V21H20V5H16 M9 3H15V7H9Z"),
    Edit("M3 5H15 M3 10H11 M3 15H7 M10 21V17L19 8L22 11L13 20Z"),
    Cloud("M7 19a5 5 0 0 1-.9-9.9a6.5 6.5 0 0 1 12.6 1.2A4.4 4.4 0 0 1 18 19Z"),
    Lock("M5 10H19V21H5Z M8 10V7a4 4 0 1 1 8 0V10 M12 14V17"),
    Eye("M2 12Q12-3 22 12Q12 27 2 12Z M15 12a3 3 0 1 1-6 0a3 3 0 1 1 6 0"),
    EyeOff("M3 3L21 21 M6 7Q4 8 2 12Q8 21 16 18 M10 5Q17 4 22 12L19 16 M9 10Q8 15 14 15"),
    Search("M17 10a7 7 0 1 1-14 0a7 7 0 1 1 14 0 M15 15L21 21"),
    Upload("M5 3H14L19 8V21H5Z M12 18V10 M9 13L12 10L15 13"),
    Probe("M20 17A10 10 0 1 0 17 20 M16 13A4 4 0 1 0 13 16 M12 12L20 20"),
    Share("M8 11L16 6 M8 13L16 18 M8 12a3 3 0 1 1-6 0a3 3 0 1 1 6 0 M22 5a3 3 0 1 1-6 0a3 3 0 1 1 6 0 M22 19a3 3 0 1 1-6 0a3 3 0 1 1 6 0");

    val path by lazy { PathParser().parsePathString(data).toPath() }
}

@Composable
internal fun Glyph(mark: Mark, tint: Color = LocalContentColor.current, size: Dp = 22.dp) {
    Canvas(Modifier.size(size)) {
        scale(this.size.width / 24f, pivot = Offset.Zero) {
            drawPath(mark.path, tint, style = Stroke(if (mark == Mark.More) 3.5f else 2f,
                cap = StrokeCap.Round, join = StrokeJoin.Round))
        }
    }
}
