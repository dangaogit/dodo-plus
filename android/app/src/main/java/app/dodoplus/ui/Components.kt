@file:OptIn(ExperimentalMaterial3Api::class)

package app.dodoplus.ui

import androidx.compose.animation.core.*
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.rotate
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.dodoplus.data.RuleSource
import app.dodoplus.ui.theme.Tokens
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.launch

internal val colors @Composable get() = MaterialTheme.colorScheme
internal val type @Composable get() = MaterialTheme.typography
internal val mono = Tokens.typography.labelSmall
internal val monoBody = mono.copy(fontSize = 14.sp, lineHeight = 20.sp)
internal val fieldShape = RoundedCornerShape(8.dp)
internal val gap = Arrangement.spacedBy(12.dp)
internal val tight = Arrangement.spacedBy(8.dp)
internal val expandMotion = tween<androidx.compose.ui.unit.IntSize>(220, easing = CubicBezierEasing(.2f, 0f, 0f, 1f))

@Composable
internal fun Panel(
    modifier: Modifier = Modifier, border: Color = colors.outlineVariant,
    fill: Color = colors.surface, padding: Dp = 16.dp, spacing: Dp = 12.dp,
    content: @Composable ColumnScope.() -> Unit,
) {
    Surface(modifier.fillMaxWidth(), shape = Tokens.panel, border = BorderStroke(1.dp, border),
        color = fill, contentColor = colors.onSurface, shadowElevation = 0.dp) {
        Column(Modifier.padding(padding), verticalArrangement = Arrangement.spacedBy(spacing), content = content)
    }
}

@Composable
internal fun Caption(text: String, modifier: Modifier = Modifier) =
    Text(text, modifier, style = type.bodySmall, color = colors.onSurfaceVariant)

@Composable
internal fun Problem(text: String?) {
    if (!text.isNullOrBlank()) Text(text, Modifier.fillMaxWidth().background(colors.errorContainer, fieldShape)
        .padding(12.dp), style = type.bodyMedium, color = colors.onErrorContainer)
}

@Composable
internal fun Header(title: String, scrolled: Boolean, leading: @Composable () -> Unit = {},
    actions: @Composable RowScope.() -> Unit = {}) {
    Row(Modifier.fillMaxWidth().heightIn(min = 64.dp).padding(horizontal = 16.dp),
        verticalAlignment = Alignment.CenterVertically) {
        leading()
        Text(title, Modifier.weight(1f), style = type.headlineMedium)
        actions()
    }
    HorizontalDivider(color = if (scrolled) colors.outlineVariant else Color.Transparent)
}

@Composable
internal fun ActionIcon(mark: Mark, description: String, action: () -> Unit) {
    IconButton(action, Modifier.size(48.dp).semantics { contentDescription = description }) {
        Glyph(mark, colors.onSurfaceVariant)
    }
}

@Composable
internal fun Chevron(open: Boolean) {
    val angle by animateFloatAsState(if (open) 180f else 0f, tween(220), label = "Chevron")
    Box(Modifier.rotate(angle)) { Glyph(Mark.Down, colors.onSurfaceVariant, 18.dp) }
}

@Composable
internal fun Segments(labels: List<String>, index: Int, filled: Boolean = false,
    numeric: Int = -1, select: (Int) -> Unit) {
    val shape = if (filled) RoundedCornerShape(12.dp) else CircleShape
    BoxWithConstraints(Modifier.fillMaxWidth().clip(shape)
        .background(if (filled) colors.surface else colors.surfaceContainerLow)
        .border(1.dp, colors.outlineVariant, shape).padding(horizontal = 4.dp)) {
        val width = maxWidth / labels.size
        val offset by animateDpAsState(width * index, tween(180, easing = LinearOutSlowInEasing), label = "Selection")
        Box(Modifier.matchParentSize().padding(vertical = 4.dp)) {
            Box(Modifier.offset { IntOffset(offset.roundToPx(), 0) }.width(width).fillMaxHeight()
                .background(if (filled) colors.primary else colors.surface, if (filled) fieldShape else CircleShape))
        }
        Row(Modifier.selectableGroup().height(IntrinsicSize.Min)) {
            labels.forEachIndexed { i, label ->
                val active = i == index
                Box(Modifier.weight(1f).fillMaxHeight().heightIn(min = 48.dp).clip(shape)
                    .selectable(active, role = Role.Tab) { if (!active) select(i) }
                    .padding(horizontal = 2.dp, vertical = 8.dp), contentAlignment = Alignment.Center) {
                    Text(label, textAlign = TextAlign.Center,
                        style = if (numeric == i) mono.copy(fontSize = 11.sp) else type.labelMedium,
                        color = if (!active) colors.onSurfaceVariant else if (filled) colors.onPrimary else colors.onPrimaryContainer)
                }
            }
        }
    }
}

@Composable
internal fun Badge(label: String, accent: Color = colors.secondary, technical: Boolean = false,
    dot: Boolean = true, modifier: Modifier = Modifier) {
    val (bg, fg) = when (accent) {
        colors.secondary -> colors.secondaryContainer to colors.onSecondaryContainer
        colors.tertiary -> colors.tertiaryContainer to colors.onTertiaryContainer
        colors.primary -> colors.primaryContainer to colors.onPrimaryContainer
        colors.error -> colors.errorContainer to colors.error
        else -> colors.surfaceContainerLow to colors.onSurfaceVariant
    }
    Row(modifier.background(bg, CircleShape).padding(horizontal = 10.dp, vertical = 4.dp),
        horizontalArrangement = Arrangement.spacedBy(6.dp), verticalAlignment = Alignment.CenterVertically) {
        if (dot) Box(Modifier.size(7.dp).background(accent, CircleShape))
        Text(label, style = if (technical) mono else type.labelMedium, color = fg)
    }
}

@Composable
internal fun RuleSourceBadge(source: RuleSource) {
    val t = LocalLanguage.current
    val cloud = source == RuleSource.Cloud
    val label = when (source) {
        RuleSource.Cloud -> t("云端", "Cloud")
        RuleSource.Custom -> t("自定义", "Custom")
        RuleSource.Default -> t("默认", "Default")
    }
    val accent = if (cloud) colors.primary else colors.onSurfaceVariant
    Row(Modifier.background(if (cloud) colors.surfaceContainer else colors.background, CircleShape)
        .padding(horizontal = 8.dp, vertical = 4.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        if (cloud) Glyph(Mark.Cloud, accent, 14.dp)
        Text(label, style = type.labelMedium, color = accent)
    }
}

@Composable
internal fun PolicyBadge(policy: String, full: Boolean = false) {
    val t = LocalLanguage.current
    val (name, accent) = when (policy.uppercase()) {
        "DIRECT" -> t("直连 DIRECT", "DIRECT") to colors.secondary
        "PROXY", "TUNNEL" -> t("隧道 TUNNEL", "TUNNEL") to colors.primary
        "REJECT" -> t("拒绝 REJECT", "REJECT") to colors.error
        else -> policy to colors.outline
    }
    val short = when (accent) {
        colors.primary -> t.tunnel
        colors.secondary -> t.direct
        colors.error -> t.reject
        else -> policy
    }
    Badge(if (full) name else short, accent, dot = full)
}

@Composable
internal fun Primary(label: String, modifier: Modifier = Modifier, enabled: Boolean = true,
    busy: Boolean = false, icon: Mark? = null, click: () -> Unit) {
    Button(click, modifier.heightIn(min = 48.dp), enabled = enabled && !busy, shape = fieldShape,
        contentPadding = PaddingValues(horizontal = 14.dp, vertical = 8.dp)) {
        if (busy) CircularProgressIndicator(Modifier.size(18.dp), strokeWidth = 2.dp)
        else icon?.let { Glyph(it, size = 18.dp) }
        if (busy || icon != null) Spacer(Modifier.width(8.dp))
        Text(label, style = type.labelLarge, textAlign = TextAlign.Center)
    }
}

@Composable
internal fun Search(value: String, hint: String, modifier: Modifier = Modifier, edit: (String) -> Unit) {
    OutlinedTextField(value, edit, modifier.fillMaxWidth(), singleLine = true, shape = fieldShape,
        placeholder = { Text(hint, style = type.bodyMedium, maxLines = 1) },
        leadingIcon = { Glyph(Mark.Search, colors.onSurfaceVariant, 20.dp) },
        colors = OutlinedTextFieldDefaults.colors(unfocusedBorderColor = colors.outlineVariant,
            unfocusedContainerColor = colors.surface, focusedContainerColor = colors.surface))
}

@Composable
internal fun Sheet(title: String, close: () -> Unit, content: @Composable ColumnScope.() -> Unit) {
    ModalBottomSheet(onDismissRequest = close, shape = Tokens.sheetShape, containerColor = colors.surface,
        sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true),
        dragHandle = { BottomSheetDefaults.DragHandle(width = 36.dp, height = 4.dp, color = colors.outlineVariant) }) {
        Column(Modifier.fillMaxWidth().imePadding().verticalScroll(rememberScrollState())
            .padding(horizontal = 20.dp).padding(bottom = 20.dp), verticalArrangement = gap) {
            Text(title, style = type.headlineSmall)
            content()
        }
    }
}

@Composable
internal fun Confirm(title: String, message: String, label: String, close: () -> Unit, confirm: () -> Unit) {
    AlertDialog(onDismissRequest = close, title = { Text(title, style = type.headlineSmall) },
        text = { Text(message) }, containerColor = colors.surface,
        dismissButton = { TextButton(close) { Text(LocalLanguage.current.cancel) } },
        confirmButton = { TextButton({ close(); confirm() }) { Text(label, color = colors.error) } })
}

// Errors must stay in the modal that initiated the operation, above the scaffold snackbar.
internal class Form(private val language: Language, private val scope: kotlinx.coroutines.CoroutineScope) {
    var busy by mutableStateOf(false)
        private set
    var error by mutableStateOf<String?>(null)

    fun run(action: suspend () -> Unit) {
        if (busy) return
        busy = true
        error = null
        scope.launch {
            try { action() }
            catch (e: CancellationException) { throw e }
            catch (e: Exception) { error = language.error(e) }
            finally { busy = false }
        }
    }
}

@Composable
internal fun rememberForm(): Form {
    val scope = rememberCoroutineScope()
    val language = LocalLanguage.current
    return remember(language, scope) { Form(language, scope) }
}
