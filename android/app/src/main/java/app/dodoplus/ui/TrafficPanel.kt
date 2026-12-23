package app.dodoplus.ui

import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.*
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import app.dodoplus.data.LiveTrafficStats
import app.dodoplus.data.TrafficRate
import java.util.Locale
import org.json.JSONObject

private fun amount(bytes: Double, rate: Boolean = false): String {
    val units = listOf("B", "KB", "MB", "GB")
    var index = 0
    var n = bytes
    while (index < (if (rate) 2 else 3) && n >= 1024) {
        n /= 1024
        index++
    }
    val format = when {
        index == 0 || n >= 100 -> "%.0f"
        index == 3 && n < 10 -> "%.2f"
        else -> "%.1f"
    }
    return String.format(Locale.ROOT, format, n).removeSuffix(".0") + " " + units[index] + if (rate) "/s" else ""
}

@Composable
internal fun TrafficPanel(stats: LiveTrafficStats, holding: Boolean) {
    val t = LocalLanguage.current
    val seconds = stats.durationSeconds
    val rate = if (holding) TrafficRate() else stats.current
    Panel(padding = 0.dp, spacing = 0.dp) {
        Column(Modifier.padding(horizontal = 16.dp).padding(top = 16.dp, bottom = 4.dp), verticalArrangement = gap) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text(t("会话流量统计", "Session traffic"), Modifier.weight(1f), style = type.labelLarge)
                Text(String.format(Locale.ROOT, "%02d:%02d:%02d", seconds / 3600, seconds / 60 % 60, seconds % 60),
                    style = monoBody, color = colors.onSurfaceVariant)
            }
            Row(horizontalArrangement = gap) {
                Metric(t("↓ 下行 Download", "↓ Download"), colors.secondary, rate.down, stats.bytesDown)
                Metric(t("↑ 上行 Upload", "↑ Upload"), colors.primary, rate.up, stats.bytesUp)
            }
            if (holding) Badge(t("代理 TCP RST / DNS SERVFAIL 保护生效", "Proxy TCP RST / DNS SERVFAIL active"),
                colors.tertiary, technical = true)
            else TrafficChart(stats.samples)
            Datapath(stats.datapathJson, holding)
        }
    }
}

@Composable
private fun RowScope.Metric(name: String, accent: Color, speed: Long, total: ULong) {
    BoxWithConstraints(Modifier.weight(1f).background(colors.surfaceContainerLow, RoundedCornerShape(12.dp))) {
        val inset = if (maxWidth < 136.dp) 8.dp else 12.dp
        // Reserve ten mono glyphs regardless of the current sample.
        val available = maxWidth - inset * 2
        val size = (available.value / (6.1f * LocalDensity.current.fontScale)).coerceIn(14f, 20f)
        Column(Modifier.padding(inset), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(name, style = type.labelMedium, color = colors.onSurfaceVariant)
            Text(amount(speed.toDouble(), true), style = mono.copy(fontWeight = FontWeight.SemiBold,
                fontSize = size.sp, lineHeight = 28.sp), color = accent)
            Text(LocalLanguage.current("累计 ", "Total ") + amount(total.toDouble()), style = mono,
                color = colors.onSurfaceVariant)
        }
    }
}

@Composable
private fun TrafficChart(samples: List<TrafficRate>) {
    val down = colors.secondary
    val up = colors.primary
    val grid = colors.outlineVariant
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Canvas(Modifier.fillMaxWidth().height(80.dp)) {
            val dash = 3.dp.toPx()
            for (i in 1..3) {
                val y = size.height * i / 4
                drawLine(grid, Offset(0f, y), Offset(size.width, y), 1.dp.toPx(),
                    pathEffect = PathEffect.dashPathEffect(floatArrayOf(dash, dash)))
            }
            val history = samples.takeLast(30)
            val peak = history.maxOfOrNull { maxOf(it.down, it.up) }?.coerceAtLeast(1) ?: return@Canvas
            val step = size.width / 29
            val start = (30 - history.size) * step
            fun series(color: Color, area: Boolean, value: (TrafficRate) -> Long) {
                fun y(rate: TrafficRate) = size.height * (.96f - .88f * value(rate).toFloat() / peak)
                val path = Path()
                var last = y(history.first())
                path.moveTo(start, last)
                history.drop(1).forEachIndexed { i, rate ->
                    val x = start + (i + 1) * step
                    val mid = x - step / 2
                    val next = y(rate)
                    path.cubicTo(mid, last, mid, next, x, next)
                    last = next
                }
                drawPath(path, color, style = Stroke(2.dp.toPx(), cap = StrokeCap.Round))
                if (area) {
                    path.lineTo(size.width, size.height)
                    path.lineTo(start, size.height)
                    path.close()
                    drawPath(path, Brush.verticalGradient(listOf(color.copy(alpha = .22f), color.copy(alpha = 0f))))
                }
            }
            series(down, true) { it.down }
            series(up, false) { it.up }
        }
        Row {
            Text("-30s", Modifier.weight(1f), style = mono, color = colors.onSurfaceVariant)
            Caption(LocalLanguage.current("现在", "Now"))
        }
    }
}

@Composable
private fun Datapath(raw: String, holding: Boolean) {
    val t = LocalLanguage.current
    var expanded by remember { mutableStateOf(false) }
    val data = remember(raw) { runCatching { JSONObject(raw) }.getOrElse { JSONObject() } }
    fun n(key: String) = data.optLong(key, -1L).takeIf { it >= 0 }
    fun pair(a: String, b: String) = "${n(a) ?: "–"}/${n(b) ?: "–"}"
    val fd = pair("fd_open", "fd_soft")
    val flows = pair("proxy_flows", "proxy_flows_max")
    val soft = n("fd_soft") ?: 0
    val pressure = data.optBoolean("fd_pressure") || soft > 0 && (n("fd_open") ?: 0) >= .8 * soft
    val (status, accent) = when {
        holding -> t("重连挂起", "Holding") to colors.tertiary
        pressure -> t("FD 紧张", "FD pressure") to colors.tertiary
        n("proxy_flows") == null -> t("等待采样", "Pending") to colors.outline
        else -> t("正常", "OK") to colors.secondary
    }
    Column(Modifier.animateContentSize(expandMotion)) {
        HorizontalDivider()
        Row(Modifier.fillMaxWidth().clickable { expanded = !expanded }.heightIn(min = 48.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = tight) {
            Box(Modifier.size(7.dp).background(accent, CircleShape))
            Text(t("数据面健康度 · $status (FD $fd · 流槽 $flows)", "Datapath · $status (FD $fd · slots $flows)"),
                Modifier.weight(1f), style = mono.copy(fontSize = 11.sp), color = colors.onSurfaceVariant)
            Chevron(expanded)
        }
        if (expanded) Column(Modifier.fillMaxWidth().padding(bottom = 12.dp)
            .background(colors.surfaceContainerLow, fieldShape).padding(12.dp), verticalArrangement = tight) {
            val details = listOf(
                t("PROXY 字节预算", "PROXY bytes") to pair("proxy_budget_used", "proxy_budget_total"),
                t("主泵字节预算", "Pump bytes") to pair("main_budget_used", "main_budget_total"),
                t("主泵队列", "Pump queue") to n("main_queued"),
                t("主泵丢包", "Pump drops") to n("main_packet_drops"),
                t("PROXY 丢包", "PROXY drops") to n("proxy_packet_drops"),
                t("流槽上限丢包", "Flow cap drops") to n("proxy_flow_cap_drops"),
                t("UDP 丢包", "UDP drops") to n("udp_datagram_drops"))
            details.forEach { (label, value) ->
                Row { Caption(label, Modifier.weight(1f)); Text(value?.toString() ?: "–", style = mono) }
            }
        }
    }
}
