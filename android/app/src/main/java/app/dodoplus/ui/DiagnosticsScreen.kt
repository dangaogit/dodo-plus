package app.dodoplus.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.CreateDocument
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.*
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.dodoplus.data.*
import app.dodoplus.ffi.MobileDnsHit
import app.dodoplus.ffi.MobilePathTrace
import app.dodoplus.ffi.MobileProbeResult
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

private fun Context.copyText(value: String) {
    getSystemService(ClipboardManager::class.java)?.setPrimaryClip(ClipData.newPlainText("Dodo Plus", value))
}

@Composable
internal fun DiagnosticsScreen(repo: DodoVpnRepository, submit: Submit, tab: Int, select: (Int) -> Unit) {
    val t = LocalLanguage.current
    val logs by repo.logs.collectAsStateWithLifecycle()
    val dns by repo.dnsHits.collectAsStateWithLifecycle()
    var clearedThrough by rememberSaveable { mutableLongStateOf(-1L) }
    val visible = remember(logs, clearedThrough) { logs.asReversed().filter { it.time > clearedThrough } }
    val list = key(tab) { rememberLazyListState() }
    val context = LocalContext.current
    var keyword by rememberSaveable { mutableStateOf("") }
    var domain by rememberSaveable { mutableStateOf("") }
    val count = dns.count
    val clock = remember { SimpleDateFormat("HH:mm:ss", Locale.ROOT) }
    fun line(log: UiLogEntry) = "${clock.format(Date(log.time))}  ${log.message}"
    val matches = remember(visible, keyword) { visible.map(::line).filter { it.contains(keyword.trim(), true) } }
    var outbound by rememberSaveable { mutableStateOf(DnsFilter.All) }
    val counts = remember(dns.entries, domain) { DnsMatches(dns.entries, domain) }
    val hits = counts[outbound]
    val session = remember { ProbeSession() }
    val probe = rememberForm()
    Column {
        Header(t("诊断与工具箱", "Diagnostics"), list.canScrollBackward, leading = {
            Glyph(Mark.Shield, colors.primary)
            Spacer(Modifier.width(8.dp))
        }) { Badge(t("自动脱敏已启用", "Redaction on")) }
        Column(Modifier.weight(1f).padding(horizontal = 16.dp).padding(top = 6.dp)) {
            Segments(listOf(t.logs, t("网络工具箱", "Toolbox"), t("DNS 命中 ($count)", "DNS ($count)")),
                tab, filled = true, numeric = 2, select = select)
            LazyColumn(Modifier.fillMaxSize(), state = list, verticalArrangement = gap,
                contentPadding = PaddingValues(vertical = 16.dp)) {
                when (tab) {
                    0 -> {
                        item {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Search(keyword, t("过滤日志", "Filter logs"), Modifier.weight(1f)) { keyword = it }
                                TextButton({ submit { context.copyText(matches.joinToString("\n")) } },
                                    enabled = matches.isNotEmpty()) { Text(t.copy) }
                                TextButton({ clearedThrough = logs.maxOfOrNull { it.time } ?: -1L },
                                    enabled = visible.isNotEmpty()) { Text(t.clear) }
                            }
                            Caption(t("清空仅隐藏当前日志，不影响诊断包。", "Clearing hides current entries from this view only."))
                        }
                        if (matches.isEmpty()) item { Caption(t("暂无日志", "No logs")) }
                        items(matches) { message ->
                            SelectionContainer { Text(message, style = mono, color = colors.onSurface) }
                        }
                    }
                    1 -> {
                        item { Toolbox(repo, session, probe) }
                        item { DnsRepair(repo) }
                        item {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Text(t("最近 DNS 命中", "Recent DNS hits") + " · $count", Modifier.weight(1f), style = monoBody)
                                TextButton({ select(2) }) { Text(t("全部记录", "View all")) }
                            }
                        }
                        if (dns.entries.isEmpty()) item { Caption(t("暂无 DNS 命中", "No DNS hits")) }
                        items(dns.entries.take(2)) { hit -> DnsCard(hit, repo, submit) }
                        item {
                            Panel {
                                Row(verticalAlignment = Alignment.CenterVertically) {
                                    Text(t("实时核心日志 · 最新", "Latest log"), Modifier.weight(1f), style = type.labelLarge)
                                    TextButton({ select(0) }) { Text(t("完整日志 ›", "All logs ›")) }
                                }
                                Text(visible.firstOrNull()?.let(::line) ?: t("暂无日志", "No logs"),
                                    Modifier.fillMaxWidth().background(colors.surfaceContainerLow, fieldShape).padding(12.dp),
                                    style = mono, maxLines = 4, overflow = TextOverflow.Ellipsis)
                            }
                        }
                    }
                    2 -> {
                        item {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Search(domain, t("搜索域名或 IP", "Domain or IP"), Modifier.weight(1f)) { domain = it }
                                TextButton({ submit { repo.clearDnsHits() } }, enabled = dns.entries.isNotEmpty()) { Text(t.clear) }
                            }
                        }
                        item {
                            Segments(listOf(
                                t("全部", "All") + " (${counts[DnsFilter.All].size})",
                                t("仅隧道", "Tunnel") + " (${counts[DnsFilter.Tunnel].size})",
                                t("仅直连", "Direct") + " (${counts[DnsFilter.Direct].size})",
                            ), outbound.ordinal) { outbound = DnsFilter.entries[it] }
                        }
                        if (hits.isEmpty()) item { Caption(t("暂无 DNS 命中", "No DNS hits")) }
                        items(hits) { hit -> DnsCard(hit, repo, submit) }
                    }
                }
            }
        }
        ExportBar(repo, submit)
    }
}

@Composable
private fun DnsRepair(repo: DodoVpnRepository) {
    val t = LocalLanguage.current
    val connection by repo.connectionState.collectAsStateWithLifecycle()
    val repair = rememberForm()
    var rebuilding by remember(connection) { mutableStateOf(false) }
    var completed by remember(connection) { mutableStateOf(false) }
    Panel(spacing = 8.dp) {
        Caption(t("已连接但网页打不开时，可刷新 Dodo 的 DNS 和分流缓存。不会断开 VPN 或清除其他应用的缓存。",
            "If a page won’t load, refresh Dodo’s DNS and routing caches. This keeps the VPN connected and leaves other apps’ caches intact."))
        OutlinedButton({
            repair.run {
                rebuilding = false
                completed = false
                repo.refreshDnsAndRouting()
                completed = true
            }
        }, Modifier.fillMaxWidth().heightIn(min = 48.dp), shape = fieldShape,
            enabled = connection == MobileConnState.Connected && !repair.busy) {
            Text(if (repair.busy && !rebuilding) t("正在刷新…", "Refreshing…") else t("刷新 DNS 与分流缓存", "Refresh DNS and routing"))
        }
        Caption(t("如果多个应用仍无法联网，可让系统重新接管流量。此操作保留当前协议，可能短暂影响现有连接。",
            "If several apps still cannot connect, rebuild the VPN interface. This keeps the protocol and may briefly interrupt existing connections."))
        OutlinedButton({
            repair.run {
                rebuilding = true
                completed = false
                repo.rebuildVpnInterface()
                completed = true
            }
        }, Modifier.fillMaxWidth().heightIn(min = 48.dp), shape = fieldShape,
            enabled = connection == MobileConnState.Connected && !repair.busy) {
            Text(if (repair.busy && rebuilding) t("正在重建…", "Rebuilding…") else t("重建 VPN 接口", "Rebuild VPN interface"))
        }
        if (completed) Badge(if (rebuilding) t("已重建，请重试访问", "Rebuilt. Try again.") else t("已刷新，请重试访问", "Refreshed. Try again."))
        Problem(repair.error)
    }
}

private class ProbeSession {
    var tool by mutableIntStateOf(0)
    var target by mutableStateOf("")
    var trace by mutableStateOf<MobilePathTrace?>(null)
    var result by mutableStateOf<MobileProbeResult?>(null)

    fun clear() {
        trace = null
        result = null
    }
}

@Composable
private fun Toolbox(repo: DodoVpnRepository, session: ProbeSession, probe: Form) {
    val t = LocalLanguage.current
    val focus = LocalFocusManager.current
    Panel {
        Row(Modifier.horizontalScroll(rememberScrollState()), horizontalArrangement = tight) {
            listOf(t("PathTrace 路由追踪", "PathTrace"), t("隧道 Ping", "Tunnel ping"), t("DNS 解析", "DNS lookup"))
                .forEachIndexed { i, label ->
                    val selected = session.tool == i
                    OutlinedButton({
                        session.tool = i
                        session.clear()
                        probe.error = null
                    }, Modifier.heightIn(min = 48.dp), enabled = !probe.busy,
                        contentPadding = PaddingValues(horizontal = 11.dp),
                        border = BorderStroke(1.dp, if (selected) colors.primary else colors.outlineVariant),
                        colors = ButtonDefaults.outlinedButtonColors(
                            containerColor = if (selected) colors.primary else colors.surfaceContainerLow,
                            contentColor = if (selected) colors.onPrimary else colors.onSurfaceVariant)) {
                        Text(label, style = type.labelMedium)
                    }
                }
        }
        Row(horizontalArrangement = tight, verticalAlignment = Alignment.CenterVertically) {
            OutlinedTextField(session.target, { session.target = it; session.clear(); probe.error = null },
                Modifier.weight(1f), singleLine = true, shape = fieldShape, textStyle = monoBody, enabled = !probe.busy,
                placeholder = { Text(t("域名或 IP", "Domain or IP"), style = type.bodyMedium) })
            Primary(t("探测", "Probe"), Modifier, enabled = session.target.isNotBlank(), busy = probe.busy, icon = Mark.Probe) {
                focus.clearFocus()
                session.clear()
                probe.run {
                    val target = session.target
                    when (session.tool) {
                        0 -> session.trace = repo.runPathTrace(target)
                        1 -> session.result = repo.runTunnelPing(target)
                        else -> session.result = repo.runDnsLookup(target)
                    }
                }
            }
        }
        Problem(probe.error)
        val trace = session.trace
        val result = session.result
        if (trace != null || result != null) Panel(fill = colors.surfaceContainerLow, padding = 12.dp, spacing = 8.dp) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                if (trace != null) PolicyBadge(trace.outbound, full = true)
                else if (result?.ok == true) Badge(t("成功", "Success"))
                else Badge(t("失败", "Failed"), colors.error)
                Spacer(Modifier.weight(1f))
                Text("${trace?.elapsedMs ?: result?.elapsedMs} ms", style = monoBody, color = colors.onSecondaryContainer)
            }
            HorizontalDivider()
            Text(t("目标 IP  ", "Target IP  ") + (trace?.ip ?: result?.resolvedIp ?: "—") +
                (trace?.country?.let { " · $it" } ?: ""), style = mono)
            if (trace != null) {
                Text(listOfNotNull(trace.delivery, trace.dnsVia).joinToString(" · "), style = mono)
                FlowRow(horizontalArrangement = tight, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                    Text(t("命中规则", "Matched rule"), style = type.labelMedium)
                    RuleSourceBadge(ruleSource(trace.ruleSource))
                    Text(listOfNotNull(trace.ruleKind, trace.rule).joinToString(" · ").ifBlank { "—" },
                        style = mono, color = colors.onPrimaryContainer)
                }
                Problem(trace.error)
            }
            if (result != null) Text(result.detail, style = mono, color = if (result.ok) colors.onSurface else colors.error)
        }
    }
}

@Composable
private fun DnsCard(hit: MobileDnsHit, repo: DodoVpnRepository, submit: Submit) {
    val t = LocalLanguage.current
    val source = ruleSource(hit.ruleSource, hit.pinnedOutbound)
    Panel(spacing = 8.dp) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = tight) {
            Text(hit.name, Modifier.weight(1f), style = monoBody)
            RuleSourceBadge(source)
            PolicyBadge(hit.outbound)
        }
        Text(listOfNotNull(hit.ip, hit.country, hit.via, hit.upstream, t("${hit.hits} 次", "${hit.hits} hits"))
            .filter { it.isNotBlank() }.joinToString(" · "), style = mono, color = colors.onSurfaceVariant)
        hit.matchedRule?.takeIf { it.isNotBlank() }?.let { expression ->
            val origin = when (source) {
                RuleSource.Cloud -> t("云端共享", "Shared cloud")
                RuleSource.Custom -> t("自定义", "Custom")
                RuleSource.Default -> t("默认", "Default")
            }
            Text(t("命中规则: ", "Matched rule: ") + "$origin · $expression", style = mono,
                color = if (source == RuleSource.Cloud) colors.primary else colors.onSurface)
        }
        Text(t("固定后缀  ", "Pin suffix  ") + hit.suffix, style = mono, color = colors.onSurfaceVariant)
        Row(horizontalArrangement = tight) {
            listOf("DIRECT", "TUNNEL").forEach { outbound ->
                val pinned = hit.pinnedOutbound.equals(outbound, ignoreCase = true)
                val direct = outbound == "DIRECT"
                val accent = if (direct) colors.secondary else colors.primary
                val bg = if (direct) colors.secondaryContainer else colors.primaryContainer
                val fg = if (direct) colors.onSecondaryContainer else colors.onPrimaryContainer
                OutlinedButton({ submit { repo.pinDomain(hit.suffix, outbound) } },
                    Modifier.weight(1f).heightIn(min = 48.dp), shape = fieldShape,
                    border = BorderStroke(1.dp, if (pinned) accent else colors.outlineVariant),
                    colors = ButtonDefaults.outlinedButtonColors(containerColor = if (pinned) bg else colors.surface,
                        contentColor = if (pinned) fg else colors.onSurfaceVariant),
                    contentPadding = PaddingValues(horizontal = 6.dp)) {
                    if (pinned) Glyph(Mark.Check, size = 16.dp)
                    Text(if (direct) t("固定直连", "Pin direct") else t("固定隧道", "Pin tunnel"), style = type.labelMedium)
                }
            }
        }
        if (source == RuleSource.Cloud) {
            Caption(t("本地固定将覆盖云端共享规则", "A local pin overrides this shared cloud rule."))
        }
    }
}

@Composable
private fun ExportBar(repo: DodoVpnRepository, submit: Submit) {
    val t = LocalLanguage.current
    val context = LocalContext.current
    var report by remember { mutableStateOf<String?>(null) }
    var preparing by remember { mutableStateOf(false) }
    val save = rememberLauncherForActivityResult(CreateDocument("text/markdown")) { uri ->
        if (uri != null) submit {
            val content = report ?: repo.exportDiagnosticBundle()
            withContext(Dispatchers.IO) {
                requireNotNull(context.contentResolver.openOutputStream(uri, "wt")).use { it.write(content.toByteArray()) }
            }
            report = null
        }
    }
    HorizontalDivider()
    Column(Modifier.padding(horizontal = 16.dp, vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(5.dp)) {
        Primary(t("导出 / 分享脱敏诊断包 (.md)", "Export / share redacted report (.md)"),
            modifier = Modifier.fillMaxWidth(), busy = preparing, icon = Mark.Share) {
            preparing = true
            submit { try { report = repo.exportDiagnosticBundle() } finally { preparing = false } }
        }
        Caption(t("私钥、密码与会话令牌已自动脱敏。请仅分享给可信对象。",
            "Keys, passwords and tokens are redacted. Share only with trusted recipients."))
    }
    report?.let { md ->
        Sheet(t("脱敏诊断包", "Redacted report"), { report = null }) {
            Primary(t("系统分享", "Share"), Modifier.fillMaxWidth(), icon = Mark.Share) {
                report = null
                submit {
                    val send = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, md)
                    context.startActivity(Intent.createChooser(send, t("分享诊断报告", "Share report")))
                }
            }
            OutlinedButton({ save.launch("Dodo-Plus.md") }, Modifier.fillMaxWidth().heightIn(min = 48.dp), shape = fieldShape) {
                Text(t("保存 .md 文件", "Save .md file"))
            }
            TextButton({ report = null; submit { context.copyText(md) } }, Modifier.fillMaxWidth()) { Text(t.copy) }
        }
    }
}
