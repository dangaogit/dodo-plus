package app.dodoplus.ui

import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.*
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.dodoplus.BuildConfig
import app.dodoplus.data.*
import app.dodoplus.ffi.MobileTransportMode
import app.dodoplus.ui.theme.Tokens

@Composable
internal fun ProfilesScreen(repo: DodoVpnRepository, profiles: List<ProfileSummary>, state: MobileConnState,
    submit: Submit, openLogs: () -> Unit, add: () -> Unit, edit: (ProfileSummary) -> Unit,
    toggle: (ProfileSummary) -> Unit) {
    val t = LocalLanguage.current
    val mode by repo.routingMode.collectAsStateWithLifecycle()
    val banner by repo.networkBanner.collectAsStateWithLifecycle()
    val active = profiles.find { it.active }
    val saved = profiles.filterNot { it.active }
    val holding = state is MobileConnState.Holding
    val list = rememberLazyListState()
    var lastId by rememberSaveable { mutableStateOf(active?.id) }
    LaunchedEffect(holding, active?.id) {
        if (holding || active?.id != lastId) list.scrollToItem(0)
        lastId = active?.id
    }

    Column {
        Header("Dodo Plus", list.canScrollBackward, leading = {
            Box(Modifier.padding(end = 10.dp).size(32.dp).background(colors.primary, RoundedCornerShape(10.dp)),
                contentAlignment = Alignment.Center) { Glyph(Mark.Shield, colors.onPrimary, 20.dp) }
        }) {
            ActionIcon(Mark.Terminal, t.logs, openLogs)
            ActionIcon(Mark.Plus, t.importProfile, add)
        }
        BoxWithConstraints(Modifier.fillMaxSize()) {
            val wide = maxWidth >= 600.dp
            val margin = if (wide) 24.dp else 16.dp
            val savedItems: LazyListScope.() -> Unit = {
                if (saved.isNotEmpty() || wide) item {
                    Text(t("已保存配置", "Saved profiles"), style = type.labelLarge, color = colors.onSurfaceVariant)
                }
                items(saved, key = { it.id }) { p ->
                    ProfileCard(p, repo, state, submit, edit) { toggle(p) }
                }
                if (wide) item {
                    OutlinedButton(add, Modifier.fillMaxWidth().heightIn(min = 48.dp)) {
                        Glyph(Mark.Plus)
                        Text(t.importProfile)
                    }
                }
            }
            Row(Modifier.padding(horizontal = margin), horizontalArrangement = Arrangement.spacedBy(16.dp)) {
                LazyColumn(Modifier.weight(if (wide) 1.18f else 1f), state = list,
                    contentPadding = PaddingValues(vertical = 8.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
                    if (holding) item { HoldingBanner { submit { repo.disconnect() } } }
                    banner?.let { item { Advisory(it.message) } }
                    if (!BuildConfig.HAS_MOBILE_CORE) item { Caption(t.preview) }
                    if (state is MobileConnState.Error) item { Problem(t.errorMessage(state.message)) }
                    if (active != null) {
                        item {
                            Segments(listOf(t("规则（智能分流）", "Smart rules"), t("全局", "Global"), t.direct),
                                mode.ordinal) { submit { repo.setRoutingMode(RoutingMode.entries[it]) } }
                        }
                        item(key = "active-${active.id}") {
                            ProfileCard(active, repo, state, submit, edit, direct = mode == RoutingMode.OFF) { toggle(active) }
                        }
                        if (state is MobileConnState.Connected || holding) item(key = "stats-${active.id}") {
                            val stats by repo.liveStats.collectAsStateWithLifecycle()
                            TrafficPanel(stats, holding)
                        }
                    } else item {
                        Panel {
                            Text(t("添加第一份配置", "Add your first profile"), style = type.headlineSmall)
                            Caption(t("导入 .dodo.yaml 配置文件以开始", "Import a .dodo.yaml file to get started"))
                            Primary(t.importProfile, Modifier.fillMaxWidth(), icon = Mark.Plus, click = add)
                        }
                    }
                    if (!wide) savedItems()
                }
                if (wide && active != null) LazyColumn(Modifier.weight(1f),
                    contentPadding = PaddingValues(vertical = 8.dp), verticalArrangement = gap, content = savedItems)
            }
        }
    }
}

@Composable
private fun HoldingBanner(disconnect: () -> Unit) {
    val t = LocalLanguage.current
    Panel(border = Tokens.holdingBorderLight, fill = colors.tertiaryContainer) {
        Row(horizontalArrangement = gap) {
            Box(Modifier.size(36.dp).background(colors.tertiary.copy(alpha = .16f), fieldShape),
                contentAlignment = Alignment.Center) { Glyph(Mark.Alert, colors.onTertiaryContainer) }
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(t("重连保护中（Holding）", "Holding · Reconnecting"), style = type.labelLarge,
                    color = colors.onTertiaryContainer)
                Text(t("已阻断代理流量并防止 DNS 泄漏，正在自动重连…",
                    "Proxy traffic and DNS leaks are blocked while the tunnel reconnects automatically."),
                    style = type.bodyMedium, color = colors.onTertiaryContainer)
            }
        }
        OutlinedButton(disconnect, Modifier.fillMaxWidth().heightIn(min = 48.dp), shape = fieldShape,
            border = BorderStroke(1.dp, colors.error),
            colors = ButtonDefaults.outlinedButtonColors(containerColor = colors.surface, contentColor = colors.error)) {
            Text(t("断开并恢复直连", "Disconnect and restore direct access"))
        }
    }
}

@Composable
private fun Advisory(message: String) {
    val t = LocalLanguage.current
    var show by remember(message) { mutableStateOf(false) }
    val (title, help) = when {
        message.contains("DNS", true) -> t(message, "Strict Private DNS may bypass routing") to
            t("在系统设置中打开「网络和互联网」→「私人 DNS」，选择「自动」并保存。", "In Android Settings, open Network & internet → Private DNS, choose Automatic and save.")
        message.contains("80%") || message.contains("FD") -> t(message, "File descriptors at 80% or higher") to
            t("暂停高并发下载，检查数据面健康度。若用量持续偏高，请重连并导出诊断包。", "Pause concurrent downloads and check datapath health. Reconnect and export a report if usage stays high.")
        else -> t(message, "Network sign-in required") to t("请通过系统的网络登录通知完成认证。", "Open the network sign-in notification to authenticate.")
    }
    Panel(padding = 0.dp) {
        Row(Modifier.fillMaxWidth().clickable { show = true }.heightIn(min = 52.dp).padding(12.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = tight) {
            Glyph(Mark.Info, colors.tertiary, 18.dp)
            Caption(title, Modifier.weight(1f))
            Text(t("查看说明", "Details"), style = type.labelMedium, color = colors.primary)
            Glyph(Mark.Right, colors.primary, 16.dp)
        }
    }
    if (show) AlertDialog(onDismissRequest = { show = false }, title = { Text(title) }, text = { Text(help) },
        confirmButton = { TextButton({ show = false }) { Text(t("知道了", "OK")) } })
}

private fun protocol(t: Language, live: String?, mode: MobileTransportMode): String {
    val configured = if (mode == MobileTransportMode.QUIC) "h3" else "h2"
    val value = live?.takeIf { it.isNotBlank() } ?: configured
    val channels = Regex("""\((\d+) 通道\)""").find(value)?.groupValues?.get(1)
    return when (value.substringBefore(" ").lowercase()) {
        "http/3", "h3" -> "HTTP/3 · QUIC"
        "http/2", "h2" -> "HTTP/2 · " + (channels?.let { t("$it 通道", "$it channels") } ?: "TCP")
        else -> value.replace("通道", t("通道", "channels"))
    }
}

@Composable
private fun ProfileCard(p: ProfileSummary, repo: DodoVpnRepository, state: MobileConnState, submit: Submit,
    edit: (ProfileSummary) -> Unit, direct: Boolean = false, toggle: () -> Unit) {
    val t = LocalLanguage.current
    val stats = if (p.active) repo.liveStats.collectAsStateWithLifecycle().value else null
    val holding = p.active && state is MobileConnState.Holding
    val connected = p.active && state is MobileConnState.Connected
    val (status, accent) = when (state) {
        MobileConnState.Connected -> {
            val label = if (direct) t("已连接 · 直连", "Connected · Direct") else t("已连接", "Connected")
            label to colors.secondary
        }
        MobileConnState.Connecting -> t("连接中", "Connecting") to colors.primary
        MobileConnState.Disconnected -> t("未连接", "Disconnected") to colors.outline
        MobileConnState.Holding -> t("Holding 保护中", "Holding") to colors.tertiary
        is MobileConnState.Error -> t("异常", "Error") to colors.error
    }
    val border = when {
        holding -> Tokens.holdingBorderLight
        connected -> colors.secondary.copy(alpha = .32f)
        else -> colors.outlineVariant
    }
    val protocol = protocol(t, stats?.protocol?.takeIf { connected || holding }, p.transport)
    Panel(border = border, padding = 0.dp, spacing = 0.dp) {
        if (p.active) Row(Modifier.padding(start = 16.dp, top = 4.dp, end = 4.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = tight) {
            Badge(status, accent)
            Box(Modifier.weight(1f)) {
                Badge(protocol, colors.outline, technical = true, dot = false,
                    modifier = Modifier.border(1.dp, colors.outlineVariant, CircleShape))
            }
            ProfileMenu(p, repo, state, submit, edit)
        }
        Row(Modifier.padding(start = 16.dp, end = if (p.active) 16.dp else 4.dp,
            top = if (p.active) 2.dp else 14.dp, bottom = 14.dp), verticalAlignment = Alignment.CenterVertically) {
            BoxWithConstraints(Modifier.weight(1f).padding(end = 8.dp)) {
                val inline = !p.active && maxWidth >= 208.dp
                Column(verticalArrangement = Arrangement.spacedBy(3.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = tight) {
                        Text(p.name, Modifier.weight(1f, fill = false), maxLines = 1, overflow = TextOverflow.Ellipsis,
                            style = if (p.active) type.headlineSmall else type.titleMedium)
                        if (inline) Badge(protocol, colors.outline, technical = true, dot = false)
                    }
                    Text(listOfNotNull(p.endpoint, p.username).joinToString(" · "), style = mono,
                        color = colors.onSurfaceVariant, maxLines = 2, overflow = TextOverflow.Ellipsis)
                    if (!p.active && !inline) Text(protocol, style = mono, color = colors.onSurfaceVariant)
                }
            }
            Switch(p.active && state.running, { toggle() }, Modifier.heightIn(min = 48.dp)
                .semantics { contentDescription = p.name }, colors = SwitchDefaults.colors(
                    checkedTrackColor = accent, checkedThumbColor = Color.White,
                    uncheckedTrackColor = colors.surfaceContainerHigh, uncheckedBorderColor = colors.outlineVariant,
                    uncheckedThumbColor = colors.outline))
            if (!p.active) ProfileMenu(p, repo, state, submit, edit)
        }
        if (connected || holding) Column(Modifier.padding(horizontal = 16.dp)) {
            HorizontalDivider()
            var probing by remember { mutableStateOf(false) }
            Row(Modifier.fillMaxWidth().padding(vertical = 6.dp), verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.weight(1f)) {
                    val ms = stats?.latencyMs?.takeIf { connected }
                    Badge(if (ms == null) t("隧道探活等待中 · -- ms", "Waiting · -- ms") else "$ms ms",
                        if (ms == null) colors.outline else colors.secondary, technical = true)
                }
                OutlinedButton({
                    probing = true
                    submit { try { repo.probeTunnelLatency() } finally { probing = false } }
                }, Modifier.heightIn(min = 48.dp), enabled = connected && !probing,
                    border = BorderStroke(1.dp, colors.outlineVariant), contentPadding = PaddingValues(horizontal = 14.dp)) {
                    if (probing) CircularProgressIndicator(Modifier.size(16.dp), strokeWidth = 2.dp)
                    else Glyph(Mark.Speed, size = 18.dp)
                    Spacer(Modifier.width(6.dp))
                    Text(t("测速", "Test"), style = type.labelMedium)
                }
            }
        }
    }
}

@Composable
private fun ProfileMenu(p: ProfileSummary, repo: DodoVpnRepository, state: MobileConnState,
    submit: Submit, edit: (ProfileSummary) -> Unit) {
    val t = LocalLanguage.current
    var menu by remember { mutableStateOf(false) }
    var rename by remember { mutableStateOf(false) }
    var remove by remember { mutableStateOf(false) }
    Box {
        ActionIcon(Mark.More, t("配置操作", "Profile actions")) { menu = true }
        DropdownMenu(menu, { menu = false }) {
            if (!p.active) DropdownMenuItem({ Text(t("设为当前", "Set as current")) },
                { menu = false; submit { repo.activateProfile(p.id) } }, enabled = !state.running)
            DropdownMenuItem({ Text(t("重命名", "Rename")) }, { menu = false; rename = true })
            DropdownMenuItem({ Text(t("编辑凭据", "Edit credentials")) }, { menu = false; edit(p) })
            DropdownMenuItem({ Text(t.remove, color = colors.error) }, { menu = false; remove = true })
        }
    }
    if (rename) Sheet(t("修改配置名称", "Rename profile"), { rename = false }) {
        var name by remember { mutableStateOf(p.name) }
        val form = rememberForm()
        OutlinedTextField(name, { name = it }, Modifier.fillMaxWidth(), singleLine = true, shape = fieldShape)
        Problem(form.error)
        Primary(t.save, Modifier.fillMaxWidth(), enabled = name.isNotBlank() && name.length <= 180, busy = form.busy) {
            form.run { repo.renameProfile(p.id, name); rename = false }
        }
    }
    if (remove) Confirm(t("删除「${p.name}」？", "Delete ${p.name}?"),
        t("同时删除已保存的凭据。如果正在连接，将先断开。", "Saved credentials will also be deleted. An active session will disconnect."),
        t.remove, { remove = false }) { submit { repo.deleteProfile(p.id) } }
}
