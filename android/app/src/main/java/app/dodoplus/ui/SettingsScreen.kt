package app.dodoplus.ui

import android.app.StatusBarManager
import android.content.ComponentName
import android.content.Intent
import android.graphics.drawable.Icon
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.OpenDocument
import androidx.compose.animation.animateContentSize
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.*
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.dodoplus.BuildConfig
import app.dodoplus.R
import app.dodoplus.data.*
import app.dodoplus.ffi.MobileCapacityPrefs
import app.dodoplus.ffi.MobileTransportMode
import app.dodoplus.service.DodoTileService
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

@Composable
internal fun SettingsScreen(repo: DodoVpnRepository, submit: Submit, changeLanguage: (Language) -> Unit) {
    val t = LocalLanguage.current
    val context = LocalContext.current
    val profiles by repo.profiles.collectAsStateWithLifecycle()
    val active = profiles.find { it.active }
    val capacity by repo.capacity.collectAsStateWithLifecycle()
    val list = rememberLazyListState()
    val scope = rememberCoroutineScope()
    var advanced by rememberSaveable { mutableStateOf(false) }
    var confirm by remember { mutableStateOf(false) }
    var language by remember { mutableStateOf(false) }
    var updated by rememberSaveable { mutableStateOf(false) }
    val bundled by produceState<Boolean?>(null, context) {
        value = withContext(Dispatchers.IO) {
            runCatching { "GeoLite2-Country.mmdb" in context.assets.list("").orEmpty() }.getOrDefault(false)
        }
    }
    val picker = rememberLauncherForActivityResult(OpenDocument()) { uri ->
        if (uri != null) submit { repo.importGeoIpDatabase(uri); updated = true }
    }
    Column {
        Row(Modifier.fillMaxWidth().heightIn(min = 64.dp).padding(horizontal = 16.dp),
            verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.SpaceBetween) {
            Box(Modifier.size(48.dp), contentAlignment = Alignment.Center) { Glyph(Mark.Shield, colors.primary) }
            Text(t("设置", "Settings"), style = type.headlineMedium)
            ActionIcon(Mark.Tune, t("展开手动覆盖", "Show capacity overrides")) {
                advanced = true
                scope.launch { list.animateScrollToItem(3) }
            }
        }
        HorizontalDivider(color = if (list.canScrollBackward) colors.outlineVariant else Color.Transparent)
        LazyColumn(Modifier.fillMaxSize(), state = list,
            contentPadding = PaddingValues(start = 16.dp, end = 16.dp, top = 8.dp, bottom = 24.dp),
            verticalArrangement = Arrangement.spacedBy(20.dp)) {
            item {
                Group(t("传输协议", "Transport protocol")) {
                    Transport(repo, active, capacity.tcpChannels, submit)
                }
            }
            item { DnsSettings(repo, submit) }
            item {
                Group(t("安全与常驻", "Security and background access")) {
                    Setting(t("Holding 断线防泄漏保护", "Holding leak protection"),
                        t("意外断线重连时阻断代理流量，防止 DNS 泄漏。", "Blocks proxy traffic and prevents DNS leaks during reconnection.")) {
                        Badge(t("自动", "Auto"))
                    }
                    HorizontalDivider()
                    Setting(t("系统「始终开启的 VPN」设置引导", "Always-on VPN settings"),
                        t("前往系统 VPN 设置开启常驻保护", "Enable always-on protection in Android settings"),
                        click = {
                            submit {
                                try { context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) }
                                catch (_: android.content.ActivityNotFoundException) { error(t.unavailable) }
                                catch (_: SecurityException) { error(t.unavailable) }
                            }
                        }) { Glyph(Mark.Right, colors.onSurfaceVariant, 18.dp) }
                    HorizontalDivider()
                    TileSetting()
                }
            }
            item {
                Group(t("高级容量与缓冲", "Capacity and buffers")) {
                    Capacity(repo, active, capacity, advanced, submit) { advanced = !advanced }
                }
            }
            item {
                Group(t("分流数据库", "Routing database")) {
                    Setting(t("内置 GeoLite2-Country.mmdb", "Bundled GeoLite2-Country.mmdb")) {
                        when {
                            updated -> Badge(t("已更新", "Updated"))
                            bundled == true -> Badge(t("已就绪", "Bundled"))
                            bundled == false -> Badge(t("未内置", "Not bundled"), colors.outline)
                        }
                    }
                    HorizontalDivider()
                    Setting(t("导入更新 .mmdb", "Import .mmdb update"), ink = colors.primary,
                        click = { picker.launch(arrayOf("*/*")) }) { Glyph(Mark.Upload, colors.primary) }
                    Caption(t("GeoLite2 国家数据由 MaxMind 提供，用于本地 GeoIP 分流。",
                        "GeoLite2 country data by MaxMind is used for local GeoIP routing."),
                        Modifier.padding(horizontal = 16.dp).padding(bottom = 12.dp))
                }
            }
            item {
                Group(t("通用与危险区", "General and reset")) {
                    Setting(t("界面语言", "Language"), click = { language = true }) {
                        Text("简体中文 / English", style = type.bodyMedium, color = colors.onSurfaceVariant)
                        Glyph(Mark.Right, colors.onSurfaceVariant, 18.dp)
                    }
                    HorizontalDivider()
                    Setting(t("版本与构建架构", "Version and architecture"),
                        "v${BuildConfig.VERSION_NAME} · minSdk 36 · 16 KB Page-Aligned · arm64-v8a / x86_64", technical = true)
                    HorizontalDivider()
                    Setting(t("重置全部节点与凭据数据", "Reset all profiles and credentials"),
                        ink = colors.error, click = { confirm = true }) { Glyph(Mark.Trash, colors.error) }
                }
            }
        }
    }
    if (language) Sheet(t("界面语言", "Language"), { language = false }) {
        Segments(listOf("简体中文", "English"), t.ordinal) {
            changeLanguage(Language.entries[it])
            language = false
        }
    }
    if (confirm) Confirm(t("确认重置数据？", "Reset all data?"),
        t("将断开 VPN 并删除所有配置、凭据、分流规则、导入的数据库和诊断记录。此操作无法撤销。",
            "Disconnect VPN and delete profiles, credentials, rules, imported databases and diagnostics. This cannot be undone."),
        t("确认重置", "Reset all"), { confirm = false }) {
        submit { repo.resetAllData(); updated = false; advanced = false }
    }
}

@Composable
private fun Group(label: String, content: @Composable ColumnScope.() -> Unit) {
    Column(verticalArrangement = tight) {
        Text(label, Modifier.padding(start = 4.dp), style = type.labelMedium, color = colors.onSurfaceVariant)
        Panel(padding = 0.dp, spacing = 0.dp, content = content)
    }
}

@Composable
private fun Setting(title: String, subtitle: String? = null, technical: Boolean = false,
    ink: Color = colors.onSurface, click: (() -> Unit)? = null, trailing: @Composable RowScope.() -> Unit = {}) {
    val action = if (click == null) Modifier else Modifier.clickable(onClick = click)
    Row(Modifier.fillMaxWidth().then(action).heightIn(min = 48.dp).padding(horizontal = 16.dp, vertical = 12.dp),
        horizontalArrangement = tight, verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(2.dp)) {
            Text(title, color = ink, style = type.bodyLarge)
            subtitle?.let { Text(it, style = if (technical) mono else type.bodySmall, color = colors.onSurfaceVariant) }
        }
        trailing()
    }
}

@Composable
private fun DnsSettings(repo: DodoVpnRepository, submit: Submit) {
    val t = LocalLanguage.current
    val prefs by repo.dnsPreferences.collectAsStateWithLifecycle()
    val compatibility = t("卓易通兼容模式", "DroiTong compatibility")
    val fake = t("Fake-IP 加速", "Fake-IP acceleration")
    val reliable = t("QUIC 可靠 UDP", "Reliable UDP over QUIC")
    Group(t("DNS 与兼容性", "DNS and compatibility")) {
        Setting(compatibility, t(
            "即使未识别出卓易通，也使用真实 IP，并为直连查询添加国内备用 DNS。",
            "Use real IPs and add fallback DNS servers in China for direct lookups, even if DroiTong is undetected."
        )) {
            Switch(prefs.droitongCompat, { enabled -> submit { repo.setDroitongCompat(enabled) } },
                Modifier.heightIn(min = 48.dp).semantics { contentDescription = compatibility },
                enabled = BuildConfig.HAS_MOBILE_CORE)
        }
        HorizontalDivider()
        Setting(fake, when {
            prefs.droitongCompat && prefs.fakeIp -> t("兼容模式已暂停加速。关闭兼容模式后恢复。",
                "Paused by compatibility mode. Turn it off to resume.")
            prefs.droitongCompat -> t("兼容模式下仅使用真实 IP。", "Compatibility mode requires real IPs.")
            else -> t("默认返回真实 IP。开启后，可为确定走隧道的域名分配临时地址。",
                "Real IPs by default. Enable temporary addresses for domains routed through the tunnel.")
        }) {
            Switch(prefs.useFakeIp, { enabled -> submit { repo.setFakeIp(enabled) } },
                Modifier.heightIn(min = 48.dp).semantics { contentDescription = fake },
                enabled = BuildConfig.HAS_MOBILE_CORE && !prefs.droitongCompat)
        }
        HorizontalDivider()
        Setting(reliable, t(
            "下次 QUIC 连接时，用可靠流转发隧道内的 UDP。适合排查丢包，可能增加延迟。",
            "Use reliable streams for tunneled UDP on the next QUIC connection. Helps diagnose packet loss but may increase latency."
        )) {
            Switch(prefs.reliableUdp, { enabled -> submit { repo.setReliableUdp(enabled) } },
                Modifier.heightIn(min = 48.dp).semantics { contentDescription = reliable },
                enabled = BuildConfig.HAS_MOBILE_CORE)
        }
    }
}

@Composable
private fun Transport(repo: DodoVpnRepository, active: ProfileSummary?, channels: UInt?, submit: Submit) {
    val t = LocalLanguage.current
    var text by rememberSaveable(active?.id, channels?.toString()) { mutableStateOf(channels?.toString().orEmpty()) }
    MobileTransportMode.entries.forEach { mode ->
        val quic = mode == MobileTransportMode.QUIC
        val selected = mode == active?.transport
        if (!quic) HorizontalDivider()
        Row(Modifier.fillMaxWidth().selectable(selected, role = Role.RadioButton, enabled = active != null) {
            if (!selected) submit { repo.updateTransportPrefs(mode, channels) }
        }.heightIn(min = 48.dp).padding(horizontal = 16.dp, vertical = 12.dp),
            horizontalArrangement = gap, verticalAlignment = Alignment.CenterVertically) {
            RadioButton(selected, null, enabled = active != null)
            Column(Modifier.weight(1f)) {
                Text(if (quic) t("QUIC (HTTP/3 默认)", "QUIC (HTTP/3 default)") else
                    t("TCP 兼容 (HTTP/2 多通道)", "TCP compatibility (HTTP/2)"), style = type.bodyLarge)
                if (quic) Caption(if (active == null) t.noProfile else
                    t("低延迟多路复用与丢包恢复", "Low-latency multiplexing and loss recovery"))
            }
            if (!quic) Text(channels?.let { t("$it 通道", "$it channels") } ?: t("自动", "Auto"),
                style = mono, color = colors.onSurfaceVariant)
        }
    }
    if (active?.transport == MobileTransportMode.TLS_TCP) {
        val valid = text.isEmpty() || text.toUIntOrNull()?.let { it in 1u..64u } == true
        Row(Modifier.padding(12.dp), horizontalArrangement = tight, verticalAlignment = Alignment.CenterVertically) {
            NumberInput(t("通道 1–64 · 留空自动", "Channels 1–64 · blank for auto"), text, valid, Modifier.weight(1f)) { text = it }
            Primary(t.save, Modifier, enabled = valid && text != channels?.toString().orEmpty()) {
                submit { repo.updateTransportPrefs(MobileTransportMode.TLS_TCP, text.toUIntOrNull()) }
            }
        }
    }
}

@Composable
private fun NumberInput(label: String, value: String, valid: Boolean, modifier: Modifier = Modifier,
    change: (String) -> Unit) {
    OutlinedTextField(value, { if (it.all { c -> c in '0'..'9' }) change(it) }, modifier.fillMaxWidth(), label = { Text(label) },
        isError = !valid, textStyle = monoBody, singleLine = true, shape = fieldShape,
        keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number))
}

@Composable
private fun Capacity(repo: DodoVpnRepository, active: ProfileSummary?, prefs: MobileCapacityPrefs,
    open: Boolean, submit: Submit, toggle: () -> Unit) {
    val t = LocalLanguage.current
    val saved = listOf(prefs.proxyFlows, prefs.proxyQueuePackets, prefs.proxyBudgetMib, prefs.mainQueuePackets,
        prefs.mainBudgetMib, prefs.streamWindowKib, prefs.connectionWindowMib).map { it?.toString().orEmpty() }
    var values by remember(active?.id, saved) { mutableStateOf(saved) }
    val labels = listOf(t("代理流数", "Proxy flows"), t("代理队列包数", "Proxy queue packets"),
        t("代理预算 MiB", "Proxy budget MiB"), t("主队列包数", "Main queue packets"),
        t("主队列预算 MiB", "Main budget MiB"), t("流窗口 KiB", "Stream window KiB"),
        t("连接窗口 MiB", "Connection window MiB"))
    fun valid(value: String) = value.isEmpty() || (value.toUIntOrNull() ?: 0u) > 0u
    fun apply(input: List<String>) {
        val n = input.map { it.toUIntOrNull() }
        submit {
            repo.updateCapacityPrefs(MobileCapacityPrefs(prefs.tcpChannels, n[0], n[1], n[2], n[3], n[4], n[5], n[6]))
            values = input
        }
    }
    Column(Modifier.animateContentSize(expandMotion)) {
        Setting(if (saved.all(String::isEmpty)) t.auto else t("手动覆盖", "Manual limits"),
            t("1 GiB 移动包络上限", "1 GiB mobile limit"), technical = true, click = toggle) {
            Text(if (open) t("收起", "Collapse") else t("展开手动覆盖", "Override"),
                style = type.labelMedium, color = colors.primary)
            Chevron(open)
        }
        if (open) Column(Modifier.padding(16.dp), verticalArrangement = tight) {
            Caption(if (active == null) t.noProfile else t("留空自动协商", "Leave blank for automatic negotiation"))
            labels.forEachIndexed { i, label ->
                NumberInput(label, values[i], valid(values[i])) { next ->
                    values = values.toMutableList().apply { set(i, next) }
                }
            }
            Row(horizontalArrangement = tight) {
                OutlinedButton({ apply(List(7) { "" }) }, Modifier.weight(1f).heightIn(min = 48.dp),
                    enabled = active != null, shape = fieldShape) { Text(t("重置", "Reset")) }
                Primary(t.save, Modifier.weight(1f), enabled = active != null && values.all(::valid) && values != saved) {
                    apply(values)
                }
            }
        }
    }
}

@Composable
private fun TileSetting() {
    val context = LocalContext.current
    val t = LocalLanguage.current
    val manager = remember(context) { context.getSystemService(StatusBarManager::class.java) }
    var added by remember { mutableStateOf(false) }
    var unavailable by remember { mutableStateOf(manager == null) }
    val request = {
        try {
            manager?.requestAddTileService(ComponentName(context, DodoTileService::class.java), "Dodo Plus",
                Icon.createWithResource(context, R.drawable.dodo), context.mainExecutor) { result ->
                when (result) {
                    StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ADDED,
                    StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_ALREADY_ADDED -> added = true
                    StatusBarManager.TILE_ADD_REQUEST_RESULT_TILE_NOT_ADDED -> added = false
                    else -> unavailable = true
                }
            }
        } catch (_: RuntimeException) { unavailable = true }
        Unit
    }
    Setting(t("下拉快捷磁贴", "Quick Settings tile"),
        if (unavailable) t.unavailable else t("通过系统快捷设置控制连接", "Control the VPN from Quick Settings"),
        click = if (unavailable || added) null else request) {
        when {
            added -> Badge(t("已添加", "Added"))
            !unavailable -> Text(t("添加磁贴", "Add tile"), style = type.labelMedium, color = colors.primary)
        }
    }
}
