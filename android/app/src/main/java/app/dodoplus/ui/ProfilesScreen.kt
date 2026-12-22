@file:OptIn(androidx.compose.material3.ExperimentalMaterial3Api::class)
package app.dodoplus.ui

import android.content.ClipboardManager
import android.text.format.Formatter
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.OpenDocument
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.tooling.preview.Preview
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.dodoplus.BuildConfig
import app.dodoplus.ImportRequest
import app.dodoplus.data.*
import app.dodoplus.ffi.MobileTransportMode
import app.dodoplus.ui.theme.*
import kotlinx.coroutines.launch

@Composable
fun ProfilesScreen(repo: DodoVpnRepository, profiles: List<ProfileSummary>, state: MobileConnState,
    submit: Submit, import: () -> Unit, edit: (ProfileSummary) -> Unit, toggle: (ProfileSummary) -> Unit) {
    val mode by repo.routingMode.collectAsStateWithLifecycle()
    val banner by repo.networkBanner.collectAsStateWithLifecycle()
    val stats by repo.liveStats.collectAsStateWithLifecycle()
    var renaming by remember { mutableStateOf<ProfileSummary?>(null) }
    var removing by remember { mutableStateOf<ProfileSummary?>(null) }
    val status = when (state) {
        MobileConnState.Connected -> if (mode == RoutingMode.OFF) "已连接 · 系统直连" else "已连接"
        MobileConnState.Holding -> "正在重连 · 保留隧道"
        MobileConnState.Connecting -> "正在连接…"
        MobileConnState.Disconnected -> "未连接"
        is MobileConnState.Error -> "连接失败"
    }
    Page("Dodo Plus") {
        item {
            if (!BuildConfig.HAS_MOBILE_CORE) Caption("界面预览版 · 未集成隧道核心")
            banner?.let { Text(it.message, color = MaterialTheme.colorScheme.error) }
            if (state is MobileConnState.Error) Text(state.message, color = MaterialTheme.colorScheme.error)
        }
        if (profiles.isEmpty()) item {
            Panel {
                Heading("添加第一份配置")
                Caption("打开服务端签发的 .dodo.yaml，或粘贴配置文本。")
            }
        }
        items(profiles, key = { it.id }) { p ->
            Panel {
                ProfileHeader(p, if (p.active) status else "未启用", p.active && state.running) { toggle(p) }
                if (p.active) {
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        RoutingMode.entries.forEach { choice ->
                            FilterChip(choice == mode, { submit { repo.setRoutingMode(choice) } }, { Text(choice.label) })
                        }
                    }
                    if (state.running) Stats(stats) { submit { repo.probeTunnelLatency() } }
                }
                Row {
                    TextButton({ edit(p) }) { Text("账户") }
                    TextButton({ renaming = p }) { Text("改名") }
                    if (!p.active) TextButton({ submit { repo.activateProfile(p.id) } }) { Text("设为当前") }
                    Spacer(Modifier.weight(1f))
                    TextButton({ removing = p }) { Text("删除", color = MaterialTheme.colorScheme.error) }
                }
            }
        }
        item { Button(import, Modifier.fillMaxWidth()) { Text("＋  导入配置") } }
    }
    renaming?.let { p ->
        var name by remember(p.id) { mutableStateOf(p.name) }
        AlertDialog(onDismissRequest = { renaming = null }, title = { Text("修改配置名称") },
            text = { OutlinedTextField(name, { name = it }, singleLine = true) },
            confirmButton = { TextButton({
                renaming = null
                submit { repo.renameProfile(p.id, name) }
            }, enabled = name.isNotBlank()) { Text("保存") } },
            dismissButton = { TextButton({ renaming = null }) { Text("取消") } })
    }
    removing?.let { p ->
        AlertDialog(onDismissRequest = { removing = null }, title = { Text("删除「${p.name}」？") },
            text = { Text("同时删除已保存的凭据。如果正在连接，将先断开。") },
            confirmButton = { TextButton({ removing = null; submit { repo.deleteProfile(p.id) } }) { Text("删除") } },
            dismissButton = { TextButton({ removing = null }) { Text("取消") } })
    }
}

@Composable
private fun ProfileHeader(p: ProfileSummary, status: String, enabled: Boolean, toggle: () -> Unit) {
    Row(verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text(status, color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.labelLarge)
            Text(p.name, style = MaterialTheme.typography.titleLarge)
            Caption(listOfNotNull(p.username, p.endpoint).joinToString(" @ "))
            Caption(if (p.transport == MobileTransportMode.QUIC) "QUIC" else "TLS / TCP")
        }
        Switch(enabled, { toggle() })
    }
}

@Composable
private fun Stats(stats: LiveTrafficStats, probe: () -> Unit) {
    var expanded by remember { mutableStateOf(false) }
    val context = LocalContext.current
    fun size(bytes: Long) = Formatter.formatShortFileSize(context, bytes)
    val up = MaterialTheme.colorScheme.primary
    val down = MaterialTheme.colorScheme.secondary
    Row(verticalAlignment = Alignment.CenterVertically) {
        Column(Modifier.weight(1f)) {
            Text("↑ ${size(stats.current.up)}/s", color = up)
            Text("↓ ${size(stats.current.down)}/s", color = down)
        }
        TextButton({ expanded = !expanded }) { Text(if (expanded) "收起" else "连接统计") }
    }
    if (expanded) {
        Caption("${stats.protocol.orEmpty()} · 已连接 ${stats.durationSeconds} 秒")
        Caption("累计 ↑ ${size(stats.bytesUp.toLong())}  ↓ ${size(stats.bytesDown.toLong())}")
        Canvas(Modifier.fillMaxWidth().height(64.dp)) {
            val ceiling = stats.samples.maxOfOrNull { maxOf(it.up, it.down) }?.coerceAtLeast(1) ?: 1L
            stats.samples.zipWithNext().forEachIndexed { i, (a, b) ->
                fun point(index: Int, n: Long) = Offset(index * size.width / 29, size.height * (1f - n.toFloat() / ceiling))
                drawLine(up, point(i, a.up), point(i + 1, b.up), 4f)
                drawLine(down, point(i, a.down), point(i + 1, b.down), 4f)
            }
        }
        TextButton(probe) { Text("隧道测速  " + (stats.latencyMs?.let { "$it ms" } ?: "")) }
        Caption(stats.datapathJson)
    }
}

@Composable
fun ImportSheet(request: ImportRequest, repo: DodoVpnRepository, close: () -> Unit, done: () -> Unit) {
    val scope = rememberCoroutineScope()
    val context = LocalContext.current
    var uri by remember { mutableStateOf(request.uri) }
    var name by remember { mutableStateOf("") }
    var yaml by remember { mutableStateOf(request.text) }
    var error by remember { mutableStateOf<String?>(null) }
    var busy by remember { mutableStateOf(false) }
    val picker = rememberLauncherForActivityResult(OpenDocument()) { if (it != null) uri = it }
    val profiles by repo.profiles.collectAsStateWithLifecycle()
    LaunchedEffect(uri) {
        val source = uri ?: return@LaunchedEffect
        busy = true
        error = null
        yaml = ""
        try {
            val (title, sourceText) = repo.readProfileForImport(source)
            name = title
            yaml = sourceText
        } catch (e: Exception) {
            error = e.message ?: "文件读取失败"
        } finally {
            busy = false
        }
    }
    ModalBottomSheet(onDismissRequest = close, sheetState = rememberModalBottomSheetState(skipPartiallyExpanded = true)) {
        Column(Modifier.fillMaxWidth().verticalScroll(rememberScrollState()).padding(Tokens.margin).imePadding(),
            verticalArrangement = Arrangement.spacedBy(Tokens.gap)) {
            Heading("导入配置")
            Caption("仅导入可信来源的文件。同名配置会被替换，内容变化时会清除已保存的密码。")
            Row {
                TextButton({ picker.launch(arrayOf("*/*")) }) { Text("选择文件") }
                TextButton({
                    uri = null
                    yaml = context.getSystemService(ClipboardManager::class.java)?.primaryClip
                        ?.getItemAt(0)?.text?.toString().orEmpty()
                }) { Text("从剪贴板粘贴") }
            }
            OutlinedTextField(name, { name = it }, Modifier.fillMaxWidth(), label = { Text("配置名称") }, singleLine = true)
            if (uri != null) {
                Caption(uri?.lastPathSegment ?: "外部文件")
                TextButton({ uri = null }) { Text("查看并编辑文本") }
            } else {
                OutlinedTextField(yaml, { yaml = it }, Modifier.fillMaxWidth(), label = { Text("YAML 文本") },
                    minLines = 4, maxLines = 8)
            }
            val overwrite = profiles.find { it.name == name.trim() }
            if (overwrite != null) Text("将替换 ${overwrite.name} · ${overwrite.endpoint}", color = MaterialTheme.colorScheme.error)
            error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            Button({
                busy = true
                scope.launch {
                    try {
                        repo.importProfileFromText(name, yaml)
                        done()
                    } catch (e: Exception) { error = e.message ?: "导入失败" }
                    finally { busy = false }
                }
            }, Modifier.fillMaxWidth(), enabled = !busy && name.isNotBlank() && yaml.isNotBlank()) {
                Text(if (overwrite == null) "确认导入" else "替换已有配置")
            }
        }
    }
}

@Composable
fun PasswordSheet(p: ProfileSummary, repo: DodoVpnRepository, close: () -> Unit, connect: () -> Unit) {
    var user by remember { mutableStateOf(p.username.orEmpty()) }
    var pass by remember { mutableStateOf("") }
    var error by remember { mutableStateOf<String?>(null) }
    val scope = rememberCoroutineScope()
    ModalBottomSheet(onDismissRequest = close) {
        Column(Modifier.fillMaxWidth().padding(Tokens.margin).imePadding(), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Heading(p.name)
            Caption(p.endpoint)
            OutlinedTextField(user, { user = it }, Modifier.fillMaxWidth(), label = { Text("用户名") }, singleLine = true)
            OutlinedTextField(pass, { pass = it }, Modifier.fillMaxWidth(), label = { Text("密码") },
                singleLine = true, visualTransformation = PasswordVisualTransformation())
            error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            fun save(after: () -> Unit) {
                scope.launch {
                    try { repo.saveCredentials(p.id, user, pass); pass = ""; after() }
                    catch (e: Exception) { error = e.message }
                }
            }
            Row {
                Button({ save(connect) }) { Text("保存并连接") }
                TextButton({ save(close) }) { Text("仅保存") }
            }
        }
    }
}

@Preview
@Composable
private fun ProfilePreview() = DodoTheme {
    Panel {
        ProfileHeader(ProfileSummary("1", "办公室", "vpn.example.org:443", "demo",
            true, MobileTransportMode.QUIC, true), "已连接", true) {}
    }
}
