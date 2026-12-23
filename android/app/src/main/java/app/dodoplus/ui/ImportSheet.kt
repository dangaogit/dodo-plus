package app.dodoplus.ui

import android.content.ClipboardManager
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.OpenDocument
import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.dodoplus.ImportRequest
import app.dodoplus.data.DodoVpnRepository
import app.dodoplus.data.ProfileSummary
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.withContext

// Display only the public fields of an issued profile. The core validates the exact
// text on confirmation. Never treat a preview as proof that the CA was verified.
private data class PreviewFields(val remote: String?, val mode: String?, val sni: String?)

private fun previewFields(yaml: String): PreviewFields {
    fun field(text: String, key: String) = Regex("""(?m)^[ \t]*["']?$key["']?[ \t]*:[ \t]*["']?([^"'#,}\s]+)""")
        .find(text)?.groupValues?.get(1)?.take(256)
    val tls = yaml.lineSequence().dropWhile { !it.startsWith("tls:") }.withIndex()
        .takeWhile { (i, line) -> i == 0 || line.isBlank() || line.first().isWhitespace() || line.startsWith('#') }
        .joinToString("\n") { (i, line) -> if (i == 0) line.substringAfter(':').trim().removePrefix("{") else line }
    val mode = field(tls, "mode") ?: when {
        field(tls, "ca_pem") != null -> "inline"
        field(tls, "ca") != null -> "files"
        else -> null
    }
    return PreviewFields(field(yaml, "remote"), mode, field(yaml, "sni"))
}

@Composable
internal fun ImportSheet(request: ImportRequest, repo: DodoVpnRepository, close: () -> Unit, done: (String) -> Unit) {
    val t = LocalLanguage.current
    val context = LocalContext.current
    val form = rememberForm()
    val profiles by repo.profiles.collectAsStateWithLifecycle()
    var name by remember { mutableStateOf("") }
    var filename by remember { mutableStateOf<String?>(null) }
    var yaml by remember { mutableStateOf(request.text) }
    var editing by remember { mutableStateOf(false) }
    var fields by remember { mutableStateOf<PreviewFields?>(null) }
    fun setText(value: String) {
        yaml = value
        fields = null
        filename = null
        form.error = null
    }
    fun read(uri: android.net.Uri) {
        setText("")
        name = ""
        editing = false
        form.run {
            val (title, text) = repo.readProfileForImport(uri)
            name = title
            filename = withContext(Dispatchers.IO) {
                val column = android.provider.OpenableColumns.DISPLAY_NAME
                runCatching {
                    if (uri.scheme == "content") context.contentResolver.query(uri, arrayOf(column), null, null, null)
                        ?.use { if (it.moveToFirst()) it.getString(0) else null }
                    else uri.lastPathSegment
                }.getOrNull() ?: title
            }
            yaml = text
            if (text.isBlank()) form.error = t("文件为空", "Empty file")
        }
    }
    val picker = rememberLauncherForActivityResult(OpenDocument()) { uri -> uri?.let { read(it) } }
    LaunchedEffect(request.uri) { request.uri?.let { read(it) } }
    LaunchedEffect(yaml) {
        if (yaml.isNotBlank()) {
            if (editing) delay(180)
            val source = yaml
            fields = withContext(Dispatchers.Default) { previewFields(source) }
        }
    }
    Sheet(t.importProfile, close) {
        listOf(Mark.Folder to t("选择 .dodo.yaml 文件", "Choose a .dodo.yaml file"),
            Mark.Paste to t("从剪贴板粘贴 YAML", "Paste YAML from clipboard"),
            Mark.Edit to t("手动编辑文本", "Edit text manually")).forEachIndexed { i, (mark, title) ->
            val active = when (i) {
                0 -> filename != null
                1 -> !editing && filename == null && yaml.isNotBlank()
                else -> editing
            }
            Panel(border = if (active) colors.primary else colors.outlineVariant, padding = 0.dp) {
                Row(Modifier.fillMaxWidth().clickable(enabled = !form.busy) {
                    when (i) {
                        0 -> picker.launch(arrayOf("*/*"))
                        1 -> {
                            val clip = context.getSystemService(ClipboardManager::class.java)?.primaryClip
                            val value = clip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.text?.toString().orEmpty()
                            if (value.isBlank()) form.error = t("剪贴板中没有文本", "Clipboard is empty")
                            else {
                                name = ""
                                setText(value)
                                editing = false
                            }
                        }
                        else -> editing = true
                    }
                }.padding(14.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = gap) {
                    Box(Modifier.size(40.dp).background(colors.surfaceContainer, fieldShape),
                        contentAlignment = Alignment.Center) { Glyph(mark, colors.onPrimaryContainer) }
                    Text(title, Modifier.weight(1f), style = type.labelLarge)
                    Glyph(if (active) Mark.Check else Mark.Right, if (active) colors.primary else colors.onSurfaceVariant, 18.dp)
                }
            }
        }
        if (editing) OutlinedTextField(yaml, ::setText, Modifier.fillMaxWidth(), minLines = 4, maxLines = 8,
            label = { Text("YAML") }, textStyle = mono, shape = fieldShape, enabled = !form.busy)
        val invalid = fields?.mode == "files"
        fields?.let { parsed ->
            Panel(border = if (invalid) colors.error else colors.outlineVariant, spacing = 8.dp) {
                Text(filename ?: t("配置预览", "Profile preview"), style = monoBody)
                Badge("tls.mode: " + (parsed.mode ?: "—"), if (invalid) colors.error else colors.primary, technical = true)
                HorizontalDivider()
                Text(t("端点 ", "Endpoint ") + (parsed.remote ?: "—") + (parsed.sni?.let { " · SNI $it" } ?: ""), style = mono)
            }
        }
        if (invalid) Problem(t("tls.mode: files 依赖外部证书。请重新签发 tls.mode: inline 单文件配置。",
            "tls.mode: files needs external certificates. Reissue a single-file profile with tls.mode: inline."))
        if (editing || yaml.isNotBlank()) {
            OutlinedTextField(name, { name = it; form.error = null }, Modifier.fillMaxWidth(), singleLine = true,
                label = { Text(t("配置名称", "Profile name")) }, shape = fieldShape, enabled = !form.busy)
            Caption(t("请仅导入可信配置。确认时由核心校验，配置变化会清除已保存的密码。",
                "Only import trusted profiles. Validation runs on import. Changes clear the saved password."))
        }
        val existing = profiles.find { it.name == name.trim() }
        existing?.let { Problem(t("将替换 ", "Will replace ") + it.name + " · " + it.endpoint) }
        Problem(form.error)
        if (editing || yaml.isNotBlank() || form.busy) {
            Primary(if (existing == null) t("确认导入", "Confirm import") else t("替换已有配置", "Replace profile"),
                modifier = Modifier.fillMaxWidth(), enabled = name.isNotBlank() && name.length <= 180 && fields != null && !invalid, busy = form.busy) {
                form.run { done(repo.importProfileFromText(name, yaml)) }
            }
        }
    }
}

@Composable
internal fun PasswordSheet(profile: ProfileSummary, repo: DodoVpnRepository, close: () -> Unit,
    running: Boolean, connect: () -> Unit) {
    val t = LocalLanguage.current
    val form = rememberForm()
    var user by remember { mutableStateOf(profile.username.orEmpty()) }
    var pass by remember { mutableStateOf("") }
    var visible by remember { mutableStateOf(false) }
    Sheet(t("输入认证凭据", "Enter credentials"), close) {
        Text("${profile.name} · ${profile.endpoint}", style = mono, color = colors.onSurfaceVariant)
        OutlinedTextField(user, { user = it }, Modifier.fillMaxWidth(), singleLine = true, enabled = !form.busy,
            label = { Text(t("账号", "Username")) }, shape = fieldShape, textStyle = monoBody)
        OutlinedTextField(pass, { pass = it }, Modifier.fillMaxWidth(), singleLine = true, enabled = !form.busy,
            label = { Text(t("密码", "Password")) }, shape = fieldShape, textStyle = monoBody,
            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Password),
            visualTransformation = if (visible) VisualTransformation.None else PasswordVisualTransformation(),
            trailingIcon = {
                ActionIcon(if (visible) Mark.Eye else Mark.EyeOff,
                    if (visible) t("隐藏密码", "Hide password") else t("显示密码", "Show password")) { visible = !visible }
            })
        Row(Modifier.fillMaxWidth().background(colors.surfaceContainerLow, fieldShape).padding(12.dp),
            horizontalArrangement = gap, verticalAlignment = Alignment.CenterVertically) {
            Glyph(Mark.Lock, colors.primary)
            Column {
                Text(t("系统安全密钥库", "Android Keystore"), style = type.labelLarge)
                Caption(t("Android Keystore 加密保存密码。设备支持时使用硬件级保护。",
                    "Passwords are encrypted with hardware protection when available."))
            }
        }
        Problem(form.error)
        val valid = user.isNotBlank() && pass.isNotEmpty()
        fun save(after: () -> Unit) = form.run {
            repo.saveCredentials(profile.id, user, pass)
            pass = ""
            after()
        }
        Primary(if (running) t.save else t("保存并连接", "Save and connect"), Modifier.fillMaxWidth(), enabled = valid, busy = form.busy) {
            save(if (running) close else connect)
        }
        if (!running) TextButton({ save(close) }, Modifier.fillMaxWidth(), enabled = valid && !form.busy) {
            Text(t("仅保存", "Save only"))
        }
    }
}
