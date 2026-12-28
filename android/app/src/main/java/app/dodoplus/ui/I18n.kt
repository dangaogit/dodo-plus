package app.dodoplus.ui

import android.content.Context
import androidx.compose.runtime.*
import androidx.compose.ui.platform.LocalContext
import androidx.core.content.edit

internal enum class Language {
    Chinese, English;

    operator fun invoke(zh: String, en: String) = if (this == English) en else zh

    val save get() = invoke("保存", "Save")
    val cancel get() = invoke("取消", "Cancel")
    val remove get() = invoke("删除", "Delete")
    val clear get() = invoke("清空", "Clear")
    val copy get() = invoke("复制", "Copy")
    val logs get() = invoke("核心日志", "Core logs")
    val importProfile get() = invoke("导入配置", "Import profile")
    val direct get() = invoke("直连", "Direct")
    val tunnel get() = invoke("隧道", "Tunnel")
    val reject get() = invoke("拒绝", "Reject")
    val auto get() = invoke("自动协商", "Automatic")
    val preview get() = invoke("预览版 · 未集成隧道核心", "Preview build · VPN core unavailable")
    val noProfile get() = invoke("请先导入配置", "Import a profile first")
    val unavailable get() = invoke("系统未提供此功能", "Unavailable on this device")

    fun error(e: Exception) = errorMessage(e.message)

    fun errorMessage(message: String?): String {
        val raw = message?.take(240)
        if (raw.isNullOrBlank() || raw == "Failed requirement.") return invoke("操作失败，请检查输入", "Check your input and try again")
        if (this == Chinese) return raw
        return when (raw) {
            "请先断开同名配置" -> "Disconnect this profile first"
            "该名称已存在" -> "This name is taken"
            "配置文件超过 1 MiB" -> "Profile exceeds 1 MiB"
            "请先断开当前连接" -> "Disconnect first"
            "请先连接 VPN" -> "Connect the VPN first"
            "请先导入配置" -> noProfile
            "此版本尚未集成 dodo-mobile" -> preview
            "请使用系统文件选择器打开配置" -> "Use the system file picker"
            "无法加载该 GeoIP 数据库" -> "Could not load the GeoIP database"
            "VPN 操作失败" -> "VPN operation failed"
            "连接失败" -> "Connection failed"
            "请先授权 VPN", "VPN 授权已失效" -> "VPN permission required"
            "无法载入 dodo-mobile 原生库" -> "Could not load the dodo-mobile library"
            "GeoIP 文件替换失败" -> "Could not replace the GeoIP database"
            "规则无效" -> "Invalid rules"
            "请输入用户名与密码" -> "Enter a username and password"
            "请使用 tls.mode=inline" -> "Use tls.mode: inline"
            "缺少 remote" -> "Missing remote"
            else -> raw
        }
    }
}

internal val LocalLanguage = compositionLocalOf { Language.Chinese }

@Composable
internal fun LanguageProvider(content: @Composable ((Language) -> Unit) -> Unit) {
    val context = LocalContext.current
    val prefs = remember(context) { context.getSharedPreferences("ui", Context.MODE_PRIVATE) }
    var language by remember {
        mutableStateOf(if (prefs.getString("language", "zh") == "en") Language.English else Language.Chinese)
    }
    CompositionLocalProvider(LocalLanguage provides language) {
        content {
            language = it
            prefs.edit { putString("language", if (it == Language.English) "en" else "zh") }
        }
    }
}
