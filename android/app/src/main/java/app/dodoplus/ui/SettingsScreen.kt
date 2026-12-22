package app.dodoplus.ui

import android.content.Intent
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.OpenDocument
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.input.KeyboardType
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.dodoplus.data.DodoVpnRepository
import app.dodoplus.ffi.*

@Composable
fun SettingsScreen(repo: DodoVpnRepository, submit: Submit) {
    val context = LocalContext.current
    val profiles by repo.profiles.collectAsStateWithLifecycle()
    val active = profiles.find { it.active }
    val capacity by repo.capacity.collectAsStateWithLifecycle()
    var confirm by remember { mutableStateOf(false) }
    var advanced by remember { mutableStateOf(false) }
    val geo = rememberLauncherForActivityResult(OpenDocument()) { uri ->
        if (uri != null) submit { repo.importGeoIpDatabase(uri) }
    }
    val values = remember(capacity) {
        mutableStateListOf(*listOf(capacity.tcpChannels, capacity.proxyFlows, capacity.proxyQueuePackets,
            capacity.proxyBudgetMib, capacity.mainQueuePackets, capacity.mainBudgetMib,
            capacity.streamWindowKib, capacity.connectionWindowMib).map { it?.toString().orEmpty() }.toTypedArray())
    }
    val labels = listOf("TCP 数据通道 (1–64)", "代理流数", "代理队列包数", "代理预算 MiB", "主队列包数",
        "主队列预算 MiB", "流窗口 KiB", "连接窗口 MiB")
    fun number(index: Int): UInt? = values[index].takeIf { it.isNotEmpty() }?.toUInt()
    Page("设置") {
        item {
            Panel {
                Heading("传输协议")
                Caption(active?.name ?: "请先导入配置")
                Row {
                    MobileTransportMode.entries.forEach { mode ->
                        FilterChip(active?.transport == mode, {
                            submit { repo.updateTransportPrefs(mode, number(0)) }
                        }, { Text(if (mode == MobileTransportMode.QUIC) "QUIC" else "TLS / TCP") }, enabled = active != null)
                    }
                }
                TextButton({ advanced = !advanced }) { Text("容量上限 · 留空自动协商") }
                if (advanced) {
                    labels.forEachIndexed { i, label ->
                        OutlinedTextField(values[i], { if (it.all(Char::isDigit)) values[i] = it },
                            Modifier.fillMaxWidth(), label = { Text(label) }, singleLine = true,
                            keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number))
                    }
                    Button({ submit {
                        require(number(0)?.let { it in 1u..64u } != false)
                        repo.updateCapacityPrefs(MobileCapacityPrefs(number(0), number(1), number(2), number(3),
                            number(4), number(5), number(6), number(7)))
                    } }) { Text("保存容量设置") }
                }
            }
        }
        item {
            Panel {
                Heading("系统与数据库")
                TextButton({ geo.launch(arrayOf("*/*")) }) { Text("更新 GeoIP 数据库 (.mmdb)") }
                TextButton({ submit { context.startActivity(Intent(Settings.ACTION_VPN_SETTINGS)) } }) { Text("设置始终开启的 VPN") }
                Caption("可在快捷设置中添加 Dodo Plus 磁贴。卓易通仅接管容器内 Android 应用。")
            }
        }
        item {
            TextButton({ confirm = true }) { Text("重置全部数据", color = MaterialTheme.colorScheme.error) }
        }
    }
    if (confirm) AlertDialog(onDismissRequest = { confirm = false }, title = { Text("重置全部数据？") },
        text = { Text("断开 VPN 并删除所有配置、凭据、自定义规则和诊断记录。此操作无法撤销。") },
        confirmButton = { TextButton({ confirm = false; submit { repo.resetAllData() } }) { Text("确认重置") } },
        dismissButton = { TextButton({ confirm = false }) { Text("取消") } })
}
