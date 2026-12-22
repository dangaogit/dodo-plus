package app.dodoplus.ui

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts.CreateDocument
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.text.selection.SelectionContainer
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.dodoplus.data.*
import app.dodoplus.ffi.MobileProbeResult
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.text.DateFormat
import java.util.Date

private fun MobileProbeResult.display() = listOfNotNull(
    if (ok) "成功" else "失败", target, resolvedIp, "$elapsedMs ms", detail).joinToString(" · ")

@Composable
fun DiagnosticsScreen(repo: DodoVpnRepository, submit: Submit) {
    val context = LocalContext.current
    val logs by repo.logs.collectAsStateWithLifecycle()
    val dns by repo.dnsHits.collectAsStateWithLifecycle()
    var target by remember { mutableStateOf("") }
    var result by remember { mutableStateOf("") }
    var showDns by remember { mutableStateOf(false) }
    val save = rememberLauncherForActivityResult(CreateDocument("text/markdown")) { uri ->
        if (uri != null) submit {
            val md = repo.exportDiagnosticBundle()
            withContext(Dispatchers.IO) {
                requireNotNull(context.contentResolver.openOutputStream(uri, "wt")).use { it.write(md.toByteArray()) }
            }
        }
    }
    Page("诊断") {
        item {
            Panel {
                Heading("网络工具箱")
                OutlinedTextField(target, { target = it }, Modifier.fillMaxWidth(),
                    label = { Text("域名或 IP 地址") }, singleLine = true)
                Row {
                    TextButton({ submit {
                        val trace = repo.runPathTrace(target)
                        result = listOfNotNull(trace.target, trace.ip, trace.country, trace.delivery, trace.outbound,
                            trace.ruleKind, trace.rule, trace.dnsVia, "${trace.elapsedMs} ms", trace.error).joinToString(" · ")
                    } }, enabled = target.isNotBlank()) { Text("路径") }
                    TextButton({ submit { result = repo.runTunnelPing(target).display() } },
                        enabled = target.isNotBlank()) { Text("Ping") }
                    TextButton({ submit { result = repo.runDnsLookup(target).display() } },
                        enabled = target.isNotBlank()) { Text("DNS") }
                }
                if (result.isNotEmpty()) SelectionContainer { Text(result) }
            }
        }
        item {
            Panel {
                Heading("脱敏诊断报告")
                Caption("报告包含网络与分流信息，请仅分享给可信对象。")
                Row {
                    TextButton({ submit {
                        val md = repo.exportDiagnosticBundle()
                        context.getSystemService(ClipboardManager::class.java)?.setPrimaryClip(ClipData.newPlainText("Dodo", md))
                    } }) { Text("复制") }
                    TextButton({ save.launch("Dodo-Plus.md") }) { Text("保存") }
                    TextButton({ submit {
                        val md = repo.exportDiagnosticBundle()
                        val send = Intent(Intent.ACTION_SEND).setType("text/plain").putExtra(Intent.EXTRA_TEXT, md)
                        context.startActivity(Intent.createChooser(send, "分享诊断报告"))
                    } }) { Text("分享") }
                }
            }
        }
        item {
            Row {
                TextButton({ showDns = false }) { Text("连接日志") }
                TextButton({ showDns = true }) { Text("DNS 命中 · ${dns.pinned}/${dns.limit}") }
                if (showDns) TextButton({ submit { repo.clearDnsHits() } }) { Text("清空") }
            }
        }
        if (showDns) {
            if (dns.entries.isEmpty()) item { Caption("暂无 DNS 命中") }
            items(dns.entries) { hit ->
                Panel {
                    Heading(hit.name)
                    Caption("${hit.ip} · ${hit.outbound} · ${hit.hits} 次")
                    Caption("${hit.upstream} · ${hit.via}")
                    hit.pinnedOutbound?.let { Caption("已固定 · $it") }
                    Row {
                        TextButton({ submit { repo.pinDomain(hit.suffix, "DIRECT") } }) { Text("固定直连") }
                        TextButton({ submit { repo.pinDomain(hit.suffix, "TUNNEL") } }) { Text("固定隧道") }
                    }
                }
            }
        } else {
            if (logs.isEmpty()) item { Caption("暂无连接日志") }
            items(logs.asReversed()) { entry ->
                Caption("${DateFormat.getTimeInstance().format(Date(entry.time))}    ${entry.message}")
            }
        }
    }
}
