package app.dodoplus.ui

import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.dodoplus.data.*

@Composable
fun RulesScreen(repo: DodoVpnRepository, submit: Submit) {
    val rules by repo.rulesState.collectAsStateWithLifecycle()
    val saved by repo.perAppPolicy.collectAsStateWithLifecycle()
    var policy by remember(saved) { mutableStateOf(saved) }
    var apps by remember { mutableStateOf<List<InstalledApp>?>(null) }
    var showApps by remember { mutableStateOf(false) }
    var query by remember { mutableStateOf("") }
    var yaml by remember(rules.yaml) { mutableStateOf(rules.yaml) }
    var showYaml by remember { mutableStateOf(false) }
    var suffix by remember { mutableStateOf("") }
    var direct by remember { mutableStateOf(true) }
    Page("分流") {
        item {
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                FilterChip(!showApps, { showApps = false }, { Text("规则") })
                FilterChip(showApps, {
                    showApps = true
                    if (apps == null) submit { apps = repo.installedApps() }
                }, { Text("分应用") })
            }
        }
        if (showApps) {
            item {
                Panel {
                    AppMode.entries.forEach { mode ->
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            RadioButton(policy.mode == mode, { policy = policy.copy(mode = mode) })
                            Text(when (mode) {
                                AppMode.AllApps -> "全部应用"
                                AppMode.BypassSelected -> "绕过选中应用"
                                AppMode.OnlySelected -> "仅代理选中应用"
                            })
                        }
                    }
                    Button({ submit { repo.updatePerAppPolicy(policy) } }, enabled = policy != saved) {
                        Text("应用更改 · 已选 ${policy.packages.size}")
                    }
                    if (policy.mode != AppMode.AllApps) OutlinedTextField(query, { query = it },
                        Modifier.fillMaxWidth(), label = { Text("搜索应用或包名") }, singleLine = true)
                }
            }
            if (policy.mode != AppMode.AllApps) {
                items(apps.orEmpty().filter { it.name.contains(query, true) || it.packageName.contains(query, true) },
                    key = { it.packageName }) { app ->
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(app.packageName in policy.packages, {
                            policy = policy.copy(packages = if (it) policy.packages + app.packageName
                                else policy.packages - app.packageName)
                        })
                        Column { Heading(app.name); Caption(app.packageName) }
                    }
                }
            }
        } else {
            item {
                Panel {
                    Heading("预设规则")
                    Row {
                        TextButton({ submit { repo.applyPreset(Preset.BypassDomestic) } }) { Text("绕过国内") }
                        TextButton({ submit { repo.applyPreset(Preset.GlobalProxy) } }) { Text("全局代理") }
                    }
                    OutlinedTextField(suffix, { suffix = it }, Modifier.fillMaxWidth(),
                        label = { Text("域名后缀") }, singleLine = true)
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        FilterChip(direct, { direct = true }, { Text("直连") })
                        Spacer(Modifier.width(8.dp))
                        FilterChip(!direct, { direct = false }, { Text("隧道") })
                        TextButton({ submit {
                            repo.addRule("DOMAIN-SUFFIX", suffix.trim(), if (direct) "Direct" else "Proxy")
                            suffix = ""
                        } }, enabled = suffix.isNotBlank()) { Text("添加") }
                    }
                    TextButton({ showYaml = !showYaml }) { Text(if (showYaml) "收起 YAML" else "编辑 YAML") }
                    if (showYaml) {
                        OutlinedTextField(yaml, { yaml = it }, Modifier.fillMaxWidth(), minLines = 4, maxLines = 10)
                        Button({ submit { repo.applyRulesYaml(yaml) } }) { Text("校验并应用") }
                    }
                    rules.error?.let { Text(it, color = MaterialTheme.colorScheme.error) }
                }
            }
            itemsIndexed(rules.items) { index, rule ->
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Column(Modifier.weight(1f)) { Heading(rule.payload); Caption("${rule.kind} · ${rule.policy}") }
                    TextButton({ submit { repo.deleteRule(index) } }) { Text("删除") }
                }
            }
        }
    }
}
