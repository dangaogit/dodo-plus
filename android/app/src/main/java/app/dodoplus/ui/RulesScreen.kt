package app.dodoplus.ui

import androidx.compose.foundation.*
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.*
import androidx.compose.foundation.selection.selectable
import androidx.compose.foundation.selection.selectableGroup
import androidx.compose.foundation.selection.toggleable
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.semantics.Role
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.graphics.drawable.toBitmap
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import app.dodoplus.data.*
import app.dodoplus.ui.theme.Tokens
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

@Composable
internal fun RulesScreen(repo: DodoVpnRepository, submit: Submit) {
    val t = LocalLanguage.current
    val rules by repo.rulesState.collectAsStateWithLifecycle()
    var index by rememberSaveable { mutableIntStateOf(0) }
    var yaml by remember { mutableStateOf(false) }
    var adding by remember { mutableStateOf(false) }
    val list = rememberLazyListState()
    val apps = rememberLazyListState()
    Column {
        Header(t("分流策略", "Routing"), if (index == 0) list.canScrollBackward else apps.canScrollBackward) {
            OutlinedButton({ yaml = true }, Modifier.heightIn(min = 48.dp),
                border = BorderStroke(1.dp, colors.outlineVariant),
                colors = ButtonDefaults.outlinedButtonColors(containerColor = colors.surface)) {
                Text("</>  ", style = mono)
                Text(t("YAML 源码编辑", "Edit YAML"), style = type.labelMedium, color = colors.onSurface)
            }
        }
        Column(Modifier.padding(horizontal = 16.dp).padding(top = 6.dp)) {
            Segments(listOf(t("分流规则", "Rules"), t("分应用代理 (Per-App)", "Per-app VPN")), index) { index = it }
            if (index == 0) Box(Modifier.fillMaxSize()) {
                RuleList(repo, rules, list, submit)
                ExtendedFloatingActionButton(onClick = { adding = true },
                    modifier = Modifier.align(Alignment.BottomEnd).padding(bottom = 12.dp),
                    shape = CircleShape, containerColor = colors.primary, contentColor = colors.onPrimary,
                    elevation = FloatingActionButtonDefaults.elevation(defaultElevation = 3.dp)) {
                    Glyph(Mark.Plus)
                    Spacer(Modifier.width(8.dp))
                    Text(t("新增规则", "Add rule"))
                }
            } else AppList(repo, apps)
        }
    }
    if (adding) AddRule(repo) { adding = false }
    if (yaml) RuleEditor(repo, rules.yaml) { yaml = false }
}

@Composable
private fun RuleList(repo: DodoVpnRepository, rules: RulesUiState, list: LazyListState, submit: Submit) {
    val t = LocalLanguage.current
    var search by rememberSaveable { mutableStateOf("") }
    var applied by remember { mutableStateOf<Pair<Preset, String>?>(null) }
    var source by rememberSaveable { mutableStateOf<RuleSource?>(null) }
    val matches = remember(search, rules) { rules.effectiveRules(search) }
    val visible = remember(matches, source) { matches.filter { source == null || it.source == source } }
    LazyColumn(state = list, verticalArrangement = gap, contentPadding = PaddingValues(top = 16.dp, bottom = 88.dp)) {
        item { CloudPanel(rules) { enabled -> submit { repo.setSyncCloud(enabled) } } }
        item {
            Row(Modifier.height(IntrinsicSize.Min), horizontalArrangement = gap) {
                Preset.entries.forEach { preset ->
                    val domestic = preset == Preset.BypassDomestic
                    val active = applied == (preset to rules.yaml)
                    Panel(Modifier.weight(1f).fillMaxHeight().heightIn(min = 88.dp).clip(Tokens.panel).clickable {
                        submit {
                            repo.applyPreset(preset)
                            applied = preset to repo.rulesState.value.yaml
                        }
                    }, border = if (active) colors.primary else colors.outlineVariant, padding = 14.dp, spacing = 4.dp) {
                        Row {
                            Text(if (domestic) t("绕过国内", "Bypass China") else t("全局隧道", "Global tunnel"),
                                Modifier.weight(1f), style = type.labelLarge)
                            if (active) Glyph(Mark.Check, colors.primary, 18.dp)
                        }
                        Caption(if (domestic) t("CN/局域网直连", "CN and LAN direct")
                            else t("所有流量经远程节点", "Route all traffic through VPN"))
                    }
                }
            }
        }
        item { Search(search, t("搜索域名、IP-CIDR 或 GEOIP 规则", "Search domains, IP-CIDR or GEOIP")) { search = it } }
        item {
            val custom = matches.count { it.source == RuleSource.Custom }
            val cloud = matches.size - custom
            Row(Modifier.fillMaxWidth().horizontalScroll(rememberScrollState()).selectableGroup(),
                horizontalArrangement = tight) {
                SourcePill(t("全部生效", "All") + " (${matches.size})", source == null) { source = null }
                SourcePill(t("自定义", "Custom") + " ($custom)", source == RuleSource.Custom) {
                    source = RuleSource.Custom
                }
                SourcePill(t("云端下发 ($cloud · 只读)", "Cloud ($cloud · Read-only)"),
                    source == RuleSource.Cloud, cloud = true) { source = RuleSource.Cloud }
            }
        }
        if (visible.isEmpty()) item {
            Caption(if (source == RuleSource.Cloud && !rules.syncCloud)
                t("已关闭云端配置继承", "Cloud sync is off")
            else t("暂无匹配规则", "No matching rules"))
        }
        items(visible) { entry ->
            RuleRow(entry) { index -> submit { repo.deleteRule(index) } }
        }
        item {
            Caption(t("匹配优先级：本地自定义域名/IP 规则 > 云端共享域名规则 > GEOIP / MATCH 兜底",
                "Priority · Local domain/IP rules > shared cloud domains > GEOIP / MATCH fallback"))
        }
    }
}

@Composable
private fun CloudPanel(rules: RulesUiState, toggle: (Boolean) -> Unit) {
    val t = LocalLanguage.current
    val title = t("继承云端配置", "Sync cloud rules")
    Panel(spacing = 8.dp) {
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = tight) {
            Box(Modifier.size(36.dp).background(colors.surfaceContainer, fieldShape), contentAlignment = Alignment.Center) {
                Glyph(Mark.Cloud, colors.primary)
            }
            FlowRow(Modifier.weight(1f), horizontalArrangement = tight, verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(title, style = type.titleMedium)
                when {
                    !rules.syncCloud -> Badge(t("已关闭", "Off"), colors.outline, dot = false)
                    rules.cloudAuthenticated -> Badge(t("已认证同步", "Synced"))
                    else -> Badge(t("待认证拉取", "Await auth"), colors.tertiary)
                }
            }
            Switch(rules.syncCloud, toggle, Modifier.heightIn(min = 48.dp).semantics { contentDescription = title })
        }
        Caption(t("从当前已认证端点拉取共享域名规则，支持服务端动态下发更新",
            "Fetch shared domain rules from the authenticated endpoint and receive live updates."))
        Column(Modifier.fillMaxWidth().background(colors.surfaceContainerLow, fieldShape).padding(10.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)) {
            val endpoint = rules.cloudEndpoint?.takeIf { it.isNotBlank() } ?: "—"
            val count = rules.cloudItems.size
            val detail = if (rules.cloudConnected) t("云端 $count 条", "Cloud $count") + " · rev #${rules.cloudRevision}"
                else t("待连接", "Awaiting connection")
            Text(t("端点", "Endpoint") + " $endpoint · $detail", style = mono, color = colors.onSurfaceVariant)
            Text("sync-cloud: ${rules.syncCloud}", Modifier.background(colors.surfaceContainer, RoundedCornerShape(4.dp))
                .padding(horizontal = 6.dp, vertical = 3.dp), style = mono, color = colors.onPrimaryContainer)
        }
    }
}

@Composable
private fun SourcePill(label: String, selected: Boolean, cloud: Boolean = false, select: () -> Unit) {
    val fg = if (selected) colors.onPrimary else colors.onSurfaceVariant
    Row(Modifier.heightIn(min = 48.dp).clip(CircleShape)
        .background(if (selected) colors.primary else colors.surface)
        .border(1.dp, if (selected) colors.primary else colors.outlineVariant, CircleShape)
        .selectable(selected, role = Role.Tab, onClick = select).padding(horizontal = 10.dp),
        verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(4.dp)) {
        if (cloud) Glyph(Mark.Cloud, fg, 16.dp)
        Text(label, style = type.labelMedium, color = fg)
    }
}

@Composable
private fun RuleRow(entry: RuleEntry, delete: (Int) -> Unit) {
    val t = LocalLanguage.current
    val rule = entry.rule
    val index = entry.customIndex
    Panel(fill = if (index == null) colors.surfaceContainerLow else colors.surface, padding = 12.dp, spacing = 6.dp) {
        FlowRow(horizontalArrangement = tight, verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(rule.kind, Modifier.background(colors.surfaceContainer, RoundedCornerShape(4.dp))
                .padding(horizontal = 6.dp, vertical = 3.dp), style = mono.copy(fontSize = 11.sp))
            Text(rule.payload, style = monoBody, maxLines = 3, overflow = TextOverflow.Ellipsis)
        }
        Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = tight) {
            FlowRow(Modifier.weight(1f), horizontalArrangement = tight) {
                RuleSourceBadge(entry.source)
                PolicyBadge(rule.policy)
            }
            if (index != null) {
                ActionIcon(Mark.Trash, t("删除规则", "Delete rule") + " ${rule.payload}") { delete(index) }
            } else {
                Glyph(Mark.Lock, colors.onSurfaceVariant, 16.dp)
                Caption(t("只读", "Read-only"))
            }
        }
    }
}

@Composable
private fun RuleEditor(repo: DodoVpnRepository, source: String, close: () -> Unit) {
    val t = LocalLanguage.current
    val form = rememberForm()
    var text by remember { mutableStateOf(source) }
    val lines = remember(text) { (1..(text.count { it == '\n' } + 1)).joinToString("\n") }
    Sheet(t("YAML 源码编辑", "Edit YAML"), close) {
        Caption(t("sync-cloud: true 开启继承，false 关闭。省略时默认开启。云端规则只读。",
            "Set sync-cloud to true (default) or false. Shared rules are read-only."))
        BoxWithConstraints(Modifier.fillMaxWidth().background(colors.surfaceContainerLow, fieldShape)
            .heightIn(max = 360.dp).verticalScroll(rememberScrollState()).padding(12.dp)) {
            val width = maxWidth
            Row(Modifier.horizontalScroll(rememberScrollState()).widthIn(min = width), horizontalArrangement = gap) {
                Text(lines, style = monoBody, textAlign = TextAlign.End, color = colors.onSurfaceVariant)
                BasicTextField(text, { text = it; form.error = null },
                    Modifier.widthIn(min = (width - 48.dp).coerceAtLeast(48.dp)).heightIn(min = 180.dp), enabled = !form.busy,
                    textStyle = monoBody.copy(color = colors.onSurface), cursorBrush = SolidColor(colors.primary))
            }
        }
        Problem(form.error)
        Primary(t("校验并应用", "Validate and apply"), Modifier.fillMaxWidth(), enabled = text.isNotBlank(), busy = form.busy) {
            form.run { repo.applyRulesYaml(text); close() }
        }
    }
}

@Composable
private fun AddRule(repo: DodoVpnRepository, close: () -> Unit) {
    val t = LocalLanguage.current
    val form = rememberForm()
    val kinds = listOf("DOMAIN-SUFFIX", "DOMAIN", "DOMAIN-KEYWORD", "GEOIP", "IP-CIDR")
    var kind by remember { mutableStateOf(kinds.first()) }
    var payload by remember { mutableStateOf("") }
    var policy by remember { mutableIntStateOf(0) }
    var menu by remember { mutableStateOf(false) }
    Sheet(t("新增规则", "Add rule"), close) {
        Box {
            OutlinedButton({ menu = true }, Modifier.fillMaxWidth().heightIn(min = 48.dp), shape = fieldShape) {
                Text(kind, Modifier.weight(1f), style = monoBody)
                Chevron(menu)
            }
            DropdownMenu(menu, { menu = false }) {
                kinds.forEach { DropdownMenuItem({ Text(it, style = monoBody) }, { kind = it; menu = false }) }
            }
        }
        OutlinedTextField(payload, { payload = it }, Modifier.fillMaxWidth(), singleLine = true,
            label = { Text(t("匹配内容", "Match value")) }, textStyle = monoBody, shape = fieldShape)
        Segments(listOf(t.tunnel, t.direct, t.reject), policy, filled = true) { policy = it }
        Problem(form.error)
        Primary(t("添加并应用", "Add and apply"), Modifier.fillMaxWidth(), enabled = payload.isNotBlank(), busy = form.busy) {
            form.run {
                repo.addRule(kind, payload.trim(), listOf("Proxy", "Direct", "Reject")[policy])
                close()
            }
        }
    }
}

@Composable
private fun AppList(repo: DodoVpnRepository, list: LazyListState) {
    val t = LocalLanguage.current
    val saved by repo.perAppPolicy.collectAsStateWithLifecycle()
    var draft by remember(saved) { mutableStateOf(saved) }
    var apps by remember { mutableStateOf<List<InstalledApp>?>(null) }
    var query by rememberSaveable { mutableStateOf("") }
    val form = rememberForm()
    LaunchedEffect(repo) { form.run { apps = repo.installedApps() } }
    val filtered = remember(query, apps) {
        apps.orEmpty().filter { it.name.contains(query.trim(), true) || it.packageName.contains(query.trim(), true) }
    }
    val all = draft.mode == AppMode.AllApps
    val valid = draft.mode != AppMode.OnlySelected || draft.packages.isNotEmpty()
    Column(Modifier.fillMaxSize()) {
        LazyColumn(Modifier.weight(1f), state = list, contentPadding = PaddingValues(vertical = 12.dp), verticalArrangement = tight) {
            item {
                Caption(t("卓易通下仅可选择同容器内的 Android 应用。鸿蒙原生应用的网络出口请在应用内核实。",
                    "On DroiTong, you can select Android apps in this container. Check the network exit inside each native HarmonyOS app."))
            }
            item {
                Segments(listOf(t("全部应用", "All apps"), t("绕过选中应用", "Bypass selected"),
                    t("仅代理选中应用", "Tunnel selected")), draft.mode.ordinal, filled = true) {
                    draft = draft.copy(mode = AppMode.entries[it])
                }
            }
            item { Search(query, t("搜索应用或包名", "Find app or package")) { query = it } }
            if (apps == null && form.busy) item { LinearProgressIndicator(Modifier.fillMaxWidth()) }
            if (apps != null && filtered.isEmpty()) item { Caption(t("没有匹配的应用", "No apps found")) }
            items(filtered, key = { it.packageName }) { app ->
                val checked = app.packageName in draft.packages
                Panel(padding = 0.dp) {
                    Row(Modifier.fillMaxWidth().toggleable(checked, enabled = !all && !form.busy, role = Role.Checkbox) {
                        draft = draft.copy(packages = if (it) draft.packages + app.packageName else draft.packages - app.packageName)
                    }.padding(14.dp), verticalAlignment = Alignment.CenterVertically, horizontalArrangement = gap) {
                        AppIcon(app)
                        Column(Modifier.weight(1f)) {
                            Text(app.name, style = type.titleMedium)
                            Text(app.packageName, style = mono, color = colors.onSurfaceVariant)
                        }
                        Checkbox(checked, null, enabled = !all)
                    }
                }
            }
        }
        Problem(form.error)
        Primary(if (!valid) t("至少选择一个应用", "Select at least one app")
            else t("应用更改", "Apply changes") + if (all) "" else " · ${draft.packages.size}",
            modifier = Modifier.fillMaxWidth(), enabled = valid && draft != saved, busy = form.busy) { form.run { repo.updatePerAppPolicy(draft) } }
    }
}

@Composable
private fun AppIcon(app: InstalledApp) {
    val context = LocalContext.current
    val bitmap by produceState<ImageBitmap?>(null, app.packageName) {
        value = withContext(Dispatchers.IO) {
            runCatching {
                context.packageManager.getApplicationIcon(app.packageName).toBitmap(112, 112).asImageBitmap()
            }.getOrNull()
        }
    }
    val icon = bitmap
    if (icon != null) Image(icon, contentDescription = null, modifier = Modifier.size(38.dp))
    else Box(Modifier.size(38.dp).background(colors.surfaceContainer, fieldShape),
        contentAlignment = Alignment.Center) { Text(app.name.take(1), color = colors.onPrimaryContainer) }
}
