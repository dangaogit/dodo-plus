package app.dodoplus.data

import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.SystemClock
import app.dodoplus.data.core.*
import app.dodoplus.ffi.*
import app.dodoplus.service.DodoVpnService
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.*
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONObject
import java.util.UUID

class DodoVpnRepository(
    private val context: Context,
    private val factory: (String, String?, PlatformCallbacks) -> MobileCoreClient = { dir, geo, callbacks ->
        UniffiMobileCoreClient(MobileEngine(dir, geo, callbacks, callbacks))
    },
) {
    private val root = context.noBackupFilesDir.resolve("dodo-plus")
    private val vault = KeystoreCredentialVault()
    private val store = ProfileStore(root, vault)
    private val globalRules = root.resolve("global-rules.yaml")
    private val apps = PerAppConfigStore(root)
    private val dnsStore = DnsPreferenceStore(root)
    private val geo = GeoIpAssetInstaller(context, root)
    private var journal = CoreJournal(root)
    private val platform = PlatformCallbacks()
    private val lock = Mutex()
    private var engine: MobileCoreClient? = null
    private var sampler = TrafficSampler()
    private var network: MobileNetworkUpdate? = null
    private var loadedId: String? = null
    private var pending: String? = null

    private val _profiles = MutableStateFlow<List<ProfileSummary>>(emptyList())
    private val _connectionState = MutableStateFlow<MobileConnState>(MobileConnState.Disconnected)
    private val _routingMode = MutableStateFlow(RoutingMode.RULE)
    private val _liveStats = MutableStateFlow(LiveTrafficStats())
    private val _networkBanner = MutableStateFlow<NetworkAdvisory?>(null)
    private val _rulesState = MutableStateFlow(RulesUiState())
    private val _perAppPolicy = MutableStateFlow(PerAppPolicy())
    private val _dnsHits = MutableStateFlow(DnsHitListState())
    private val _dnsPreferences = MutableStateFlow(DnsPreferences())
    private val _logs = MutableStateFlow<List<UiLogEntry>>(emptyList())
    private val _capacity = MutableStateFlow(emptyCapacity())

    val profiles = _profiles.asStateFlow()
    val connectionState = _connectionState.asStateFlow()
    val routingMode = _routingMode.asStateFlow()
    val liveStats = _liveStats.asStateFlow()
    val networkBanner = _networkBanner.asStateFlow()
    val rulesState = _rulesState.asStateFlow()
    val perAppPolicy = _perAppPolicy.asStateFlow()
    val dnsHits = _dnsHits.asStateFlow()
    internal val dnsPreferences = _dnsPreferences.asStateFlow()
    val logs = _logs.asStateFlow()
    val capacity = _capacity.asStateFlow()

    private fun log(message: String) {
        _logs.update { (it + UiLogEntry(System.currentTimeMillis(), message)).takeLast(300) }
    }

    private fun state(value: MobileConnState) {
        if (value != connectionState.value) {
            // Never include arbitrary engine error text, URIs, or profile contents in exports.
            val label = when (value) {
                MobileConnState.Disconnected -> "Disconnected"
                MobileConnState.Connecting -> "Connecting"
                MobileConnState.Connected -> "Connected"
                MobileConnState.Holding -> "Holding"
                is MobileConnState.Error -> "Error"
            }
            log("VPN · $label")
            if (!value.running) _rulesState.update {
                it.copy(cloudAuthenticated = false, cloudConnected = false, cloudEndpoint = profileEndpoint(),
                    cloudItems = emptyList(), cloudRevision = 0u)
            }
            _connectionState.value = value
        }
    }

    private fun failure(error: Throwable) {
        state(MobileConnState.Error(error.javaClass.simpleName, error.message ?: "VPN 操作失败"))
    }

    private fun core(): MobileCoreClient {
        engine?.let { return it }
        root.mkdirs()
        _perAppPolicy.value = apps.load()
        _profiles.value = store.summaries()
        val client = try {
            factory(root.absolutePath, geo.install(), platform)
        } catch (e: LinkageError) {
            throw IllegalStateException("无法载入 dodo-mobile 原生库", e)
        }
        try {
            _dnsPreferences.value = dnsStore.load().also { it.applyTo(client) }
            try {
                val active = store.activeId
                if (active != null) client.load(store.get(active))
                else if (globalRules.isFile) client.applyRulesYaml(globalRules.readText())
            } catch (e: Exception) { failure(e) }
            client.refreshRules()
            _capacity.value = client.getCapacityPrefs()
            _routingMode.value = client.getStatus().routingMode
            engine = client
            return client
        } catch (e: Exception) {
            client.shutdown()
            throw e
        }
    }

    private suspend fun <T> serial(block: MobileCoreClient.() -> T): T =
        withContext(Dispatchers.IO) { lock.withLock { core().block() } }

    suspend fun initialize() = withContext(Dispatchers.IO) {
        lock.withLock {
            try { core() } catch (e: Exception) { failure(e) }
            Unit
        }
    }

    private fun MobileCoreClient.load(p: StoredProfile) {
        loadedId = null
        applyProfile(p.yaml, p.user, p.password)
        p.rulesOverride?.let { applyRulesYaml(it) }
        if (getStatus().configuredTransport != p.transport) updateTransportPrefs(p.transport, getCapacityPrefs().tcpChannels)
        loadedId = p.id
    }

    private fun profileEndpoint() = profiles.value.firstOrNull { it.id == loadedId }?.endpoint

    private fun MobileCoreClient.refreshRules(save: Boolean = false, cloud: MobileCloudRulesSnapshot = getCloudRules()) {
        val rows = getRules()
        val mode = getStatus().routingMode
        val yaml = try { clashYaml(mode, rows, cloud.syncCloud) } catch (_: IllegalArgumentException) { getRulesYaml() }
        _rulesState.value = RulesUiState(rows, yaml).withCloud(cloud, profileEndpoint())
        if (save) {
            val id = loadedId
            val nativeYaml = getRulesYaml()
            if (id != null) store.put(store.get(id).copy(rulesOverride = nativeYaml))
            else if (store.activeId == null) globalRules.replace { it.write(nativeYaml.toByteArray()) }
        }
    }

    private fun MobileCoreClient.refreshCloud() {
        val previous = rulesState.value
        val cloud = getCloudRules()
        if (cloud.syncCloud != previous.syncCloud) refreshRules(cloud = cloud)
        else _rulesState.value = previous.withCloud(cloud, profileEndpoint())
        if (cloud.authenticated && cloud.syncCloud && cloud.revision != previous.cloudRevision) {
            log("云端规则已更新 · rev #${cloud.revision} · ${cloud.rules.size} 条")
        }
    }

    private fun MobileCoreClient.select(id: String) {
        load(store.get(id))
        store.activate(id)
        _profiles.value = store.summaries()
        _routingMode.value = getStatus().routingMode
        _capacity.value = getCapacityPrefs()
        refreshRules()
        showDns(getDnsLog())
        state(MobileConnState.Disconnected)
    }

    suspend fun readProfileForImport(uri: Uri) = withContext(Dispatchers.IO) {
        context.contentResolver.readProfile(uri)
    }

    suspend fun importProfileFromUri(uri: Uri): String {
        val (name, yaml) = readProfileForImport(uri)
        return importProfileFromText(name, yaml)
    }

    suspend fun importProfileFromText(name: String, yaml: String) = serial {
        require(yaml.toByteArray().size <= MAX_PROFILE) { "配置文件超过 1 MiB" }
        val title = name.trim()
        check(profiles.value.none { it.active && it.name == title && connectionState.value.running }) {
            "请先断开同名配置"
        }
        val validated = validateProfileYaml(yaml)
        val endpoint = Regex("""(?:^| )remote=([^ ]+)""").find(validated)?.groupValues?.get(1)
            ?: Regex("""(?m)^remote:[ \t]*([^#\r\n]+)""").find(yaml)?.groupValues?.get(1)
            ?.trim(' ', '"', '\'') ?: validated.takeIf { it.length < 256 && !it.contains('\n') }.orEmpty()
        val id = store.import(title, yaml, endpoint)
        _profiles.value = store.summaries()
        if (store.activeId == id) select(id)
        log("已导入配置")
        id
    }

    suspend fun saveCredentials(profileId: String, user: String, pass: String) = serial {
        require(user.isNotBlank() && pass.isNotEmpty()) { "请输入用户名与密码" }
        val p = store.get(profileId)
        if (p.id == loadedId) setCredentials(user.trim(), pass)
        store.put(p.copy(user = user.trim(), password = pass))
        _profiles.value = store.summaries()
    }

    suspend fun renameProfile(profileId: String, name: String) = serial {
        require(name.isNotBlank() && name.length <= 180 && name.none { it.isISOControl() })
        require(profiles.value.none { it.id != profileId && it.name == name.trim() }) { "该名称已存在" }
        store.put(store.get(profileId).copy(name = name.trim()))
        _profiles.value = store.summaries()
    }

    suspend fun deleteProfile(profileId: String) = serial {
        val active = store.activeId == profileId
        if (active) stopSession()
        store.delete(profileId)
        _profiles.value = store.summaries()
        if (active) {
            shutdown()
            engine = null
            loadedId = null
            _dnsHits.value = DnsHitListState()
            core()
        }
        log("已删除配置")
    }

    suspend fun activateProfile(profileId: String) = serial {
        check(!connectionState.value.running) { "请先断开当前连接" }
        select(profileId)
    }

    suspend fun toggleProfileConnection(profileId: String) = serial {
        val same = store.activeId == profileId
        if (connectionState.value.running) {
            stopSession()
            if (same) return@serial
        }
        check(VpnService.prepare(context) == null) { "请先授权 VPN" }
        if (!same || loadedId != profileId) select(profileId)
        val nonce = UUID.randomUUID().toString()
        pending = nonce
        state(MobileConnState.Connecting)
        try {
            context.startForegroundService(Intent(context, DodoVpnService::class.java)
                .setAction(DodoVpnService.CONNECT).putExtra("request", nonce))
        } catch (e: Exception) {
            pending = null
            failure(e)
            throw e
        }
        Unit
    }

    // Only the foreground service can initiate the actual Rust connection.
    internal suspend fun startSession(service: VpnPlatform, request: String?, link: MobileNetworkUpdate?) =
        withContext(Dispatchers.IO) {
            lock.withLock {
                if (request != null && pending != request) return@withLock connectionState.value.running
                pending = null
                try {
                    val client = core()
                    val id = checkNotNull(store.activeId) { "请先导入配置" }
                    if (loadedId != id) client.select(id)
                    check(VpnService.prepare(context) == null) { "VPN 授权已失效" }
                    platform.service = service
                    if (link != null) client.networkChanged(link)
                    if (!client.getStatus().phase.isRunning()) {
                        sampler = TrafficSampler()
                        _liveStats.value = LiveTrafficStats()
                        state(MobileConnState.Connecting)
                        refresh(client.connect())
                        client.refreshCloud()
                    }
                    connectionState.value.running
                } catch (e: Exception) {
                    runCatching { engine?.disconnect() }
                    failure(e)
                    false
                }
            }
        }

    private fun MobileConnPhase.isRunning() = this == MobileConnPhase.CONNECTED ||
        this == MobileConnPhase.CONNECTING || this == MobileConnPhase.HOLDING

    private fun MobileCoreClient.networkChanged(update: MobileNetworkUpdate) {
        if (network == update) return
        onUnderlyingNetworkChanged(update)
        if (network?.networkId != update.networkId) log("承载网络 · ${update.transportKind}")
        network = update
    }

    internal suspend fun changeNetwork(service: VpnPlatform, update: MobileNetworkUpdate) = serial {
        if (platform.service === service) networkChanged(update)
    }

    internal suspend fun poll(service: VpnPlatform) = serial {
        if (platform.service !== service || !connectionState.value.running) return@serial false
        if (pending == null) {
            refresh(getStatus())
            refreshCloud()
            showDns(getDnsLog())
            val events = journal.read()
            if (events.isNotEmpty()) _logs.update { (it + events).takeLast(300) }
        }
        connectionState.value.running
    }

    internal suspend fun serviceFailed(error: Exception) = withContext(Dispatchers.IO) {
        lock.withLock {
            pending = null
            runCatching { engine?.disconnect() }
            failure(error)
        }
    }

    internal suspend fun detach(service: VpnPlatform) = withContext(Dispatchers.IO) {
        lock.withLock {
            if (platform.service === service) {
                platform.service = null
                network = null
                _networkBanner.value = null
                if (pending == null && connectionState.value.running) engine?.stopSession()
            }
        }
    }

    private fun MobileCoreClient.stopSession() {
        pending = null
        disconnect()
        refreshCloud()
        state(MobileConnState.Disconnected)
        _liveStats.value = LiveTrafficStats()
        _networkBanner.value = null
    }

    suspend fun disconnect() = serial { stopSession() }

    private fun refresh(s: MobileStatusSnapshot) {
        _routingMode.value = s.routingMode
        state(when (s.phase) {
            MobileConnPhase.CONNECTING -> MobileConnState.Connecting
            MobileConnPhase.CONNECTED -> MobileConnState.Connected
            MobileConnPhase.HOLDING -> MobileConnState.Holding
            MobileConnPhase.ERROR -> MobileConnState.Error("ENGINE", s.lastError ?: "连接失败")
            else -> MobileConnState.Disconnected
        })
        if (!s.phase.isRunning()) {
            _liveStats.value = LiveTrafficStats()
            _networkBanner.value = null
            return
        }
        if (s.phase == MobileConnPhase.CONNECTED || s.phase == MobileConnPhase.HOLDING) {
            _liveStats.value = sampler.sample(SystemClock.elapsedRealtime(), s, liveStats.value.latencyMs)
        }
        val health = runCatching { JSONObject(s.datapathJson) }.getOrNull()
        val soft = health?.optLong("fd_soft") ?: 0L
        _networkBanner.value = when {
            health?.optBoolean("fd_pressure") == true ||
                (soft > 0 && health!!.optLong("fd_open") >= soft * 0.8) -> NetworkAdvisory("文件描述符用量已达 80%")
            network?.strictPrivateDns == true -> NetworkAdvisory("严格加密 DNS 可能绕过分流，请将私人 DNS 调为自动")
            network?.captivePortal == true -> NetworkAdvisory("请先完成网络登录")
            else -> null
        }
    }

    suspend fun setRoutingMode(mode: RoutingMode) = serial {
        refresh(setRoutingMode(mode))
        refreshRules(save = true)
        log("分流 · ${mode.label}")
    }

    suspend fun probeTunnelLatency() = serial {
        val ms = probeTunnelLatency(null)
        _liveStats.update { it.copy(latencyMs = ms) }
        ms
    }

    private fun MobileCoreClient.editRules(block: () -> Unit) {
        try {
            block()
            refreshRules(save = true)
            _routingMode.value = getStatus().routingMode
            log("规则已更新")
        } catch (e: Exception) {
            _rulesState.update { it.copy(error = e.message ?: "规则无效") }
            throw e
        }
    }

    suspend fun setSyncCloud(enabled: Boolean) = serial {
        editRules { setSyncCloud(enabled) }
    }

    suspend fun addRule(kind: String, payload: String, policy: String) = serial {
        editRules {
            applyRulesYaml(rulesState.value.addRuleYaml(routingMode.value, MobileRuleItem(kind, payload, policy)))
        }
    }

    suspend fun deleteRule(customIndex: Int) = serial {
        editRules { applyRulesYaml(rulesState.value.deleteRuleYaml(routingMode.value, customIndex)) }
    }

    suspend fun applyPreset(preset: Preset) = serial {
        editRules { applyRulesPreset(preset == Preset.BypassDomestic) }
    }

    suspend fun applyRulesYaml(yaml: String) = serial { editRules { applyRulesYaml(yaml) } }

    suspend fun installedApps() = withContext(Dispatchers.IO) {
        val pm = context.packageManager
        pm.getInstalledApplications(PackageManager.ApplicationInfoFlags.of(0))
            .filter { it.enabled && it.packageName != context.packageName }
            .map { InstalledApp(it.loadLabel(pm).toString(), it.packageName) }.sortedBy { it.name }
    }

    suspend fun updatePerAppPolicy(policy: PerAppPolicy) = serial {
        policy.effective(context.packageName)
        _perAppPolicy.applyPolicy(policy, apps::save) {
            if (getStatus().tunActive) replaceAppFilter(platform)
        }
        log("分应用设置已更新")
    }

    private fun showDns(snapshot: MobileDnsLogSnapshot) {
        _dnsHits.value = DnsHitListState.from(snapshot)
    }

    suspend fun runPathTrace(target: String) = serial { tracePath(target.trim()) }
    suspend fun runTunnelPing(target: String) = serial { tunnelPing(target.trim()) }
    suspend fun runDnsLookup(host: String) = serial { resolveDns(host.trim()) }
    suspend fun pinDomain(suffix: String, outbound: String) = serial {
        showDns(pinDomain(suffix, outbound))
        refreshRules(save = true)
    }
    suspend fun clearDnsHits() = serial { clearDnsLog(); showDns(getDnsLog()) }
    suspend fun setFakeIp(enabled: Boolean) = serial {
        val old = dnsPreferences.value
        if (!old.droitongCompat) {
            _dnsPreferences.applyDnsPreferences(old.copy(fakeIp = enabled), this, dnsStore::save)
            log("Fake-IP · ${if (enabled) "ON" else "OFF"}")
        }
    }
    suspend fun setDroitongCompat(enabled: Boolean) = serial {
        val next = dnsPreferences.value.copy(droitongCompat = enabled)
        _dnsPreferences.applyDnsPreferences(next, this, dnsStore::save)
        log("卓易通兼容模式 · ${if (enabled) "ON" else "OFF"}")
    }
    suspend fun setReliableUdp(enabled: Boolean) = serial {
        val next = dnsPreferences.value.copy(reliableUdp = enabled)
        _dnsPreferences.applyDnsPreferences(next, this, dnsStore::save)
        log("QUIC 可靠 UDP · ${if (enabled) "ON" else "OFF"} · 下次连接生效")
    }
    suspend fun refreshDnsAndRouting() = serial {
        check(getStatus().phase == MobileConnPhase.CONNECTED) { "请先连接 VPN" }
        repairDns()
        log("已刷新 DNS 与分流缓存")
    }
    suspend fun rebuildVpnInterface() = serial {
        val current = getStatus()
        check(current.phase == MobileConnPhase.CONNECTED && current.tunActive) { "请先连接 VPN 并启用分流" }
        val generation = platform.tunGeneration.get()
        val next = reestablishTun()
        check(platform.tunGeneration.get() > generation && next.tunActive) { "VPN 接口未能重建" }
        refresh(next)
        log("已重建 VPN 接口")
    }
    suspend fun exportDiagnosticBundle(): String = serial {
        exportDiagnosticBundle(logs.value.map { "${it.time} ${it.message}" })
    }
    suspend fun updateTransportPrefs(mode: MobileTransportMode, tcpChannels: UInt?) = serial {
        require(tcpChannels == null || tcpChannels in 1u..64u)
        updateTransportPrefs(mode, tcpChannels)
        store.activeId?.let { store.put(store.get(it).copy(transport = mode)) }
        _profiles.value = store.summaries()
        _capacity.value = getCapacityPrefs()
    }
    suspend fun updateCapacityPrefs(capacity: MobileCapacityPrefs) = serial {
        updateCapacityPrefs(capacity)
        _capacity.value = getCapacityPrefs()
    }
    suspend fun importGeoIpDatabase(uri: Uri) = serial {
        geo.import(uri, ::reloadGeoip)
        log("GeoIP 已更新")
    }

    suspend fun resetAllData() = withContext(Dispatchers.IO) {
        lock.withLock {
            engine?.stopSession()
            engine?.shutdown()
            engine = null
            loadedId = null
            journal = CoreJournal(root)
            pending = null
            platform.service = null
            network = null
            val retired = root.resolveSibling("dodo-retired")
            if (retired.exists()) check(retired.deleteRecursively())
            if (root.exists()) check(root.renameTo(retired))
            vault.clear()
            check(retired.deleteRecursively())
            _logs.value = emptyList()
            _dnsHits.value = DnsHitListState()
            _connectionState.value = MobileConnState.Disconnected
            core()
            Unit
        }
    }
}
