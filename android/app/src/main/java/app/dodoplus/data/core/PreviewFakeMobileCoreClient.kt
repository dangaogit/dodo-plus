package app.dodoplus.data.core

import app.dodoplus.data.clashYaml
import app.dodoplus.data.emptyCapacity
import app.dodoplus.ffi.*

/** No sockets, JNA or simulated VPN success in an unlinked APK. */
class PreviewFakeMobileCoreClient(
    private val simulate: Boolean = false,
    private val tunProvider: MobileTunProvider? = null,
) : MobileCoreClient {
    private var status = MobileStatusSnapshot(
        MobileConnPhase.NO_CONFIG, MobileRoutingMode.RULE, MobileTransportMode.QUIC,
        null, 0u, null, null, false, 0u, 0u, false, null, null, "preview", "{}",
    )
    private var capacity = emptyCapacity()
    private var syncCloud = true
    private val syncLine = Regex("""(?m)^sync[-_]cloud[ \t]*:([^\r\n]*)""")
    private var rules = "mode: rule\nsync-cloud: true\nrules:\n  - MATCH,Direct\n"
    private fun unavailable(): Nothing = error("此版本尚未集成 dodo-mobile")
    override fun validateProfileYaml(yaml: String): String {
        require(!Regex("""mode\s*:\s*["']?files""").containsMatchIn(yaml)) { "请使用 tls.mode=inline" }
        return Regex("""(?m)^remote:\s*(.+)$""").find(yaml)?.groupValues?.get(1)
            ?.trim(' ', '"', '\'') ?: error("缺少 remote")
    }
    override fun applyProfile(yaml: String, username: String?, password: String?) {
        status = status.copy(phase = MobileConnPhase.DISCONNECTED, serverEndpoint = validateProfileYaml(yaml),
            username = username, hasPassword = !password.isNullOrEmpty())
        val embedded = yaml.lineSequence().dropWhile { it.trimEnd() != "rules:" }.drop(1)
            .takeWhile { it.isBlank() || it.startsWith(" ") }.joinToString("\n").trimIndent()
        applyRulesYaml(embedded.ifBlank { "mode: rule\nrules:\n  - MATCH,Direct\n" })
    }
    override fun setCredentials(username: String, password: String) {
        status = status.copy(username = username, hasPassword = password.isNotEmpty())
    }
    override fun connect(): MobileStatusSnapshot {
        if (!simulate) unavailable()
        status = status.copy(phase = MobileConnPhase.CONNECTED, activeProtocol = "HTTP/3",
            tunActive = status.routingMode != MobileRoutingMode.OFF)
        return status
    }
    override fun disconnect(): MobileStatusSnapshot {
        status = status.copy(phase = MobileConnPhase.DISCONNECTED, activeProtocol = null, tunActive = false)
        return status
    }
    override fun setRoutingMode(mode: MobileRoutingMode): MobileStatusSnapshot {
        status = status.copy(routingMode = mode,
            tunActive = status.phase == MobileConnPhase.CONNECTED && mode != MobileRoutingMode.OFF)
        return status
    }
    override fun getStatus() = status
    override fun reestablishTun(): MobileStatusSnapshot {
        if (status.tunActive && (status.phase == MobileConnPhase.CONNECTED || status.phase == MobileConnPhase.HOLDING)) {
            checkNotNull(tunProvider).establishTun(
                MobileTunSpec("10.8.0.2", 30u, "10.8.0.1", 1400u,
                    listOf(MobileIpv4Prefix("0.0.0.0", 0u)), emptyList(), true)
            )
        }
        return status
    }
    override fun onUnderlyingNetworkChanged(update: MobileNetworkUpdate) = Unit
    override fun probeTunnelLatency(targetIpv4: String?): ULong = unavailable()
    override fun tracePath(target: String): MobilePathTrace = unavailable()
    override fun tunnelPing(target: String): MobileProbeResult = unavailable()
    override fun resolveDns(host: String): MobileProbeResult = unavailable()
    override fun getDnsLog() = MobileDnsLogSnapshot(emptyList(), 0u, 80u, 100u)
    override fun clearDnsLog() = Unit
    override fun setDnsPreferences(fakeIp: Boolean, droitongCompat: Boolean, reliableUdp: Boolean) = Unit
    override fun repairDns() {
        if (!simulate) unavailable()
    }
    override fun pinDomain(suffix: String, outbound: String): MobileDnsLogSnapshot = unavailable()
    override fun getRules() = rules.lineSequence().map { it.trim() }.filter { it.startsWith("- ") }
        .map { it.drop(2).split(",") }.filter { it.size >= 2 }
        .map { MobileRuleItem(it.first(), if (it.size == 2) "*" else it[1], it.last()) }.toList()
    override fun getRulesYaml() = rules
    override fun getCloudRules() = MobileCloudRulesSnapshot(
        syncCloud, status.phase == MobileConnPhase.CONNECTED, false, status.serverEndpoint, 0u, emptyList(),
    )
    override fun setSyncCloud(enabled: Boolean): MobileCloudRulesSnapshot {
        syncCloud = enabled
        rules = syncLine.replace(rules, "sync-cloud: $enabled")
        return getCloudRules()
    }
    override fun applyRulesYaml(yaml: String) {
        val flags = syncLine.findAll(yaml).toList()
        require(flags.size <= 1) { "Duplicate sync-cloud" }
        val value = flags.singleOrNull()?.groupValues?.get(1)?.substringBefore('#')?.trim() ?: "true"
        syncCloud = requireNotNull(value.toBooleanStrictOrNull()) { "sync-cloud must be true or false" }
        rules = if (flags.isEmpty()) "sync-cloud: true\n$yaml" else syncLine.replace(yaml, "sync-cloud: $syncCloud")
    }
    override fun applyRulesPreset(bypassDomestic: Boolean): String {
        val domains = if (bypassDomestic) listOf("bing.com", "github.com")
            else listOf("netflix.com", "youtube.com", "google.com")
        rules = clashYaml(status.routingMode, buildList {
            domains.forEach { add(MobileRuleItem("DOMAIN-SUFFIX", it, "Proxy")) }
            if (bypassDomestic) add(MobileRuleItem("GEOIP", "CN", "Direct"))
            add(MobileRuleItem("MATCH", "*", "Proxy"))
        }, syncCloud)
        return rules
    }
    override fun updateTransportPrefs(mode: MobileTransportMode, tcpChannels: UInt?) {
        status = status.copy(configuredTransport = mode)
        capacity = capacity.copy(tcpChannels = tcpChannels)
    }
    override fun getCapacityPrefs() = capacity
    override fun updateCapacityPrefs(prefs: MobileCapacityPrefs) { capacity = prefs }
    override fun reloadGeoip(geoipPath: String) = false
    override fun exportDiagnosticBundle(extraUiLogs: List<String>) = extraUiLogs.joinToString("\n")
    override fun shutdown() = Unit
}
