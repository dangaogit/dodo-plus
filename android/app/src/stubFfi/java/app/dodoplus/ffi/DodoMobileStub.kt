package app.dodoplus.ffi

// Compiled only when UniFFI output is absent. Keep signatures identical to bindgen.
enum class MobileConnPhase { NO_CONFIG, DISCONNECTED, CONNECTING, CONNECTED, HOLDING, ERROR }
enum class MobileRoutingMode { RULE, GLOBAL, OFF }
enum class MobileTransportMode { QUIC, TLS_TCP }

data class MobileCapacityPrefs(
    val tcpChannels: UInt?,
    val proxyFlows: UInt?,
    val proxyQueuePackets: UInt?,
    val proxyBudgetMib: UInt?,
    val mainQueuePackets: UInt?,
    val mainBudgetMib: UInt?,
    val streamWindowKib: UInt?,
    val connectionWindowMib: UInt?,
)

data class MobileCloudRulesSnapshot(
    var syncCloud: Boolean,
    var connected: Boolean,
    var authenticated: Boolean,
    var serverEndpoint: String?,
    var revision: ULong,
    var rules: List<MobileRuleItem>,
) {
    companion object
}

data class MobileDnsHit(
    var name: String,
    var suffix: String,
    var ip: String,
    var country: String?,
    var outbound: String,
    var viaTunnel: Boolean,
    var upstream: String,
    var via: String,
    var hits: UInt,
    var lastUnix: ULong,
    var pinnedSuffix: String?,
    var pinnedOutbound: String?,
    var ruleSource: String?,
    var matchedRule: String?,
) {
    companion object
}

data class MobileDnsLogSnapshot(
    val entries: List<MobileDnsHit>,
    val domainRuleCount: UInt,
    val domainRuleSoft: UInt,
    val domainRuleMax: UInt,
)

data class MobileIpv4Prefix(
    val addr: String,
    val prefixLen: UByte,
)

data class MobileNetworkUpdate(
    val networkId: String?,
    val transportKind: String,
    val dnsServers: List<String>,
    val underlyingIpv4Prefixes: List<String>,
    val mtu: UInt?,
    val strictPrivateDns: Boolean,
    val privateDnsHost: String?,
    val validated: Boolean,
    val captivePortal: Boolean,
    val metered: Boolean,
    val isDroitong: Boolean,
    val appliedVpnSummaryJson: String?,
    val pathEpoch: ULong,
)

data class MobilePathTrace(
    var target: String,
    var kind: String,
    var delivery: String,
    var outbound: String,
    var ip: String?,
    var country: String?,
    var ruleKind: String?,
    var rule: String?,
    var ruleSource: String?,
    var dnsVia: String?,
    var dnsViaTunnel: Boolean?,
    var elapsedMs: ULong,
    var error: String?,
) {
    companion object
}

data class MobileProbeResult(
    val target: String,
    val resolvedIp: String?,
    val elapsedMs: ULong,
    val ok: Boolean,
    val detail: String,
)

data class MobileRuleItem(
    val kind: String,
    val payload: String,
    val policy: String,
)

data class MobileStatusSnapshot(
    val phase: MobileConnPhase,
    val routingMode: MobileRoutingMode,
    val configuredTransport: MobileTransportMode,
    val activeProtocol: String?,
    val tcpDataChannels: UInt,
    val serverEndpoint: String?,
    val username: String?,
    val hasPassword: Boolean,
    val bytesUp: ULong,
    val bytesDown: ULong,
    val tunActive: Boolean,
    val virtualDnsIp: String?,
    val lastError: String?,
    val version: String,
    val datapathJson: String,
)

data class MobileTunSpec(
    val localIpv4: String,
    val prefixLen: UByte,
    val peerDnsIpv4: String,
    val mtu: UInt,
    val includeRoutes: List<MobileIpv4Prefix>,
    val excludeRoutes: List<MobileIpv4Prefix>,
    val captureIpv6LeakGuard: Boolean,
)

interface MobileEngineInterface {
    fun applyProfile(yaml: String, username: String?, password: String?)
    fun applyRulesPreset(bypassDomestic: Boolean): String
    fun applyRulesYaml(yaml: String)
    fun clearDnsLog()
    fun connect(): MobileStatusSnapshot
    fun disconnect(): MobileStatusSnapshot
    fun exportDiagnosticBundle(extraUiLogs: List<String>): String
    fun getCapacityPrefs(): MobileCapacityPrefs
    fun getCloudRules(): MobileCloudRulesSnapshot
    fun getDnsLog(): MobileDnsLogSnapshot
    fun getRules(): List<MobileRuleItem>
    fun getRulesYaml(): String
    fun getStatus(): MobileStatusSnapshot
    fun onUnderlyingNetworkChanged(update: MobileNetworkUpdate)
    fun pinDomain(suffix: String, outbound: String): MobileDnsLogSnapshot
    fun probeTunnelLatency(targetIpv4: String?): ULong
    fun reestablishTun(): MobileStatusSnapshot
    fun reloadGeoip(geoipPath: String): Boolean
    fun repairDns()
    fun resolveDns(host: String): MobileProbeResult
    fun setCredentials(username: String, password: String)
    fun setDnsPreferences(fakeIp: Boolean, droitongCompat: Boolean, reliableUdp: Boolean)
    fun setRoutingMode(mode: MobileRoutingMode): MobileStatusSnapshot
    fun setSyncCloud(enabled: Boolean): MobileCloudRulesSnapshot
    fun shutdown()
    fun tracePath(target: String): MobilePathTrace
    fun tunnelPing(target: String): MobileProbeResult
    fun updateCapacityPrefs(prefs: MobileCapacityPrefs)
    fun updateTransportPrefs(mode: MobileTransportMode, tcpChannels: UInt?)
    fun validateProfileYaml(yaml: String): String

    companion object
}

interface MobileSocketProtector {
    fun protect(fd: Int)
}

interface MobileTunProvider {
    /**
    * Returns a detached raw TUN file descriptor (IFF_TUN | IFF_NO_PI), now owned by Rust.
    */
    fun establishTun(spec: MobileTunSpec): Int
    /**
    * Called after Rust closes/releases the TUN descriptor (e.g. Disconnect or Mode::Off).
    */
    fun releaseTun()
}

sealed class MobileException(message: String) : Exception(message) {
    class Tun(message: String) : MobileException(message)
}

@Suppress("UNUSED_PARAMETER")
class MobileEngine(
    stateDir: String,
    geoipPath: String?,
    protector: MobileSocketProtector,
    tunProvider: MobileTunProvider,
) : MobileEngineInterface by app.dodoplus.data.core.PreviewFakeMobileCoreClient(tunProvider = tunProvider), AutoCloseable {
    override fun close() = shutdown()
}
