package app.dodoplus.data

import app.dodoplus.ffi.*

data class ProfileSummary(
    val id: String,
    val name: String,
    val endpoint: String,
    val username: String?,
    val hasPassword: Boolean,
    val transport: MobileTransportMode,
    val active: Boolean,
)

typealias RoutingMode = MobileRoutingMode

sealed interface MobileConnState {
    data object Disconnected : MobileConnState
    data object Connecting : MobileConnState
    data object Connected : MobileConnState
    data object Holding : MobileConnState
    data class Error(val code: String, val message: String) : MobileConnState
}

val MobileConnState.running get() = this is MobileConnState.Connecting ||
    this is MobileConnState.Connected || this is MobileConnState.Holding

val RoutingMode.label get() = when (this) {
    RoutingMode.RULE -> "规则"
    RoutingMode.GLOBAL -> "全局"
    RoutingMode.OFF -> "直连"
}

data class TrafficRate(val up: Long = 0, val down: Long = 0)
data class LiveTrafficStats(
    val durationSeconds: Long = 0,
    val bytesUp: ULong = 0u,
    val bytesDown: ULong = 0u,
    val samples: List<TrafficRate> = emptyList(),
    val latencyMs: ULong? = null,
    val protocol: String? = null,
    val datapathJson: String = "{}",
) {
    val current get() = samples.lastOrNull() ?: TrafficRate()
}

class TrafficSampler {
    private var started: Long? = null
    private var previous: Pair<Long, MobileStatusSnapshot>? = null
    private var history = emptyList<TrafficRate>()

    fun sample(now: Long, status: MobileStatusSnapshot, latency: ULong?): LiveTrafficStats {
        if (started == null) started = now
        val last = previous
        if (last == null) previous = now to status
        if (last != null && now - last.first >= 900) {
            fun rate(bytes: ULong, old: ULong) =
                ((bytes - minOf(bytes, old)).toDouble() * 1000 / (now - last.first)).toLong()
            history = (history + TrafficRate(
                rate(status.bytesUp, last.second.bytesUp),
                rate(status.bytesDown, last.second.bytesDown),
            )).takeLast(30)
            previous = now to status
        }
        val protocol = status.activeProtocol?.let {
            if (status.tcpDataChannels > 0u) "$it (${status.tcpDataChannels} 通道)" else it
        }
        return LiveTrafficStats((now - started!!) / 1000, status.bytesUp, status.bytesDown,
            history, latency, protocol, status.datapathJson)
    }
}

data class NetworkAdvisory(val message: String)
data class RulesUiState(
    val items: List<MobileRuleItem> = emptyList(),
    val yaml: String = "",
    val syncCloud: Boolean = true,
    val cloudConnected: Boolean = false,
    val cloudAuthenticated: Boolean = false,
    val cloudEndpoint: String? = null,
    val cloudRevision: ULong = 0u,
    val cloudItems: List<MobileRuleItem> = emptyList(),
    val error: String? = null,
)

internal fun RulesUiState.withCloud(snapshot: MobileCloudRulesSnapshot, profileEndpoint: String?) = copy(
    syncCloud = snapshot.syncCloud,
    cloudConnected = snapshot.connected,
    cloudAuthenticated = snapshot.authenticated,
    cloudEndpoint = if (snapshot.connected) snapshot.serverEndpoint ?: profileEndpoint
        else profileEndpoint ?: snapshot.serverEndpoint,
    cloudRevision = snapshot.revision,
    cloudItems = snapshot.rules,
)

internal enum class RuleSource { Custom, Cloud, Default }

internal fun ruleSource(source: String?, pinnedOutbound: String? = null) = when {
    pinnedOutbound != null || source == "custom" -> RuleSource.Custom
    source == "cloud" -> RuleSource.Cloud
    else -> RuleSource.Default
}

internal data class RuleEntry(val rule: MobileRuleItem, val customIndex: Int?) {
    val source get() = if (customIndex == null) RuleSource.Cloud else RuleSource.Custom
}

internal fun RulesUiState.effectiveRules(search: String): List<RuleEntry> {
    val query = search.trim()
    // Capture local indices before reordering or filtering. Cloud entries never have an index.
    val (local, fallback) = items.mapIndexed { index, rule -> RuleEntry(rule, index) }
        .partition { it.rule.kind != "GEOIP" && it.rule.kind != "MATCH" }
    return buildList {
        addAll(local)
        if (syncCloud) cloudItems.mapTo(this) { RuleEntry(it, null) }
        addAll(fallback)
    }.filter { (r) -> "${r.kind} ${r.payload} ${r.policy}".contains(query, true) }
}

internal fun RulesUiState.addRuleYaml(mode: RoutingMode, rule: MobileRuleItem): String {
    val rows = items.toMutableList()
    val index = rows.indexOfFirst { it.kind == "MATCH" }.takeIf { it >= 0 } ?: rows.size
    rows.add(index, rule)
    return clashYaml(mode, rows, syncCloud)
}

internal fun RulesUiState.deleteRuleYaml(mode: RoutingMode, customIndex: Int): String =
    clashYaml(mode, items.toMutableList().apply { removeAt(customIndex) }, syncCloud)

enum class Preset { BypassDomestic, GlobalProxy }
enum class AppMode { AllApps, BypassSelected, OnlySelected }
data class PerAppPolicy(val mode: AppMode = AppMode.AllApps, val packages: Set<String> = emptySet()) {
    fun effective(self: String): Set<String> = when (mode) {
        AppMode.AllApps -> emptySet()
        AppMode.BypassSelected -> packages - self
        AppMode.OnlySelected -> {
            require(packages.isNotEmpty()) { "至少选择一个应用" }
            packages + self
        }
    }
}
data class InstalledApp(val name: String, val packageName: String)
data class DnsHitListState(val entries: List<MobileDnsHit> = emptyList()) {
    // Mirror dodo-client's DNS hit table, independent of the domain pin quota.
    val count get() = "${entries.size}/$HIT_CAP"
    companion object {
        private const val HIT_CAP = 100
        fun from(snapshot: MobileDnsLogSnapshot) =
            DnsHitListState(snapshot.entries.sortedByDescending { it.lastUnix }.take(HIT_CAP))
    }
}

internal enum class DnsFilter { All, Tunnel, Direct }

internal class DnsMatches(entries: List<MobileDnsHit>, search: String) {
    private val query = search.trim()
    private val all = entries.filter { it.name.contains(query, true) || it.ip.contains(query) }
    private val tunnel = all.filter { it.outbound.equals("TUNNEL", true) || it.outbound.equals("PROXY", true) }
    private val direct = all.filter { it.outbound.equals("DIRECT", true) }

    operator fun get(filter: DnsFilter) = when (filter) {
        DnsFilter.All -> all
        DnsFilter.Tunnel -> tunnel
        DnsFilter.Direct -> direct
    }
}

data class UiLogEntry(val time: Long, val message: String)

fun emptyCapacity() = MobileCapacityPrefs(null, null, null, null, null, null, null, null)

fun clashYaml(mode: RoutingMode, rows: List<MobileRuleItem>, syncCloud: Boolean = true): String = buildString {
    appendLine("mode: ${mode.name.lowercase()}")
    appendLine("sync-cloud: $syncCloud")
    appendLine("rules:")
    rows.forEach {
        require(it.kind in setOf("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "GEOIP", "IP-CIDR", "MATCH"))
        require(it.policy.lowercase() in setOf("direct", "proxy", "reject"))
        require(it.payload.none { ch -> ch in ",\r\n#" })
        if (it.kind == "MATCH") appendLine("  - MATCH,${it.policy}")
        else {
            require(it.payload.isNotBlank())
            appendLine("  - ${it.kind},${it.payload},${it.policy}")
        }
    }
    if (rows.none { it.kind == "MATCH" }) appendLine("  - MATCH,Direct")
}
