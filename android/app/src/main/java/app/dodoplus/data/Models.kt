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
    val error: String? = null,
)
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
data class DnsHitListState(
    val entries: List<MobileDnsHit> = emptyList(),
    val pinned: UInt = 0u,
    val limit: UInt = 100u,
)
data class UiLogEntry(val time: Long, val message: String)

fun emptyCapacity() = MobileCapacityPrefs(null, null, null, null, null, null, null, null)

fun clashYaml(mode: RoutingMode, rows: List<MobileRuleItem>): String = buildString {
    appendLine("mode: ${mode.name.lowercase()}")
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
