package app.dodoplus.service

import org.json.JSONObject

/** Keep the requested routes separate from what Android reports to this process. */
internal data class VpnLink(
    val tunIpv4Matches: Boolean,
    val virtualDnsMatches: Boolean,
    val ipv4Default: Boolean,
    val ipv6Default: Boolean,
    val validated: Boolean?,
    val defaultForDodo: Boolean?,
)

internal data class VpnObservation(val availability: String, val link: VpnLink? = null) {
    fun json(binding: UnderlyingBindingStatus): JSONObject = JSONObject()
        .put("scope", "dodo_process_only")
        .put("availability", availability)
        .put("tunIpv4Matches", link?.tunIpv4Matches ?: if (availability == "address_mismatch") false else JSONObject.NULL)
        .put("virtualDnsMatches", link?.virtualDnsMatches ?: JSONObject.NULL)
        .put("ipv4Default", link?.ipv4Default ?: JSONObject.NULL)
        .put("ipv6Default", link?.ipv6Default ?: JSONObject.NULL)
        .put("validated", link?.validated ?: JSONObject.NULL)
        .put("defaultForDodo", link?.defaultForDodo ?: JSONObject.NULL)
        .put("setUnderlyingNetworks", JSONObject().put("lastResult", binding.lastResult)
            .put("attempts", binding.attempts).put("failures", binding.failures)
            .put("failuresWithTun", binding.failuresWithTun))
}

internal fun observeVpn(available: Boolean, candidates: List<VpnLink>): VpnObservation {
    if (!available) return VpnObservation("unavailable")
    if (candidates.isEmpty()) return VpnObservation("not_visible")
    // During a hot TUN replacement both networks can briefly have the same address.
    val matches = candidates.filter { it.tunIpv4Matches }
    return when (matches.size) {
        0 -> VpnObservation("address_mismatch")
        1 -> VpnObservation("matched", matches.single())
        else -> VpnObservation("ambiguous")
    }
}

internal class UnderlyingBindingStatus {
    var attempts = 0
        private set
    var failures = 0
        private set
    var failuresWithTun = 0
        private set
    var lastResult = "unknown"
        private set

    // An early physical network update may arrive before Builder.establish().
    fun record(hasTun: Boolean, apply: () -> Boolean) {
        attempts++
        lastResult = runCatching { if (apply()) "accepted" else "rejected" }.getOrDefault("exception")
        if (lastResult != "accepted") {
            failures++
            if (hasTun) failuresWithTun++
        }
    }
}
