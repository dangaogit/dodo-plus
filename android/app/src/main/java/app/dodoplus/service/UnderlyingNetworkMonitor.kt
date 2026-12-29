package app.dodoplus.service

import android.net.*
import android.net.NetworkCapabilities.*
import android.os.Build
import android.os.Handler
import android.os.Looper
import app.dodoplus.ffi.MobileNetworkUpdate
import kotlinx.coroutines.flow.MutableStateFlow
import org.json.JSONObject
import java.net.Inet4Address
import java.net.Inet6Address

internal class UnderlyingNetworkMonitor(private val service: VpnService) {
    private val manager = requireNotNull(service.getSystemService(ConnectivityManager::class.java))
    private val handler = Handler(Looper.getMainLooper())
    private val request = NetworkRequest.Builder().addCapability(NET_CAPABILITY_INTERNET)
        .addCapability(NET_CAPABILITY_NOT_VPN).build()
    private val caps = mutableMapOf<Network, NetworkCapabilities>()
    private val links = mutableMapOf<Network, LinkProperties>()
    private var selected: Network? = null
    private var registered = false
    val updates = MutableStateFlow<MobileNetworkUpdate?>(null)
    @Volatile private var summary: String? = null
    private val binding = UnderlyingBindingStatus()
    private val vpnLinks = mutableMapOf<Network, LinkProperties>()
    private val vpnValidated = mutableMapOf<Network, Boolean>()
    private var appDefault: Network? = null
    private var vpnRegistered = false
    private var defaultRegistered = false

    // Passive callbacks must never enter physical network selection or rebind the VPN.
    private val vpnCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            vpnLinks[network] = linkProperties
            publishObservation()
        }
        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
            vpnValidated[network] = capabilities.hasCapability(NET_CAPABILITY_VALIDATED)
            publishObservation()
        }
        override fun onLost(network: Network) {
            vpnLinks.remove(network)
            vpnValidated.remove(network)
            publishObservation()
        }
    }
    private val defaultCallback = object : ConnectivityManager.NetworkCallback() {
        override fun onAvailable(network: Network) {
            appDefault = network
            publishObservation()
        }
        override fun onLost(network: Network) {
            if (appDefault == network) {
                appDefault = null
                publishObservation()
            }
        }
    }

    private val callback = object : ConnectivityManager.NetworkCallback() {
        override fun onCapabilitiesChanged(network: Network, capabilities: NetworkCapabilities) {
            caps[network] = capabilities
            publish()
        }
        override fun onLinkPropertiesChanged(network: Network, linkProperties: LinkProperties) {
            links[network] = linkProperties
            publish()
        }
        override fun onLost(network: Network) {
            caps.remove(network)
            links.remove(network)
            publish()
        }
    }

    fun start() {
        if (registered) return
        manager.registerNetworkCallback(request, callback, handler)
        registered = true
        // Some containers restrict these observations. VPN setup must still work.
        vpnRegistered = runCatching {
            val vpn = NetworkRequest.Builder().removeCapability(NET_CAPABILITY_NOT_VPN)
                .addTransportType(TRANSPORT_VPN).build()
            manager.registerNetworkCallback(vpn, vpnCallback, handler)
        }.isSuccess
        defaultRegistered = runCatching {
            manager.registerDefaultNetworkCallback(defaultCallback, handler)
        }.isSuccess
    }

    fun stop() {
        if (registered) runCatching { manager.unregisterNetworkCallback(callback) }
        registered = false
        if (vpnRegistered) runCatching { manager.unregisterNetworkCallback(vpnCallback) }
        if (defaultRegistered) runCatching { manager.unregisterNetworkCallback(defaultCallback) }
        vpnRegistered = false
        defaultRegistered = false
        vpnLinks.clear()
        vpnValidated.clear()
        appDefault = null
    }

    fun applied(json: String?) {
        summary = json
        handler.post {
            if (registered) {
                bindUnderlying()
                publish()
            }
        }
    }

    private fun bindUnderlying() {
        binding.record(summary != null) { service.setUnderlyingNetworks(selected?.let { arrayOf(it) }) }
    }

    private fun publishObservation() {
        if (!registered || summary == null) return
        val current = updates.value ?: return
        updates.value = current.copy(appliedVpnSummaryJson = observedSummary())
    }

    private fun observedSummary(): String? {
        val requested = summary ?: return null
        return runCatching {
            val json = JSONObject(requested)
            val local = json.getString("local")
            val dns = json.getString("dns")
            val candidates = vpnLinks.map { (network, lp) ->
                VpnLink(
                    tunIpv4Matches = lp.linkAddresses.any { it.address.hostAddress == local },
                    virtualDnsMatches = lp.dnsServers.any { it.hostAddress == dns },
                    ipv4Default = lp.routes.any { it.isDefaultRoute && it.destination.address is Inet4Address },
                    ipv6Default = lp.routes.any { it.isDefaultRoute && it.destination.address is Inet6Address },
                    validated = vpnValidated[network],
                    defaultForDodo = appDefault?.let { it == network },
                )
            }
            json.put("observation", observeVpn(vpnRegistered, candidates).json(binding)).toString()
        }.getOrDefault(requested)
    }

    private fun publish() {
        if (!registered) return
        val network = caps.keys.filter { it in links }.maxByOrNull {
            val c = caps.getValue(it)
            (if (c.hasCapability(NET_CAPABILITY_VALIDATED)) 10 else 0) + when {
                c.hasTransport(TRANSPORT_ETHERNET) -> 3
                c.hasTransport(TRANSPORT_WIFI) -> 2
                c.hasTransport(TRANSPORT_CELLULAR) -> 1
                else -> 0
            }
        }
        if (network != selected) {
            selected = network
            bindUnderlying()
        }
        val lp = links[network]
        val c = caps[network]
        val kind = when {
            c == null -> "none"
            c.hasTransport(TRANSPORT_WIFI) -> "wifi"
            c.hasTransport(TRANSPORT_CELLULAR) -> "cellular"
            c.hasTransport(TRANSPORT_ETHERNET) -> "ethernet"
            else -> "other"
        }
        val container = isDroitong(lp?.interfaceName)
        val dns = lp?.dnsServers.orEmpty().filterIsInstance<Inet4Address>()
            .filterNot { it.isLoopbackAddress || it.isAnyLocalAddress || it.isMulticastAddress || it.isLinkLocalAddress }
            .mapNotNull { it.hostAddress }.distinct()
        val routes = lp?.routes.orEmpty().filter {
            !it.hasGateway() && !it.isDefaultRoute && it.destination.address is Inet4Address
        }.map { it.destination.toString() }
        val local = lp?.linkAddresses.orEmpty().filter { it.address is Inet4Address && it.prefixLength > 0 }
            .map { IpPrefix(it.address, it.prefixLength).toString() }
        updates.value = MobileNetworkUpdate(
            network?.networkHandle?.toString(), kind,
            if (container && dns.isEmpty()) listOf("223.5.5.5", "119.29.29.29") else dns,
            (local + routes).distinct(), lp?.mtu?.takeIf { it > 0 }?.toUInt(),
            lp?.isPrivateDnsActive == true && lp.privateDnsServerName != null, lp?.privateDnsServerName,
            c?.hasCapability(NET_CAPABILITY_VALIDATED) == true,
            c?.hasCapability(NET_CAPABILITY_CAPTIVE_PORTAL) == true,
            c?.hasCapability(NET_CAPABILITY_NOT_METERED) == false, container, observedSummary(),
        )
    }

    private fun isDroitong(iface: String?): Boolean {
        val build = listOf(Build.FINGERPRINT, Build.BRAND, Build.PRODUCT, Build.MODEL, Build.DISPLAY,
            System.getProperty("os.version"), System.getProperty("ro.build.version.emui"), iface)
            .joinToString(" ").lowercase()
        return listOf("droitong", "droitongos", "卓易通", "harmonyos", "openharmony", "ohos").any { it in build } ||
            (Build.MANUFACTURER.equals("Huawei", true) && iface?.startsWith("veth") == true)
    }
}
