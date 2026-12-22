package app.dodoplus.service

import android.net.*
import android.net.NetworkCapabilities.*
import android.os.Build
import android.os.Handler
import android.os.Looper
import app.dodoplus.ffi.MobileNetworkUpdate
import kotlinx.coroutines.flow.MutableStateFlow
import java.net.Inet4Address

internal class UnderlyingNetworkMonitor(private val service: VpnService) {
    private val manager = requireNotNull(service.getSystemService(ConnectivityManager::class.java))
    private val request = NetworkRequest.Builder().addCapability(NET_CAPABILITY_INTERNET)
        .addCapability(NET_CAPABILITY_NOT_VPN).build()
    private val caps = mutableMapOf<Network, NetworkCapabilities>()
    private val links = mutableMapOf<Network, LinkProperties>()
    private var selected: Network? = null
    private var registered = false
    val updates = MutableStateFlow<MobileNetworkUpdate?>(null)
    @Volatile private var summary: String? = null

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
        manager.registerNetworkCallback(request, callback, Handler(Looper.getMainLooper()))
        registered = true
    }

    fun stop() {
        if (registered) runCatching { manager.unregisterNetworkCallback(callback) }
        registered = false
    }

    fun applied(json: String?) {
        summary = json
        Handler(Looper.getMainLooper()).post {
            if (registered) {
                runCatching { service.setUnderlyingNetworks(selected?.let { arrayOf(it) }) }
                publish()
            }
        }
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
            runCatching { service.setUnderlyingNetworks(network?.let { arrayOf(it) }) }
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
            c?.hasCapability(NET_CAPABILITY_NOT_METERED) == false, container, summary,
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
