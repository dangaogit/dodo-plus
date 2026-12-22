package app.dodoplus.service

import app.dodoplus.ffi.MobileIpv4Prefix
import app.dodoplus.ffi.MobileTunSpec

/** Rust owns address selection because its DNS interceptor must use the exact same peer.
 * Check its choice against the latest links and reserve the virtual ranges in the route plan. */
object TunSubnetAllocator {
    private fun number(ip: String): Long {
        val octets = ip.split('.')
        require(octets.size == 4)
        return octets.fold(0L) { acc, octet ->
            (acc shl 8) + octet.toInt().also { require(it in 0..255) }
        }
    }

    private fun MobileIpv4Prefix.contains(ip: String): Boolean {
        val shift = 32 - prefixLen.toInt().also { require(it in 0..32) }
        return number(addr) shr shift == number(ip) shr shift
    }

    fun checkPeer(spec: MobileTunSpec, underlying: List<String>) {
        val subnet = MobileIpv4Prefix(spec.localIpv4, spec.prefixLen)
        require(subnet.contains(spec.peerDnsIpv4)) { "虚拟 DNS 不在 TUN 网段" }
        for (cidr in underlying) {
            val network = MobileIpv4Prefix(cidr.substringBefore('/'), cidr.substringAfter('/').toUByte())
            require(!network.contains(subnet.addr) && !subnet.contains(network.addr)) { "TUN 与承载网络冲突" }
        }
    }

    data class Plan(val include: List<MobileIpv4Prefix>, val exclude: List<MobileIpv4Prefix>)

    fun plan(spec: MobileTunSpec): Plan {
        val protected = listOf(MobileIpv4Prefix(spec.localIpv4, spec.prefixLen),
            MobileIpv4Prefix("198.18.0.0", 15u))
        // More-specific excludes inside reserved space would defeat a covering addRoute.
        val exclude = spec.excludeRoutes.filterNot { route ->
            protected.any { it.prefixLen <= route.prefixLen && it.contains(route.addr) }
        }
        return Plan((spec.includeRoutes + protected).distinct(), exclude)
    }
}
