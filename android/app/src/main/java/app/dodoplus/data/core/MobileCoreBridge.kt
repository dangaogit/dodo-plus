package app.dodoplus.data.core

import app.dodoplus.ffi.*

// UniFFI already generates a complete mockable interface.
interface MobileCoreClient : MobileEngineInterface

class UniffiMobileCoreClient(private val engine: MobileEngine) :
    MobileCoreClient, MobileEngineInterface by engine {
    override fun shutdown() {
        try { engine.shutdown() } finally { engine.close() }
    }
}

// A VpnService cannot implement protect(Int): Unit, since Android declares it as Boolean.
// The forwarding object also lets the engine outlive individual service instances.
interface VpnPlatform : MobileSocketProtector, MobileTunProvider

class PlatformCallbacks : MobileSocketProtector, MobileTunProvider {
    val tunGeneration = java.util.concurrent.atomic.AtomicLong()
    @Volatile var service: VpnPlatform? = null
    private fun attached() = service ?: throw MobileException.Tun("VPN 服务未就绪")
    override fun protect(fd: Int) = attached().protect(fd)
    override fun establishTun(spec: MobileTunSpec) = attached().establishTun(spec).also { tunGeneration.incrementAndGet() }
    override fun releaseTun() { service?.releaseTun() }
}

internal fun MobileCoreClient.replaceAppFilter(platform: PlatformCallbacks, network: MobileNetworkUpdate?) {
    val before = platform.tunGeneration.get()
    val yaml = getRulesYaml()
    applyRulesYaml(yaml)
    if (before != platform.tunGeneration.get()) return

    // The v1 Rust TunRequest equality check includes the raw prefix list but has
    // no app policy field. The allocator explicitly ignores default routes. Include
    // the default route for this request only to invalidate the cached spec while
    // keeping all collision checks and the existing TUN live until handoff.
    val link = checkNotNull(network) { "请等待承载网络就绪" }
    try {
        onUnderlyingNetworkChanged(link.copy(underlyingIpv4Prefixes = link.underlyingIpv4Prefixes + "0.0.0.0/0"))
        applyRulesYaml(yaml)
    } finally {
        onUnderlyingNetworkChanged(link)
    }
    check(before != platform.tunGeneration.get()) { "分应用路由未能刷新" }
}
