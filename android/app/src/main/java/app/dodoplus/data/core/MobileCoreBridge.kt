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

internal fun MobileCoreClient.replaceAppFilter(platform: PlatformCallbacks) {
    val before = platform.tunGeneration.get()
    reestablishTun()
    check(platform.tunGeneration.get() > before) { "分应用路由未能刷新" }
}
