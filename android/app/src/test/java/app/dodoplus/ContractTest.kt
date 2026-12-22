package app.dodoplus

import app.dodoplus.data.*
import app.dodoplus.data.core.*
import app.dodoplus.ffi.*
import app.dodoplus.service.TunSubnetAllocator
import org.junit.Assert.*
import org.junit.Test

class ContractTest {
    private val self = "app.dodoplus"
    private val spec = MobileTunSpec("10.8.0.2", 30u, "10.8.0.1", 1400u,
        listOf(MobileIpv4Prefix("0.0.0.0", 0u), MobileIpv4Prefix("10.0.1.0", 24u)),
        listOf(MobileIpv4Prefix("10.0.0.0", 8u), MobileIpv4Prefix("10.8.0.1", 32u),
            MobileIpv4Prefix("198.18.0.0", 16u)), true)

    @Test fun protectsVirtualDnsAndFakeIpEvenFromMoreSpecificExcludes() {
        val plan = TunSubnetAllocator.plan(spec)
        assertEquals(listOf(MobileIpv4Prefix("10.0.0.0", 8u)), plan.exclude)
        assertTrue(plan.include.containsAll(spec.includeRoutes))
        assertTrue(MobileIpv4Prefix("198.18.0.0", 15u) in plan.include)
        assertTrue(MobileIpv4Prefix("10.8.0.2", 30u) in plan.include)
    }

    @Test fun refusesCollisionsAndMismatchedDns() {
        TunSubnetAllocator.checkPeer(spec, listOf("192.168.1.0/24"))
        for (prefix in listOf("10.0.0.0/8", "10.8.0.2/32", "10.8.0.0/30")) {
            assertThrows(IllegalArgumentException::class.java) {
                TunSubnetAllocator.checkPeer(spec, listOf(prefix))
            }
        }
        assertThrows(IllegalArgumentException::class.java) {
            TunSubnetAllocator.checkPeer(spec.copy(peerDnsIpv4 = "192.168.1.1"), emptyList())
        }
    }

    @Test fun neverBypassesSelfAndNeverTurnsEmptyAllowlistIntoCaptureAll() {
        assertEquals(emptySet<String>(), PerAppPolicy().effective(self))
        assertEquals(setOf("app.a"), PerAppPolicy(AppMode.BypassSelected, setOf(self, "app.a")).effective(self))
        assertEquals(setOf(self, "app.b"), PerAppPolicy(AppMode.OnlySelected, setOf("app.b")).effective(self))
        assertThrows(IllegalArgumentException::class.java) { PerAppPolicy(AppMode.OnlySelected).effective(self) }
    }

    @Test fun measuresElapsedTimeLimitsHistoryAndHandlesCounterReset() {
        val sampler = TrafficSampler()
        val status = PreviewFakeMobileCoreClient(true).connect()
        sampler.sample(0, status, null)
        val first = sampler.sample(2000, status.copy(bytesUp = 4000u, bytesDown = 8000u), 12u)
        assertEquals(TrafficRate(2000, 4000), first.current)
        assertEquals(12uL, first.latencyMs)
        assertEquals(TrafficRate(), sampler.sample(3000, status, null).current)
        for (i in 4L..32L) sampler.sample(i * 1000, status, null)
        val stats = sampler.sample(33000, status.copy(bytesUp = 4u), null)
        assertEquals(30, stats.samples.size)
        assertEquals(33L, stats.durationSeconds)
        assertEquals(4L, stats.current.up)
    }

    @Test fun previewCannotClaimVpnSuccessWithoutExplicitSimulation() {
        assertThrows(IllegalStateException::class.java) { PreviewFakeMobileCoreClient().connect() }
        val client: MobileCoreClient = PreviewFakeMobileCoreClient(simulate = true)
        client.applyProfile("remote: localhost:443", null, null)
        assertTrue(client.connect().tunActive)
        assertFalse(client.setRoutingMode(MobileRoutingMode.OFF).tunActive)
        assertEquals(MobileConnPhase.CONNECTED, client.getStatus().phase)
        assertTrue(client.setRoutingMode(MobileRoutingMode.RULE).tunActive)
        assertFalse(client.disconnect().tunActive)
    }

    @Test fun detachedPlatformFailsClosed() {
        val callbacks = PlatformCallbacks()
        assertThrows(MobileException.Tun::class.java) { callbacks.protect(5) }
        assertThrows(MobileException.Tun::class.java) { callbacks.establishTun(spec) }
        assertEquals(0L, callbacks.tunGeneration.get())
    }

    @Test fun serializesClashRuleRowsAndRejectsInjectedLines() {
        val rule = MobileRuleItem("DOMAIN-SUFFIX", "example.org", "Direct")
        assertEquals("mode: rule\nrules:\n  - DOMAIN-SUFFIX,example.org,Direct\n  - MATCH,Proxy\n",
            clashYaml(RoutingMode.RULE, listOf(rule, MobileRuleItem("MATCH", "*", "Proxy"))))
        assertThrows(IllegalArgumentException::class.java) {
            clashYaml(RoutingMode.GLOBAL, listOf(rule.copy(payload = "example.org\n  - MATCH,Direct")))
        }
    }

    @Test fun changedTrustMaterialDropsCredentialsAtomicallyButKeepsId() {
        val yaml = "remote: example.org:443\nsni: edge\ntls:\n  mode: inline\n  ca_pem: cert-a\n"
        val saved = importedProfile(null, "Demo", yaml, "example.org:443").copy(user = "test", password = "secret")
        assertEquals(saved, importedProfile(saved, "Demo", yaml, saved.endpoint))
        for (field in listOf("example.org", "edge", "cert-a")) {
            val changed = importedProfile(saved, "Demo", yaml.replace(field, "changed"), saved.endpoint)
            assertEquals(saved.id, changed.id)
            assertNull(changed.password)
        }
    }

    @Test fun appOnlyChangesForceNewTunAndRestoreRealNetworkSnapshot() {
        val callbacks = PlatformCallbacks()
        val link = MobileNetworkUpdate("1", "wifi", emptyList(), listOf("192.168.0.0/24"),
            1500u, false, null, true, false, false, false, null)
        var current = link
        var active = link.underlyingIpv4Prefixes
        val core = object : MobileCoreClient by PreviewFakeMobileCoreClient() {
            override fun onUnderlyingNetworkChanged(update: MobileNetworkUpdate) { current = update }
            override fun applyRulesYaml(yaml: String) {
                if (current.underlyingIpv4Prefixes != active) {
                    active = current.underlyingIpv4Prefixes
                    callbacks.tunGeneration.incrementAndGet()
                }
            }
        }
        repeat(2) { core.replaceAppFilter(callbacks, link) }
        assertEquals(2L, callbacks.tunGeneration.get())
        assertEquals(link, current)
    }

    @Test fun unsuccessfulReplacementIsDetectedAndNetworkRestored() {
        val link = MobileNetworkUpdate("2", "cellular", emptyList(), emptyList(), null,
            false, null, true, false, true, false, null)
        val core = object : MobileCoreClient by PreviewFakeMobileCoreClient() {
            var current: MobileNetworkUpdate? = null
            override fun onUnderlyingNetworkChanged(update: MobileNetworkUpdate) { current = update }
        }
        assertThrows(IllegalStateException::class.java) { core.replaceAppFilter(PlatformCallbacks(), link) }
        assertEquals(link, core.current)
    }
}
