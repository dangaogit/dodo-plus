package app.dodoplus

import app.dodoplus.data.*
import app.dodoplus.data.core.*
import app.dodoplus.ffi.*
import app.dodoplus.service.TunSubnetAllocator
import kotlinx.coroutines.flow.MutableStateFlow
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

    @Test fun realDnsByDefaultAndDroitongOverridesTheSavedFakeIpChoice() {
        val applied = mutableListOf<Pair<Boolean, Boolean>>()
        val core = object : MobileCoreClient by PreviewFakeMobileCoreClient() {
            override fun setDnsPreferences(fakeIp: Boolean, droitongCompat: Boolean, reliableUdp: Boolean) {
                assertFalse(reliableUdp)
                applied += fakeIp to droitongCompat
            }
        }
        var saved = DnsPreferences()
        val live = MutableStateFlow(saved)
        saved.applyTo(core)
        live.applyDnsPreferences(saved.copy(fakeIp = true), core) { saved = it }
        live.applyDnsPreferences(saved.copy(droitongCompat = true), core) { saved = it }
        assertTrue(saved.fakeIp)
        assertFalse(live.value.useFakeIp)
        saved.applyTo(core) // Recreate the engine with the stored choice.
        live.applyDnsPreferences(saved.copy(droitongCompat = false), core) { saved = it }
        assertTrue(live.value.useFakeIp)
        assertEquals(listOf(false to false, true to false, false to true, false to true, true to false), applied)
    }

    @Test fun reliableUdpIsIndependentOfDnsAndKeepsTheActiveSession() {
        val applied = mutableListOf<DnsPreferences>()
        val core = object : MobileCoreClient by PreviewFakeMobileCoreClient(simulate = true) {
            override fun setDnsPreferences(fakeIp: Boolean, droitongCompat: Boolean, reliableUdp: Boolean) {
                applied += DnsPreferences(fakeIp, droitongCompat, reliableUdp)
            }
            override fun disconnect(): MobileStatusSnapshot = error("unexpected disconnect")
        }
        val connected = core.connect()
        var saved = DnsPreferences(fakeIp = true)
        val live = MutableStateFlow(saved)
        assertFalse(saved.reliableUdp)
        live.applyDnsPreferences(saved.copy(reliableUdp = true), core) { saved = it }
        assertEquals(DnsPreferences(fakeIp = true, reliableUdp = true), applied.last())
        live.applyDnsPreferences(saved.copy(droitongCompat = true), core) { saved = it }
        assertEquals(DnsPreferences(droitongCompat = true, reliableUdp = true), applied.last())
        live.applyDnsPreferences(saved.copy(reliableUdp = false), core) { saved = it }
        assertEquals(DnsPreferences(droitongCompat = true), applied.last())
        assertTrue(saved.fakeIp)
        assertEquals(connected, core.getStatus())
    }

    @Test fun rejectedDnsChangeRestoresBothPreferenceCopies() {
        val core = object : MobileCoreClient by PreviewFakeMobileCoreClient() {
            override fun setDnsPreferences(fakeIp: Boolean, droitongCompat: Boolean, reliableUdp: Boolean) = error("rejected")
        }
        val old = DnsPreferences(droitongCompat = true)
        val live = MutableStateFlow(old)
        var saved = old
        assertThrows(IllegalStateException::class.java) {
            live.applyDnsPreferences(DnsPreferences(), core) { saved = it }
        }
        assertEquals(old, live.value)
        assertEquals(old, saved)
    }

    @Test fun serializesClashRuleRowsAndRejectsInjectedLines() {
        val rule = MobileRuleItem("DOMAIN-SUFFIX", "example.org", "Direct")
        assertEquals("mode: rule\nsync-cloud: true\nrules:\n  - DOMAIN-SUFFIX,example.org,Direct\n  - MATCH,Proxy\n",
            clashYaml(RoutingMode.RULE, listOf(rule, MobileRuleItem("MATCH", "*", "Proxy"))))
        assertThrows(IllegalArgumentException::class.java) {
            clashYaml(RoutingMode.GLOBAL, listOf(rule.copy(payload = "example.org\n  - MATCH,Direct")))
        }
    }

    @Test fun syncCloudRoundTripsAcrossYamlPresetsAndLocalEdits() {
        val core: MobileCoreClient = PreviewFakeMobileCoreClient()
        assertTrue(core.getCloudRules().syncCloud)
        assertFalse(core.setSyncCloud(false).syncCloud)
        assertTrue(core.getRulesYaml().contains("sync-cloud: false"))
        for (domestic in listOf(true, false)) {
            assertTrue(core.applyRulesPreset(domestic).contains("sync-cloud: false"))
            val before = core.getRules()
            fun current() = RulesUiState(items = core.getRules()).withCloud(core.getCloudRules(), null)
            val local = MobileRuleItem("DOMAIN", "edit.test", "Direct")
            core.applyRulesYaml(current().addRuleYaml(RoutingMode.RULE, local))
            assertFalse(core.getCloudRules().syncCloud)
            val index = current().effectiveRules("edit.test").single().customIndex!!
            core.applyRulesYaml(current().deleteRuleYaml(RoutingMode.RULE, index))
            assertEquals(before, core.getRules())
            assertTrue(core.getRulesYaml().contains("sync-cloud: false"))
        }
        val yaml = "mode: rule\nrules:\n  - MATCH,Direct\n"
        assertThrows(IllegalArgumentException::class.java) { core.applyRulesYaml("sync-cloud: invalid\n$yaml") }
        assertFalse(core.getCloudRules().syncCloud)
        core.applyRulesYaml(yaml)
        assertTrue(core.getCloudRules().syncCloud)
        core.applyRulesYaml("sync-cloud: false\n$yaml")
        assertFalse(core.getCloudRules().syncCloud)
        assertTrue(core.setSyncCloud(true).syncCloud)
    }

    @Test fun cloudRulesAreReadOnlyAndCannotShiftDeletionIntoAnotherLocalRow() {
        val local = listOf(MobileRuleItem("GEOIP", "CN", "Direct"),
            MobileRuleItem("DOMAIN", "local.test", "Proxy"), MobileRuleItem("MATCH", "*", "Direct"))
        val cloud = MobileRuleItem("DOMAIN-SUFFIX", "cloud.test", "Direct")
        val snapshot = MobileCloudRulesSnapshot(true, true, true, "server:443", 7u, listOf(cloud))
        val state = RulesUiState(items = local).withCloud(snapshot, "profile:443")
        assertEquals("server:443", state.cloudEndpoint)
        assertTrue(state.cloudAuthenticated)
        assertEquals(7uL, state.cloudRevision)
        assertEquals(listOf(1, null, 0, 2), state.effectiveRules("").map { it.customIndex })
        assertEquals(RuleSource.Cloud, state.effectiveRules("CLOUD").single().source)
        val index = state.effectiveRules("GEOIP").single().customIndex!!
        val yaml = state.deleteRuleYaml(RoutingMode.RULE, index)
        assertTrue(yaml.contains("local.test"))
        assertFalse(yaml.contains("GEOIP") || yaml.contains("cloud.test"))
        assertEquals(3, state.copy(syncCloud = false).effectiveRules("").size)
        val offline = state.withCloud(snapshot.copy(connected = false, authenticated = false,
            revision = 0u, rules = emptyList()), "profile:443")
        assertEquals("profile:443", offline.cloudEndpoint)
        assertTrue(offline.cloudItems.isEmpty())
    }

    @Test fun dnsSegmentsIntersectSearchAndPinnedRulesOverrideCloudSource() {
        val hit = MobileDnsHit("api.example", "example", "192.0.2.1", null, "PROXY", true,
            "", "", 1u, 0u, null, null, "cloud", "DOMAIN-SUFFIX,example")
        val tunnel = hit.copy(outbound = "TUNNEL", ruleSource = "custom")
        val direct = hit.copy(outbound = "direct", viaTunnel = false, pinnedOutbound = "DIRECT")
        val other = hit.copy(outbound = "REJECT", ruleSource = null)
        val entries = listOf(hit, tunnel, direct, other, hit.copy(name = "unrelated.test", ip = "192.0.2.2"))
        val filtered = DnsMatches(entries, " EXAMPLE ")
        assertEquals(4, filtered[DnsFilter.All].size)
        assertEquals(listOf(hit, tunnel), filtered[DnsFilter.Tunnel])
        assertEquals(listOf(direct), filtered[DnsFilter.Direct])
        assertEquals(1, DnsMatches(entries, "192.0.2.2")[DnsFilter.All].size)
        assertEquals("DOMAIN-SUFFIX,example", hit.matchedRule)
        assertEquals(RuleSource.Cloud, ruleSource(hit.ruleSource, hit.pinnedOutbound))
        assertEquals(RuleSource.Custom, ruleSource(tunnel.ruleSource))
        assertEquals(RuleSource.Custom, ruleSource(direct.ruleSource, direct.pinnedOutbound))
        assertEquals(RuleSource.Default, ruleSource(other.ruleSource))
        assertEquals(RuleSource.Default, ruleSource("default"))
    }

    @Test fun recentDnsShowsLatestHitAndCountsQueriesSeparatelyFromRules() {
        val older = MobileDnsHit("older.test", "older.test", "192.0.2.1", null, "DIRECT", false,
            "", "", 20u, 10u, null, null, null, null)
        val recent = older.copy(name = "recent.test", hits = 1u, lastUnix = 11u)
        val state = DnsHitListState.from(MobileDnsLogSnapshot(listOf(older, recent), 0u, 80u, 100u))
        assertEquals("2/100", state.count)
        assertEquals(recent, state.entries.first())
    }

    private val profile = """
        remote: example.org:443
        transport: {mode: quic, tls_tcp_remote: tcp.example.org:443}
        sni: edge
        tls:
          mode: inline
          ca: cert.pem
          ca_pem: |-
            first
            second
        rules:
          mode: rule
    """.trimIndent() + "\n"
    private val saved = importedProfile(null, "Demo", profile, "example.org:443")
        .copy(user = "test", password = "secret")

    @Test fun matchingServerKeepsCredentialsAcrossRuleAndCosmeticChanges() {
        assertSame(saved, importedProfile(saved, "Demo", profile, saved.endpoint))
        val rulesOnly = profile.replace("mode: rule", "mode: global")
        assertEquals(saved.password, importedProfile(saved, "Demo", rulesOnly, saved.endpoint).password)
        assertNull(importedProfile(saved, "Other", profile, saved.endpoint).password)
        val edited = profile.replace("mode: rule", "mode: global")
            .replace("sni: edge", "sni: 'edge' # same name") + "camouflage: chrome\n"
        val updated = importedProfile(saved, "Demo", edited, saved.endpoint)
        assertEquals(saved.id, updated.id)
        assertEquals(edited, updated.yaml)
        assertEquals(saved.user, updated.user)
        assertEquals(saved.password, updated.password)
        val pasted = "```yaml\n$edited```"
        assertEquals(saved.password, importedProfile(saved, "Demo", pasted, saved.endpoint).password)
    }

    @Test fun explicitAuthOverridesOnlyNonEmptyFields() {
        fun update(auth: String) = importedProfile(saved, "Demo", profile + "auth: {$auth}\n", saved.endpoint)
        val renamed = update("username: other, password: ''")
        assertEquals("other", renamed.user)
        assertEquals("secret", renamed.password)
        val changed = update("username: null, password: ' 0123 # pass '")
        assertEquals("test", changed.user)
        assertEquals(" 0123 # pass ", changed.password)
        assertEquals("00123", update("password: 00123").password)
        val moved = profile.replace("sni: edge", "sni: another") + "auth: {password: new}\n"
        val replaced = importedProfile(saved, "Demo", moved, saved.endpoint)
        assertEquals("new", replaced.password)
        assertNull(replaced.user)
    }

    @Test fun changedTrustMaterialDropsCredentialsAtomicallyButKeepsId() {
        for (field in listOf("remote: example.org", "tcp.example.org", "edge", "cert.pem", "second", "inline")) {
            val changed = profile.replace(field, when (field) {
                "remote: example.org" -> "remote: other.org"
                "inline" -> "files"
                else -> "changed"
            })
            val result = importedProfile(saved, "Demo", changed, saved.endpoint)
            assertEquals(saved.id, result.id)
            assertNull(field, result.password)
        }
    }

    @Test fun devOrAmbiguousIdentityNeverReusesCredentialsEvenOnExactReimport() {
        for (yaml in listOf("remote: localhost:443\ntls: {mode: dev}\n", "remote: localhost:443\n",
            profile + "sni: duplicate\n", profile + "sni: [invalid\n")) {
            val old = saved.copy(yaml = yaml)
            assertNull(importedProfile(saved, "Demo", yaml, saved.endpoint).password)
            assertNull(importedProfile(old, "Demo", yaml, saved.endpoint).password)
            assertNull(importedProfile(old, "Demo", profile, saved.endpoint).password)
        }
    }

    @Test fun appOnlyChangesDirectlyReestablishActiveTunOncePerUpdate() {
        var calls = 0
        val callbacks = PlatformCallbacks()
        callbacks.service = object : VpnPlatform {
            override fun protect(fd: Int) = Unit
            override fun establishTun(spec: MobileTunSpec) = ++calls
            override fun releaseTun() = Unit
        }
        val fake = PreviewFakeMobileCoreClient(true, callbacks)
        val core = object : MobileCoreClient by fake {
            override fun onUnderlyingNetworkChanged(update: MobileNetworkUpdate) = fail("unexpected network change")
            override fun applyRulesYaml(yaml: String) = fail("unexpected rule change")
        }
        val connected = core.connect()
        repeat(2) { core.replaceAppFilter(callbacks) }
        assertEquals(connected, core.getStatus())
        assertEquals(core.setRoutingMode(MobileRoutingMode.OFF), core.reestablishTun())
        assertEquals(core.disconnect(), core.reestablishTun())
        assertEquals(2, calls)
        assertEquals(2L, callbacks.tunGeneration.get())
    }

    @Test fun failedOrSkippedTunReplacementRollsBackBothPolicyCopies() {
        val callbacks = PlatformCallbacks()
        val fake = PreviewFakeMobileCoreClient(true, callbacks)
        fake.connect()
        val skipped = object : MobileCoreClient by fake {
            override fun reestablishTun() = getStatus()
        }
        val old = PerAppPolicy(AppMode.BypassSelected, setOf("app.old"))
        val next = PerAppPolicy(AppMode.OnlySelected, setOf("app.new"))
        val live = MutableStateFlow(old)
        var persisted = old
        fun update(core: MobileCoreClient) {
            live.applyPolicy(next, { persisted = it }) {
                assertEquals(next, live.value)
                assertEquals(next, persisted)
                core.replaceAppFilter(callbacks)
            }
        }
        assertThrows(MobileException.Tun::class.java) { update(fake) }
        assertEquals(old, live.value)
        assertEquals(old, persisted)
        assertThrows(IllegalStateException::class.java) { update(skipped) }
        assertEquals(old, live.value)
        assertEquals(old, persisted)
        assertTrue(fake.getStatus().tunActive)
        assertEquals(0L, callbacks.tunGeneration.get())
    }
}
