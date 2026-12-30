package app.dodoplus.service

import android.app.*
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.IpPrefix
import android.net.InetAddresses
import android.net.VpnService
import android.os.Handler
import android.os.Looper
import android.text.format.Formatter
import app.dodoplus.MainActivity
import app.dodoplus.R
import app.dodoplus.data.*
import app.dodoplus.data.core.VpnPlatform
import app.dodoplus.dodo
import app.dodoplus.ffi.*
import kotlinx.coroutines.*
import kotlinx.coroutines.flow.filterNotNull
import kotlinx.coroutines.flow.first
import org.json.JSONArray
import org.json.JSONObject

class DodoVpnService : VpnService(), MobileTunProvider {
    companion object {
        const val CONNECT = "app.dodoplus.CONNECT"
        private const val DISCONNECT = "app.dodoplus.DISCONNECT"
        private const val CHANNEL = "tunnel"
        private const val ID = 42
    }

    private val repo get() = dodo.vpn
    private val notifications by lazy { requireNotNull(getSystemService(NotificationManager::class.java)) }
    private val monitor by lazy { UnderlyingNetworkMonitor(this) }
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var session: Job? = null
    private var outstanding = 0
    @Volatile private var revoked = false

    private val callbacks = object : VpnPlatform, MobileTunProvider by this {
        override fun protect(fd: Int) {
            try {
                check(!revoked)
                monitor.protectSocket(fd)
            } catch (_: Exception) {
                throw MobileException.Tun("无法保护出站套接字或绑定承载网络")
            }
        }
    }

    override fun onCreate() {
        super.onCreate()
        notifications.createNotificationChannel(NotificationChannel(CHANNEL, "VPN 连接", NotificationManager.IMPORTANCE_LOW))
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startForeground(ID, notification(), ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        session?.cancel()
        if (intent?.action == DISCONNECT) {
            session = scope.launch {
                try {
                    repo.disconnect()
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    repo.serviceFailed(e)
                } finally {
                    stopSelfResult(startId)
                }
            }
            return START_NOT_STICKY
        }
        // The system can start us with SERVICE_INTERFACE or a null sticky restart.
        val request = intent?.getStringExtra("request")
        session = scope.launch {
            try {
                monitor.start()
                val link = withTimeoutOrNull(800) { monitor.updates.filterNotNull().first { it.networkId != null } }
                if (!repo.startSession(callbacks, request, link ?: monitor.updates.value)) return@launch
                coroutineScope {
                    val watcher = launch {
                        monitor.updates.filterNotNull().collect { repo.changeNetwork(callbacks, it) }
                    }
                    try {
                        while (isActive && repo.poll(callbacks)) {
                            notifications.notify(ID, notification())
                            delay(1000)
                        }
                    } finally {
                        watcher.cancel()
                    }
                }
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                repo.serviceFailed(e)
            } finally {
                stopSelfResult(startId)
            }
        }
        return START_STICKY
    }

    private fun notification(): Notification {
        val profile = repo.profiles.value.find { it.active }
        val speed = repo.liveStats.value.current
        fun rate(n: Long) = Formatter.formatShortFileSize(this, n) + "/s"
        val open = PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
        val stop = PendingIntent.getService(this, 1, Intent(this, DodoVpnService::class.java)
            .setAction(DISCONNECT), PendingIntent.FLAG_IMMUTABLE)
        return Notification.Builder(this, CHANNEL).setSmallIcon(R.drawable.dodo)
            .setContentTitle("${profile?.name ?: "Dodo Plus"} · ${repo.routingMode.value.label}")
            .setContentText("↑ ${rate(speed.up)}    ↓ ${rate(speed.down)}")
            .setContentIntent(open).setOngoing(true).setOnlyAlertOnce(true).setShowWhen(false)
            .setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE)
            .addAction(Notification.Action.Builder(null, "断开连接", stop).build()).build()
    }

    @Synchronized
    override fun establishTun(spec: MobileTunSpec): Int = try {
        check(!revoked)
        TunSubnetAllocator.checkPeer(spec, monitor.updates.value?.underlyingIpv4Prefixes.orEmpty())
        val builder = Builder().setSession("Dodo Plus").setMtu(spec.mtu.toInt())
            .addAddress(spec.localIpv4, spec.prefixLen.toInt()).addDnsServer(spec.peerDnsIpv4)
            .setBlocking(false)
        val plan = TunSubnetAllocator.plan(spec)
        fun MobileIpv4Prefix.prefix() = IpPrefix(InetAddresses.parseNumericAddress(addr), prefixLen.toInt())
        val exclude = plan.exclude.map { it.prefix() }.distinct()
        val include = plan.include.map { it.prefix() }.distinct()
        exclude.forEach { builder.excludeRoute(it) }
        include.forEach { builder.addRoute(it) }
        if (spec.captureIpv6LeakGuard) builder.addAddress("fd00:d0d0::2", 126).addRoute("::", 0)

        val policy = repo.perAppPolicy.value
        val applied = mutableListOf<String>()
        for (pkg in policy.effective(packageName)) {
            try {
                when (policy.mode) {
                    AppMode.BypassSelected -> if (pkg != packageName) builder.addDisallowedApplication(pkg)
                    AppMode.OnlySelected -> builder.addAllowedApplication(pkg)
                    AppMode.AllApps -> continue
                }
                applied += pkg
            } catch (_: PackageManager.NameNotFoundException) {
                // An application may have been uninstalled since saving the policy.
            }
        }
        require(policy.mode != AppMode.OnlySelected || applied.any { it != packageName }) { "未找到选中的应用" }
        val json = JSONObject().put("local", spec.localIpv4).put("dns", spec.peerDnsIpv4)
            .put("mtu", spec.mtu.toInt()).put("ipv6Guard", spec.captureIpv6LeakGuard)
            .put("include", JSONArray(include.map { it.toString() }))
            .put("exclude", JSONArray(exclude.map { it.toString() }))
            .put("mode", policy.mode.name).put("packages", JSONArray(applied)).toString()
        val fd = checkNotNull(builder.establish()) { "VPN 授权已失效" }.use { it.detachFd() }
        outstanding++
        monitor.applied(json)
        fd // Raw L3. Rust owns this descriptor, including on hot replacement.
    } catch (e: Exception) {
        throw MobileException.Tun(e.message ?: "TUN 建立失败")
    }

    @Synchronized
    override fun releaseTun() {
        // The old reader can release after its successor has already established.
        if (outstanding > 0) outstanding--
        if (outstanding == 0) monitor.applied(null)
    }

    override fun onRevoke() {
        revoked = true
        Handler(Looper.getMainLooper()).post {
            session?.cancel()
            dodo.scope.launch { runCatching { repo.disconnect() } }
            stopSelf()
        }
    }

    override fun onDestroy() {
        revoked = true
        scope.cancel()
        monitor.stop()
        dodo.scope.launch { runCatching { repo.detach(callbacks) } }
        stopForeground(STOP_FOREGROUND_REMOVE)
        super.onDestroy()
    }
}
