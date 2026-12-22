package app.dodoplus

import android.app.Application
import android.content.Context
import app.dodoplus.data.DodoVpnRepository
import kotlinx.coroutines.*

class DodoApplication : Application() {
    val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    val vpn by lazy { DodoVpnRepository(this) }

    override fun onCreate() {
        super.onCreate()
        scope.launch { vpn.initialize() }
    }
}

val Context.dodo get() = applicationContext as DodoApplication
