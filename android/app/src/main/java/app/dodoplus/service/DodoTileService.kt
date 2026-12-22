package app.dodoplus.service

import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService
import android.service.quicksettings.Tile
import android.service.quicksettings.TileService
import app.dodoplus.MainActivity
import app.dodoplus.data.running
import app.dodoplus.dodo
import kotlinx.coroutines.*

class DodoTileService : TileService() {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var listener: Job? = null

    override fun onStartListening() {
        super.onStartListening()
        listener?.cancel()
        listener = scope.launch {
            dodo.vpn.connectionState.collect { status ->
                runCatching {
                    qsTile?.apply {
                        state = if (status.running) Tile.STATE_ACTIVE else Tile.STATE_INACTIVE
                        updateTile()
                    }
                }
            }
        }
    }

    override fun onClick() {
        super.onClick()
        scope.launch {
            // DroiTong may expose TileService without a host Quick Settings implementation.
            runCatching {
                val repo = dodo.vpn
                repo.initialize()
                val active = repo.profiles.value.find { it.active }
                when {
                    repo.connectionState.value.running -> repo.disconnect()
                    active == null || VpnService.prepare(this@DodoTileService) != null ->
                        startActivityAndCollapse(PendingIntent.getActivity(this@DodoTileService, 0,
                            Intent(this@DodoTileService, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE))
                    else -> repo.toggleProfileConnection(active.id)
                }
            }
        }
    }

    override fun onStopListening() {
        listener?.cancel()
        super.onStopListening()
    }

    override fun onDestroy() {
        scope.cancel()
        super.onDestroy()
    }
}
