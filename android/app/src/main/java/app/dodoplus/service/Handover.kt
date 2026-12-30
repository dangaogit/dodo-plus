package app.dodoplus.service

import java.io.IOException

/** Main-thread only. A bounded window avoids starvation under continuous callbacks.
 * Remember a round trip to the same path even when StateFlow conflates the updates. */
internal class HandoverWindow(private val schedule: (() -> Unit) -> Unit) {
    private var observed = false
    private var path: String? = null
    private var changed = false
    private var epoch = 0uL
    private var pending: (() -> Unit)? = null

    fun offer(next: String?, validated: Boolean, publish: (ULong) -> Unit) {
        if (!observed) {
            observed = next != null
            path = next
            changed = !validated
            publish(epoch)
            return
        }
        changed = changed || next != path || !validated
        val first = pending == null
        pending = {
            if (changed && next != null && (validated || next != path)) epoch++
            path = next
            changed = !validated
            publish(epoch)
        }
        if (first) schedule {
            val latest = pending
            pending = null
            latest?.invoke()
        }
    }
}

/** A container may never report a physical network. Once a carrier has
 * been seen, never fall back to implicit routing during a loss. */
internal sealed interface SocketRoute<out T> {
    data object Default : SocketRoute<Nothing>
    data object Lost : SocketRoute<Nothing>
    data class Bound<T>(val network: T) : SocketRoute<T>
}

internal inline fun <T> prepareSocket(selected: () -> SocketRoute<T>, protect: () -> Boolean, bind: (T) -> Unit) {
    val route = selected()
    if (route == SocketRoute.Lost || !protect()) throw IOException("No protected path")
    if (route is SocketRoute.Bound) bind(route.network)
    if (route != selected()) throw IOException("Underlying network changed while binding")
}
