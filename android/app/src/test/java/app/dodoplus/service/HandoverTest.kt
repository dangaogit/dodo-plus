package app.dodoplus.service

import org.junit.Assert.*
import org.junit.Test
import java.io.IOException

class HandoverTest {
    @Test fun initialNetworkIsImmediateAndBurstUsesOnlyTheLastPath() {
        val pending = mutableListOf<() -> Unit>()
        val delivered = mutableListOf<Pair<String?, ULong>>()
        val window = HandoverWindow { pending += it }
        fun update(id: String?, validated: Boolean = true) {
            window.offer(id, validated) { delivered += id to it }
        }
        update("wifi")
        assertEquals(listOf("wifi" to 0uL), delivered)
        update(null, false)
        update("cell")
        update("wifi")
        pending.single().invoke()
        assertEquals(listOf("wifi" to 0uL, "wifi" to 1uL), delivered)
        pending.clear()
        update("wifi", false)
        update("wifi")
        pending.single().invoke()
        assertEquals("wifi" to 2uL, delivered.last())
        pending.clear()
        update(null, false)
        update("cell")
        update("cell")
        pending.single().invoke()
        assertEquals(listOf("wifi", "wifi", "wifi", "cell"), delivered.map { it.first })
    }

    @Test fun lossLastingBeyondOneWindowStillMarksTheReturningPath() {
        val pending = mutableListOf<() -> Unit>()
        val window = HandoverWindow { pending += it }
        var epoch = 0uL
        window.offer("wifi", true) { epoch = it }
        window.offer(null, false) { epoch = it }
        pending.removeAt(0).invoke()
        window.offer("wifi", true) { epoch = it }
        pending.forEach { it() }
        assertEquals(1uL, epoch)
    }

    @Test fun protectedSocketsStayOnTheSelectedNetworkOrFail() {
        val events = mutableListOf<String>()
        var selected: SocketRoute<String> = SocketRoute.Bound("wifi")
        fun prepare(allowed: Boolean = true) = prepareSocket(
            selected = { selected },
            protect = { events += "protect"; allowed },
            bind = { events += it },
        )
        prepare()
        selected = SocketRoute.Bound("cell")
        prepare()
        assertEquals(listOf("protect", "wifi", "protect", "cell"), events)
        assertThrows(IOException::class.java) { prepare(false) }
        assertEquals("protect", events.last())
        assertThrows(IOException::class.java) {
            prepareSocket({ selected }, { true }) { selected = SocketRoute.Bound("wifi") }
        }
        assertThrows(IOException::class.java) {
            prepareSocket({ selected }, { true }) { throw IOException("network lost") }
        }
        selected = SocketRoute.Lost
        assertThrows(IOException::class.java) { prepare() }
        selected = SocketRoute.Default
        prepare()
        assertEquals("protect", events.last())
    }
}
