package bayern.kickner.kovexy

import bayern.kickner.kovexy.proxy.MAX_WEBSOCKETS
import bayern.kickner.kovexy.proxy.MAX_WEBSOCKETS_PER_ADDRESS
import bayern.kickner.kovexy.proxy.WebSocketRegistry
import kotlin.test.Test
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Places for WebSockets per address and in total are taken atomically. */
class WebSocketLimitsTest {
    @Test
    fun webSocketPlacesAreReservedAtomically() {
        val registry = WebSocketRegistry()
        repeat(MAX_WEBSOCKETS_PER_ADDRESS) { assertTrue(registry.reserve("a")) }
        assertFalse(registry.reserve("a"), "The address is full")
        assertTrue(registry.reserve("b"))
        registry.release("a")
        assertTrue(registry.reserve("a"), "A released place can be taken again")
        repeat(MAX_WEBSOCKETS - MAX_WEBSOCKETS_PER_ADDRESS - 1) { registry.reserve(null) }
        assertFalse(registry.reserve("c"), "All places are taken")
    }
}
