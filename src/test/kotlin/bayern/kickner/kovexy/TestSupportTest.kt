package bayern.kickner.kovexy

import java.net.InetAddress
import java.net.ServerSocket
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Checks the helpers of the other tests, a flaky helper makes every test flaky. */
class TestSupportTest {
    /**
     * The probe port and every outgoing connection get their port from the ephemeral range of the operating system. A
     * port of [freePort] in that range could be handed out again before Kovexy binds it: the admin UI then did not
     * open and the probe port answered the test's login with `ok` (DyndnsTest failed in CI on 01.12.2026).
     */
    @Test
    fun freePortStaysBelowTheEphemeralRangeAndNeverRepeats(): Unit {
        val ports = List(500) { freePort() }
        assertEquals(ports.size, ports.toSet().size, "a port is never handed out twice")
        assertTrue(ports.all { it < EPHEMERAL_LOW }, "outside the ephemeral range: ${ports.filter { it >= EPHEMERAL_LOW }.take(5)}")
        // The OS picks its own ports from the ephemeral range only
        val fromOs = List(200) { ServerSocket(0, 50, InetAddress.getLoopbackAddress()).use { it.localPort } }
        assertTrue(fromOs.none { it in ports })
    }
}
