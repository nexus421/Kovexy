package bayern.kickner.kovexy

import bayern.kickner.kovexy.proxy.connectionKey
import java.net.InetAddress
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotEquals

/**
 * The connection limit per address counts IPv6 per /56, what one customer or server usually gets. Counted per /64, 40
 * of the 256 /64 networks in one /56 would fill the limit of all connections.
 */
class ConnectionKeyTest {
    private fun key(text: String) = connectionKey(InetAddress.getByName(text))

    @Test
    fun oneSlash56IsOneAddress(): Unit {
        assertEquals(key("2001:db8:0:1::1"), key("2001:db8:0:ff::1"), "two /64 of one /56")
        assertNotEquals(key("2001:db8:0:100::1"), key("2001:db8:0:1::1"), "another /56")
        assertEquals("192.0.2.1", key("192.0.2.1"), "IPv4 stays the single address")
    }
}
