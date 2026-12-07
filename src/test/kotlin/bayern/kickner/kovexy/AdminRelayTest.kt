package bayern.kickner.kovexy

import bayern.kickner.kovexy.config.BackendConfig
import bayern.kickner.kovexy.config.KovexyConfig
import bayern.kickner.kovexy.config.validateConfig
import bayern.kickner.kovexy.proxy.ADMIN_RELAY_SECRET
import bayern.kickner.kovexy.proxy.reachesAdmin
import bayern.kickner.kovexy.web.relayedClientIp
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * The secret that hands the visitor's address to the admin UI goes only to the address the admin UI listens on, and
 * only an IP address is believed behind it. A wildcard address cannot be a backend, `0.0.0.0:8000` reached a loopback
 * admin UI without being recognized as it (audit run 3, F4 and F5).
 */
class AdminRelayTest {
    @Test
    fun aWildcardBackendAddressIsRefused(): Unit {
        listOf("0.0.0.0:9000", "[::]:9000").forEach { address ->
            val errors = validateConfig(KovexyConfig(backends = listOf(BackendConfig("b", address))))
            assertTrue(errors.any { "0.0.0.0" in it }, "$address: $errors")
        }
        assertTrue(validateConfig(KovexyConfig(backends = listOf(BackendConfig("b", "127.0.0.1:9000")))).none { "address" in it })
    }

    @Test
    fun theSecretGoesOnlyToTheAdminAddress(): Unit {
        assertTrue(reachesAdmin("127.0.0.1", 8000, "127.0.0.1", 8000))
        assertTrue(reachesAdmin("localhost", 8000, "127.0.0.1", 8000))
        assertFalse(reachesAdmin("127.0.0.2", 8000, "127.0.0.1", 8000), "another loopback address is another service")
        assertFalse(reachesAdmin("::1", 8000, "127.0.0.1", 8000))
        assertFalse(reachesAdmin("127.0.0.1", 8001, "127.0.0.1", 8000))
        assertFalse(reachesAdmin("127.0.0.1", 8000, null, 8000), "no admin UI open")
        assertTrue(reachesAdmin("::1", 8000, "::1", 8000))
        assertTrue(reachesAdmin("192.168.1.5", 8000, "192.168.1.5", 8000))
        assertTrue(reachesAdmin("127.0.0.1", 8000, "0.0.0.0", 8000), "a wildcard admin listens on loopback too")
        assertFalse(reachesAdmin("::1", 8000, "0.0.0.0", 8000), "but only of its family")
    }

    @Test
    fun onlyAnIpAddressIsBelievedBehindTheSecret(): Unit {
        assertEquals("203.0.113.7", relayedClientIp("127.0.0.1", "$ADMIN_RELAY_SECRET 203.0.113.7"))
        assertEquals("127.0.0.1", relayedClientIp("127.0.0.1", "$ADMIN_RELAY_SECRET not-an-address"))
        assertEquals("127.0.0.1", relayedClientIp("127.0.0.1", "wrong 203.0.113.7"))
        assertEquals("127.0.0.1", relayedClientIp("127.0.0.1", null))
        assertEquals("198.51.100.1", relayedClientIp("198.51.100.1", "$ADMIN_RELAY_SECRET 203.0.113.7"), "only from loopback")
    }
}
