package bayern.kickner.kovexy

import bayern.kickner.kovexy.auth.hashPassword
import bayern.kickner.kovexy.config.BackendConfig
import bayern.kickner.kovexy.config.DomainConfig
import bayern.kickner.kovexy.config.KovexyConfig
import bayern.kickner.kovexy.config.RouteConfig
import bayern.kickner.kovexy.config.Target
import bayern.kickner.kovexy.config.validateConfig
import bayern.kickner.kovexy.proxy.ADMIN_RELAY_SECRET
import bayern.kickner.kovexy.proxy.reachesAdmin
import bayern.kickner.kovexy.web.relayedClientIp
import kotlinx.coroutines.runBlocking
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URLEncoder
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * The secret that hands the visitor's address to the admin UI goes only to the address the admin UI listens on, and
 * only an IP address is believed behind it. A wildcard address cannot be a backend, `0.0.0.0:8000` would reach a
 * loopback admin UI without being recognized as it.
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
        assertTrue(reachesAdmin("127.0.0.1", 8000, 8000))
        assertFalse(reachesAdmin("localhost", 8000, 8000), "the admin UI is 127.0.0.1, localhost may be ::1")
        assertFalse(reachesAdmin("127.0.0.2", 8000, 8000), "another loopback address is another service")
        assertFalse(reachesAdmin("::1", 8000, 8000))
        assertFalse(reachesAdmin("192.168.1.5", 8000, 8000), "the same port on another address")
        assertFalse(reachesAdmin("127.0.0.1", 8001, 8000))
        assertFalse(reachesAdmin("127.0.0.1", 8000, -1), "no admin UI open")
    }

    /** The admin UI is always 127.0.0.1, so a backend on its port at another local address can never be it. */
    @Test
    fun anAdminDomainBackendIsExactlyTheAdminAddress(): Unit {
        fun problems(address: String) = validateConfig(KovexyConfig(
            backends = listOf(BackendConfig("b", address)),
            domains = listOf(DomainConfig("admin.test", routes = listOf(RouteConfig("/", target = Target.Backend("b"))))),
        ))
        listOf("localhost:8000", "[::1]:8000", "127.0.0.2:8000").forEach { address ->
            assertTrue(problems(address).any { "127.0.0.1:8000" in it }, "$address: ${problems(address)}")
        }
        assertTrue(problems("127.0.0.1:8000").isEmpty(), problems("127.0.0.1:8000").toString())
        assertTrue(problems("localhost:9000").isEmpty(), "another port is an app")
        assertTrue(problems("192.0.2.10:8000").isEmpty(), "the same port on another host is an app")
    }

    /** The admin connector listens on 127.0.0.1 only, no other address of the machine reaches it. */
    @Test
    fun theAdminUiListensOnlyOn127001(): Unit {
        Harness("""{ "admin": { "port": ADMIN_PORT } }""").use { h ->
            assertEquals(200, rawRequest(h.adminPort, "127.0.0.1:${h.adminPort}", "/healthz").status)
            listOf("127.0.0.2", "::1").forEach { address ->
                val refused = runCatching { Socket().use { it.connect(InetSocketAddress(address, h.adminPort), 2000) } }.isFailure
                assertTrue(refused, "$address reached the admin UI")
            }
        }
    }

    /** Behind its domain the admin UI locks out the visitor with the wrong passwords, not every admin. */
    @Test
    fun aLockoutThroughTheAdminDomainHitsOnlyThatVisitor(): Unit = runBlocking {
        val password = "right password 123"
        val config = """
            { "admin": { "port": ADMIN_PORT, "passwordHash": "${hashPassword(password)}", "publicUrl": "https://admin.test" }, "trustedProxies": ["127.0.0.1/32"],
              "backends": [ { "name": "kovexy-admin", "address": "127.0.0.1:ADMIN_PORT" } ],
              "domains": [ { "name": "admin.test", "routes": [ { "path": "/", "target": { "type": "backend", "backend": "kovexy-admin" } } ] } ] }
        """.trimIndent()
        Harness(config).use { h ->
            fun login(visitor: String, value: String) = h.https(
                "admin.test", "/login", method = "POST", body = "password=${URLEncoder.encode(value, Charsets.UTF_8)}".toByteArray(),
                headers = listOf("X-Forwarded-For" to visitor, "Content-Type" to "application/x-www-form-urlencoded", "Origin" to "https://admin.test"),
            ).status
            repeat(5) { assertEquals(401, login("203.0.113.9", "wrong")) }
            assertEquals(429, login("203.0.113.9", password), "the visitor with the wrong passwords is locked out")
            assertEquals(200, login("198.51.100.4", password), "another visitor logs in")
            assertEquals(200, rawRequest(
                h.adminPort, "127.0.0.1:${h.adminPort}", "/login", method = "POST", body = "password=${URLEncoder.encode(password, Charsets.UTF_8)}".toByteArray(),
                headers = listOf("Content-Type" to "application/x-www-form-urlencoded", "Origin" to "http://127.0.0.1:${h.adminPort}"),
            ).status, "and so does the admin through an SSH tunnel")
        }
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
