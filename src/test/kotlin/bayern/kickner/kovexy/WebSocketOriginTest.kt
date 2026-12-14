package bayern.kickner.kovexy

import bayern.kickner.kovexy.auth.hashBcrypt
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull

/**
 * A WebSocket that a profile lets in by who the visitor is (address on an allow list, Basic Auth) needs an
 * `Origin` of the same domain. Browsers send the address and cached credentials along with a WebSocket any page opens.
 */
class WebSocketOriginTest {
    private val handshake = listOf("Upgrade" to "websocket", "Connection" to "Upgrade", "Sec-WebSocket-Version" to "13", "Sec-WebSocket-Key" to "dGhlIHNhbXBsZSBub25jZQ==")
    private val basic = "Authorization" to "Basic " + Base64.getEncoder().encodeToString("u:pw".toByteArray())

    @Test
    fun aForeignPageCannotOpenAWebSocketThatTheVisitorsAddressOrLoginLetsIn(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(
                """{ "admin": { "port": ADMIN_PORT },
                  "accessProfiles": [
                    { "name": "home", "allowIps": ["127.0.0.0/8"] },
                    { "name": "login", "basicAuth": { "users": [ { "name": "u", "hash": "${hashBcrypt("pw", 4)}" } ] } },
                    { "name": "open", "rateLimit": { "requestsPerSecond": 100 } } ],
                  "backends": [ { "name": "app", "address": "127.0.0.1:${backend.port}" } ],
                  "domains": [
                    { "name": "a.test", "access": "home", "target": { "type": "backend", "backend": "app" } },
                    { "name": "b.test", "access": "login", "target": { "type": "backend", "backend": "app" } },
                    { "name": "c.test", "access": "open", "target": { "type": "backend", "backend": "app" } } ] }""",
            ).use { h ->
                listOf("a.test", "b.test", "c.test").forEach { host -> repeat(100) { if (h.kovexy.keyManager.certificateOf(host) == null) delay(50) } }
                // The backend answers this handshake with 200, so 200 means it was forwarded and 403 that Kovexy refused it
                fun upgrade(host: String, origin: String?, vararg extra: Pair<String, String>) =
                    h.https(host, "/status/200", headers = handshake + extra.toList() + listOfNotNull(origin?.let { "Origin" to it })).status
                assertEquals(403, upgrade("a.test", "https://evil.example"), "allow list")
                assertEquals(403, upgrade("b.test", "https://evil.example", basic), "Basic Auth")
                assertEquals(200, upgrade("a.test", "https://a.test"), "same origin passes")
                assertEquals(200, upgrade("b.test", "https://b.test", basic))
                assertEquals(200, upgrade("a.test", null), "a client without Origin is no browser")
                assertEquals(200, upgrade("c.test", "https://evil.example"), "a profile without allow list or login does not check")
            }
        }
    }

    /**
     * Chrome repeats a WebSocket handshake with the credentials a page put into the URL after a 401. Kovexy must refuse
     * a foreign one before it checks them, else any page spends the visitor's Basic Auth attempts and locks them out.
     */
    @Test
    fun aForeignWebSocketCannotSpendTheBasicAuthAttempts(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(
                """{ "admin": { "port": ADMIN_PORT },
                  "accessProfiles": [ { "name": "login", "basicAuth": { "users": [ { "name": "u", "hash": "${hashBcrypt("pw", 4)}" } ] } } ],
                  "backends": [ { "name": "app", "address": "127.0.0.1:${backend.port}" } ],
                  "domains": [ { "name": "b.test", "access": "login", "target": { "type": "backend", "backend": "app" } } ] }""",
            ).use { h ->
                repeat(100) { if (h.kovexy.keyManager.certificateOf("b.test") == null) delay(50) }
                val wrong = "Authorization" to "Basic " + Base64.getEncoder().encodeToString("u:wrong".toByteArray())
                val foreign = handshake + ("Origin" to "https://evil.example")
                assertEquals(403, h.https("b.test", "/status/200", headers = foreign).status, "without credentials")
                repeat(6) { assertEquals(403, h.https("b.test", "/status/200", headers = foreign + wrong).status, "attempt ${it + 1}") }
                assertEquals(200, h.https("b.test", "/status/200", headers = listOf(basic)).status, "the visitor's own login is not locked out")
                assertEquals(401, h.https("b.test", "/status/200", headers = handshake + ("Origin" to "https://b.test") + wrong).status, "same origin is still checked")
            }
        }
    }

    @Test
    fun webSocketOriginHost() {
        assertEquals("a.test", bayern.kickner.kovexy.proxy.originHost("https://A.test"))
        assertEquals("a.test", bayern.kickner.kovexy.proxy.originHost("https://a.test:8443"))
        assertEquals("::1", bayern.kickner.kovexy.proxy.originHost("http://[::1]:80"))
        assertNull(bayern.kickner.kovexy.proxy.originHost("null"))
    }
}
