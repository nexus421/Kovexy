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
                    { "name": "a.test", "access": "home", "routes": [ { "path": "/", "target": { "type": "backend", "backend": "app" } } ] },
                    { "name": "b.test", "access": "login", "routes": [ { "path": "/", "target": { "type": "backend", "backend": "app" } } ] },
                    { "name": "c.test", "access": "open", "routes": [ { "path": "/", "target": { "type": "backend", "backend": "app" } } ] } ] }""",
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

    @Test
    fun webSocketOriginHost() {
        assertEquals("a.test", bayern.kickner.kovexy.proxy.originHost("https://A.test"))
        assertEquals("a.test", bayern.kickner.kovexy.proxy.originHost("https://a.test:8443"))
        assertEquals("::1", bayern.kickner.kovexy.proxy.originHost("http://[::1]:80"))
        assertNull(bayern.kickner.kovexy.proxy.originHost("null"))
    }
}
