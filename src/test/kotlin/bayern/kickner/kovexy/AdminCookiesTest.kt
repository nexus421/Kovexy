package bayern.kickner.kovexy

import bayern.kickner.kovexy.auth.hashPassword
import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import io.ktor.client.plugins.websocket.WebSockets
import io.ktor.client.plugins.websocket.webSocketSession
import io.ktor.client.request.header
import io.ktor.websocket.Frame
import io.ktor.websocket.readText
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.io.File
import java.net.URLEncoder
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Duration.Companion.hours
import kotlin.time.Duration.Companion.seconds

/**
 * Kovexy's own cookies (admin session, login and pending OIDC step) reach only Kovexy's open admin listener. A local
 * process that holds the admin address while Kovexy does not, or the old address after the admin UI moved, never gets
 * them through the admin domain. Other cookies pass unchanged.
 */
class AdminCookiesTest {
    private val sent = listOf(
        "Cookie" to "app=1; __Host-kovexy-session=s; __Host-kovexy-login=l; other=2",
        "Cookie" to "__Host-kovexy-pending=p",
        "Cookie" to "last=3",
    )

    /** One header: several would be joined with a comma by Apache and PHP, which breaks the cookies. */
    private val expected = listOf("app=1; other=2; last=3")

    private fun config(adminPort: String, backendPort: String) = """
        { "admin": { "port": $adminPort },
          "backends": [ { "name": "kovexy-admin", "address": "127.0.0.1:$backendPort" } ],
          "domains": [ { "name": "admin.test", "target": { "type": "backend", "backend": "kovexy-admin" } } ] }
    """.trimIndent()

    private fun cookiesSeen(response: RawResponse) = response.text.lines().filter { it.startsWith("cookie=") }.map { it.substringAfter('=') }

    @Test
    fun aProcessOnTheAdminAddressGetsNoAdminCookie(): Unit = runBlocking {
        val adminPort = freePort()
        TestBackend(adminPort, "squatter").use {
            Harness(config("ADMIN_PORT", "ADMIN_PORT"), adminPort = adminPort, adminRetryInterval = 1.hours).use { h ->
                assertEquals(-1, h.kovexy.server.adminPort, "the admin address is taken")
                val response = h.https("admin.test", "/x", headers = sent)
                assertEquals("squatter", response.header("X-Backend"))
                assertEquals(expected, cookiesSeen(response))
            }
        }
    }

    @Test
    fun aProcessOnTheAdminAddressGetsNoAdminCookieWithAWebSocket(): Unit = runBlocking {
        val adminPort = freePort()
        TestBackend(adminPort, "squatter").use {
            Harness(config("ADMIN_PORT", "ADMIN_PORT"), adminPort = adminPort, adminRetryInterval = 1.hours).use { h ->
                val client = HttpClient(CIO) { install(WebSockets); engine { https { trustManager = TrustAllManager } } }
                try {
                    val session = client.webSocketSession("wss://127.0.0.1:${h.ports.https}/ws-cookies") {
                        header("Host", "admin.test")
                        // One header, the client may join several into one anyway
                        header("Cookie", "app=1; __Host-kovexy-session=s; __Host-kovexy-login=l; other=2")
                    }
                    val seen = (withTimeout(5.seconds) { session.incoming.receive() } as Frame.Text).readText()
                    assertEquals("app=1; other=2", seen)
                } finally {
                    client.close()
                }
            }
        }
    }

    @Test
    fun theOldAddressGetsNoAdminCookieAfterTheAdminUiMoved(): Unit = runBlocking {
        val oldPort = freePort()
        val newPort = freePort()
        Harness(config("ADMIN_PORT", "ADMIN_PORT"), adminPort = oldPort).use { h ->
            h.writeConfigByHand(config("$newPort", "$oldPort"))
            repeat(100) { if (h.kovexy.server.adminPort != newPort) delay(50) }
            assertEquals(newPort, h.kovexy.server.adminPort, "the admin UI moved")
            TestBackend(oldPort, "squatter").use {
                val response = h.https("admin.test", "/x", headers = sent)
                assertEquals("squatter", response.header("X-Backend"))
                assertEquals(expected, cookiesSeen(response))
            }
        }
    }

    @Test
    fun theOpenAdminUiStillGetsItsSession(): Unit = runBlocking {
        val password = "test password 123"
        val config = """
            { "admin": { "port": ADMIN_PORT, "passwordHash": "${hashPassword(password)}", "publicUrl": "https://admin.test" },
              "backends": [ { "name": "kovexy-admin", "address": "127.0.0.1:ADMIN_PORT" } ],
              "domains": [ { "name": "admin.test", "target": { "type": "backend", "backend": "kovexy-admin" } } ] }
        """.trimIndent()
        Harness(config).use { h ->
            val login = rawRequest(
                h.adminPort, "127.0.0.1:${h.adminPort}", "/login", method = "POST",
                body = "password=${URLEncoder.encode(password, Charsets.UTF_8)}".toByteArray(),
                headers = listOf("Content-Type" to "application/x-www-form-urlencoded", "Origin" to "http://127.0.0.1:${h.adminPort}"),
            )
            val session = login.headerAll("Set-Cookie").first { it.startsWith("__Host-kovexy-session=") }.substringBefore(';')
            assertEquals(200, h.https("admin.test", "/settings", headers = listOf("Cookie" to "app=1; $session")).status)
            assertEquals(302, h.https("admin.test", "/settings", headers = listOf("Cookie" to "app=1")).status, "without the session")
        }
    }

    @Test
    fun anAppGetsNoAdminCookie(): Unit = runBlocking {
        TestBackend().use { app ->
            val config = """
                { "admin": { "port": ADMIN_PORT },
                  "backends": [ { "name": "app", "address": "127.0.0.1:${app.port}" } ],
                  "domains": [ { "name": "a.test", "target": { "type": "backend", "backend": "app" } } ] }
            """.trimIndent()
            Harness(config).use { h -> assertEquals(expected, cookiesSeen(h.https("a.test", "/x", headers = sent))) }
        }
    }
}
