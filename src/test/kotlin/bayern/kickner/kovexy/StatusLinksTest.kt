package bayern.kickner.kovexy

import bayern.kickner.kovexy.audit.SecurityEventType
import bayern.kickner.kovexy.auth.hashPassword
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import java.net.URLEncoder
import kotlin.test.Test
import kotlin.test.assertTrue

/** "Blocked today" on the status page leads to the security events that say who it was, for example the rate limit. */
class StatusLinksTest {
    private val password = "right password 123"

    @Test
    fun rateLimitRowLeadsToItsEvents(): Unit = runBlocking {
        Harness("""{ "admin": { "port": ADMIN_PORT, "passwordHash": "${hashPassword(password)}" },
            "accessProfiles": [ { "name": "p", "rateLimit": { "requestsPerSecond": 1 } } ],
            "domains": [ { "name": "app.test", "access": "p", "routes": [ { "path": "/", "target": { "type": "deny" } } ] } ] }""").use { h ->
            repeat(100) { if (h.kovexy.keyManager.certificateOf("app.test") == null) delay(50) }
            repeat(5) { h.https("app.test", "/limited") }
            // The writers hold a batch for up to a second
            repeat(50) { if (h.kovexy.security.latest(SecurityEventType.RATE_LIMITED).isEmpty() || h.kovexy.accessLog.latest().size < 5) delay(100) }

            val host = "127.0.0.1:${h.adminPort}"
            val cookie = rawRequest(
                h.adminPort, host, "/login", method = "POST", body = "password=${URLEncoder.encode(password, Charsets.UTF_8)}".toByteArray(),
                headers = listOf("Content-Type" to "application/x-www-form-urlencoded", "Origin" to "http://$host"),
            ).headerAll("Set-Cookie").first { it.startsWith("__Host-kovexy-session=") }.substringBefore(';')
            fun page(path: String) = rawRequest(h.adminPort, host, path, headers = listOf("Cookie" to cookie)).text
            val status = page("/")
            assertTrue("<a href=\"/security?type=RATE_LIMITED\">Rate limit</a>" in status, "The row is a link")
            // The domain card: linked name, five requests in, none forwarded (deny route and rate limit)
            assertTrue("<a href=\"/domains/0\">app.test</a>" in status, "The domain links to its page")
            assertTrue("data-label=\"Incoming (24 h)\">5</td>" in status && "data-label=\"Forwarded (24 h)\">0</td>" in status, status)
            val events = page("/security?type=RATE_LIMITED")
            assertTrue("rate limit: GET /limited" in events && "app.test" in events, "The events name domain and path")
        }
    }
}
