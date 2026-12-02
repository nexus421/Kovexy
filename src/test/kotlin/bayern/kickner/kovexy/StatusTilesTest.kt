package bayern.kickner.kovexy

import bayern.kickner.kovexy.auth.hashPassword
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import java.net.URLEncoder
import kotlin.test.Test
import kotlin.test.assertTrue

/** The four tiles of the status page say with their color whether everything is fine, and why. */
class StatusTilesTest {
    private val password = "right password 123"

    private fun tile(page: String, level: String, label: String, note: String) =
        Regex("<a href=\"[^\"]*\" class=\"stat $level\">\\s*<div class=\"value\">[^<]*</div>\\s*<div class=\"label\">${Regex.escape(label)}</div>\\s*<div class=\"note\">${Regex.escape(note)}</div>").containsMatchIn(page)

    private fun statusPage(h: Harness): String {
        val host = "127.0.0.1:${h.adminPort}"
        val cookie = rawRequest(
            h.adminPort, host, "/login", method = "POST", body = "password=${URLEncoder.encode(password, Charsets.UTF_8)}".toByteArray(),
            headers = listOf("Content-Type" to "application/x-www-form-urlencoded", "Origin" to "http://$host"),
        ).headerAll("Set-Cookie").first { it.startsWith("__Host-kovexy-session=") }.substringBefore(';')
        return rawRequest(h.adminPort, host, "/", headers = listOf("Cookie" to cookie)).text
    }

    @Test
    fun problemsTurnTheTilesYellowAndRed(): Unit = runBlocking {
        val dead = freePort()
        // A certificate that expires in 10 days and a backend nobody listens on
        Harness(
            """{ "admin": { "port": ADMIN_PORT, "passwordHash": "${hashPassword(password)}" },
                "backends": [ { "name": "app", "address": "127.0.0.1:$dead" } ],
                "domains": [ { "names": ["a.test"], "routes": [ { "path": "/", "target": { "type": "backend", "backend": "app" } } ] } ] }""",
            issuer = FakeIssuer(lifetimeMillis = 10L * 86_400_000 - 3_600_000),
        ).use { h ->
            repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
            h.https("a.test", "/")
            // The writer holds a batch for up to a second
            repeat(50) { if (h.kovexy.accessLog.latest().isEmpty()) delay(100) }
            val page = statusPage(h)
            assertTrue(tile(page, "error", "Backends up", "Down: app"), "A backend that is down turns the tile red")
            assertTrue(tile(page, "warn", "Certificates valid", "a.test expires in 9 days"), "A certificate that expires soon turns it yellow")
            assertTrue(tile(page, "error", "Server errors today (5xx)", "1 of 1 requests"), "1 % or more server errors turn it red")
        }
    }

    /** The server error tile of the statistics keeps the domain filter when it leads to the access log. */
    @Test
    fun statisticsErrorTileKeepsTheDomain(): Unit = runBlocking {
        Harness(
            """{ "admin": { "port": ADMIN_PORT, "passwordHash": "${hashPassword(password)}" },
                "domains": [ { "names": ["a.test"], "routes": [ { "path": "/", "target": { "type": "deny" } } ] } ] }""",
        ).use { h ->
            repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
            h.https("a.test", "/")
            repeat(50) { if (h.kovexy.accessLog.latest().isEmpty()) delay(100) }
            val host = "127.0.0.1:${h.adminPort}"
            val cookie = rawRequest(
                h.adminPort, host, "/login", method = "POST", body = "password=${URLEncoder.encode(password, Charsets.UTF_8)}".toByteArray(),
                headers = listOf("Content-Type" to "application/x-www-form-urlencoded", "Origin" to "http://$host"),
            ).headerAll("Set-Cookie").first { it.startsWith("__Host-kovexy-session=") }.substringBefore(';')
            val page = rawRequest(h.adminPort, host, "/statistics?domain=a.test", headers = listOf("Cookie" to cookie)).text
            assertTrue("href=\"/access-log?status=5&amp;domain=a.test\"" in page, "Filtered like the statistics")
        }
    }

    @Test
    fun everythingFineIsGreen(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(
                """{ "admin": { "port": ADMIN_PORT, "passwordHash": "${hashPassword(password)}" },
                    "backends": [ { "name": "app", "address": "127.0.0.1:${backend.port}" } ],
                    "domains": [ { "names": ["a.test"], "routes": [ { "path": "/", "target": { "type": "backend", "backend": "app" } } ] } ] }""",
            ).use { h ->
                repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
                val page = statusPage(h)
                assertTrue(tile(page, "ok", "Backends up", "All reachable."), page.substringAfter("stats-grid").take(800))
                assertTrue(tile(page, "ok", "Certificates valid", "All valid."))
                assertTrue(tile(page, "ok", "Server errors today (5xx)", "No server errors."))
            }
        }
    }
}
