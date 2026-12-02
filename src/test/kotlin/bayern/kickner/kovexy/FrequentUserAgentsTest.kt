package bayern.kickner.kovexy

import bayern.kickner.kovexy.auth.hashPassword
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import java.net.URLEncoder
import kotlin.test.Test
import kotlin.test.assertTrue

/** The access page lists the most frequent user agents to copy, the ones the AI crawler list blocks already marked. */
class FrequentUserAgentsTest {
    private val password = "right password 123"

    @Test
    fun accessPageListsFrequentUserAgents(): Unit = runBlocking {
        Harness("""{ "admin": { "port": ADMIN_PORT, "passwordHash": "${hashPassword(password)}" },
            "domains": [ { "names": ["app.test"], "routes": [ { "path": "/", "target": { "type": "deny" } } ] } ] }""").use { h ->
            repeat(100) { if (h.kovexy.keyManager.certificateOf("app.test") == null) delay(50) }
            repeat(3) { h.https("app.test", "/", headers = listOf("User-Agent" to "StrangeScraper/2.1 (+https://scraper.example.com)")) }
            h.https("app.test", "/", headers = listOf("User-Agent" to "Mozilla/5.0 (compatible; GPTBot/1.2)"))
            // The writer holds a batch for up to a second
            repeat(50) { if (h.kovexy.accessLog.latest().size < 4) delay(100) }

            val host = "127.0.0.1:${h.adminPort}"
            val cookie = rawRequest(
                h.adminPort, host, "/login", method = "POST", body = "password=${URLEncoder.encode(password, Charsets.UTF_8)}".toByteArray(),
                headers = listOf("Content-Type" to "application/x-www-form-urlencoded", "Origin" to "http://$host"),
            ).headerAll("Set-Cookie").first { it.startsWith("__Host-kovexy-session=") }.substringBefore(';')
            val page = rawRequest(h.adminPort, host, "/access", headers = listOf("Cookie" to cookie)).text
            assertTrue(Regex("3 requests</p>\\s*<div class=\"code\">\\s*<pre[^>]*>StrangeScraper/2\\.1 \\(\\+https://scraper\\.example\\.com\\)</pre>").containsMatchIn(page), "Copyable with its count")
            assertTrue(Regex("<span class=\"pill warn\">blocked as gptbot</span>").containsMatchIn(page), "Marked when the list blocks it already")
        }
    }

    /** Requests without a user agent do not take a place of the list, it still shows the 20 most frequent ones. */
    @Test
    fun requestsWithoutUserAgentDoNotTakeAPlace(): Unit = runBlocking {
        Harness("""{ "admin": { "port": ADMIN_PORT, "passwordHash": "${hashPassword(password)}" },
            "domains": [ { "names": ["app.test"], "routes": [ { "path": "/", "target": { "type": "deny" } } ] } ] }""").use { h ->
            repeat(100) { if (h.kovexy.keyManager.certificateOf("app.test") == null) delay(50) }
            // Without user agent most often, then 20 different ones
            repeat(5) { h.https("app.test", "/") }
            (1..20).forEach { n -> repeat(2) { h.https("app.test", "/", headers = listOf("User-Agent" to "Agent$n")) } }
            repeat(50) { if (h.kovexy.accessLog.latest().size < 45) delay(100) }
            val host = "127.0.0.1:${h.adminPort}"
            val cookie = rawRequest(
                h.adminPort, host, "/login", method = "POST", body = "password=${URLEncoder.encode(password, Charsets.UTF_8)}".toByteArray(),
                headers = listOf("Content-Type" to "application/x-www-form-urlencoded", "Origin" to "http://$host"),
            ).headerAll("Set-Cookie").first { it.startsWith("__Host-kovexy-session=") }.substringBefore(';')
            val page = rawRequest(h.adminPort, host, "/access", headers = listOf("Cookie" to cookie)).text
            val shown = Regex("<pre[^>]*>(Agent\\d+)</pre>").findAll(page).map { it.groupValues[1] }.toSet()
            kotlin.test.assertEquals(20, shown.size, "All 20 user agents: $shown")
        }
    }
}
