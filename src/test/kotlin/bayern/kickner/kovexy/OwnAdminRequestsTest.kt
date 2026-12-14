package bayern.kickner.kovexy

import bayern.kickner.kovexy.auth.hashPassword
import bayern.kickner.kovexy.config.BackendConfig
import bayern.kickner.kovexy.config.DomainConfig
import bayern.kickner.kovexy.config.KovexyConfig
import bayern.kickner.kovexy.config.Target
import bayern.kickner.kovexy.web.adminDomains
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import java.net.URLEncoder
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** The access log hides the admin's own requests to the admin UI's domains by default, a switch shows them. */
class OwnAdminRequestsTest {
    private val password = "right password 123"

    private val config = """
        { "admin": { "port": ADMIN_PORT, "passwordHash": "${hashPassword(password)}", "publicUrl": "https://admin.test" }, "trustedProxies": ["127.0.0.1/32"],
          "backends": [ { "name": "kovexy-admin", "address": "127.0.0.1:ADMIN_PORT" } ],
          "domains": [ { "name": "admin.test", "target": { "type": "backend", "backend": "kovexy-admin" } },
                       { "name": "app.test" } ] }
    """.trimIndent()

    @Test
    fun ownAdminRequestsAreHiddenByDefault(): Unit = runBlocking {
        Harness(config).use { h ->
            repeat(100) { if (h.kovexy.keyManager.certificateOf("admin.test") == null) delay(50) }
            fun asVisitor(ip: String) = listOf("X-Forwarded-For" to ip)
            val me = "203.0.113.9"
            h.https("app.test", "/own-app", headers = asVisitor(me))
            h.https("admin.test", "/other-admin", headers = asVisitor("198.51.100.4"))
            val login = h.https(
                "admin.test", "/login", method = "POST", body = "password=${URLEncoder.encode(password, Charsets.UTF_8)}".toByteArray(),
                headers = asVisitor(me) + listOf("Content-Type" to "application/x-www-form-urlencoded", "Origin" to "https://admin.test"),
            )
            val cookie = login.headerAll("Set-Cookie").first { it.startsWith("__Host-kovexy-session=") }.substringBefore(';')
            h.https("admin.test", "/own-admin-page", headers = asVisitor(me) + listOf("Cookie" to cookie))
            // The writer holds a batch for up to a second
            repeat(50) { if (h.kovexy.accessLog.latest(search = "/own-admin-page").isEmpty()) delay(100) }

            fun page(query: String) = h.https("admin.test", "/access-log$query", headers = asVisitor(me) + listOf("Cookie" to cookie)).text

            val default = page("")
            assertFalse("/own-admin-page" in default, "Own admin request hidden by default")
            assertTrue("/own-app" in default, "Own request to another domain stays")
            assertTrue("/other-admin" in default, "Somebody else on the admin domain stays")
            assertTrue(Regex("name=\"own\"[^>]*checked").containsMatchIn(default), "The switch is on by default")

            // The form sends the hidden "show" always and "hide" only while the switch is on
            val shown = page("?own=show")
            assertTrue("/own-admin-page" in shown, "Switched off, own admin requests show")
            assertFalse(Regex("name=\"own\"[^>]*checked").containsMatchIn(shown), "The switch stays off")
            assertFalse("/own-admin-page" in page("?own=show&own=hide"), "Switched on through the form")

            // Combined with the other filters, a search for the own address still hides the admin requests
            val search = page("?q=203.0.113.9")
            assertFalse("/own-admin-page" in search)
            assertTrue("/own-app" in search)
            assertTrue("/own-admin-page" in page("?q=203.0.113.9&own=show"))

            // Through an SSH tunnel the admin is loopback, nothing is hidden and there is no switch
            val direct = rawRequest(h.adminPort, "127.0.0.1:${h.adminPort}", "/access-log", headers = listOf("Cookie" to cookie))
            assertEquals(200, direct.status)
            assertTrue("/own-admin-page" in direct.text)
            assertFalse("name=\"own\"" in direct.text)
        }
    }

    @Test
    fun adminDomainsAreTheDomainsOnTheOpenAdminListener() {
        val config = KovexyConfig(
            backends = listOf(
                BackendConfig("admin", "127.0.0.1:9000"),
                BackendConfig("other-port", "127.0.0.1:9001"),
                BackendConfig("other-loopback", "127.0.0.2:9000"),
                BackendConfig("app", "192.0.2.1:9000"),
            ),
            domains = listOf(
                DomainConfig("admin.example.com", Target.Backend("admin")),
                DomainConfig("admin2.example.com", Target.Backend("admin")),
                DomainConfig("port.example.com", Target.Backend("other-port")),
                DomainConfig("loopback.example.com", Target.Backend("other-loopback")),
                DomainConfig("app.example.com", Target.Backend("app")),
                DomainConfig("static.example.com", Target.Static("/srv")),
                DomainConfig("empty.example.com"),
                DomainConfig("missing.example.com", Target.Backend("missing")),
            ),
        )
        assertEquals(setOf("admin.example.com", "admin2.example.com"), adminDomains(config, 9000))
        assertEquals(emptySet(), adminDomains(config, -1), "Admin UI not open")
    }
}
