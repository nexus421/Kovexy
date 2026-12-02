package bayern.kickner.kovexy

import bayern.kickner.kovexy.auth.hashPassword
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import java.net.URLEncoder
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** The access log and the statistics mark the address of the admin who looks at them ("you"). */
class OwnAddressTest {
    private val password = "right password 123"

    // The admin UI is reached through its domain behind a trusted proxy, so Kovexy sees a public visitor address
    private val config = """
        { "admin": { "port": ADMIN_PORT, "passwordHash": "${hashPassword(password)}", "publicUrl": "https://admin.test" }, "trustedProxies": ["127.0.0.1/32"],
          "backends": [ { "name": "kovexy-admin", "address": "127.0.0.1:ADMIN_PORT" } ],
          "domains": [ { "names": ["admin.test"], "routes": [ { "path": "/", "target": { "type": "backend", "backend": "kovexy-admin" } } ] },
                       { "names": ["app.test"], "routes": [ { "path": "/", "target": { "type": "deny" } } ] } ] }
    """.trimIndent()

    @Test
    fun ownAddressIsMarked(): Unit = runBlocking {
        Harness(config).use { h ->
            repeat(100) { if (h.kovexy.keyManager.certificateOf("admin.test") == null) delay(50) }
            fun asVisitor(ip: String) = listOf("X-Forwarded-For" to ip)
            h.https("app.test", "/", headers = asVisitor("203.0.113.9"))
            h.https("app.test", "/", headers = asVisitor("198.51.100.4"))
            val login = h.https(
                "admin.test", "/login", method = "POST", body = "password=${URLEncoder.encode(password, Charsets.UTF_8)}".toByteArray(),
                headers = asVisitor("203.0.113.9") + listOf("Content-Type" to "application/x-www-form-urlencoded", "Origin" to "https://admin.test"),
            )
            val cookie = login.headerAll("Set-Cookie").first { it.startsWith("__Host-kovexy-session=") }.substringBefore(';')
            // The writer holds a batch for up to a second
            repeat(50) { if (h.kovexy.accessLog.latest(search = "198.51.100.4").isEmpty()) delay(100) }

            fun page(path: String) = h.https("admin.test", path, headers = asVisitor("203.0.113.9") + listOf("Cookie" to cookie)).text
            val log = page("/access-log")
            assertTrue(Regex("203\\.0\\.113\\.9\\s*<span class=\"pill me\">you</span>").containsMatchIn(log), "The own address is marked")
            assertFalse(Regex("198\\.51\\.100\\.4\\s*<span class=\"pill me\">").containsMatchIn(log), "Another address is not")
            assertTrue(Regex("203\\.0\\.113\\.9\\s*<span class=\"pill me\">you</span>").containsMatchIn(page("/statistics")), "Also in the IP top list")

            // Through an SSH tunnel the admin is loopback, nothing is marked
            val direct = rawRequest(h.adminPort, "127.0.0.1:${h.adminPort}", "/access-log", headers = listOf("Cookie" to cookie))
            assertEquals(200, direct.status)
            assertFalse("pill me" in direct.text)
        }
    }
}
