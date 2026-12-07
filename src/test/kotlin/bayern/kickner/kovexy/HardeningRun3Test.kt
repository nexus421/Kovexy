package bayern.kickner.kovexy

import bayern.kickner.kovexy.audit.configDiff
import bayern.kickner.kovexy.config.DomainConfig
import bayern.kickner.kovexy.config.HeaderAction
import bayern.kickner.kovexy.config.HeaderRule
import bayern.kickner.kovexy.config.KovexyConfig
import bayern.kickner.kovexy.config.RouteConfig
import bayern.kickner.kovexy.config.Target
import bayern.kickner.kovexy.config.validateConfig
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** Hardening from the audit of 07.12.2026 (run 3), each case named after its point (H-1 to H-20). */
class HardeningRun3Test {
    /** H-1: a static root that holds the data directory never serves it, its keys and database included. */
    @Test
    fun aStaticRootThatHoldsTheDataDirectoryServesNothing(): Unit = runBlocking {
        Harness(
            """{ "admin": { "port": ADMIN_PORT }, "domains": [ { "names": ["a.test"], "routes": [
                { "path": "/", "target": { "type": "static", "root": "." } },
                { "path": "/site", "target": { "type": "static", "root": "www" } } ] } ] }""",
        ).use { h ->
            repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
            listOf("/kovexy.json", "/kovexy.db", "/").forEach { assertEquals(404, h.https("a.test", it).status, it) }
            assertEquals(200, h.https("a.test", "/site/").status, "a root inside the data directory still works")
        }
    }

    /** H-4: values of request header rules are secrets in the audit log, like webhook headers. */
    @Test
    fun requestHeaderValuesNeverReachTheAuditLog(): Unit {
        fun config(token: String) = KovexyConfig(domains = listOf(DomainConfig(listOf("a.test"), routes = listOf(
            RouteConfig("/api", target = Target.Deny(), requestHeaders = listOf(HeaderRule(HeaderAction.SET, "Authorization", "Bearer $token"))),
        ))))
        val diff = configDiff(config("old-token"), config("new-token"))
        assertFalse("old-token" in diff || "new-token" in diff, diff)
        assertTrue("* changed: request header Authorization of route /api on a.test" in diff, diff)
    }

    /** H-6 and H-7: identity and path headers of forward auth tools and IIS never pass from a visitor. */
    @Test
    fun identityAndPathHeadersOfVisitorsNeverReachTheBackend(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(
                """{ "admin": { "port": ADMIN_PORT }, "backends": [ { "name": "app", "address": "127.0.0.1:${backend.port}" } ],
                  "domains": [ { "names": ["a.test"], "routes": [ { "path": "/", "target": { "type": "backend", "backend": "app" } } ] } ] }""",
            ).use { h ->
                repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
                val names = listOf(
                    "Remote-User", "Remote-Email", "Remote-Groups", "Remote-Name", "X-Remote-User", "X-WEBAUTH-USER", "X-Forwarded-Groups",
                    "X-Auth-Request-User", "X-Auth-Request-Email", "X-Auth-Request-Groups", "X-Auth-Request-Preferred-Username",
                    "X-Forwarded-Prefix", "X-Forwarded-Port", "X-Forwarded-Server", "X-Original-URL", "X-Rewrite-URL",
                )
                val seen = h.https("a.test", "/", headers = names.map { it to "admin" }).text.lowercase()
                names.forEach { assertFalse("${it.lowercase()}=" in seen, "$it reached the backend") }
            }
        }
    }

    /** H-10: a header rule cannot remove or replace the visitor address Kovexy hands to its admin UI. */
    @Test
    fun aHeaderRuleCannotTouchTheAdminRelay(): Unit {
        val config = KovexyConfig(domains = listOf(DomainConfig(listOf("a.test"), routes = listOf(
            RouteConfig("/", target = Target.Deny(), requestHeaders = listOf(HeaderRule(HeaderAction.REMOVE, "x-kovexy-client"))),
        ))))
        assertTrue(validateConfig(config).any { "X-Kovexy-Client" in it }, validateConfig(config).toString())
    }

    /** H-20: line and paragraph separators and characters outside the basic plane cannot forge a log line. */
    @Test
    fun logEscapingCoversWholeCodePoints(): Unit {
        assertEquals("a\\u2028b\\u2029c", escapeLogMessage("a b c"))
        assertEquals("x\\ue0041y", escapeLogMessage("x󠁁y"), "a tag character is one code point")
        assertEquals("smile 😀", escapeLogMessage("smile 😀"), "other characters stay")
    }
}
