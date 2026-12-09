package bayern.kickner.kovexy

import bayern.kickner.kovexy.config.DomainConfig
import bayern.kickner.kovexy.config.KovexyConfig
import bayern.kickner.kovexy.config.MatchType
import bayern.kickner.kovexy.config.RouteConfig
import bayern.kickner.kovexy.config.Target
import bayern.kickner.kovexy.config.validateConfig
import bayern.kickner.kovexy.proxy.CompiledDomain
import bayern.kickner.kovexy.proxy.normalizePath
import bayern.kickner.kovexy.proxy.pathBelow
import bayern.kickner.kovexy.proxy.stripPrefix
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Route paths match without regard to upper and lower case, like Caddy: a rule for `/secret` also covers `/SECRET`,
 * which a backend on Windows or macOS may serve as the same thing. `/SECRET` must not fall through to the route `/`
 * without the rule. The path itself reaches the backend unchanged.
 */
class PathCaseTest {
    private fun route(path: String, match: MatchType = MatchType.PREFIX) = RouteConfig(path, match, target = Target.Deny())

    @Test
    fun routesMatchInAnyCase(): Unit {
        val domain = CompiledDomain(DomainConfig("a.test", routes = listOf(route("/"), route("/secret"), route("/exact", MatchType.EXACT))))
        assertEquals("/secret", domain.routeFor("/SECRET")?.path)
        assertEquals("/secret", domain.routeFor("/Secret/x")?.path)
        assertEquals("/", domain.routeFor("/SECRETX")?.path, "Still only at path boundaries")
        assertEquals("/exact", domain.routeFor("/EXACT")?.path)
    }

    @Test
    fun theMatchedPrefixIsCutInAnyCase(): Unit {
        assertEquals("/users", stripPrefix(route("/api"), "/API/users", normalizePath("/API/users")))
        assertEquals("/users", stripPrefix(route("/api"), "/Api/../API/users", normalizePath("/Api/../API/users")))
        assertEquals("/a.txt", pathBelow(route("/files"), "/FILES/a.txt"))
        assertEquals("/x", stripPrefix(route("/über"), "/%C3%9CBER/x", normalizePath("/%C3%9CBER/x")), "Non-ASCII prefixes too")
    }

    @Test
    fun routesThatDifferOnlyInCaseAreRefused(): Unit {
        val config = KovexyConfig(domains = listOf(DomainConfig("a.test", routes = listOf(route("/App"), route("/app")))))
        assertTrue(validateConfig(config).any { "more than one" in it }, validateConfig(config).toString())
    }

    @Test
    fun aDenyRuleCoversEverySpelling(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(
                """{ "admin": { "port": ADMIN_PORT }, "backends": [ { "name": "app", "address": "127.0.0.1:${backend.port}" } ],
                  "domains": [ { "name": "a.test", "routes": [
                    { "path": "/", "target": { "type": "backend", "backend": "app" } },
                    { "path": "/api", "stripPrefix": true, "target": { "type": "backend", "backend": "app" } },
                    { "path": "/secret", "target": { "type": "deny", "status": 403 } } ] } ] }""",
            ).use { h ->
                repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
                listOf("/secret", "/SECRET", "/Secret/x").forEach { assertEquals(403, h.https("a.test", it).status, it) }
                assertTrue(h.https("a.test", "/API/users").text.contains("uri=/users\n"), "The prefix is cut in any case")
            }
        }
    }

    /**
     * Found by fuzzing: `//api/$%25a1g!` reaches the rules as `/api/$%a1g!`. After cutting the prefix the backend gets
     * `%25` again, so it decodes to the same `/$%a1g!` and never a second time to an `%a1` byte. Jetty refuses both an
     * empty segment and `%25` in the path with 400 before Kovexy, so such a path never even reaches the proxy.
     */
    @Test
    fun aStrippedPathIsDecodedOnlyOnceByTheBackend(): Unit = runBlocking {
        assertEquals("/\$%25a1g!", stripPrefix(route("/api"), "//api/\$%25a1g!", normalizePath("//api/\$%25a1g!")))
        assertEquals("/\$%25a1g!", stripPrefix(route("/api"), "/%61pi/\$%25a1g!", normalizePath("/%61pi/\$%25a1g!")))
        TestBackend().use { backend ->
            Harness(
                """{ "admin": { "port": ADMIN_PORT }, "backends": [ { "name": "app", "address": "127.0.0.1:${backend.port}" } ],
                  "domains": [ { "name": "a.test", "routes": [
                    { "path": "/api", "stripPrefix": true, "target": { "type": "backend", "backend": "app" } } ] } ] }""",
            ).use { h ->
                repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
                listOf("//api/\$%25a1g!", "/%61pi/\$%25a1g!", "//api/x", "/api/%25").forEach { path ->
                    val answer = h.https("a.test", path)
                    assertEquals(400, answer.status, path)
                    assertTrue("uri=" !in answer.text, "Never reaches the backend: $path")
                }
                assertTrue(h.https("a.test", "/%61pi/x").text.contains("uri=/x\n"), "The same way works for a plain path")
            }
        }
    }
}
