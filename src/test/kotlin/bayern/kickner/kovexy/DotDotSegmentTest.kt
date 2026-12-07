package bayern.kickner.kovexy

import bayern.kickner.kovexy.proxy.isValidPath
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * A `..` segment in any spelling gets 400. Kovexy resolved it for its rules but forwarded the raw path, so
 * `/secret/../x` hit the root route while a backend that routes before resolving saw `/secret/` (audit run 3, N1).
 * Browsers and curl resolve dot segments themselves, only crafted requests carry them. Dots inside a name and single
 * `.` segments stay allowed, a `.` cannot lead out of a protected path.
 */
class DotDotSegmentTest {
    @Test
    fun aDotDotSegmentIsRefusedInEverySpelling(): Unit {
        listOf("/a/../b", "/..", "/a/..", "/a/../", "/a/%2e%2e/b", "/a/.%2E/b", "/a/%2E./b", "/a/..;x/b")
            .forEach { assertFalse(isValidPath(it), it) }
    }

    @Test
    fun dotsInNamesAndSingleDotsStayAllowed(): Unit {
        listOf("/a/./b", "/./a", "/datei.txt", "/.well-known/x", "/..versteckt", "/datei..txt", "/...", "/a..b/c.d")
            .forEach { assertTrue(isValidPath(it), it) }
    }

    @Test
    fun aDenyRouteCannotBeSkippedWithDotSegments(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(
                """{ "admin": { "port": ADMIN_PORT }, "backends": [ { "name": "app", "address": "127.0.0.1:${backend.port}" } ],
                  "domains": [ { "names": ["a.test"], "routes": [
                    { "path": "/", "target": { "type": "backend", "backend": "app" } },
                    { "path": "/secret", "target": { "type": "deny", "status": 403 } } ] } ] }""",
            ).use { h ->
                repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
                listOf("/secret/../x", "/secret/./../x").forEach { assertEquals(400, h.https("a.test", it).status, it) }
                assertEquals(403, h.https("a.test", "/secret/./x").status, "A single dot keeps the rule")
                assertEquals(200, h.https("a.test", "/datei..txt").status, "Dots inside a name reach the backend")
            }
        }
    }
}
