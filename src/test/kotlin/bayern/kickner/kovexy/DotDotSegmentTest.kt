package bayern.kickner.kovexy

import bayern.kickner.kovexy.auth.hashBcrypt
import bayern.kickner.kovexy.proxy.isValidPath
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * A `..` segment in any spelling gets 400. Kovexy resolves it for its rules but forwards the raw path, so
 * `/public/../x` would pass a Basic Auth exception for `/public` as `/x`, or the other way round, depending on whether
 * the backend resolves before it routes.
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
    fun aBasicAuthExceptionCannotBeWidenedWithDotSegments(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(
                """{ "admin": { "port": ADMIN_PORT }, "backends": [ { "name": "app", "address": "127.0.0.1:${backend.port}" } ],
                  "accessProfiles": [ { "name": "login", "basicAuth": { "users": [ { "name": "u", "hash": "${hashBcrypt("pw", 4)}" } ],
                    "exceptions": [ { "pathPrefix": "/public" } ] } } ],
                  "domains": [ { "name": "a.test", "access": "login", "target": { "type": "backend", "backend": "app" } } ] }""",
            ).use { h ->
                repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
                listOf("/public/../x", "/public/./../x").forEach { assertEquals(400, h.https("a.test", it).status, it) }
                assertEquals(200, h.https("a.test", "/public/./x").status, "A single dot keeps the exception")
                assertEquals(401, h.https("a.test", "/./x").status, "A single dot does not leave the login")
                assertEquals(200, h.https("a.test", "/public/datei..txt").status, "Dots inside a name reach the backend")
            }
        }
    }
}
