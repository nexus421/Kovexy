package bayern.kickner.kovexy

import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * `/.kovexy/` belongs to Kovexy on every domain: every path below it answers 404 for every method and counts for the
 * rate limit of the profile. That it never reaches a backend in any spelling is in [BlackBoxTest].
 */
class ReservedPathsTest {
    private fun config(backend: Int, profile: String = "") = """
        { "admin": { "port": ADMIN_PORT },
          ${if (profile.isEmpty()) "" else """"accessProfiles": [ $profile ],"""}
          "backends": [ { "name": "app", "address": "127.0.0.1:$backend" } ],
          "domains": [ { "name": "a.test", ${if (profile.isEmpty()) "" else """"access": "p","""}
                         "routes": [ { "path": "/", "target": { "type": "backend", "backend": "app" } } ] } ] }
    """.trimIndent()

    @Test
    fun everyReservedPathAnswers404ForEveryMethod(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(config(backend.port)).use { h ->
                val form = "a=1".toByteArray()
                val formHeader = listOf("Content-Type" to "application/x-www-form-urlencoded")
                listOf(
                    h.https("a.test", "/.kovexy/"),
                    h.https("a.test", "/.kovexy/x.js"),
                    h.https("a.test", "/.kovexy/a/b", method = "POST", headers = formHeader, body = form),
                    h.https("a.test", "/.kovexy/a/b", method = "PUT", headers = formHeader, body = form),
                    h.https("a.test", "/.kovexy/a", method = "DELETE"),
                    h.https("a.test", "/%2Ekovexy/x"),
                ).forEachIndexed { i, r ->
                    assertEquals(404, r.status, "request $i")
                    assertNull(r.header("X-Backend"), "request $i reached the backend")
                }
                assertEquals(200, h.https("a.test", "/.kovexyx").status, "Only the path segment is reserved")
            }
        }
    }

    @Test
    fun theRateLimitCountsOnReservedPaths(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(config(backend.port, """{ "name": "p", "rateLimit": { "requestsPerSecond": 1 } }""")).use { h ->
                // Fixed one second windows: five quick requests span at most two windows, so at least one is over
                val statuses = (1..5).map { h.https("a.test", "/.kovexy/x").status }
                assertTrue(429 in statuses, statuses.toString())
                assertTrue(statuses.all { it == 404 || it == 429 }, statuses.toString())
            }
        }
    }
}
