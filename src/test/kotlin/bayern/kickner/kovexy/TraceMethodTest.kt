package bayern.kickner.kovexy

import bayern.kickner.kovexy.config.AccessProfile
import bayern.kickner.kovexy.config.KovexyConfig
import bayern.kickner.kovexy.config.validateConfig
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** TRACE and TRACK echo a request with its cookies, no service needs them: always 405 (review of 03.12.2026, H2). */
class TraceMethodTest {
    @Test
    fun traceAndTrackNeverReachABackend(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(
                """{ "admin": { "port": ADMIN_PORT }, "backends": [ { "name": "app", "address": "127.0.0.1:${backend.port}" } ],
                  "domains": [ { "names": ["a.test"], "routes": [ { "path": "/", "target": { "type": "backend", "backend": "app" } } ] } ] }""",
            ).use { h ->
                repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
                listOf("TRACE", "TRACK").forEach { method ->
                    val response = h.https("a.test", "/echo", method = method, headers = listOf("Cookie" to "session=abc"))
                    assertEquals(405, response.status, method)
                    assertTrue("method=" !in response.text, "$method never reaches the backend")
                    assertTrue(response.header("Allow").orEmpty().contains("GET"), "405 names the allowed methods")
                }
                assertEquals(200, h.https("a.test", "/echo").status, "Other methods pass")
            }
        }
    }

    @Test
    fun aProfileCannotAllowThem(): Unit {
        val config = KovexyConfig(accessProfiles = listOf(AccessProfile("p", allowedMethods = listOf("GET", "TRACE"))))
        assertTrue(validateConfig(config).any { "TRACE" in it && "always refused" in it }, validateConfig(config).toString())
    }
}
