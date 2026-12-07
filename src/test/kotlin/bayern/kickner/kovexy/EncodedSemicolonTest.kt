package bayern.kickner.kovexy

import bayern.kickner.kovexy.proxy.isValidPath
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * An encoded `;`, `/` or `\` in the path gets 400. Backends read them in different ways, so no reading of Kovexy is
 * safe. Before 07.12.2026 Kovexy checked `/secret/..%3B/../x` as `/x` and the root route forwarded it, while the
 * backend resolved it to `/secret/x` (audit run 3, F1).
 */
class EncodedSemicolonTest {
    @Test
    fun anEncodedSeparatorIsRefused(): Unit {
        listOf("/admin/..%3B/../x", "/admin/%2E%2E%3b/../x", "/admin/.%3B/../x", "/admin%3Bx", "/a%2Fb", "/a%2fb", "/a%5Cb", "/a%5cb")
            .forEach { assertFalse(isValidPath(it), it) }
        assertTrue(isValidPath("/admin;x"), "A literal ; is a path parameter and stays allowed")
        assertTrue(isValidPath("/a%253Bb"), "Kovexy decodes once, %253B is no separator")
    }

    @Test
    fun aDenyRouteCannotBeSkippedWithAnEncodedSemicolon(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(
                """{ "admin": { "port": ADMIN_PORT }, "backends": [ { "name": "app", "address": "127.0.0.1:${backend.port}" } ],
                  "domains": [ { "names": ["a.test"], "routes": [
                    { "path": "/", "target": { "type": "backend", "backend": "app" } },
                    { "path": "/secret", "target": { "type": "deny", "status": 403 } } ] } ] }""",
            ).use { h ->
                repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
                assertEquals(403, h.https("a.test", "/secret/x").status)
                listOf("/secret/..%3B/../x", "/secret/%2E%2E%3b/../x", "/secret/.%3B/../x", "/secret%3bx", "/secret%5C..%5Cx").forEach {
                    assertEquals(400, h.https("a.test", it).status, it)
                }
                assertEquals(200, h.https("a.test", "/other").status, "Other paths still reach the backend")
            }
        }
    }
}
