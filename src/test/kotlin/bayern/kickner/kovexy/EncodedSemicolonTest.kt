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
 * An encoded `;`, `/` or `\` in the path gets 400. Backends read them in different ways, so no reading of Kovexy is
 * safe: `/public/..%3B/../x` could be checked as `/public/x` (no login needed) while the backend resolves it to `/x`.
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
    fun aBasicAuthExceptionCannotBeWidenedWithAnEncodedSemicolon(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(
                """{ "admin": { "port": ADMIN_PORT }, "backends": [ { "name": "app", "address": "127.0.0.1:${backend.port}" } ],
                  "accessProfiles": [ { "name": "login", "basicAuth": { "users": [ { "name": "u", "hash": "${hashBcrypt("pw", 4)}" } ],
                    "exceptions": [ { "pathPrefix": "/public" } ] } } ],
                  "domains": [ { "name": "a.test", "access": "login", "target": { "type": "backend", "backend": "app" } } ] }""",
            ).use { h ->
                repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
                assertEquals(401, h.https("a.test", "/x").status)
                listOf("/public/..%3B/../x", "/public/%2E%2E%3b/../x", "/public/.%3B/../x", "/public%3bx", "/public%5C..%5Cx").forEach {
                    assertEquals(400, h.https("a.test", it).status, it)
                }
                assertEquals(200, h.https("a.test", "/public/x").status, "The exception still reaches the backend")
            }
        }
    }
}
