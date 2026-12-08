package bayern.kickner.kovexy

import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.coroutines.runBlocking

/** A request target that is no path is refused before routing. */
class RequestTargetTest {
    /** `OPTIONS *` is no path, it is refused before routing instead of ending as a broken backend URL (502). */
    @Test
    fun requestTargetThatIsNoPathIsRefused(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness("""{ "admin": { "port": ADMIN_PORT },
                "backends": [ { "name": "b", "address": "127.0.0.1:${backend.port}" } ],
                "domains": [ { "name": "o.test", "routes": [ { "path": "/", "target": { "type": "backend", "backend": "b" } } ] } ] }""").use { h ->
                assertEquals(400, rawRequest(h.ports.https, "o.test", "*", tls = true, method = "OPTIONS").status)
                assertEquals(400, rawRequest(h.ports.http, "o.test", "*", method = "OPTIONS").status, "Not redirected to https://o.test*")
            }
        }
    }
}
