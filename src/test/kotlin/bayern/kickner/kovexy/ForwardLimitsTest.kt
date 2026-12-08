package bayern.kickner.kovexy

import bayern.kickner.kovexy.proxy.MAX_FORWARDS_PER_ADDRESS
import bayern.kickner.kovexy.proxy.MAX_FORWARDS_TOTAL
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import java.util.concurrent.Executors
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Requests forwarded at once are bounded per visitor address and in total: each one can hold a response the visitor
 * does not read, and a few addresses at their own limit would fill the heap. Above a limit the request gets 503, a
 * finished forward gives its place back.
 */
class ForwardLimitsTest {
    private fun config(backend: Int) = """
        { "admin": { "port": ADMIN_PORT }, "trustedProxies": ["127.0.0.1/32"],
          "backends": [ { "name": "app", "address": "127.0.0.1:$backend" } ],
          "domains": [ { "name": "a.test", "routes": [ { "path": "/", "target": { "type": "backend", "backend": "app" } } ] } ] }
    """.trimIndent()

    /** The statuses of [perVisitor] requests from each of [visitors] that wait [ms] at the backend, all at once. */
    private fun Harness.atOnce(visitors: List<String>, perVisitor: Int, ms: Int): List<Int> {
        val all = visitors.flatMap { visitor -> List(perVisitor) { visitor } }
        val pool = Executors.newFixedThreadPool(all.size)
        try {
            return all.map { visitor -> pool.submit<Int> { https("a.test", "/slow/$ms", headers = listOf("X-Forwarded-For" to visitor)).status } }.map { it.get() }
        } finally {
            pool.shutdown()
        }
    }

    @Test
    fun forwardsAreBoundedInTotal(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(config(backend.port)).use { h ->
                repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
                // Three addresses below their own limit, together above the total
                val visitors = listOf("203.0.113.1", "203.0.113.2", "203.0.113.3")
                val perVisitor = 60
                assertTrue(perVisitor <= MAX_FORWARDS_PER_ADDRESS && visitors.size * perVisitor > MAX_FORWARDS_TOTAL)
                val statuses = h.atOnce(visitors, perVisitor, 5000)
                assertEquals(MAX_FORWARDS_TOTAL, statuses.count { it == 200 }, statuses.groupingBy { it }.eachCount().toString())
                assertEquals(visitors.size * perVisitor - MAX_FORWARDS_TOTAL, statuses.count { it == 503 })

                // Every place is given back: the full total works again
                val again = h.atOnce(listOf("198.51.100.1", "198.51.100.2", "198.51.100.3"), MAX_FORWARDS_TOTAL / 3, 500)
                assertTrue(again.all { it == 200 }, again.groupingBy { it }.eachCount().toString())
            }
        }
    }

    @Test
    fun loopbackCountsInTotalButHasNoLimitOfItsOwn(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(config(backend.port)).use { h ->
                repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
                // Loopback (an SSH tunnel, a local tool) is not bound to the limit of one address
                val local = h.atOnce(listOf("127.0.0.1"), MAX_FORWARDS_PER_ADDRESS + 10, 3000)
                assertTrue(local.all { it == 200 }, local.groupingBy { it }.eachCount().toString())
                // But it takes places of the total like everybody else
                val background = Executors.newSingleThreadExecutor()
                try {
                    val held = background.submit<List<Int>> { h.atOnce(listOf("127.0.0.1"), MAX_FORWARDS_TOTAL, 5000) }
                    delay(2000)
                    assertEquals(503, h.https("a.test", "/slow/10", headers = listOf("X-Forwarded-For" to "203.0.113.9")).status, "the total is full")
                    assertTrue(held.get().all { it == 200 }, held.get().groupingBy { it }.eachCount().toString())
                } finally {
                    background.shutdown()
                }
            }
        }
    }
}
