package bayern.kickner.kovexy

import bayern.kickner.kovexy.proxy.refererWithoutQuery
import bayern.kickner.kovexy.stats.AccessLog
import bayern.kickner.kovexy.stats.AccessRecord
import bayern.kickner.kovexy.stats.Storage
import bayern.kickner.kovexy.stats.TOP_LIST_SIZE
import bayern.kickner.kovexy.stats.TopKind
import bayern.kickner.kovexy.stats.histogramQuantile
import bayern.kickner.kovexy.stats.latencyBucket
import bayern.kickner.kovexy.stats.latencyHistograms
import bayern.kickner.kovexy.stats.topLists
import io.ktor.websocket.close
import kotlinx.coroutines.runBlocking
import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Extended statistics. */
class StatisticsPhase3Test {
    @Test
    fun topListsKeepTheHeavyHittersAndPercentilesWork(): Unit = runBlocking {
        val dir = Files.createTempDirectory("kovexy-stats").toFile()
        val storage = Storage(File(dir, "kovexy.db"))
        val log = AccessLog(storage)
        val now = System.currentTimeMillis()
        fun record(ip: String, duration: Long, status: Int = 200, reason: String = "") = log.record(
            AccessRecord(time = now, clientIp = ip, method = "GET", host = "a.test", path = "/p", status = status, bytesIn = 0, bytesOut = 0,
                durationMs = duration, domain = "a.test", route = "/", backend = "127.0.0.1:1", userAgent = "UA", reason = reason,
                referer = "https://ref.test/page", country = "DE")
        )
        repeat(TOP_LIST_SIZE + 50) { record("10.0.${it / 250}.${it % 250}", 5) }
        log.flush()
        repeat(500) { record("203.0.113.9", if (it < 450) 10 else 900, if (it % 100 == 0) 403 else 200, if (it % 100 == 0) "blocked list" else "") }
        log.flush()
        val tops = storage.topLists(log.dayStart(now), "a.test")
        assertEquals("203.0.113.9", tops.getValue(TopKind.IP).first().first, "A late heavy hitter still tops the full list")
        assertTrue(tops.getValue(TopKind.IP).first().second >= 500, "Space saving never counts too little")
        assertEquals("DE", tops.getValue(TopKind.COUNTRY).first().first)
        assertEquals("https://ref.test/page", tops.getValue(TopKind.REFERER).first().first)
        assertEquals(5L, tops.getValue(TopKind.BLOCK_REASON).first().second)
        val stored = storage.tx { exec("SELECT COUNT(*) FROM stats_top WHERE kind = 'IP'") { rs -> rs.next(); rs.getInt(1) } }
        assertEquals(TOP_LIST_SIZE, stored, "At most $TOP_LIST_SIZE entries per list and day")

        val histogram = storage.latencyHistograms(0, "a.test").values.single()
        assertEquals(10L, histogramQuantile(histogram, 0.5), "Median in the 10 ms bucket")
        assertEquals(1000L, histogramQuantile(histogram, 0.99), "99th percentile in the 1 s bucket")
        assertEquals(0, latencyBucket(0))
        val slow = LongArray(bayern.kickner.kovexy.stats.LATENCY_BOUNDS.size + 1).also { it[it.size - 1] = 3 }
        assertEquals("> 60 s", bayern.kickner.kovexy.stats.formatLatencyBound(histogramQuantile(slow, 0.5)))
        assertEquals("≤ 150 ms", bayern.kickner.kovexy.stats.formatLatencyBound(150))
        assertEquals("≤ 1.5 s", bayern.kickner.kovexy.stats.formatLatencyBound(1500))
        assertEquals("≤ 2 s", bayern.kickner.kovexy.stats.formatLatencyBound(2000))
        assertNull(histogramQuantile(LongArray(5), 0.5))

        log.applyRetention(kotlin.time.Duration.ZERO, kotlin.time.Duration.ZERO, now + 2 * 86_400_000L)
        assertTrue(storage.topLists(0, null)[TopKind.IP].isNullOrEmpty(), "Top IPs go with the access log")
        assertFalse(storage.topLists(0, null)[TopKind.PATH].isNullOrEmpty(), "Other lists stay")
        dir.deleteRecursively()
    }

    @Test
    fun ipv6VisitorsHaveNoBrackets(): Unit = runBlocking {
        assertEquals("::1", bayern.kickner.kovexy.config.plainAddress("[::1]"))
        assertEquals("127.0.0.1", bayern.kickner.kovexy.config.plainAddress("127.0.0.1"))
        TestBackend().use { backend ->
            val config = """{ "admin": { "port": ADMIN_PORT }, "backends": [ { "name": "app", "address": "127.0.0.1:${backend.port}" } ],
                "domains": [ { "name": "a.test", "routes": [ { "path": "/", "target": { "type": "backend", "backend": "app" } } ] } ] }"""
            Harness(config).use { h ->
                val socket = runCatching { trustAllContext.socketFactory.createSocket("::1", h.ports.https) }.getOrNull() ?: return@use
                socket.use { s ->
                    s.soTimeout = 10_000
                    s.getOutputStream().write("GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n".toByteArray())
                    val text = s.getInputStream().readBytes().decodeToString()
                    assertTrue(text.contains("x-forwarded-for=0:0:0:0:0:0:0:1") || text.contains("x-forwarded-for=::1"), text)
                }
            }
        }
    }

    @Test
    fun refererLosesItsQuery() {
        assertEquals("https://a.test/x", refererWithoutQuery("https://a.test/x?token=secret#frag"))
        assertEquals("", refererWithoutQuery(null))
    }
}
