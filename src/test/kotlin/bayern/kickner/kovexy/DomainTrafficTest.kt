package bayern.kickner.kovexy

import bayern.kickner.kovexy.stats.AccessLog
import bayern.kickner.kovexy.stats.AccessRecord
import bayern.kickner.kovexy.stats.DomainTraffic
import bayern.kickner.kovexy.stats.Storage
import bayern.kickner.kovexy.stats.trafficSince
import kotlinx.coroutines.runBlocking
import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals

/** The 24 hour counts of the domain card on the status page, summed per domain in SQLite. */
class DomainTrafficTest {
    private val hour = 3_600_000L

    private fun record(time: Long, domain: String, backend: String) = AccessRecord(
        time = time, clientIp = "203.0.113.1", method = "GET", host = domain, path = "/", status = 200, bytesIn = 0,
        bytesOut = 0, durationMs = 1, domain = domain, route = "/", backend = backend, userAgent = "UA", reason = "",
    )

    @Test
    fun countsTheCurrentHourAnd23HoursBefore(): Unit = runBlocking {
        val dir = Files.createTempDirectory("kovexy-traffic").toFile()
        try {
            val storage = Storage(File(dir, "kovexy.db"))
            val log = AccessLog(storage)
            val now = System.currentTimeMillis()
            listOf(
                record(now - 25 * hour, "a.test", "app"),
                record(now - 23 * hour, "a.test", "app"),
                record(now, "a.test", ""),
                record(now, "b.test", "app"),
            ).forEach(log::record)
            log.flush()
            val traffic = storage.trafficSince(log.hourStart(now) - 23 * hour)
            assertEquals(DomainTraffic(requests = 2, forwarded = 1), traffic["a.test"], "25 hours ago is out, 23 hours ago is in")
            assertEquals(DomainTraffic(requests = 1, forwarded = 1), traffic["b.test"])
            assertEquals(null, traffic["c.test"])
        } finally {
            dir.deleteRecursively()
        }
    }
}
