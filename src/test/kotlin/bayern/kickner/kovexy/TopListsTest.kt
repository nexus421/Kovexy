package bayern.kickner.kovexy

import bayern.kickner.kovexy.stats.AccessLog
import bayern.kickner.kovexy.stats.AccessRecord
import bayern.kickner.kovexy.stats.StatsTopTable
import bayern.kickner.kovexy.stats.Storage
import bayern.kickner.kovexy.stats.TopKind
import bayern.kickner.kovexy.stats.topLists
import kotlinx.coroutines.runBlocking
import org.jetbrains.exposed.v1.jdbc.batchInsert
import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals

/**
 * The top lists of a range are summed in SQLite, only the top entries reach the heap. Before 07.12.2026 every stored
 * key of the range was loaded first, a year of full lists took about 120 MB per domain for one page view (audit run
 * 3, F17).
 */
class TopListsTest {
    private fun withStorage(block: (Storage) -> Unit) {
        val dir = Files.createTempDirectory("kovexy-top").toFile()
        try {
            block(Storage(File(dir, "kovexy.db")))
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun theTopEntriesAreSummedOverDaysAndDomains(): Unit = withStorage { storage ->
        // 30 days, 2 domains, 100 paths per day: /p<n> counts n on every day and domain
        storage.tx {
            StatsTopTable.batchInsert((0 until 30).flatMap { day -> listOf("a.test", "b.test").flatMap { d -> (1..100).map { Triple(day, d, it) } } }) { (day, d, n) ->
                this[StatsTopTable.domain] = d
                this[StatsTopTable.day] = day * 86_400_000L
                this[StatsTopTable.kind] = TopKind.PATH.name
                this[StatsTopTable.key] = "/p$n"
                this[StatsTopTable.count] = n.toLong()
            }
        }
        val all = storage.topLists(0, null).getValue(TopKind.PATH)
        assertEquals((100 downTo 91).map { "/p$it" to it * 60L }, all)
        val one = storage.topLists(10 * 86_400_000L, "a.test", limit = 3).getValue(TopKind.PATH)
        assertEquals(listOf("/p100" to 2000L, "/p99" to 1980L, "/p98" to 1960L), one, "20 days of one domain")
        assertEquals(null, storage.topLists(0, null)[TopKind.METHOD], "a kind without entries is missing")
    }

    @Test
    fun aMethodKeyIsCutTo16Characters(): Unit = withStorage { storage ->
        val log = AccessLog(storage)
        val now = System.currentTimeMillis()
        log.record(AccessRecord(time = now, clientIp = "10.0.0.1", method = "M".repeat(512), host = "a.test", path = "/", status = 405, bytesIn = 0,
            bytesOut = 0, durationMs = 1, domain = "a.test", route = "/", backend = "", userAgent = "UA", reason = ""))
        runBlocking { log.flush() }
        assertEquals("M".repeat(16), storage.topLists(0, null).getValue(TopKind.METHOD).single().first, "like the access log")
    }
}
