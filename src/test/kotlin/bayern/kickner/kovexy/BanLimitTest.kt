package bayern.kickner.kovexy

import bayern.kickner.kovexy.access.BanStore
import bayern.kickner.kovexy.audit.SecurityEvents
import bayern.kickner.kovexy.notify.EventSink
import bayern.kickner.kovexy.stats.BanTable
import bayern.kickner.kovexy.stats.Storage
import org.jetbrains.exposed.v1.jdbc.batchInsert
import org.jetbrains.exposed.v1.jdbc.selectAll
import java.io.File
import java.net.InetAddress
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.hours

/**
 * Bans have an upper bound. Before 07.12.2026 every new address (IPv6 per /64) added one without a limit, and a start
 * loaded every stored row, expired ones too, before the proxy ports opened (audit run 3, F12 and N2).
 */
class BanLimitTest {
    private fun withStorage(block: (Storage) -> Unit) {
        val dir = Files.createTempDirectory("kovexy-bans").toFile()
        try {
            block(Storage(File(dir, "kovexy.db")))
        } finally {
            dir.deleteRecursively()
        }
    }

    private fun v6(i: Int) = InetAddress.getByName("2001:db8:${i.toString(16)}::1")

    @Test
    fun aFullBanListTakesNoNewBan(): Unit = withStorage { storage ->
        val bans = BanStore(storage, EventSink { }, SecurityEvents(storage), maxBans = 50)
        repeat(50) { assertTrue(bans.ban(v6(it), 1.hours, "trap", "a.test")) }
        assertFalse(bans.ban(v6(50), 1.hours, "trap", "a.test"), "the 51st address is not banned")
        assertEquals(50, bans.count)
        assertTrue(bans.ban(v6(3), 1.hours, "trap", "a.test"), "an address already banned is extended")
    }

    @Test
    fun aStartLoadsOnlyActiveBansAndDropsExpiredRows(): Unit = withStorage { storage ->
        val now = System.currentTimeMillis()
        storage.tx {
            BanTable.batchInsert(0 until 1000) { i ->
                this[BanTable.key] = "10.0.${i / 256}.${i % 256}"
                this[BanTable.reason] = "trap"
                this[BanTable.domain] = "a.test"
                this[BanTable.createdAt] = now - 7_200_000
                this[BanTable.expiresAt] = now - 3_600_000
            }
            BanTable.batchInsert(0 until 3) { i ->
                this[BanTable.key] = "192.0.2.$i"
                this[BanTable.reason] = "trap"
                this[BanTable.domain] = "a.test"
                this[BanTable.createdAt] = now
                this[BanTable.expiresAt] = now + 3_600_000
            }
        }
        val bans = BanStore(storage, EventSink { }, SecurityEvents(storage))
        assertEquals(3, bans.count)
        assertEquals(3L, storage.tx { BanTable.selectAll().count() }, "expired rows are deleted before loading")
    }

    @Test
    fun aStartLoadsAtMostTheLimit(): Unit = withStorage { storage ->
        val now = System.currentTimeMillis()
        storage.tx {
            BanTable.batchInsert(0 until 80) { i ->
                this[BanTable.key] = "10.1.0.$i"
                this[BanTable.reason] = "trap"
                this[BanTable.domain] = "a.test"
                this[BanTable.createdAt] = now - i
                this[BanTable.expiresAt] = now + 3_600_000
            }
        }
        val bans = BanStore(storage, EventSink { }, SecurityEvents(storage), maxBans = 50)
        assertEquals(50, bans.count)
        assertEquals("10.1.0.0", bans.list(1).single().key, "the newest are kept")
    }
}
