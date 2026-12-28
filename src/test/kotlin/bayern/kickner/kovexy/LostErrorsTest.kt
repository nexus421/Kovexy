package bayern.kickner.kovexy

import bayern.kickner.klogger.KLogger
import bayern.kickner.kovexy.access.BanStore
import bayern.kickner.kovexy.audit.SecurityEvents
import bayern.kickner.kovexy.notify.EventSink
import bayern.kickner.kovexy.stats.BanTable
import bayern.kickner.kovexy.stats.Storage
import org.jetbrains.exposed.v1.jdbc.selectAll
import java.net.InetAddress
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.hours

/** Failures the admin has to see must reach the log and not end in a dropped `runCatching`. */
class LostErrorsTest {
    private val logs = CopyOnWriteArrayList<String>()
    private val dir = Files.createTempDirectory("kovexy-lost").toFile()

    @BeforeTest
    fun captureLogs() {
        KLogger.configure { logToCustom(KLogger.Level.DEBUG) { level, _, message -> logs += "$level $message" } }
    }

    @AfterTest
    fun tearDown() {
        KLogger.configure { }
        dir.deleteRecursively()
    }

    /** Without the log line the ban comes back after a restart and nobody knows why. */
    @Test
    fun aLiftedBanThatStaysInTheDatabaseIsLogged() {
        val storage = Storage(dir.resolve("kovexy.db"))
        val bans = BanStore(storage, EventSink { }, SecurityEvents(storage))
        val address = InetAddress.getByName("203.0.113.9")
        assertTrue(bans.ban(address, 1.hours, "test", "a.test"))
        waitFor { storage.tx { BanTable.selectAll().count() } == 1L }
        storage.tx { exec("CREATE TRIGGER no_delete BEFORE DELETE ON bans BEGIN SELECT RAISE(ABORT, 'disk is broken'); END") }

        assertTrue(bans.lift("203.0.113.9"))
        waitFor { logs.any { "203.0.113.9 from the database" in it && "disk is broken" in it } }
        assertTrue(logs.any { it.startsWith("ERROR") && "203.0.113.9 from the database" in it }, "$logs")
    }

    private fun waitFor(condition: () -> Boolean) {
        repeat(100) {
            if (condition()) return
            Thread.sleep(50)
        }
    }
}
