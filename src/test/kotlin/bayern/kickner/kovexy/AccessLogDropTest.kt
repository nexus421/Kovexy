package bayern.kickner.kovexy

import bayern.kickner.kovexy.stats.AccessLog
import bayern.kickner.kovexy.stats.AccessRecord
import bayern.kickner.kovexy.stats.BatchQueue
import bayern.kickner.kovexy.stats.Storage
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.test.StandardTestDispatcher
import kotlinx.coroutines.test.TestCoroutineScheduler
import kotlinx.coroutines.withTimeout
import kotlinx.coroutines.withTimeoutOrNull
import java.io.File
import java.nio.file.Files
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * The queue in front of the database ([BatchQueue], used by [AccessLog] and the security events). Every record that is
 * lost is counted (shown in the footer of the status page), and records are only lost when the queue is really full
 * or writing fails.
 */
class AccessLogDropTest {
    private fun record(path: String) = AccessRecord(
        time = System.currentTimeMillis(), clientIp = "203.0.113.1", method = "GET", host = "a.test", path = path, status = 200,
        bytesIn = 0, bytesOut = 0, durationMs = 1, domain = "a.test", backend = "127.0.0.1:1", userAgent = "UA", reason = "",
    )

    private fun newStorage() = Storage(File(Files.createTempDirectory("kovexy-drop").toFile(), "kovexy.db"))

    private fun Storage.rows(): Int = tx { exec("SELECT COUNT(*) FROM access_log") { rs -> rs.next(); rs.getInt(1) } }!!

    /** Routes are gone, so a new database has no column for them. The access log writes into it. */
    @Test
    fun aNewDatabaseHasNoRouteColumn(): Unit = runBlocking {
        val storage = newStorage()
        val columns = storage.tx { exec("PRAGMA table_info(access_log)") { rs -> buildList { while (rs.next()) add(rs.getString("name")) } } }!!
        assertTrue("location" !in columns && "route" !in columns, columns.toString())
        val log = AccessLog(storage)
        val scope = CoroutineScope(SupervisorJob())
        try {
            log.start(scope)
            log.record(record("/x"))
            log.flush()
            withTimeout(5000) { while (storage.rows() < 1) delay(20) }
            assertEquals("/x", log.latest().single().path)
        } finally {
            scope.cancel()
        }
    }

    /**
     * Claim A: with the old `Channel(20_000, DROP_LATEST)` a full channel dropped the record while `trySend` still
     * reported success, so a real overflow was never counted.
     */
    @Test
    fun overflowWhileTheDatabaseIsBusyIsCounted(): Unit = runBlocking {
        val storage = newStorage()
        val log = AccessLog(storage)
        val scope = CoroutineScope(SupervisorJob())
        try {
            // The database is busy: the writer takes at most one batch (1000) and then waits for the lock
            storage.writeLock.lock()
            log.start(scope)
            val sent = 25_000
            repeat(sent) { log.record(record("/r$it")) }
            storage.writeLock.unlock()
            log.flush()
            // Once the sentinel is written, every record the writer had taken before is written too
            log.record(record("/sentinel"))
            withTimeout(15_000) { while (log.latest(search = "/sentinel", limit = 1).isEmpty()) delay(50) }
            val written = storage.rows() - 1
            val lost = sent - written
            assertTrue(lost >= sent - 20_000 - 1000, "Precondition: the queue overflowed, $written of $sent records were written")
            assertEquals(lost.toLong(), log.dropped.get(), "$lost of $sent records were lost, every one of them must be counted as dropped")
        } finally {
            scope.cancel()
        }
    }

    /**
     * Claim B, on the real [AccessLog]: with the old `withTimeoutOrNull { receive() }` a record handed to the writer was
     * lost when the timeout cancelled that `receive()` before it ran on its thread (prompt cancellation), and counted
     * as dropped although the queue held one record.
     *
     * The window between the hand over and the resumption is normally microseconds. Here every `Dispatchers.IO` thread
     * is busy, so the resumption of the writer waits until the timeout has fired.
     */
    @Test
    fun recordArrivingAsTheFlushTimeoutFiresIsNotLost(): Unit = runBlocking {
        val storage = newStorage()
        val log = AccessLog(storage)
        val scope = CoroutineScope(SupervisorJob())
        val release = CountDownLatch(1)
        try {
            log.start(scope)
            // The writer takes it and waits up to FLUSH_MILLIS (1 s) for more in withTimeoutOrNull
            log.record(record("/first"))
            Thread.sleep(150)
            val ioThreads = System.getProperty("kotlinx.coroutines.io.parallelism")?.toIntOrNull()
                ?: maxOf(64, Runtime.getRuntime().availableProcessors())
            repeat(ioThreads) { scope.launch(Dispatchers.IO) { release.await() } }
            val probe = CountDownLatch(1)
            scope.launch(Dispatchers.IO) { probe.countDown() }
            assertFalse(probe.await(200, TimeUnit.MILLISECONDS), "Precondition: every Dispatchers.IO thread is busy")
            // Handed to the waiting receive(), its resumption waits for a Dispatchers.IO thread
            log.record(record("/second"))
            // The 1 s timeout fires meanwhile (on the DefaultExecutor thread) and cancels the receive()
            Thread.sleep(1300)
            release.countDown()
            withTimeout(5_000) { while (log.latest(search = "/first", limit = 1).isEmpty()) delay(50) }
            // A correct writer may write /second in a later batch, give it time for that
            withTimeoutOrNull(3_000) { while (log.latest(search = "/second", limit = 1).isEmpty()) delay(50) }
            val written = log.latest().map { it.path }.reversed()
            assertEquals("written=[/first, /second] dropped=0", "written=$written dropped=${log.dropped.get()}")
        } finally {
            release.countDown()
            scope.cancel()
        }
    }

    /**
     * Claim B, deterministic: [BatchQueue] on a test dispatcher. The time of the batch is up, then an item is handed to
     * the waiting writer, then both run in that order. That is the order a busy or slow thread pool produces too.
     */
    @Test
    @OptIn(kotlinx.coroutines.ExperimentalCoroutinesApi::class)
    fun itemReceivedAsTheBatchTimeEndsIsNotLost(): Unit = runBlocking {
        val scheduler = TestCoroutineScheduler()
        val written = mutableListOf<String>()
        val queue = BatchQueue<String>(20_000, 1000, 1000L, "test") { written += it }
        val scope = CoroutineScope(SupervisorJob())
        try {
            queue.start(scope, StandardTestDispatcher(scheduler))
            queue.offer("first")
            scheduler.runCurrent() // the writer takes "first" and waits up to 1 s for more
            scheduler.advanceTimeBy(1000) // the time is up now but that has not run
            queue.offer("second") // handed to the waiting writer
            scheduler.runCurrent()
            scheduler.advanceUntilIdle()
            assertEquals("written=[first, second] dropped=0", "written=$written dropped=${queue.dropped.get()}")
        } finally {
            scope.cancel()
        }
    }

    /** On the shutdown, [BatchQueue.close] writes what is queued and the batch the writer holds. */
    @Test
    fun closeWritesEverything(): Unit = runBlocking {
        val written = mutableListOf<Int>()
        val queue = BatchQueue<Int>(100, 1000, 60_000L, "test") { synchronized(written) { written += it } }
        val scope = CoroutineScope(SupervisorJob())
        try {
            queue.start(scope)
            repeat(5) { queue.offer(it) }
            delay(100) // the writer holds a partial batch and waits up to a minute for more
            queue.close()
            assertEquals(listOf(0, 1, 2, 3, 4), synchronized(written) { written.toList() })
        } finally {
            scope.cancel()
        }
    }

    /** A batch whose write fails is counted as failed, not as dropped. */
    @Test
    fun failedWritesAreCounted(): Unit = runBlocking {
        val queue = BatchQueue<Int>(100, 1000, 1000L, "test") { error("disk full") }
        repeat(3) { queue.offer(it) }
        queue.flush()
        assertEquals("failed=3 dropped=0", "failed=${queue.failed.get()} dropped=${queue.dropped.get()}")
    }
}
