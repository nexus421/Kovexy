package bayern.kickner.kovexy

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds

/** The systemd watchdog: Kovexy reports only while it answers requests. */
class WatchdogTest {
    private val ownPid = ProcessHandle.current().pid()

    @Test
    fun offWithoutSystemd(): Unit = runBlocking {
        val watchdog = Watchdog(env = emptyMap(), pid = ownPid, probe = { true }, notify = { true })
        assertNull(watchdog.interval)
        assertNull(watchdog.start(CoroutineScope(Dispatchers.Default)))
    }

    @Test
    fun aWatchdogMeantForAnotherProcessIsIgnored(): Unit = runBlocking {
        val env = mapOf("WATCHDOG_USEC" to "30000000", "WATCHDOG_PID" to (ownPid + 1).toString())
        assertNull(Watchdog(env = env, pid = ownPid, probe = { true }, notify = { true }).interval)
    }

    @Test
    fun reportsAThirdOfTheTimeout(): Unit = runBlocking {
        val env = mapOf("WATCHDOG_USEC" to "30000000", "WATCHDOG_PID" to ownPid.toString())
        assertEquals(10.seconds, Watchdog(env = env, pid = ownPid, probe = { true }, notify = { true }).interval)
    }

    @Test
    fun reportsOnlyWhileTheProbeAnswers(): Unit = runBlocking {
        val answers = AtomicBoolean(true)
        val reports = AtomicInteger()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            val watchdog = Watchdog(env = mapOf("WATCHDOG_USEC" to "150000"), pid = ownPid, probe = { answers.get() }, notify = { reports.incrementAndGet(); true })
            assertEquals(50.milliseconds, watchdog.interval)
            watchdog.start(scope)
            delay(400)
            assertTrue(reports.get() >= 3, "Reports while the probe answers, got ${reports.get()}")

            answers.set(false)
            delay(100)
            val stopped = reports.get()
            delay(400)
            assertEquals(stopped, reports.get(), "No report while the probe fails")

            answers.set(true)
            delay(400)
            assertTrue(reports.get() > stopped, "Reports again once the probe answers")
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun aProbeThatThrowsCountsAsNoAnswer(): Unit = runBlocking {
        val reports = AtomicInteger()
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        try {
            Watchdog(env = mapOf("WATCHDOG_USEC" to "150000"), pid = ownPid, probe = { error("broken") }, notify = { reports.incrementAndGet(); true }).start(scope)
            delay(400)
            assertEquals(0, reports.get())
        } finally {
            scope.cancel()
        }
    }

    @Test
    fun theProbePortAnswersOnlyThatItIsAlive(): Unit = runBlocking {
        val probePort = Harness("""{ "admin": { "port": ADMIN_PORT } }""").use { harness ->
            val port = harness.kovexy.server.probePort
            assertTrue(port > 0)
            val answer = rawRequest(port, "localhost", "/")
            assertEquals(200, answer.status)
            assertEquals("ok", answer.text)
            // Not a second way into the admin UI
            assertEquals("ok", rawRequest(port, "localhost", "/login").text)
            assertTrue(probeLoopback(port, 2.seconds))
            port
        }
        assertFalse(probeLoopback(probePort, 2.seconds), "Nothing answers after the stop")
    }
}
