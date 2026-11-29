package bayern.kickner.kovexy

import bayern.kickner.klogger.KLogger
import bayern.kickner.klogger.staticLog
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.util.concurrent.TimeUnit
import kotlin.time.Duration
import kotlin.time.Duration.Companion.microseconds
import kotlin.time.Duration.Companion.seconds

private const val TAG = "Watchdog"

/** Time one probe of Kovexy's own loopback port may take. */
val WATCHDOG_PROBE_TIMEOUT = 5.seconds

/**
 * The systemd watchdog (`WatchdogSec` in the unit). systemd sets `WATCHDOG_USEC` (and `WATCHDOG_PID`) for the
 * service, Kovexy then reports `WATCHDOG=1` three times per timeout through `systemd-notify`, but only after [probe]
 * got an answer. A Kovexy that hangs, runs out of threads or is stuck in garbage collection stops reporting and
 * systemd kills and restarts it (decided on 29.11.2026). Without `WATCHDOG_USEC` (devRun, tests, no systemd)
 * nothing runs.
 *
 * @param env The environment, `WATCHDOG_USEC` and `WATCHDOG_PID` are read.
 * @param pid The own process id, a watchdog meant for another process is ignored.
 * @param probe Asks Kovexy whether it answers requests.
 * @param notify Sends the report, [systemdNotify] by default.
 */
class Watchdog(
    env: Map<String, String> = System.getenv(),
    pid: Long = ProcessHandle.current().pid(),
    private val probe: suspend () -> Boolean,
    private val notify: suspend () -> Boolean = ::systemdNotify,
) {
    /** Time between two reports, a third of the timeout, `null` when systemd watches nothing. */
    val interval: Duration? = run {
        val timeout = env["WATCHDOG_USEC"]?.toLongOrNull()?.takeIf { it > 0 } ?: return@run null
        val owner = env["WATCHDOG_PID"]?.toLongOrNull()
        if (owner != null && owner != pid) return@run null
        (timeout / 3).microseconds
    }

    /**
     * Starts reporting in [scope].
     *
     * @return the job, `null` when systemd watches nothing.
     */
    fun start(scope: CoroutineScope): Job? {
        val every = interval ?: return null
        staticLog(KLogger.Level.INFO, TAG) { "systemd watchdog on, Kovexy reports every $every while it answers its own probe" }
        return scope.launch(Dispatchers.IO) {
            var answered = true
            var reported = true
            while (isActive) {
                val alive = runCatching { probe() }.getOrDefault(false)
                if (alive != answered) {
                    if (alive) staticLog(KLogger.Level.INFO, TAG) { "Kovexy answers its own probe again" }
                    else staticLog(KLogger.Level.ERROR, TAG) { "Kovexy does not answer its own probe, systemd restarts it if this lasts" }
                    answered = alive
                }
                if (alive) {
                    val sent = runCatching { notify() }.getOrDefault(false)
                    if (sent.not() && reported) staticLog(KLogger.Level.WARN, TAG) { "systemd-notify failed, systemd will restart Kovexy when the watchdog runs out" }
                    reported = sent
                }
                delay(every)
            }
        }
    }
}

/**
 * Sends `WATCHDOG=1` to systemd through `systemd-notify`. Java cannot write to the datagram socket in
 * `NOTIFY_SOCKET` without native code, the unit allows reports from other processes of the service (`NotifyAccess=all`).
 * `systemd-notify` waits until systemd has read the report, so systemd can still tell which service it came from.
 *
 * @return whether `systemd-notify` succeeded.
 */
fun systemdNotify(): Boolean = runCatching {
    val process = ProcessBuilder("systemd-notify", "WATCHDOG=1")
        .redirectErrorStream(true)
        .redirectOutput(ProcessBuilder.Redirect.DISCARD)
        .start()
    if (process.waitFor(WATCHDOG_PROBE_TIMEOUT.inWholeMilliseconds, TimeUnit.MILLISECONDS).not()) {
        process.destroyForcibly()
        false
    } else process.exitValue() == 0
}.getOrDefault(false)

/**
 * Sends `GET /` to Kovexy's probe port on loopback and expects `200`. Blocking, for [Dispatchers.IO].
 *
 * @param port The probe port.
 * @param timeout Time for connecting and for the answer.
 */
fun probeLoopback(port: Int, timeout: Duration): Boolean = runCatching {
    Socket().use { socket ->
        val millis = timeout.inWholeMilliseconds.toInt()
        socket.connect(InetSocketAddress(InetAddress.getLoopbackAddress(), port), millis)
        socket.soTimeout = millis
        socket.getOutputStream().apply {
            write("GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".toByteArray(Charsets.ISO_8859_1))
            flush()
        }
        socket.getInputStream().bufferedReader(Charsets.ISO_8859_1).readLine()?.startsWith("HTTP/1.1 200") == true
    }
}.getOrDefault(false)
