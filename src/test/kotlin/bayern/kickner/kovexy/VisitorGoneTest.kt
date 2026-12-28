package bayern.kickner.kovexy

import bayern.kickner.klogger.KLogger
import bayern.kickner.kovexy.auth.hashPassword
import bayern.kickner.kovexy.proxy.STATUS_CLIENT_GONE
import bayern.kickner.kovexy.stats.AccessRecord
import bayern.kickner.kovexy.stats.SecurityEventTable
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.jetbrains.exposed.v1.jdbc.batchInsert
import java.io.File
import java.net.Socket
import java.net.URLEncoder
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * A visitor who closes the connection while Kovexy still writes is no error of Kovexy. It must not end up in the
 * journal as ERROR with a stack trace (seen on 21.11.2026: "Broken pipe" from downloads).
 */
class VisitorGoneTest {
    private val logs = CopyOnWriteArrayList<Triple<KLogger.Level, String, String>>()
    private val password = "test password 123"

    @BeforeTest
    fun captureLogs() {
        KLogger.configure {
            minLevel = KLogger.Level.DEBUG
            debug = true
            logToCustom(KLogger.Level.DEBUG) { level, tag, message -> logs += Triple(level, tag, message) }
        }
    }

    @AfterTest
    fun releaseLogs() {
        KLogger.configure { }
    }

    private fun errors(about: String) = logs.filter { it.first >= KLogger.Level.ERROR && about in it.third }

    private suspend fun entry(h: Harness, path: String): AccessRecord {
        repeat(100) {
            h.kovexy.accessLog.flush()
            h.kovexy.accessLog.latest().firstOrNull { it.path == path }?.let { return it }
            delay(100)
        }
        error("No access log entry for $path")
    }

    /** Opens [request] on a raw socket, reads a little, then resets the connection like a closed browser tab. */
    private fun leaveEarly(socket: Socket, request: String) {
        socket.use {
            it.soTimeout = 15_000
            it.getOutputStream().write(request.toByteArray())
            it.getOutputStream().flush()
            it.getInputStream().read(ByteArray(1000))
            it.setSoLinger(true, 0)
        }
    }

    @Test
    fun anAbortedDownloadOfKovexysOwnFileIsNoError(): Unit = runBlocking {
        Harness("""{ "admin": { "port": ADMIN_PORT } }""").use { h ->
            File(h.dataDir, "www/big.bin").writeBytes(ByteArray(30_000_000))
            val plain = Socket("127.0.0.1", h.ports.https)
            val socket = (trustAllContext.socketFactory.createSocket(plain, "unknown.test", h.ports.https, true) as SSLSocket).apply {
                sslParameters = sslParameters.apply { serverNames = listOf(SNIHostName("unknown.test")) }
            }
            leaveEarly(socket, "GET /big.bin HTTP/1.1\r\nHost: unknown.test\r\n\r\n")
            val record = entry(h, "/big.bin")
            assertEquals(STATUS_CLIENT_GONE, record.status)
            assertEquals("client gone", record.reason)
            assertEquals(emptyList(), errors("big.bin"), "A visitor who leaves is no error")
        }
    }

    @Test
    fun leavingABackupDownloadIsNoError(): Unit = runBlocking {
        Harness("""{ "admin": { "port": ADMIN_PORT, "passwordHash": "${hashPassword(password)}" } }""").use { h ->
            // Random text, so the ZIP stays far larger than what the sockets buffer
            val random = java.util.Random(1)
            fun text(length: Int) = Base64.getEncoder().encodeToString(ByteArray(length).also(random::nextBytes)).take(length)
            h.kovexy.storage.tx {
                SecurityEventTable.batchInsert(0 until 60_000) {
                    this[SecurityEventTable.time] = System.currentTimeMillis()
                    this[SecurityEventTable.type] = "TEST"
                    this[SecurityEventTable.ip] = "192.0.2.1"
                    this[SecurityEventTable.domain] = "a.test"
                    this[SecurityEventTable.detail] = text(500)
                }
            }
            val host = "127.0.0.1:${h.adminPort}"
            val form = "Content-Type: application/x-www-form-urlencoded\r\nOrigin: http://$host\r\n"
            val cookie = rawRequest(
                h.adminPort, host, "/login", method = "POST", body = ("password=" + URLEncoder.encode(password, Charsets.UTF_8)).toByteArray(),
                headers = listOf("Content-Type" to "application/x-www-form-urlencoded", "Origin" to "http://$host"),
            ).headerAll("Set-Cookie").first { it.startsWith("__Host-kovexy-session=") }.substringBefore(';')
            leaveEarly(Socket("127.0.0.1", h.adminPort), "POST /settings/backup HTTP/1.1\r\nHost: $host\r\n${form}Cookie: $cookie\r\nContent-Length: 11\r\n\r\ndatabase=on")
            repeat(100) { if (logs.none { "/settings/backup" in it.third }) delay(100) }
            assertTrue(logs.any { "/settings/backup" in it.third && "the visitor left" in it.third }, "The ended download is logged")
            assertEquals(emptyList(), errors("/settings/backup"), "A visitor who leaves a download is no error")
        }
    }
}
