package bayern.kickner.kovexy

import bayern.kickner.kovexy.stats.AccessRecord
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import java.net.Socket
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.time.Duration.Companion.seconds

/**
 * A request body that cannot be read is answered, not taken for a visitor who left. Otherwise a broken chunked body
 * gets an empty `200 OK` from Jetty and the access log says 499 "client gone", so a client could believe its upload
 * had arrived.
 */
class BadRequestBodyTest {
    private lateinit var backend: TestBackend
    private lateinit var harness: Harness

    @BeforeTest
    fun setUp() {
        backend = TestBackend()
        harness = Harness(
            """
            {
              "admin": { "port": ADMIN_PORT },
              "backends": [ { "name": "app", "address": "127.0.0.1:${backend.port}" } ],
              "domains": [ { "name": "a.test", "target": { "type": "backend", "backend": "app" } } ]
            }
            """.trimIndent(),
        )
        runBlocking {
            repeat(100) {
                if (harness.kovexy.keyManager.certificateOf("a.test") != null) return@runBlocking
                delay(50)
            }
            error("No certificate for a.test")
        }
    }

    @AfterTest
    fun tearDown() {
        harness.close()
        backend.close()
    }

    private fun open(): SSLSocket = (trustAllContext.socketFactory.createSocket(Socket("127.0.0.1", harness.ports.https), "a.test", harness.ports.https, true) as SSLSocket).apply {
        sslParameters = sslParameters.apply { serverNames = listOf(SNIHostName("a.test")) }
        soTimeout = 15_000
    }

    /** The status line the visitor gets for [request]. */
    private fun statusLine(request: String): String = open().use { socket ->
        socket.outputStream.write(request.toByteArray())
        socket.outputStream.flush()
        socket.inputStream.bufferedReader(Charsets.ISO_8859_1).readLine().orEmpty()
    }

    /** The newest access log entry for `/upload`, waits until there are [count] of them. */
    private suspend fun latestUpload(count: Int): AccessRecord {
        repeat(50) {
            harness.kovexy.accessLog.flush()
            val uploads = harness.kovexy.accessLog.latest(domain = "a.test").filter { it.path == "/upload" }
            if (uploads.size >= count) return uploads.first()
            delay(100)
        }
        error("Fewer than $count access log entries for /upload")
    }

    @Test
    fun aBrokenChunkedBodyGets400(): Unit = runBlocking {
        // /upload reads the whole body, a backend that answers before reading it would hide the error
        listOf("zz", "ffffffffffffffff1").forEachIndexed { i, size ->
            val status = statusLine("POST /upload HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n$size\r\nabc\r\n0\r\n\r\n")
            assertEquals("HTTP/1.1 400 Bad Request", status, "chunk size $size")
            val record = latestUpload(i + 1)
            assertEquals(400, record.status)
            assertEquals("bad request body", record.reason)
        }
    }

    @Test
    fun aBodyThatBreaksAfterAGoodChunkIsNeverTakenAsComplete() {
        // The error arrives while the good chunk is on its way to the backend. Whether the next read meets it before or
        // after the channel closed is a matter of timing, so one request alone would prove nothing
        val good = "a".repeat(8000)
        val request = "POST /upload HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n${good.length.toString(16)}\r\n$good\r\nzz\r\nabc\r\n0\r\n\r\n"
        val answers = List(50) { statusLine(request) }.groupingBy { it }.eachCount()
        assertEquals(mapOf("HTTP/1.1 400 Bad Request" to 50), answers)
    }

    /**
     * Nothing more comes, but the connection stays: a phone that lost its network. It must never read a 200 for a file that
     * did not arrive. The limit counts live and has nothing to do with the uploads before.
     */
    @Test
    fun aStalledUploadGets408(): Unit = runBlocking {
        val whole = "a".repeat(2_000_000)
        assertEquals("HTTP/1.1 200 OK", statusLine("POST /upload HTTP/1.1\r\nHost: a.test\r\nContent-Length: ${whole.length}\r\nConnection: close\r\n\r\n$whole"))
        harness.kovexy.configStore.update { it.copy(limits = it.limits.copy(clientIdleTimeout = 2.seconds)) }
        val status = statusLine("POST /upload HTTP/1.1\r\nHost: a.test\r\nContent-Length: 1000000\r\n\r\nabc")
        assertEquals("HTTP/1.1 408 Request Timeout", status)
        val record = latestUpload(2)
        assertEquals(408, record.status)
        assertEquals("upload too slow", record.reason)
    }
}
