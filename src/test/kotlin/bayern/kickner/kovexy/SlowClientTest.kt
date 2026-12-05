package bayern.kickner.kovexy

import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import io.ktor.client.plugins.websocket.WebSockets
import io.ktor.client.plugins.websocket.webSocketSession
import io.ktor.client.request.header
import io.ktor.websocket.Frame
import io.ktor.websocket.readText
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.io.InputStream
import java.net.Socket
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * Visitors who send their request slowly on purpose (Slowloris) cannot hold a connection open for ever: the request
 * header must be complete within the header deadline, a request body must arrive at a minimum rate. Before 05.12.2026
 * only the idle timeout limited them, and every single byte reset it (review of 03.12.2026, S1).
 */
class SlowClientTest {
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
              "domains": [ { "names": ["a.test"], "routes": [ { "path": "/", "target": { "type": "backend", "backend": "app" } } ] } ]
            }
            """.trimIndent(),
        )
        // Short for the test, the default is HEADER_TIMEOUT
        harness.kovexy.server.headerDeadline.timeoutMillis = 2000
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
        startHandshake()
        soTimeout = 15_000
    }

    /** Milliseconds until the server closes [socket] while [send] runs every second, at most [limitMillis]. */
    private fun millisUntilClosed(socket: SSLSocket, limitMillis: Long, send: (Int) -> Unit): Long {
        val start = System.currentTimeMillis()
        var i = 0
        while (System.currentTimeMillis() - start < limitMillis) {
            val sent = runCatching { send(i++); socket.outputStream.flush() }.isSuccess
            if (sent.not()) return System.currentTimeMillis() - start
            Thread.sleep(1000)
        }
        return limitMillis
    }

    private fun readLine(input: InputStream): String = buildString {
        while (true) {
            val b = input.read()
            if (b < 0 || b == '\n'.code) break
            if (b != '\r'.code) append(b.toChar())
        }
    }

    /** Reads one answer with Content-Length from a kept-alive connection, returns its status. */
    private fun readAnswer(input: InputStream): Int {
        val status = readLine(input).split(' ')[1].toInt()
        var length = 0
        while (true) {
            val line = readLine(input)
            if (line.isEmpty()) break
            if (line.startsWith("content-length:", ignoreCase = true)) length = line.substringAfter(':').trim().toInt()
        }
        input.readNBytes(length)
        return status
    }

    @Test
    fun aHeaderThatNeverFinishesIsCut(): Unit {
        open().use { socket ->
            socket.outputStream.write("GET /echo HTTP/1.1\r\nHost: a.test\r\n".toByteArray())
            val took = millisUntilClosed(socket, 12_000) { i -> socket.outputStream.write("X-Slow-$i: y\r\n".toByteArray()) }
            assertTrue(took < 8_000, "A header line every second must not keep the connection, it lasted $took ms")
        }
    }

    @Test
    fun aBodyBelowTheMinimumRateIsCut(): Unit {
        open().use { socket ->
            socket.outputStream.write("POST /upload HTTP/1.1\r\nHost: a.test\r\nContent-Length: 1000000\r\n\r\n".toByteArray())
            val took = millisUntilClosed(socket, 12_000) { socket.outputStream.write(1) }
            assertTrue(took < 8_000, "One byte per second must not keep the connection, it lasted $took ms")
        }
    }

    @Test
    fun normalVisitorsAreNotTouched(): Unit = runBlocking {
        // Several requests on one connection, with a pause shorter than the deadline in between
        open().use { socket ->
            repeat(3) {
                socket.outputStream.write("GET /echo HTTP/1.1\r\nHost: a.test\r\n\r\n".toByteArray())
                socket.outputStream.flush()
                assertEquals(200, readAnswer(socket.inputStream))
                Thread.sleep(1000)
            }
        }
        // An answer that takes longer than the deadline, a running body is never cut
        val drip = harness.https("a.test", "/drip/4000")
        assertEquals("first second", drip.text)
        // A steady upload above the minimum rate: 64 KB in 2 KB parts every 50 ms (about 40 KB/s)
        open().use { socket ->
            val data = testBytes(64 * 1024)
            socket.outputStream.write("POST /upload HTTP/1.1\r\nHost: a.test\r\nContent-Length: ${data.size}\r\n\r\n".toByteArray())
            data.toList().chunked(2048).forEach { part ->
                socket.outputStream.write(part.toByteArray())
                socket.outputStream.flush()
                Thread.sleep(50)
            }
            val status = readLine(socket.inputStream)
            assertTrue(status.contains(" 200 "), status)
        }
    }

    /** A small body in two parts with a short pause, as TCP may deliver it (Nagle, delayed ACK), must arrive whole. */
    @Test
    fun aSmallBodyInTwoPartsIsNotTakenForASlowUpload(): Unit {
        listOf(50L, 300L, 2000L).forEach { pause ->
            open().use { socket ->
                val body = "{\"name\":\"value\",\"more\":\"text in the second part\"}".toByteArray()
                socket.outputStream.write("POST /upload HTTP/1.1\r\nHost: a.test\r\nContent-Length: ${body.size}\r\n\r\n".toByteArray() + body.copyOf(5))
                socket.outputStream.flush()
                Thread.sleep(pause)
                socket.outputStream.write(body.copyOfRange(5, body.size))
                socket.outputStream.flush()
                val status = readLine(socket.inputStream)
                assertTrue(status.contains(" 200 "), "pause $pause ms: $status")
                var length = 0
                while (true) {
                    val line = readLine(socket.inputStream)
                    if (line.isEmpty()) break
                    if (line.startsWith("content-length:", ignoreCase = true)) length = line.substringAfter(':').trim().toInt()
                }
                assertEquals(sha256(body), socket.inputStream.readNBytes(length).decodeToString(), "pause $pause ms: the whole body arrived")
            }
        }
    }

    @Test
    fun anIdleKeptAliveConnectionClosesAfterTheDeadline(): Unit {
        open().use { socket ->
            socket.outputStream.write("GET /echo HTTP/1.1\r\nHost: a.test\r\n\r\n".toByteArray())
            socket.outputStream.flush()
            assertEquals(200, readAnswer(socket.inputStream))
            val start = System.currentTimeMillis()
            assertEquals(-1, runCatching { socket.inputStream.read() }.getOrDefault(-1), "The server ends the idle connection")
            val took = System.currentTimeMillis() - start
            assertTrue(took in 1_000..6_000, "Closed after the deadline of 2 seconds, took $took ms")
        }
    }

    @Test
    fun aWebSocketOutlivesTheDeadline(): Unit = runBlocking {
        val client = HttpClient(CIO) { install(WebSockets); engine { https { trustManager = TrustAllManager } } }
        try {
            val session = client.webSocketSession("wss://127.0.0.1:${harness.ports.https}/ws") { header("Host", "a.test") }
            session.send(Frame.Text("one"))
            assertEquals("echo:one", (withTimeout(5.seconds) { session.incoming.receive() } as Frame.Text).readText())
            delay(5.seconds)
            session.send(Frame.Text("two"))
            assertEquals("echo:two", (withTimeout(5.seconds) { session.incoming.receive() } as Frame.Text).readText())
        } finally {
            client.close()
        }
    }
}
