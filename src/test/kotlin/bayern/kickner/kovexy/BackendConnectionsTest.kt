package bayern.kickner.kovexy

import bayern.kickner.kovexy.config.LimitsConfig
import bayern.kickner.kovexy.proxy.BackendClients
import bayern.kickner.kovexy.proxy.STATUS_CLIENT_GONE
import bayern.kickner.kovexy.stats.AccessRecord
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The connections between Kovexy and a backend: they are reused, and a request that breaks off on either side leaves
 * no half request or half answer behind on a connection that is used again.
 */
class BackendConnectionsTest {
    private lateinit var backend: CountingBackend
    private lateinit var harness: Harness

    @BeforeTest
    fun setUp() {
        backend = CountingBackend()
        harness = Harness(
            """
            {
              "admin": { "port": ADMIN_PORT },
              "backends": [ { "name": "app", "address": "127.0.0.1:${backend.port}" } ],
              "domains": [
                { "names": ["a.test"], "routes": [ { "path": "/", "target": { "type": "backend", "backend": "app" } } ] }
              ]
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

    private suspend fun entry(path: String): AccessRecord {
        repeat(50) {
            harness.kovexy.accessLog.flush()
            harness.kovexy.accessLog.latest(domain = "a.test").firstOrNull { it.path == path }?.let { return it }
            delay(100)
        }
        error("No access log entry for $path")
    }

    /** Before 04.12.2026 the Ktor CIO client opened a new connection for every request, 50 requests meant 50 connections. */
    @Test
    fun requestsInARowShareOneBackendConnection(): Unit = runBlocking {
        repeat(40) { assertEquals(200, harness.https("a.test", "/count").status) }
        repeat(10) { i ->
            val response = harness.https("a.test", "/sink", method = "POST", body = testBytes(1000 + i))
            assertEquals("got ${1000 + i}", response.text)
        }
        assertTrue(backend.accepted.get() <= 2, "50 requests in a row must reuse the backend connection, the backend accepted ${backend.accepted.get()}")
    }

    @Test
    fun aBackendThatBreaksOffMidBodyCutsTheAnswerAndTheNextRequestWorks(): Unit = runBlocking {
        val received = tlsExchange("GET /cut HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n".toByteArray()) { it.readAllBytes() }
        val text = received.toString(Charsets.ISO_8859_1)
        assertTrue(text.startsWith("HTTP/1.1 200"), "The answer had started: ${text.take(40)}")
        val body = text.substringAfter("\r\n\r\n")
        assertTrue(body.length < CUT_LENGTH, "The visitor must not get a complete body, got ${body.length} bytes")
        assertEquals("backend aborted", entry("/cut").reason)
        // The backend stays usable, nothing marked it down and no rest of the cut answer is read as the next one
        assertEquals(200, harness.https("a.test", "/count").status)
        assertEquals("got 10", harness.https("a.test", "/sink", method = "POST", body = testBytes(10)).text)
    }

    @Test
    fun aVisitorWhoBreaksOffMidUploadLeavesNoHalfRequestBehind(): Unit = runBlocking {
        val total = 5_000_000
        val plain = Socket("127.0.0.1", harness.ports.https)
        val socket = trustAllContext.socketFactory.createSocket(plain, "a.test", harness.ports.https, true) as SSLSocket
        socket.sslParameters = socket.sslParameters.apply { serverNames = listOf(SNIHostName("a.test")) }
        socket.outputStream.write("POST /sink HTTP/1.1\r\nHost: a.test\r\nContent-Length: $total\r\n\r\n".toByteArray())
        socket.outputStream.write(testBytes(500_000))
        socket.outputStream.flush()
        // Wait until the start of the body reached the backend, then go away without a word
        waitUntil { backend.bodyBytesSeen.get() > 0 }
        socket.setSoLinger(true, 0)
        socket.close()

        val record = entry("/sink")
        assertEquals(STATUS_CLIENT_GONE, record.status)
        assertEquals("client gone", record.reason)
        waitUntil { backend.incomplete.isNotEmpty() }
        assertTrue(backend.completed.none { it == total }, "The backend must never see the cut upload as complete")
        assertEquals(listOf(true), backend.incomplete.map { it < total }, "The backend connection with the half upload is closed")
        // The next upload arrives whole, no rest of the cut one is mixed into it
        assertEquals("got 2000", harness.https("a.test", "/sink", method = "POST", body = testBytes(2000)).text)
    }

    /** Every backend host gets its own Jetty client, they must share their threads instead of starting a pool each. */
    @Test
    fun clientsForManyBackendHostsShareTheirThreads(): Unit = runBlocking {
        val clients = BackendClients.create(LimitsConfig())
        try {
            clients.httpFor(skipCertVerify = false, host = "first.example.com")
            val before = Thread.getAllStackTraces().size
            repeat(5) { i -> clients.httpFor(skipCertVerify = false, host = "host$i.example.com") }
            val added = Thread.getAllStackTraces().size - before
            assertTrue(added <= 5, "Five more backend hosts started $added threads")
        } finally {
            clients.close()
        }
    }

    /** Waits up to 5 seconds for [condition]. */
    private suspend fun waitUntil(condition: () -> Boolean) {
        repeat(100) {
            if (condition()) return
            delay(50)
        }
    }

    /** Sends [request] over a new TLS connection to the proxy port and hands the answer stream to [read]. */
    private fun <T> tlsExchange(request: ByteArray, read: (InputStream) -> T): T {
        val plain = Socket("127.0.0.1", harness.ports.https)
        val socket = trustAllContext.socketFactory.createSocket(plain, "a.test", harness.ports.https, true) as SSLSocket
        socket.sslParameters = socket.sslParameters.apply { serverNames = listOf(SNIHostName("a.test")) }
        return socket.use {
            it.soTimeout = 30_000
            it.outputStream.write(request)
            it.outputStream.flush()
            read(it.inputStream)
        }
    }

    private companion object {
        const val CUT_LENGTH = 1_000_000
    }

    /**
     * A plain HTTP/1.1 backend on raw sockets with keep-alive, so the test sees every TCP connection Kovexy opens.
     *
     * - `/count` answers `ok`,
     * - `/cut` announces [CUT_LENGTH] bytes, sends 1000 and closes the connection,
     * - `POST /sink` reads the body (`Content-Length` or chunked) and answers `got <bytes>`.
     */
    private class CountingBackend : AutoCloseable {
        private val server = ServerSocket(0, 50, InetAddress.getLoopbackAddress())
        val port: Int = server.localPort

        /** TCP connections accepted so far. */
        val accepted = AtomicInteger()

        /** Body bytes of `/sink` read so far, over all requests. */
        val bodyBytesSeen = AtomicInteger()

        /** Sizes of `/sink` bodies that arrived whole. */
        val completed = CopyOnWriteArrayList<Int>()

        /** Bytes of `/sink` bodies whose connection ended before the body was whole. */
        val incomplete = CopyOnWriteArrayList<Int>()

        init {
            thread(isDaemon = true, name = "counting-backend") {
                while (server.isClosed.not()) {
                    val socket = runCatching { server.accept() }.getOrNull() ?: break
                    accepted.incrementAndGet()
                    thread(isDaemon = true) { socket.use { serve(it) } }
                }
            }
        }

        private fun serve(socket: Socket) {
            val input = socket.getInputStream().buffered()
            val output = socket.getOutputStream()
            while (true) {
                val requestLine = line(input) ?: return
                if (requestLine.isEmpty()) continue
                val headers = mutableMapOf<String, String>()
                while (true) {
                    val header = line(input) ?: return
                    if (header.isEmpty()) break
                    headers[header.substringBefore(':').trim().lowercase()] = header.substringAfter(':').trim()
                }
                val path = requestLine.split(' ')[1]
                when {
                    path == "/cut" -> {
                        output.write("HTTP/1.1 200 OK\r\nContent-Length: $CUT_LENGTH\r\nContent-Type: application/octet-stream\r\n\r\n".toByteArray())
                        output.write(ByteArray(1000) { 'x'.code.toByte() })
                        output.flush()
                        return
                    }
                    path == "/sink" -> {
                        val read = readBody(input, headers)
                        if (read.second.not()) {
                            incomplete += read.first
                            return
                        }
                        completed += read.first
                        respond(output, "got ${read.first}")
                    }
                    else -> respond(output, "ok")
                }
            }
        }

        /** Reads a request body, returns its size and whether it arrived whole. */
        private fun readBody(input: InputStream, headers: Map<String, String>): Pair<Int, Boolean> {
            val buffer = ByteArray(65536)
            var count = 0
            if (headers["transfer-encoding"]?.contains("chunked", ignoreCase = true) == true) {
                while (true) {
                    val sizeLine = line(input) ?: return count to false
                    val size = sizeLine.substringBefore(';').trim().toInt(16)
                    if (size == 0) {
                        while (true) if ((line(input) ?: return count to false).isEmpty()) break
                        return count to true
                    }
                    var left = size
                    while (left > 0) {
                        val n = input.read(buffer, 0, minOf(left, buffer.size))
                        if (n < 0) return count to false
                        left -= n
                        count += n
                        bodyBytesSeen.addAndGet(n)
                    }
                    line(input) ?: return count to false
                }
            }
            var left = headers["content-length"]?.toInt() ?: 0
            while (left > 0) {
                val n = runCatching { input.read(buffer, 0, minOf(left, buffer.size)) }.getOrDefault(-1)
                if (n < 0) return count to false
                left -= n
                count += n
                bodyBytesSeen.addAndGet(n)
            }
            return count to true
        }

        private fun respond(output: java.io.OutputStream, text: String) {
            val body = text.toByteArray()
            output.write("HTTP/1.1 200 OK\r\nContent-Length: ${body.size}\r\nContent-Type: text/plain\r\n\r\n".toByteArray())
            output.write(body)
            output.flush()
        }

        /** One header line without CRLF, `null` at the end of the stream. */
        private fun line(input: InputStream): String? {
            val out = ByteArrayOutputStream()
            while (true) {
                val b = runCatching { input.read() }.getOrDefault(-1)
                if (b < 0) return if (out.size() == 0) null else out.toString(Charsets.ISO_8859_1)
                if (b == '\n'.code) return out.toString(Charsets.ISO_8859_1).removeSuffix("\r")
                out.write(b)
            }
        }

        override fun close() {
            server.close()
        }
    }
}
