package bayern.kickner.kovexy

import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import java.io.ByteArrayOutputStream
import java.io.InputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Request smuggling and broken framing on HTTP/1.1, the cases of the black box test of 03.12.2026 (T16). Whatever a
 * visitor hides in a request, the backend never sees a second, smuggled request. Clearly ambiguous framing is refused.
 */
class SmugglingTest {
    private lateinit var backend: RecordingBackend
    private lateinit var harness: Harness

    @BeforeTest
    fun setUp() {
        backend = RecordingBackend()
        harness = Harness(
            """{ "admin": { "port": ADMIN_PORT }, "backends": [ { "name": "app", "address": "127.0.0.1:${backend.port}" } ],
              "domains": [ { "names": ["a.test"], "routes": [ { "path": "/", "target": { "type": "backend", "backend": "app" } } ] } ] }""",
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

    /** Sends [raw] over one TLS connection and returns everything Kovexy answers until it closes or 3 s pass. */
    private fun exchange(raw: String): String {
        val socket = trustAllContext.socketFactory.createSocket(Socket("127.0.0.1", harness.ports.https), "a.test", harness.ports.https, true) as SSLSocket
        return socket.use {
            it.sslParameters = it.sslParameters.apply { serverNames = listOf(SNIHostName("a.test")) }
            it.soTimeout = 3000
            it.outputStream.write(raw.toByteArray(Charsets.ISO_8859_1))
            it.outputStream.flush()
            val out = ByteArrayOutputStream()
            runCatching { it.inputStream.copyTo(out) }
            out.toString(Charsets.ISO_8859_1)
        }
    }

    private fun status(answer: String): Int = answer.substringBefore("\r\n").split(' ').getOrNull(1)?.toIntOrNull() ?: 0

    /** The case must never put the smuggled request in front of the backend, and gets [expected] if given. */
    private fun check(name: String, raw: String, expected: Int? = null) {
        val answer = exchange(raw)
        Thread.sleep(200)
        assertTrue(backend.requests.none { "/smuggled" in it }, "$name: the backend saw a smuggled request: ${backend.requests}")
        assertTrue(Regex("HTTP/1\\.[01] ").findAll(answer).count() <= 1, "$name: more than one answer on one request: $answer")
        if (expected != null) assertEquals(expected, status(answer), "$name: ${answer.take(200)}")
    }

    private val smuggled = "GET /smuggled HTTP/1.1\r\nHost: a.test\r\n\r\n"

    @Test
    fun ambiguousLengthsAreRefused(): Unit {
        check("CL + TE", "POST /echo HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n$smuggled", 400)
        check("TE + CL", "POST /echo HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\nContent-Length: 50\r\n\r\n0\r\n\r\n$smuggled", 400)
        check("two different Content-Length", "POST /echo HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\nContent-Length: 40\r\n\r\nhello$smuggled", 400)
        check("two equal Content-Length", "POST /echo HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello")
        check("TE xchunked", "POST /echo HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: xchunked\r\nContent-Length: 4\r\n\r\n0\r\n\r\n$smuggled", 400)
        check("space before the colon", "POST /echo HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n$smuggled", 400)
        check("TE chunked, identity", "POST /echo HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked, identity\r\n\r\n0\r\n\r\n$smuggled", 400)
        check("TE twice", "POST /echo HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: identity\r\n\r\n0\r\n\r\n$smuggled", 400)
    }

    @Test
    fun brokenHeadersAreRefused(): Unit {
        check("obs-fold", "GET /echo HTTP/1.1\r\nHost: a.test\r\nX-A: a\r\n b\r\nConnection: close\r\n\r\n", 400)
        check("space in a header name", "GET /echo HTTP/1.1\r\nHost: a.test\r\nX A: b\r\nConnection: close\r\n\r\n", 400)
        check("NUL in a header", "GET /echo HTTP/1.1\r\nHost: a.test\r\nX-A: a\u0000b\r\nConnection: close\r\n\r\n", 400)
        check("chunk size overflow", "POST /echo HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nffffffffffffffff1\r\nx\r\n0\r\n\r\n$smuggled")
        check("header of 17 KiB", "GET /echo HTTP/1.1\r\nHost: a.test\r\nX-Big: ${"a".repeat(17 * 1024)}\r\nConnection: close\r\n\r\n", 431)
    }

    @Test
    fun toleratedFormsReachTheBackendOnlyOnce(): Unit {
        val before = backend.requests.size
        check("TE with a tab", "POST /echo HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding:\tchunked\r\nConnection: close\r\n\r\n0\r\n\r\n")
        check("chunk extension", "POST /echo HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n3;ext=1\r\nabc\r\n0\r\n\r\n")
        check("LF instead of CRLF", "GET /echo HTTP/1.1\nHost: a.test\nConnection: close\n\n")
        assertTrue(backend.requests.size - before <= 3, "Each request reached the backend at most once: ${backend.requests}")
    }

    @Test
    fun otherProtocolsNeverReachTheBackend(): Unit {
        val before = backend.requests.size
        check("HTTP/0.9", "GET /echo\r\n\r\n")
        check("HTTP/2.0 in a request line", "GET /echo HTTP/2.0\r\nHost: a.test\r\n\r\n")
        check("CONNECT", "CONNECT 127.0.0.1:22 HTTP/1.1\r\nHost: 127.0.0.1:22\r\n\r\n")
        assertEquals(before, backend.requests.size, "None of them reached the backend: ${backend.requests}")
    }

    @Test
    fun upgradesAndConnectionTricksAreStripped(): Unit {
        exchange("GET /h2c HTTP/1.1\r\nHost: a.test\r\nUpgrade: h2c\r\nHTTP2-Settings: AAMAAABkAARAAAAAAAIAAAAA\r\nConnection: Upgrade, HTTP2-Settings\r\n\r\n")
        exchange("GET /hop HTTP/1.1\r\nHost: a.test\r\nX-Forwarded-For: 9.9.9.9\r\nConnection: close, X-Forwarded-For, X-Real-IP\r\n\r\n")
        Thread.sleep(200)
        val h2c = backend.headers.last { it.first == "/h2c" }.second
        assertTrue(h2c.none { it.startsWith("upgrade:") || it.startsWith("http2-settings:") }, "No h2c upgrade reaches the backend: $h2c")
        val hop = backend.headers.last { it.first == "/hop" }.second
        assertTrue(hop.any { it.startsWith("x-real-ip:") }, "Connection cannot remove X-Real-IP: $hop")
    }

    /** A plain HTTP/1.1 backend that records the request line and headers of everything it receives. */
    private class RecordingBackend : AutoCloseable {
        private val server = ServerSocket(0, 50, InetAddress.getLoopbackAddress())
        val port: Int = server.localPort

        /** Request lines in the order they arrived. */
        val requests = CopyOnWriteArrayList<String>()

        /** Path and lower case header lines of each request. */
        val headers = CopyOnWriteArrayList<Pair<String, List<String>>>()

        init {
            thread(isDaemon = true) {
                while (server.isClosed.not()) {
                    val socket = runCatching { server.accept() }.getOrNull() ?: break
                    thread(isDaemon = true) { socket.use { runCatching { serve(it) } } }
                }
            }
        }

        private fun serve(socket: Socket) {
            val input = socket.getInputStream().buffered()
            while (true) {
                val requestLine = line(input) ?: return
                if (requestLine.isEmpty()) continue
                val lines = mutableListOf<String>()
                while (true) {
                    val header = line(input) ?: return
                    if (header.isEmpty()) break
                    lines += header.lowercase()
                }
                requests += requestLine
                headers += requestLine.split(' ').getOrElse(1) { "" } to lines
                val length = lines.firstOrNull { it.startsWith("content-length:") }?.substringAfter(':')?.trim()?.toInt() ?: 0
                if (lines.any { it.startsWith("transfer-encoding:") && "chunked" in it }) {
                    while (true) {
                        val size = (line(input) ?: return).substringBefore(';').trim().toInt(16)
                        input.readNBytes(size + 2)
                        if (size == 0) break
                    }
                } else {
                    input.readNBytes(length)
                }
                val body = "uri=${requestLine.split(' ').getOrElse(1) { "" }}\n".toByteArray()
                socket.getOutputStream().apply {
                    write("HTTP/1.1 200 OK\r\nContent-Length: ${body.size}\r\n\r\n".toByteArray())
                    write(body)
                    flush()
                }
            }
        }

        private fun line(input: InputStream): String? {
            val out = ByteArrayOutputStream()
            while (true) {
                val b = input.read()
                if (b < 0) return if (out.size() == 0) null else out.toString(Charsets.ISO_8859_1)
                if (b == '\n'.code) return out.toString(Charsets.ISO_8859_1).removeSuffix("\r")
                out.write(b)
            }
        }

        override fun close() = server.close()
    }
}
