package bayern.kickner.kovexy

import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import java.io.DataInputStream
import java.io.InputStream
import java.net.ServerSocket
import java.net.Socket
import java.nio.ByteBuffer
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManager
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * Visitors that open HTTP/2 streams and never open their flow control window. Each such response keeps heap and a
 * backend connection, so a connection has at most 32 streams, one address at most 64 forwards at once, and a stream
 * without progress is cut.
 */
class StalledHttp2Test {
    /**
     * A backend that answers every request with a body of 1 MiB and counts the answers it is still writing. Idle
     * connections Kovexy keeps for the next request do not count.
     */
    private class CountingBackend : AutoCloseable {
        private val server = ServerSocket(0, 1024, java.net.InetAddress.getLoopbackAddress())
        val port: Int get() = server.localPort
        val busy = AtomicInteger()
        val maxBusy = AtomicInteger()

        init {
            thread(isDaemon = true) {
                while (server.isClosed.not()) {
                    val socket = runCatching { server.accept() }.getOrNull() ?: break
                    thread(isDaemon = true) { serve(socket) }
                }
            }
        }

        private fun serve(socket: Socket) {
            quietly {
                socket.use {
                    val input = it.getInputStream()
                    val body = ByteArray(1024 * 1024) { 'x'.code.toByte() }
                    while (true) {
                        if (readHead(input).not()) break
                        maxBusy.accumulateAndGet(busy.incrementAndGet(), ::maxOf)
                        try {
                            it.getOutputStream().write("HTTP/1.1 200 OK\r\nContent-Length: ${body.size}\r\n\r\n".toByteArray())
                            it.getOutputStream().write(body)
                            it.getOutputStream().flush()
                        } finally {
                            busy.decrementAndGet()
                        }
                    }
                }
            }
        }

        private fun readHead(input: InputStream): Boolean {
            var last = 0
            var ends = 0
            while (ends < 4) {
                val b = input.read()
                if (b < 0) return false
                ends = if ((b == '\r'.code && (ends == 0 || ends == 2)) || (b == '\n'.code && (ends == 1 || ends == 3))) ends + 1 else 0
                last = b
            }
            return last == '\n'.code
        }

        override fun close() = server.close()
    }

    /** Answers of one raw HTTP/2 connection: stream id to the first byte of its response header block. */
    private class Answers {
        val statusByte = java.util.concurrent.ConcurrentHashMap<Int, Int>()
        val reset = java.util.concurrent.ConcurrentHashMap.newKeySet<Int>()
        val ended = java.util.concurrent.ConcurrentHashMap.newKeySet<Int>()
        val body = StringBuffer()

        /** The server's settings: identifier to value. */
        val settings = java.util.concurrent.ConcurrentHashMap<Int, Int>()
        @Volatile var closed = false
    }

    /**
     * Opens one TLS connection with ALPN `h2`, sends SETTINGS with an initial window of 0 (unless [stall] is false),
     * then [streams] GET requests for [path] on [host], and answers the server's SETTINGS and PINGs from a reader
     * thread. With [upload] they are POST requests that send these bytes and then nothing more. HPACK without Huffman,
     * only static table names.
     */
    private fun stalledConnection(port: Int, host: String, streams: Int, path: String = "/big", stall: Boolean = true, upload: ByteArray? = null): Pair<SSLSocket, Answers> {
        val context = SSLContext.getInstance("TLS").apply { init(null, arrayOf<TrustManager>(TrustAllManager), null) }
        val socket = context.socketFactory.createSocket("127.0.0.1", port) as SSLSocket
        socket.sslParameters = socket.sslParameters.apply {
            serverNames = listOf(SNIHostName(host))
            applicationProtocols = arrayOf("h2")
        }
        socket.startHandshake()
        check(socket.applicationProtocol == "h2") { "no h2: ${socket.applicationProtocol}" }
        val out = socket.outputStream
        val lock = Any()
        fun frame(type: Int, flags: Int, stream: Int, payload: ByteArray = ByteArray(0)) = synchronized(lock) {
            val head = ByteBuffer.allocate(9).put((payload.size ushr 16).toByte()).put((payload.size ushr 8).toByte()).put(payload.size.toByte())
                .put(type.toByte()).put(flags.toByte()).putInt(stream)
            // One write per frame: Jetty 12.1 refuses a SETTINGS frame whose body comes in another TLS record
            out.write(head.array() + payload)
            out.flush()
        }
        out.write("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".toByteArray())
        frame(4, 0, 0, if (stall) ByteBuffer.allocate(6).putShort(4).putInt(0).array() else ByteArray(0))
        fun literal(index: Int, value: String) = byteArrayOf(index.toByte(), value.length.toByte()) + value.toByteArray()
        repeat(streams) { i ->
            val block = byteArrayOf(if (upload == null) 0x82.toByte() else 0x83.toByte(), 0x87.toByte()) + literal(4, "$path?s=$i") + literal(1, host)
            frame(1, if (upload == null) 0x5 else 0x4, 1 + 2 * i, block)
            if (upload != null) frame(0, 0, 1 + 2 * i, upload)
        }
        val answers = Answers()
        thread(isDaemon = true) {
            quietly {
                val input = DataInputStream(socket.inputStream)
                while (true) {
                    val head = ByteArray(9).also(input::readFully)
                    val length = ((head[0].toInt() and 0xff) shl 16) or ((head[1].toInt() and 0xff) shl 8) or (head[2].toInt() and 0xff)
                    val type = head[3].toInt()
                    val flags = head[4].toInt()
                    val stream = ByteBuffer.wrap(head, 5, 4).int and 0x7fffffff
                    val payload = ByteArray(length).also(input::readFully)
                    when {
                        type == 4 && flags and 1 == 0 -> {
                            ByteBuffer.wrap(payload).let { while (it.hasRemaining()) answers.settings[it.short.toInt()] = it.int }
                            frame(4, 1, 0)
                        }
                        type == 6 && flags and 1 == 0 -> frame(6, 1, 0, payload)
                        type == 1 -> answers.statusByte[stream] = firstField(payload)
                        type == 0 -> {
                            answers.body.append(payload.decodeToString())
                            if (flags and 1 != 0) answers.ended += stream
                        }
                        type == 3 -> answers.reset += stream
                        type == 7 -> answers.closed = true
                    }
                }
            }
            answers.closed = true
        }
        return socket to answers
    }

    /** The first byte of a header block after any dynamic table size updates, `0x88` is `:status 200`. */
    private fun firstField(block: ByteArray): Int {
        var i = 0
        while (i < block.size && block[i].toInt() and 0xe0 == 0x20) {
            if (block[i].toInt() and 0x1f == 0x1f) while (++i < block.size && block[i].toInt() and 0x80 != 0) { }
            i++
        }
        return if (i < block.size) block[i].toInt() and 0xff else 0
    }

    private fun config(backendPort: Int) = """{ "admin": { "port": ADMIN_PORT }, "backends": [ { "name": "big", "address": "127.0.0.1:$backendPort" } ],
        "domains": [ { "name": "a.test", "target": { "type": "backend", "backend": "big" } } ] }"""

    @Test
    fun oneAddressHoldsAtMost64ForwardsAndAConnectionAtMost32Streams(): Unit = runBlocking {
        CountingBackend().use { backend ->
            Harness(config(backend.port)).use { h ->
                repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
                h.kovexy.proxy.limitLoopbackForTests()
                val connections = List(3) { stalledConnection(h.ports.https, "a.test", 48) }
                try {
                    val answers = connections.map { it.second }
                    // A cold JVM on a busy machine needs longer for the first answers, then time for one too many
                    repeat(200) { if (answers.sumOf { a -> a.statusByte.values.count { it == 0x88 } } < 64) delay(100) }
                    delay(1.seconds)
                    val ok = answers.sumOf { a -> a.statusByte.values.count { it == 0x88 } }
                    val refused = answers.sumOf { a -> a.statusByte.values.count { it != 0x88 } }
                    assertTrue(backend.maxBusy.get() <= 64, "backend answers at once: ${backend.maxBusy.get()}")
                    assertEquals(64, ok, "64 forwards are allowed")
                    assertTrue(refused > 0, "the rest gets an answer other than 200")
                    answers.forEach { a -> assertTrue(a.statusByte.size + a.reset.size <= 48 && a.statusByte.size <= 32, "at most 32 streams per connection: ${a.statusByte.size}") }
                } finally {
                    connections.forEach { quietly { it.first.close() } }
                }
                repeat(100) { if (backend.busy.get() > 0) delay(50) }
                assertEquals(0, backend.busy.get(), "closing the visitor ends the backend answers")
            }
        }
    }

    @Test
    fun aStreamWithoutProgressIsCut(): Unit = runBlocking {
        CountingBackend().use { backend ->
            Harness(config(backend.port)).use { h ->
                repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
                h.kovexy.server.stalledStreamTimeoutForTests(1.seconds)
                val (socket, answers) = stalledConnection(h.ports.https, "a.test", 1)
                socket.use {
                    repeat(100) { if (answers.reset.isEmpty() && answers.closed.not()) delay(100) }
                    assertTrue(answers.reset.isNotEmpty() || answers.closed, "the stalled stream is cut")
                    repeat(100) { if (backend.busy.get() > 0) delay(50) }
                    assertEquals(0, backend.busy.get(), "and its backend answer is ended")
                }
            }
        }
    }

    @Test
    fun aSlowBackendIsNoStalledStream(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(config(backend.port)).use { h ->
                repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
                h.kovexy.server.stalledStreamTimeoutForTests(1.seconds)
                val (socket, answers) = stalledConnection(h.ports.https, "a.test", 1, path = "/slow/3000", stall = false)
                socket.use {
                    repeat(100) { if (answers.statusByte.isEmpty() && answers.reset.isEmpty() && answers.closed.not()) delay(100) }
                    assertEquals(0x88, answers.statusByte[1], "a backend that thinks longer than the stall time is not cut: ${answers.reset} ${answers.closed}")
                }
            }
        }
    }

    @Test
    fun aQuietStreamIsNotCut(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(config(backend.port)).use { h ->
                repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
                h.kovexy.server.stalledStreamTimeoutForTests(1.seconds)
                // Headers and a first part at once, the rest after 3 seconds of silence, like an event stream
                val (socket, answers) = stalledConnection(h.ports.https, "a.test", 1, path = "/drip/3000", stall = false)
                socket.use {
                    repeat(100) { if (answers.ended.isEmpty() && answers.reset.isEmpty() && answers.closed.not()) delay(100) }
                    assertEquals(setOf(1), answers.ended, "the quiet stream ends normally: reset ${answers.reset}, closed ${answers.closed}")
                    assertEquals("first second", answers.body.toString())
                }
            }
        }
    }

    /**
     * A heartbeat as rare as the stall timer is long often starts its write in the moment the timer fires. That write is
     * new, not one the visitor did not take. Many streams and beats, so some of them meet the timer in every run.
     */
    @Test
    fun aHeartbeatThatMeetsTheStallTimerIsNotCut(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(config(backend.port)).use { h ->
                repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
                h.kovexy.server.stalledStreamTimeoutForTests(1.seconds)
                val streams = 30
                val connections = List(4) { delay(100); stalledConnection(h.ports.https, "a.test", streams, path = "/tick/1000/8", stall = false) }
                try {
                    val answers = connections.map { it.second }
                    repeat(150) { if (answers.any { it.ended.size + it.reset.size < streams && it.closed.not() }) delay(100) }
                    assertEquals(0, answers.sumOf { it.reset.size }, "streams cut")
                    assertEquals(4 * streams, answers.sumOf { it.ended.size }, "streams that ran to their end")
                } finally {
                    connections.forEach { quietly { it.first.close() } }
                }
            }
        }
    }

    /** The same heartbeat to a visitor who does not take it: its first write waits for the whole period and is cut. */
    @Test
    fun aHeartbeatTheVisitorDoesNotTakeIsCut(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(config(backend.port)).use { h ->
                repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
                h.kovexy.server.stalledStreamTimeoutForTests(1.seconds)
                val (socket, answers) = stalledConnection(h.ports.https, "a.test", 5, path = "/tick/1000/30")
                socket.use {
                    repeat(80) { if (answers.reset.size < 5 && answers.closed.not()) delay(100) }
                    assertEquals(5, answers.reset.size, "every stalled stream is cut, long before its 30 seconds are over")
                    assertEquals("", answers.body.toString())
                }
            }
        }
    }

    private fun configWithIdle(backendPort: Int) = """{ "admin": { "port": ADMIN_PORT }, "limits": { "clientIdleTimeout": "5s" },
        "backends": [ { "name": "big", "address": "127.0.0.1:$backendPort" } ],
        "domains": [ { "name": "a.test", "target": { "type": "backend", "backend": "big" } } ] }"""

    /**
     * A stream with a heartbeat rarer than the stall period, but more often than `clientIdleTimeout`, is never quiet
     * for that long and runs to its end, however its heartbeat falls between the stall timeouts.
     */
    @Test
    fun aStreamWithARareHeartbeatRunsToItsEnd(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(configWithIdle(backend.port)).use { h ->
                repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
                h.kovexy.server.stalledStreamTimeoutForTests(1.seconds)
                // 1.5 and 2.5 stall periods between ticks, 12 seconds in all, more than twice clientIdleTimeout
                listOf("/tick/1500/8", "/tick/2500/5").forEach { path ->
                    val (socket, answers) = stalledConnection(h.ports.https, "a.test", 1, path = path, stall = false)
                    socket.use {
                        repeat(200) { if (answers.ended.isEmpty() && answers.reset.isEmpty() && answers.closed.not()) delay(100) }
                        assertEquals(setOf(1), answers.ended, "$path ends normally: reset ${answers.reset}, closed ${answers.closed}, body ${answers.body}")
                        assertTrue(answers.body.endsWith("end"), answers.body.toString())
                    }
                }
            }
        }
    }

    /** A stream that is quiet for longer than `clientIdleTimeout` is still cut. */
    @Test
    fun aStreamQuietLongerThanTheIdleTimeoutIsCut(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(configWithIdle(backend.port)).use { h ->
                repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
                h.kovexy.server.stalledStreamTimeoutForTests(1.seconds)
                val start = System.currentTimeMillis()
                val (socket, answers) = stalledConnection(h.ports.https, "a.test", 1, path = "/tick/15000/1", stall = false)
                socket.use {
                    repeat(200) { if (answers.ended.isEmpty() && answers.reset.isEmpty() && answers.closed.not()) delay(100) }
                    val after = System.currentTimeMillis() - start
                    assertTrue(answers.reset.isNotEmpty() || answers.closed, "the quiet stream is cut")
                    assertTrue(after in 4_000..9_000, "cut after about clientIdleTimeout, not after $after ms")
                }
            }
        }
    }

    /**
     * With `SETTINGS_ENABLE_CONNECT_PROTOCOL` (8) browsers open WebSockets inside their HTTP/2 connection, where the
     * proxy does not relay them, and none would work any more. Without it they take a connection of their own.
     */
    @Test
    fun webSocketsAreNotOfferedOverHttp2(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(config(backend.port)).use { h ->
                repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
                val (socket, answers) = stalledConnection(h.ports.https, "a.test", 1, path = "/", stall = false)
                socket.use {
                    repeat(100) { if (answers.ended.isEmpty()) delay(50) }
                    assertEquals(32, answers.settings[3], "the server's settings arrived")
                    assertEquals(0, answers.settings[8] ?: 0, "WebSockets over HTTP/2 are not offered")
                }
            }
        }
    }

    /** An upload that stands still ends after `clientIdleTimeout` too, not at the first stall period and not never. */
    @Test
    fun aStalledUploadGets408(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(configWithIdle(backend.port)).use { h ->
                repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
                h.kovexy.server.stalledStreamTimeoutForTests(1.seconds)
                val start = System.currentTimeMillis()
                val (socket, answers) = stalledConnection(h.ports.https, "a.test", 1, path = "/upload", stall = false, upload = "abc".toByteArray())
                socket.use {
                    repeat(200) { if (answers.statusByte.isEmpty() && answers.reset.isEmpty() && answers.closed.not()) delay(100) }
                    val after = System.currentTimeMillis() - start
                    assertTrue(after in 4_000..9_000, "ended after about clientIdleTimeout, not after $after ms")
                }
                fun logged() = h.kovexy.accessLog.latest(domain = "a.test").map { Triple(it.path, it.status, it.reason) }
                // Written after the answer is out
                repeat(50) { if (logged().isEmpty()) { delay(100); h.kovexy.accessLog.flush() } }
                assertEquals(listOf(Triple("/upload", 408, "upload too slow")), logged())
            }
        }
    }
}
