package bayern.kickner.kovexy

import bayern.kickner.klogger.KLogger
import bayern.kickner.kovexy.config.LimitsConfig
import bayern.kickner.kovexy.proxy.BackendClients
import bayern.kickner.kovexy.proxy.BackendWebSocket
import bayern.kickner.kovexy.proxy.HeaderList
import bayern.kickner.kovexy.proxy.MAX_WEBSOCKETS_PER_ADDRESS
import bayern.kickner.kovexy.proxy.open
import io.ktor.websocket.Frame
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.eclipse.jetty.io.ArrayByteBufferPool
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.IOException
import java.lang.ref.WeakReference
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicLong
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds

/**
 * Kovexy as WebSocket client of a backend, through the whole proxy with raw sockets on both sides: certificates, the
 * handshake, and frames that pass exactly as they were sent.
 */
class BackendWebSocketTest {
    private lateinit var backend: RawBackend
    private lateinit var harness: Harness

    /** The backend's side of every WebSocket, after its handshake. */
    private val accepted = LinkedBlockingQueue<Socket>()
    private val testOver = CountDownLatch(1)

    @AfterTest
    fun tearDown() {
        testOver.countDown()
        if (::harness.isInitialized) harness.close()
        backend.close()
    }

    private suspend fun start(backend: RawBackend, tls: String = "", limits: String = "") {
        this.backend = backend
        harness = Harness(
            """
            {
              "admin": { "port": ADMIN_PORT }, $limits
              "backends": [ { "name": "app", "address": "${backend.address}" $tls } ],
              "domains": [ { "name": "a.test", "target": { "type": "backend", "backend": "app" } } ]
            }
            """.trimIndent(),
        )
        repeat(100) { if (harness.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
    }

    /** Accepts the WebSocket, with [headers] added to its answer and [first] in the same packet, and leaves the socket to the test. */
    private fun accept(headers: String = "", first: ByteArray = ByteArray(0)): Socket.(List<String>) -> Unit = { head ->
        send("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${acceptOf(head)}\r\n$headers\r\n".toByteArray() + first)
        accepted += this
        testOver.await()
    }

    private fun acceptOf(head: List<String>): String {
        val key = head.single { it.startsWith("sec-websocket-key:", ignoreCase = true) }.substringAfter(':').trim()
        return Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-1").digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").toByteArray()))
    }

    /** Sends a visitor's handshake, the answer is not read yet. */
    private fun knock(headers: String = "", receiveBuffer: Int? = null): SSLSocket {
        val plain = Socket().apply {
            if (receiveBuffer != null) receiveBufferSize = receiveBuffer
            connect(InetSocketAddress("127.0.0.1", harness.ports.https))
        }
        val visitor = trustAllContext.socketFactory.createSocket(plain, "a.test", harness.ports.https, true) as SSLSocket
        visitor.sslParameters = visitor.sslParameters.apply { serverNames = listOf(SNIHostName("a.test")) }
        visitor.soTimeout = 10_000
        visitor.send("GET /ws HTTP/1.1\r\nHost: a.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n$headers\r\n")
        return visitor
    }

    /** Opens a WebSocket, returns the visitor's and the backend's side. */
    private fun open(headers: String = ""): Pair<SSLSocket, Socket> {
        val visitor = knock(headers)
        assertEquals("HTTP/1.1 101", visitor.readHead().first().take(12))
        return visitor to assertNotNull(accepted.poll(5, TimeUnit.SECONDS)).apply { soTimeout = 10_000 }
    }

    /** The status code Kovexy answers a visitor's handshake with. */
    private fun status(headers: String = ""): String = knock(headers).use { it.readHead().first().split(' ')[1] }

    /**
     * One frame as it is on the wire.
     *
     * @property first Its first byte: `0x80` is the last part of a message, the lower half is the kind (0 goes on with
     *   the message, 1 text, 2 binary, 8 close, 9 ping, 10 pong).
     */
    private data class Raw(val first: Int, val payload: String)

    private fun Raw.bytes(mask: Boolean): ByteArray = header(first, payload.length.toLong(), mask) + payload.toByteArray(Charsets.ISO_8859_1)

    /** The mask is zero, so the payload stays as it is. */
    private fun header(first: Int, length: Long, mask: Boolean): ByteArray = ByteArrayOutputStream().also { bytes ->
        val bit = if (mask) 0x80 else 0
        DataOutputStream(bytes).run {
            writeByte(first)
            when {
                length < 126 -> writeByte(length.toInt() or bit)
                length <= 0xffff -> { writeByte(126 or bit); writeShort(length.toInt()) }
                else -> { writeByte(127 or bit); writeLong(length) }
            }
            if (mask) writeInt(0)
        }
    }.toByteArray()

    /** Reads one frame, its mask must be there exactly when [masked]: only a client masks. */
    private fun Socket.readFrame(masked: Boolean): Raw {
        val input = DataInputStream(getInputStream())
        val first = input.readUnsignedByte()
        val second = input.readUnsignedByte()
        val length = when (val short = second and 0x7f) {
            126 -> input.readUnsignedShort()
            127 -> input.readLong().toInt()
            else -> short
        }
        assertEquals(masked, second and 0x80 != 0, "Mask of the frame")
        val mask = if (masked) ByteArray(4).also(input::readFully) else ByteArray(4)
        val payload = ByteArray(length).also(input::readFully)
        for (i in payload.indices) payload[i] = (payload[i].toInt() xor mask[i % 4].toInt()).toByte()
        return Raw(first, payload.toString(Charsets.ISO_8859_1))
    }

    /** What the side sees within [millis]: `closed`, `open` or a byte nobody expected. */
    private fun Socket.end(millis: Int = 10_000): String = try {
        soTimeout = millis
        val b = getInputStream().read()
        if (b < 0) "closed" else "byte $b"
    } catch (e: SocketTimeoutException) {
        "open"
    } catch (e: IOException) {
        "closed"
    }

    private suspend fun assertNothingHeld() {
        // The write timeout of the tests, and two tries to flush of 5 seconds each
        repeat(300) { if (harness.kovexy.webSockets.count > 0) delay(50) }
        assertEquals(0, harness.kovexy.webSockets.count)
    }

    private fun assertBothWays(visitor: Socket, backend: Socket) {
        visitor.send(Raw(0x81, "question").bytes(mask = true))
        assertEquals(Raw(0x81, "question"), backend.readFrame(masked = true))
        backend.send(Raw(0x81, "answer").bytes(mask = false))
        assertEquals(Raw(0x81, "answer"), visitor.readFrame(masked = false))
    }

    @Test
    fun anyCertificateWorksForWebSockets(): Unit = runBlocking {
        start(RawBackend("other.test", answer = accept()), tls = """, "tls": true, "skipCertVerify": true""")
        val (visitor, app) = open()
        assertBothWays(visitor, app)
    }

    @Test
    fun aTls13OnlyBackendWorksForWebSockets(): Unit = runBlocking {
        start(RawBackend("other.test", arrayOf("TLSv1.3"), answer = accept()), tls = """, "tls": true, "skipCertVerify": true""")
        val (visitor, app) = open()
        assertBothWays(visitor, app)
    }

    @Test
    fun anUntrustedCertificateIsRefused(): Unit = runBlocking {
        start(RawBackend("other.test", answer = accept()), tls = """, "tls": true""")
        assertEquals("502", status())
        assertTrue(backend.heads.isEmpty(), "No request to a backend nobody vouches for")
    }

    @Test
    fun theHandshakeCarriesTheVisitorsHeadersOnce(): Unit = runBlocking {
        start(RawBackend(answer = accept()))
        open("Origin: https://a.test\r\nCookie: a=1; b=2\r\nUser-Agent: Test\r\nCache-Control: no-cache\r\nPragma: no-cache\r\nSec-WebSocket-Extensions: permessage-deflate\r\nX-App: 1\r\nX-App: 2\r\n")
        val head = backend.heads.single()
        assertEquals("GET /ws HTTP/1.1", head.first())
        val expected = listOf(
            "cache-control: no-cache", "connection: upgrade", "cookie: a=1; b=2", "host: a.test", "origin: https://a.test", "pragma: no-cache",
            "sec-websocket-key: ...", "sec-websocket-version: 13", "upgrade: websocket", "user-agent: test", "x-app: 1", "x-app: 2",
            "x-forwarded-for: 127.0.0.1", "x-forwarded-host: a.test", "x-forwarded-proto: https", "x-real-ip: 127.0.0.1",
        )
        assertEquals(expected, head.drop(1).map { line -> line.lowercase().let { if (it.startsWith("sec-websocket-key")) "sec-websocket-key: ..." else it } }.sorted())
    }

    @Test
    fun severalSubprotocolsPass(): Unit = runBlocking {
        start(RawBackend(answer = accept("Sec-WebSocket-Protocol: other\r\n")))
        val visitor = knock("Sec-WebSocket-Protocol: chat, other\r\n")
        assertTrue(visitor.readHead().any { it.equals("Sec-WebSocket-Protocol: other", ignoreCase = true) })
        assertTrue(backend.heads.single().any { it.equals("Sec-WebSocket-Protocol: chat, other", ignoreCase = true) }, backend.heads.toString())
    }

    /** The app sees the real reason, for example that the visitor is not logged in. */
    @Test
    fun aRefusedHandshakePassesItsStatus(): Unit = runBlocking {
        var answer = ""
        start(RawBackend { send("HTTP/1.1 $answer\r\nContent-Length: 2\r\n\r\nno") })
        val answers = listOf("302 Found\r\nLocation: /login", "401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"app\"", "403 Forbidden", "404 Not Found", "426 Upgrade Required", "503 Service Unavailable")
        assertEquals(answers.map { it.take(3) }, answers.map { answer = it; status() })
        assertEquals(answers.size, backend.heads.size, "Each asked once, nothing followed or repeated")
        assertTrue(harness.kovexy.backends.backend("app")!!.healthy)
    }

    @Test
    fun aBrokenHandshakeIsNo101(): Unit = runBlocking {
        start(RawBackend { send("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\r\n\r\n") })
        assertEquals("502", status())
        assertEquals("closed", waitForClosedBackend())
    }

    @Test
    fun endlessHandshakeHeadersAreRefused(): Unit = runBlocking {
        val sent = AtomicLong()
        val line = "X-Filler: ${"a".repeat(1000)}\r\n"
        start(RawBackend {
            send("HTTP/1.1 101 Switching Protocols\r\n")
            // Far more than any limit, but not without end: the test JVM would run out of memory
            while (sent.get() < 64L * 1024 * 1024) {
                send(line)
                sent.addAndGet(line.length.toLong())
            }
        })
        val visitor = knock()
        val answer = runCatching { visitor.readHead().first() }.getOrElse { "no answer: $it" }
        assertEquals("HTTP/1.1 502", answer.take(12), "$answer after ${sent.get() / 1024} KiB of headers")
        assertTrue(sent.get() < 16L * 1024 * 1024, "The backend got rid of ${sent.get() / 1024} KiB")
        assertEquals("closed", waitForClosedBackend())
    }

    /** `closed` once no connection to the backend is open. */
    private suspend fun waitForClosedBackend(): String {
        repeat(100) { if (backend.open.get() > 0) delay(50) }
        return if (backend.open.get() == 0) "closed" else "${backend.open.get()} open"
    }

    /** Kovexy does not see a visitor leave who waits for the handshake, only the time limit gives the place back. */
    @Test
    fun aBackendThatNeverAnswersTheHandshakeFreesThePlace(): Unit = runBlocking {
        start(RawBackend { }, limits = """"limits": { "backendResponseTimeout": "1s" },""")
        assertEquals("504", status())
        assertEquals("closed", waitForClosedBackend())
        repeat(MAX_WEBSOCKETS_PER_ADDRESS) { knock().close() }
        repeat(100) { if (backend.connections.get() < MAX_WEBSOCKETS_PER_ADDRESS + 1) delay(50) }
        assertEquals("closed", waitForClosedBackend())
        assertEquals("504", status(), "All places are free again")
        assertTrue(harness.kovexy.backends.backend("app")!!.healthy)
    }

    /** A login page as refusal may be long or never end, only its status counts. */
    @Test
    fun aRefusalCountsBeforeItsBody(): Unit = runBlocking {
        start(RawBackend { send("HTTP/1.1 403 Forbidden\r\nContent-Length: 1000000\r\n\r\nx") })
        assertEquals("403", status())
        assertEquals("closed", waitForClosedBackend())
    }

    /**
     * `limits.backendKeepAlive` is about idle connections for reuse, `limits.backendResponseTimeout` only about the
     * handshake. An open WebSocket has no time limit.
     */
    @Test
    fun aSlowHandshakeAndAQuietWebSocketOutliveTheLimits(): Unit = runBlocking {
        val accept = accept()
        start(RawBackend { head -> Thread.sleep(2500); accept(head) }, limits = """"limits": { "backendKeepAlive": "1s", "backendResponseTimeout": "4s" },""")
        val (visitor, app) = open()
        assertEquals("open", visitor.end(3500))
        visitor.soTimeout = 10_000
        assertBothWays(visitor, app)
    }

    /** Jetty's own time limit for a request would hold a closed WebSocket until the limit is over, 10 minutes by default. */
    @Test
    fun aClosedWebSocketIsFreed(): Unit = runBlocking {
        backend = RawBackend(answer = accept())
        val clients = BackendClients.create(LimitsConfig())
        try {
            val closed = List(20) { openAndAbort(clients) }
            repeat(50) {
                if (closed.all { it.get() == null }) return@repeat
                System.gc()
                delay(100)
            }
            assertEquals(0, closed.count { it.get() != null }, "Closed WebSockets still in memory")
        } finally {
            clients.close()
        }
    }

    /** The visitor went away instead of answering. Jetty lends the buffer of a frame until somebody says it is dealt with. */
    @Test
    fun anUnansweredCloseGivesItsBufferBack(): Unit = runBlocking {
        backend = RawBackend(answer = accept(first = Raw(0x88, "\u0003\u00e8bye").bytes(mask = false)))
        val clients = BackendClients.create(LimitsConfig())
        try {
            val client = clients.webSocketFor(false, "127.0.0.1")
            val pool = client.webSocketComponents.byteBufferPool as ArrayByteBufferPool
            repeat(20) {
                val socket = client.open("ws://${backend.address}/ws", HeaderList(emptyList()), "a.test", 10.minutes)
                assertTrue(socket.receive() is Frame.Close)
                socket.abort()
            }
            fun lent() = pool.directByteBufferCount - pool.availableDirectByteBufferCount + pool.heapByteBufferCount - pool.availableHeapByteBufferCount
            repeat(50) { if (lent() > 0) delay(100) }
            assertEquals(0, lent(), "Buffers never given back")
        } finally {
            clients.close()
        }
    }

    /** On its own, so that nothing of the test holds the WebSocket. */
    private suspend fun openAndAbort(clients: BackendClients): WeakReference<BackendWebSocket> {
        val socket = clients.webSocketFor(false, "127.0.0.1").open("ws://${backend.address}/ws", HeaderList(emptyList()), "a.test", 10.minutes)
        socket.abort()
        return WeakReference(socket)
    }

    /** An app may greet at once, its first frame then comes in the same packet as the answer to the handshake. */
    @Test
    fun framesSentWithTheHandshakeArrive(): Unit = runBlocking {
        start(RawBackend(answer = accept(first = Raw(0x81, "hello").bytes(mask = false) + Raw(0x82, "again").bytes(mask = false))))
        val (visitor, _) = open()
        assertEquals(Raw(0x81, "hello"), visitor.readFrame(masked = false))
        assertEquals(Raw(0x82, "again"), visitor.readFrame(masked = false))
    }

    @Test
    fun fragmentsArriveAsSent(): Unit = runBlocking {
        start(RawBackend(answer = accept()))
        val (visitor, app) = open()
        val frames = listOf(Raw(0x01, "one "), Raw(0x89, "ping"), Raw(0x00, "two "), Raw(0x80, "three"), Raw(0x02, ""), Raw(0x80, "end"), Raw(0x81, ""), Raw(0x82, "x"))
        for (frame in frames) visitor.send(frame.bytes(mask = true))
        assertEquals(frames, frames.map { app.readFrame(masked = true) })
        for (frame in frames) app.send(frame.bytes(mask = false))
        assertEquals(frames, frames.map { visitor.readFrame(masked = false) })
    }

    /** A ping measures the way to the other side, an answer by Kovexy would hide that the app or the visitor is gone. */
    @Test
    fun pingsAreNotAnsweredByKovexy(): Unit = runBlocking {
        start(RawBackend(answer = accept()))
        val (visitor, app) = open()
        app.send(Raw(0x89, "from the app").bytes(mask = false))
        assertEquals(Raw(0x89, "from the app"), visitor.readFrame(masked = false))
        assertEquals("open", app.end(500), "No pong before the visitor's")
        visitor.send(Raw(0x8a, "from the app").bytes(mask = true))
        app.soTimeout = 10_000
        assertEquals(Raw(0x8a, "from the app"), app.readFrame(masked = true))
        visitor.send(Raw(0x89, "from the visitor").bytes(mask = true))
        assertEquals(Raw(0x89, "from the visitor"), app.readFrame(masked = true))
        assertEquals("open", visitor.end(500), "No pong before the app's")
    }

    /** Close codes tell an app whether to come back, so they pass unchanged, with the answer of the other side. */
    @Test
    fun closeCodesPassBothWays(): Unit = runBlocking {
        start(RawBackend(answer = accept()))
        val codes = listOf(null, 1000, 1001, 1002, 1008, 1011, 1012, 1013, 3000, 4001)
        fun close(code: Int?) = Raw(0x88, if (code == null) "" else "${(code shr 8).toChar()}${(code and 0xff).toChar()}bye")
        val seen = codes.associateWith { code ->
            val (visitor, app) = open()
            app.send(close(code).bytes(mask = false))
            val there = visitor.readFrame(masked = false) == close(code)
            visitor.send(close(code).bytes(mask = true))
            val back = runCatching { app.readFrame(masked = true) == close(code) }.getOrDefault(false)
            val (visitor2, app2) = open()
            visitor2.send(close(code).bytes(mask = true))
            val there2 = app2.readFrame(masked = true) == close(code)
            runCatching { app2.send(close(code).bytes(mask = false)) }
            val back2 = runCatching { visitor2.readFrame(masked = false) == close(code) }.getOrDefault(false)
            "app closes $there, visitor answers $back, visitor closes $there2, app answers $back2, ${visitor.end()}, ${visitor2.end()}"
        }
        val all = "app closes true, visitor answers true, visitor closes true, app answers true, closed, closed"
        assertEquals(codes.joinToString("\n") { "$it: $all" }, seen.entries.joinToString("\n") { "${it.key}: ${it.value}" })
        assertNothingHeld()
    }

    @Test
    fun aFrameOf16MiBPasses(): Unit = runBlocking {
        start(RawBackend(answer = accept()))
        val (visitor, app) = open()
        val payload = testBytes(16 * 1024 * 1024)
        val sender = kotlin.concurrent.thread(isDaemon = true) { app.send(header(0x82, payload.size.toLong(), mask = false) + payload) }
        val frame = visitor.readFrame(masked = false)
        sender.join()
        assertEquals(0x82, frame.first)
        assertContentEquals(payload, frame.payload.toByteArray(Charsets.ISO_8859_1))
        assertBothWays(visitor, app)
    }

    /** Only the start of the frame is sent: Kovexy must not wait for a payload it will not take. */
    @Test
    fun aFrameOver16MiBEndsTheWebSocket(): Unit = runBlocking {
        start(RawBackend(answer = accept()))
        val (visitor, app) = open()
        app.send(header(0x82, 16L * 1024 * 1024 + 1, mask = false) + ByteArray(1000))
        assertEquals("closed", visitor.end())
        assertNothingHeld()
        val told = app.readFrame(masked = true)
        assertEquals(0x88 to 1009, told.first to (told.payload[0].code shl 8) + told.payload[1].code)
    }

    /** The backend's side of [WebSocketTimeoutTest]: its buffers fill, the relay must not hang on it. */
    @Test
    fun aBackendThatStopsReadingLosesTheWebSocket(): Unit = runBlocking {
        start(RawBackend(answer = accept()))
        harness.kovexy.webSockets.writeTimeoutForTests(1.seconds)
        val (visitor, app) = open()
        val frame = header(0x82, 512 * 1024, mask = true) + ByteArray(512 * 1024)
        val sender = kotlin.concurrent.thread(isDaemon = true) { runCatching { repeat(200) { visitor.send(frame) } } }
        assertNothingHeld()
        sender.join(10_000)
        assertEquals("closed", visitor.end())
        app.soTimeout = 10_000
        val rest = runCatching { app.getInputStream().copyTo(java.io.OutputStream.nullOutputStream()) }
        assertTrue(rest.exceptionOrNull() !is SocketTimeoutException, "The backend's connection is still open")
    }

    /** A frame no side may send ends the WebSocket, and what the visitor wrote never reaches the log. */
    @Test
    fun aBrokenFrameEndsTheWebSocketAndIsNotLogged(): Unit = runBlocking {
        val logs = CopyOnWriteArrayList<String>()
        start(RawBackend(answer = accept()))
        KLogger.configure {
            minLevel = KLogger.Level.DEBUG
            logToCustom(KLogger.Level.DEBUG) { level, tag, message -> logs += "$level $tag $message" }
        }
        try {
            // RSV1 without an extension, a close code nobody may send, a close code cut in half
            for (broken in listOf(Raw(0xc1, "topsecret"), Raw(0x88, "\u0003\u00edtopsecret"), Raw(0x88, "t"))) {
                val (visitor, _) = open()
                visitor.send(broken.bytes(mask = true))
                assertEquals("closed", runCatching { visitor.readFrame(masked = false) }.let { visitor.end() }, broken.toString())
            }
            assertNothingHeld()
        } finally {
            KLogger.configure { }
        }
        assertTrue(logs.none { "topsecret" in it }, logs.filter { "topsecret" in it }.joinToString("\n"))
    }

    /** RFC 6455 4.1: a client fails the handshake then. Browsers do the same with what Kovexy would pass on. */
    @Test
    fun whatNobodyAskedForIsNo101(): Unit = runBlocking {
        var extra = ""
        start(RawBackend { head -> accept(extra)(this, head) })
        val seen = listOf("Sec-WebSocket-Protocol: chat\r\n", "Sec-WebSocket-Extensions: permessage-deflate\r\n").map { extra = it; status() }
        assertEquals(listOf("502", "502"), seen)
        assertEquals(listOf("closed", "closed"), accepted.map { it.end() }, "The connections to the backend")
    }
}
