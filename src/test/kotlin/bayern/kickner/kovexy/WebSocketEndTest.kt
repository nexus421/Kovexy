package bayern.kickner.kovexy

import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import java.io.DataInputStream
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketTimeoutException
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * The end of a WebSocket reaches the other side. A visitor that only listens (a live view) would otherwise never notice
 * that the backend is gone and never reconnect. A WebSocket that is only quiet stays open.
 */
class WebSocketEndTest {
    private val server = ServerSocket(0, 50, InetAddress.getLoopbackAddress())

    /** The backend's side of every WebSocket, after its handshake. */
    private val accepted = LinkedBlockingQueue<Socket>()
    private lateinit var harness: Harness

    @BeforeTest
    fun setUp() {
        thread(isDaemon = true) {
            while (server.isClosed.not()) {
                val socket = runCatching { server.accept() }.getOrNull() ?: break
                runCatching {
                    val key = Regex("sec-websocket-key: (\\S+)", RegexOption.IGNORE_CASE).find(head(socket))!!.groupValues[1]
                    val accept = Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-1").digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").toByteArray()))
                    socket.outputStream.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: $accept\r\n\r\n".toByteArray())
                    socket.outputStream.flush()
                    accepted += socket
                }
            }
        }
        harness = Harness(
            """
            {
              "admin": { "port": ADMIN_PORT },
              "backends": [ { "name": "app", "address": "127.0.0.1:${server.localPort}" } ],
              "domains": [ { "name": "a.test", "target": { "type": "backend", "backend": "app" } } ]
            }
            """.trimIndent(),
        )
        runBlocking { repeat(100) { if (harness.kovexy.keyManager.certificateOf("a.test") == null) delay(50) } }
    }

    @AfterTest
    fun tearDown() {
        harness.close()
        server.close()
    }

    private fun head(socket: Socket): String = buildString {
        while (endsWith("\r\n\r\n").not()) append(socket.inputStream.read().also { if (it < 0) return@buildString }.toChar())
    }

    /** Opens a WebSocket, returns the visitor's and the backend's side. */
    private fun open(): Pair<SSLSocket, Socket> {
        val visitor = trustAllContext.socketFactory.createSocket(Socket("127.0.0.1", harness.ports.https), "a.test", harness.ports.https, true) as SSLSocket
        visitor.sslParameters = visitor.sslParameters.apply { serverNames = listOf(SNIHostName("a.test")) }
        visitor.outputStream.write("GET /ws HTTP/1.1\r\nHost: a.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n".toByteArray())
        visitor.outputStream.flush()
        assertTrue(head(visitor).startsWith("HTTP/1.1 101"))
        visitor.soTimeout = 5000
        return visitor to accepted.poll(5, TimeUnit.SECONDS)!!.apply { soTimeout = 5000 }
    }

    /** Sends a frame, masked like every frame of a visitor if [mask]. The mask is zero, so the payload stays as it is. */
    private fun Socket.frame(opcode: Int, payload: ByteArray, mask: Boolean) {
        outputStream.write(byteArrayOf((0x80 or opcode).toByte(), (payload.size or if (mask) 0x80 else 0).toByte()) + (if (mask) ByteArray(4) else ByteArray(0)) + payload)
        outputStream.flush()
    }

    /** Reads one short frame, returns opcode and payload. */
    private fun Socket.readFrame(): Pair<Int, ByteArray> {
        val input = DataInputStream(inputStream)
        val opcode = input.readUnsignedByte() and 0x0f
        val length = input.readUnsignedByte()
        val mask = if (length and 0x80 != 0) ByteArray(4).also(input::readFully) else ByteArray(4)
        val payload = ByteArray(length and 0x7f).also(input::readFully)
        return opcode to ByteArray(payload.size) { (payload[it].toInt() xor mask[it % 4].toInt()).toByte() }
    }

    /** What the side sees within its read timeout: `closed`, `open` or a frame nobody expected. */
    private fun Socket.end(): String = try {
        val b = inputStream.read()
        if (b < 0) "closed" else "byte $b"
    } catch (e: SocketTimeoutException) {
        "open"
    } catch (e: IOException) {
        "closed"
    }

    private suspend fun assertNothingHeld() {
        repeat(100) { if (harness.kovexy.webSockets.count > 0) delay(50) }
        assertEquals(0, harness.kovexy.webSockets.count)
    }

    @Test
    fun aListeningVisitorIsClosedWhenTheBackendConnectionEnds(): Unit = runBlocking {
        val (visitor, backend) = open()
        backend.frame(1, "hi".toByteArray(), mask = false)
        assertContentEquals("hi".toByteArray(), visitor.readFrame().second)
        backend.close()
        assertEquals("closed", visitor.end())
        assertNothingHeld()
    }

    @Test
    fun aListeningVisitorIsClosedWhenTheBackendIsReset(): Unit = runBlocking {
        val (visitor, backend) = open()
        backend.setSoLinger(true, 0)
        backend.close()
        assertEquals("closed", visitor.end())
        assertNothingHeld()
    }

    /** Both close frames pass with their code, then both connections end. */
    @Test
    fun aCloseByTheBackendPassesWithItsCodeAndTheAnswerToIt(): Unit = runBlocking {
        val (visitor, backend) = open()
        backend.frame(8, CLOSE_4001, mask = false)
        val (opcode, payload) = visitor.readFrame()
        assertEquals(8, opcode)
        assertContentEquals(CLOSE_4001, payload)
        visitor.frame(8, CLOSE_4001, mask = true)
        val answer = backend.readFrame()
        assertEquals(8, answer.first, "The visitor's answer reaches the backend")
        assertContentEquals(CLOSE_4001, answer.second)
        assertEquals("closed", visitor.end())
        assertNothingHeld()
    }

    @Test
    fun aCloseByTheVisitorIsAnsweredByTheBackend(): Unit = runBlocking {
        val (visitor, backend) = open()
        visitor.frame(8, CLOSE_4001, mask = true)
        val (opcode, payload) = backend.readFrame()
        assertEquals(8, opcode)
        assertContentEquals(CLOSE_4001, payload)
        backend.frame(8, CLOSE_4001, mask = false)
        val answer = visitor.readFrame()
        assertEquals(8, answer.first, "The backend's answer reaches the visitor")
        assertContentEquals(CLOSE_4001, answer.second)
        assertEquals("closed", visitor.end())
        assertNothingHeld()
    }

    /** A side that never answers a close frame does not hold the WebSocket. */
    @Test
    fun aCloseFrameWithoutAnAnswerStillEndsTheWebSocket(): Unit = runBlocking {
        val (visitor, backend) = open()
        backend.frame(8, CLOSE_4001, mask = false)
        assertEquals(8, visitor.readFrame().first)
        assertEquals("closed", visitor.end())
        assertNothingHeld()
    }

    /** Kovexy ends a WebSocket itself after a ban or a config change: both sides still get the close frame first. */
    @Test
    fun aCloseByKovexyReachesBothSidesBeforeTheConnectionEnds(): Unit = runBlocking {
        val (visitor, backend) = open()
        repeat(100) { if (harness.kovexy.webSockets.count == 0) delay(20) }
        // Not in this scope, reading below blocks its only thread
        harness.kovexy.webSockets.closeWhere(CoroutineScope(Dispatchers.IO), "for the test") { true }
        for (side in listOf(visitor, backend)) {
            val (opcode, payload) = side.readFrame()
            assertEquals(8, opcode)
            assertContentEquals(byteArrayOf(0x03, 0xf0.toByte()), payload.copyOf(2), "Code 1008, violated policy")
        }
        assertEquals("closed", visitor.end())
        assertNothingHeld()
    }

    @Test
    fun theBackendIsClosedWhenTheVisitorGoesAway(): Unit = runBlocking {
        val (visitor, backend) = open()
        visitor.close()
        assertEquals("closed", backend.end())
        assertNothingHeld()
    }

    @Test
    fun aQuietWebSocketStaysOpenAndOthersAreNotTouched(): Unit = runBlocking {
        val (visitor, backend) = open()
        val (_, dying) = open()
        dying.close()
        visitor.soTimeout = 4000
        assertEquals("open", visitor.end(), "A quiet WebSocket must stay open when another one ends")
        assertEquals(1, harness.kovexy.webSockets.count)
        visitor.frame(1, "ping".toByteArray(), mask = true)
        assertContentEquals("ping".toByteArray(), backend.readFrame().second)
        backend.frame(1, "pong".toByteArray(), mask = false)
        assertContentEquals("pong".toByteArray(), visitor.readFrame().second)
    }

    private companion object {
        /** Payload of a close frame with the app's own code 4001. */
        val CLOSE_4001 = byteArrayOf(0x0f, 0xa1.toByte())
    }
}
