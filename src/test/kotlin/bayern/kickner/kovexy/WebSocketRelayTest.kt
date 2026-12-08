package bayern.kickner.kovexy

import io.ktor.client.HttpClient
import io.ktor.client.engine.cio.CIO
import io.ktor.client.plugins.websocket.WebSockets
import io.ktor.client.plugins.websocket.webSocketSession
import io.ktor.client.request.header
import io.ktor.websocket.ChannelOverflow
import io.ktor.websocket.Frame
import io.ktor.websocket.readBytes
import io.ktor.websocket.readText
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.net.Socket
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * The WebSocket relay passes frames unchanged, and a visitor who stops reading loses the WebSocket after the write
 * timeout instead of holding the backend's frames in Kovexy's memory.
 */
class WebSocketRelayTest {
    private fun config(backend: Int) = """
        { "admin": { "port": ADMIN_PORT }, "backends": [ { "name": "app", "address": "127.0.0.1:$backend" } ],
          "domains": [ { "name": "a.test", "routes": [ { "path": "/", "target": { "type": "backend", "backend": "app" } } ] } ] }
    """.trimIndent()

    /**
     * A client whose channels hold one frame like Kovexy's own. Ktor's default has no bound, against `/ws-flood` its
     * reader would fill the test JVM's heap faster than the test takes the frames.
     */
    private fun client() = HttpClient(CIO) {
        install(WebSockets) {
            channels {
                incoming = bounded(1, ChannelOverflow.SUSPEND)
                outgoing = bounded(1, ChannelOverflow.SUSPEND)
            }
        }
        engine { https { trustManager = TrustAllManager } }
    }

    /** A WebSocket handshake over TLS that never reads anything after the response header, with a small receive buffer. */
    private fun silentVisitor(port: Int, path: String, headers: String = ""): Socket {
        val plain = Socket().apply { receiveBufferSize = 4096; connect(java.net.InetSocketAddress("127.0.0.1", port)) }
        val socket = trustAllContext.socketFactory.createSocket(plain, "127.0.0.1", port, true) as SSLSocket
        socket.sslParameters = socket.sslParameters.apply { serverNames = listOf(SNIHostName("a.test")) }
        socket.startHandshake()
        socket.outputStream.write(
            ("GET $path HTTP/1.1\r\nHost: a.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
                "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n$headers\r\n").toByteArray(),
        )
        val head = StringBuilder()
        while (head.endsWith("\r\n\r\n").not()) head.append(socket.inputStream.read().toChar())
        assertTrue(head.startsWith("HTTP/1.1 101"), head.toString())
        return socket
    }

    @Test
    fun framesArriveUnchanged(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(config(backend.port)).use { h ->
                val client = client()
                try {
                    val session = client.webSocketSession("wss://127.0.0.1:${h.ports.https}/ws-frames/300000") { header("Host", "a.test") }
                    assertEquals("hello ä", (withTimeout(5.seconds) { session.incoming.receive() } as Frame.Text).readText())
                    assertContentEquals(testBytes(300_000), (withTimeout(5.seconds) { session.incoming.receive() } as Frame.Binary).readBytes())
                } finally {
                    client.close()
                }
            }
        }
    }

    @Test
    fun aVisitorWhoStopsReadingLosesTheWebSocket(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(config(backend.port)).use { h ->
                h.kovexy.webSockets.writeTimeoutForTests(1.seconds)
                silentVisitor(h.ports.https, "/ws-flood").use {
                    repeat(100) { if (h.kovexy.webSockets.count == 0) delay(50) }
                    assertEquals(1, h.kovexy.webSockets.count, "the WebSocket is open")
                    repeat(300) { if (h.kovexy.webSockets.count > 0) delay(50) }
                    assertEquals(0, h.kovexy.webSockets.count, "closed after the write timeout")
                }
            }
        }
    }

    @Test
    fun aVisitorWhoReadsKeepsTheWebSocket(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(config(backend.port)).use { h ->
                h.kovexy.webSockets.writeTimeoutForTests(1.seconds)
                val client = client()
                try {
                    val session = client.webSocketSession("wss://127.0.0.1:${h.ports.https}/ws-flood") { header("Host", "a.test") }
                    val until = System.currentTimeMillis() + 4000
                    var frames = 0
                    while (System.currentTimeMillis() < until) {
                        withTimeout(5.seconds) { session.incoming.receive() }
                        frames++
                    }
                    assertTrue(frames > 10, "frames received: $frames")
                    assertEquals(1, h.kovexy.webSockets.count, "still open after four times the write timeout")
                } finally {
                    client.close()
                }
            }
        }
    }

    private fun trapConfig(backend: Int, closeDelay: String = "") = """
        { "admin": { "port": ADMIN_PORT }, "trustedProxies": ["127.0.0.1/32"], $closeDelay
          "accessProfiles": [ { "name": "p", "trapPaths": { "enabled": true, "paths": ["/trap"] } } ],
          "backends": [ { "name": "app", "address": "127.0.0.1:$backend" } ],
          "domains": [ { "name": "a.test", "access": "p", "routes": [ { "path": "/", "target": { "type": "backend", "backend": "app" } } ] } ] }
    """.trimIndent()

    /**
     * A ban closes every WebSocket of the address at once, also when one of them does not read: closing one must not
     * wait for that visitor, and the others must not wait behind it.
     */
    @Test
    fun aBanClosesEveryWebSocketOfTheAddressAlsoOneThatDoesNotRead(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(trapConfig(backend.port)).use { h ->
                val visitor = "X-Forwarded-For: 203.0.113.7\r\n"
                silentVisitor(h.ports.https, "/ws-flood", visitor).use {
                    val client = client()
                    try {
                        client.webSocketSession("wss://127.0.0.1:${h.ports.https}/ws") { header("Host", "a.test"); header("X-Forwarded-For", "203.0.113.7") }
                        repeat(100) { if (h.kovexy.webSockets.count < 2) delay(50) }
                        assertEquals(2, h.kovexy.webSockets.count)
                        // Let the silent visitor's buffers fill, so a close frame to it cannot be written
                        delay(2000)
                        assertEquals(403, h.https("a.test", "/trap", headers = listOf("X-Forwarded-For" to "203.0.113.7")).status)
                        repeat(200) { if (h.kovexy.webSockets.count > 0) delay(50) }
                        assertEquals(0, h.kovexy.webSockets.count, "both WebSockets are closed within seconds")
                    } finally {
                        client.close()
                    }
                }
            }
        }
    }

    /** A config change closes every WebSocket, also one whose visitor does not read. */
    @Test
    fun aConfigChangeClosesEveryWebSocketAlsoOneThatDoesNotRead(): Unit = runBlocking {
        TestBackend().use { backend ->
            Harness(trapConfig(backend.port, "\"webSocketCloseDelay\": \"0s\",")).use { h ->
                silentVisitor(h.ports.https, "/ws-flood").use {
                    val client = client()
                    try {
                        client.webSocketSession("wss://127.0.0.1:${h.ports.https}/ws") { header("Host", "a.test") }
                        repeat(100) { if (h.kovexy.webSockets.count < 2) delay(50) }
                        assertEquals(2, h.kovexy.webSockets.count)
                        delay(2000)
                        h.writeConfigByHand(trapConfig(backend.port, "\"webSocketCloseDelay\": \"0s\", \"updateCheck\": false,"))
                        repeat(200) { if (h.kovexy.webSockets.count > 0) delay(50) }
                        assertEquals(0, h.kovexy.webSockets.count, "both WebSockets are closed within seconds")
                    } finally {
                        client.close()
                    }
                }
            }
        }
    }

}
