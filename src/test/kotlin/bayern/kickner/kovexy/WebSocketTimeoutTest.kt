package bayern.kickner.kovexy

import bayern.kickner.kovexy.proxy.MAX_WEBSOCKETS_PER_ADDRESS
import io.ktor.server.application.install
import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import io.ktor.server.routing.routing
import io.ktor.server.websocket.WebSockets
import io.ktor.server.websocket.webSocket
import io.ktor.websocket.Frame
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import java.io.IOException
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * A visitor that reads nothing loses the whole WebSocket at the write timeout: Kovexy closes its connection and its
 * place is free again at once, not only after Jetty's idle timeout of 60 minutes.
 */
class WebSocketTimeoutTest {
    private val backendPort = freePort()
    private val backend = embeddedServer(CIO, port = backendPort, host = "127.0.0.1") {
        install(WebSockets)
        routing {
            // Ordinary frames like a log or event stream, 32 MiB, far more than the buffers on the way hold. Not without
            // end: the outgoing queue of this test server has no bound and would fill the test's heap
            webSocket("/stream") {
                val chunk = ByteArray(64 * 1024)
                repeat(512) { send(Frame.Binary(true, chunk)) }
                for (frame in incoming) Unit
            }
        }
    }.start(wait = false)

    private val config = """
        { "admin": { "port": ADMIN_PORT }, "trustedProxies": ["127.0.0.1/32"],
          "backends": [ { "name": "app", "address": "127.0.0.1:$backendPort" } ],
          "domains": [ { "name": "a.test", "routes": [ { "path": "/", "target": { "type": "backend", "backend": "app" } } ] } ] }
    """.trimIndent()

    /** Opens a WebSocket from [visitor] with a small receive buffer and reads only the status line and headers. */
    private fun open(port: Int, visitor: String): Pair<SSLSocket, String> {
        val plain = Socket().apply { receiveBufferSize = 4096; connect(InetSocketAddress("127.0.0.1", port)) }
        val socket = trustAllContext.socketFactory.createSocket(plain, "127.0.0.1", port, true) as SSLSocket
        socket.sslParameters = socket.sslParameters.apply { serverNames = listOf(SNIHostName("a.test")) }
        socket.soTimeout = 10_000
        socket.startHandshake()
        socket.outputStream.write(
            ("GET /stream HTTP/1.1\r\nHost: a.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n" +
                "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nX-Forwarded-For: $visitor\r\n\r\n").toByteArray(),
        )
        val head = StringBuilder()
        while (head.endsWith("\r\n\r\n").not()) {
            val b = socket.inputStream.read()
            if (b < 0) break
            head.append(b.toChar())
        }
        return socket to head.lineSequence().first()
    }

    /** Whether Kovexy closed the connection: reading what is left ends with EOF or an error, not with a read timeout. */
    private fun isClosed(socket: SSLSocket): Boolean {
        socket.soTimeout = 5000
        val buffer = ByteArray(64 * 1024)
        var total = 0L
        return try {
            while (total < 64L * 1024 * 1024) {
                val n = socket.inputStream.read(buffer)
                if (n < 0) return true
                total += n
            }
            false
        } catch (e: SocketTimeoutException) {
            false
        } catch (e: IOException) {
            true
        }
    }

    @Test
    fun aVisitorThatReadsNothingLosesItsConnectionAndPlace(): Unit = runBlocking {
        try {
            Harness(config).use { h ->
                h.kovexy.webSockets.writeTimeoutForTests(1.seconds)
                repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
                val visitor = "203.0.113.8"
                val silent = (1..MAX_WEBSOCKETS_PER_ADDRESS).map { open(h.ports.https, visitor) }
                assertTrue(silent.all { it.second.contains(" 101") }, "handshakes: ${silent.map { it.second }}")
                val start = System.currentTimeMillis()
                // The relays end after the write timeout
                repeat(400) { if (h.kovexy.webSockets.count > 0) delay(50) }
                assertEquals(0, h.kovexy.webSockets.count)
                // The places of the address are free again: one more WebSocket of it is let in
                var status = ""
                while (status.contains(" 101").not() && System.currentTimeMillis() - start < 20_000) {
                    val (socket, line) = open(h.ports.https, visitor)
                    socket.close()
                    status = line
                    if (status.contains(" 101").not()) delay(250)
                }
                println("WSTIMEOUT place free after ${System.currentTimeMillis() - start} ms: $status")
                assertTrue(status.contains(" 101"), "one more WebSocket of the address got: $status")
                // The silent visitors' connections are closed, not left open for Jetty's idle timeout
                val closed = silent.count { (socket, _) -> isClosed(socket) }
                println("WSTIMEOUT closed connections $closed of ${silent.size}")
                assertEquals(silent.size, closed, "silent visitors' connections still open")
            }
        } finally {
            backend.stop(100, 1000)
        }
    }
}
