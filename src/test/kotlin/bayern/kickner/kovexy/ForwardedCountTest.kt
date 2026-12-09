package bayern.kickner.kovexy

import bayern.kickner.kovexy.proxy.MAX_FORWARDS_PER_ADDRESS
import bayern.kickner.kovexy.proxy.MAX_WEBSOCKETS_PER_ADDRESS
import bayern.kickner.kovexy.stats.DomainTraffic
import bayern.kickner.kovexy.stats.trafficSince
import io.ktor.server.application.install
import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.routing
import io.ktor.server.websocket.WebSockets
import io.ktor.server.websocket.webSocket
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import java.net.Socket
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** The statistics count as forwarded only what reached the backend, not what the limits refused with 503. */
class ForwardedCountTest {
    private val wsSeen = AtomicInteger()
    private val httpSeen = AtomicInteger()
    private val backendPort = freePort()
    private val backend = embeddedServer(CIO, port = backendPort, host = "127.0.0.1") {
        install(WebSockets)
        routing {
            webSocket("/ws") {
                wsSeen.incrementAndGet()
                for (frame in incoming) Unit
            }
            get("/slow") {
                httpSeen.incrementAndGet()
                delay(3000)
                call.respondText("late")
            }
        }
    }.start(wait = false)

    private val config = """
        { "admin": { "port": ADMIN_PORT }, "trustedProxies": ["127.0.0.1/32"],
          "backends": [ { "name": "app", "address": "127.0.0.1:$backendPort" } ],
          "domains": [ { "name": "a.test", "routes": [ { "path": "/", "target": { "type": "backend", "backend": "app" } } ] } ] }
    """.trimIndent()

    /** Sends [request] from [visitor] on a new TLS connection and reads the status line, the rest stays unread. */
    private fun send(port: Int, request: String, visitor: String): Pair<Socket, () -> String> {
        val plain = Socket("127.0.0.1", port)
        val socket = trustAllContext.socketFactory.createSocket(plain, "127.0.0.1", port, true) as SSLSocket
        socket.sslParameters = socket.sslParameters.apply { serverNames = listOf(SNIHostName("a.test")) }
        socket.soTimeout = 20_000
        socket.startHandshake()
        socket.outputStream.write("${request}Host: a.test\r\nX-Forwarded-For: $visitor\r\n\r\n".toByteArray())
        socket.outputStream.flush()
        return socket to {
            val line = StringBuilder()
            while (line.endsWith("\r\n").not()) {
                val b = socket.inputStream.read()
                if (b < 0) break
                line.append(b.toChar())
            }
            line.trim().toString()
        }
    }

    private fun webSocket(port: Int, visitor: String) = send(
        port,
        "GET /ws HTTP/1.1\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n",
        visitor,
    )

    private suspend fun Harness.traffic(): DomainTraffic? {
        delay(2500)
        kovexy.accessLog.flush()
        return kovexy.storage.trafficSince(kovexy.accessLog.hourStart(System.currentTimeMillis()) - 23 * 3_600_000L)["a.test"]
    }

    @Test
    fun aWebSocketRefusedByTheLimitIsNotForwarded(): Unit = runBlocking {
        try {
            Harness(config).use { h ->
                repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
                val open = (1..MAX_WEBSOCKETS_PER_ADDRESS).map { webSocket(h.ports.https, "203.0.113.5").let { (s, status) -> s to status() } }
                assertTrue(open.all { it.second.contains(" 101") }, "${open.map { it.second }}")
                val (extra, status) = webSocket(h.ports.https, "203.0.113.5")
                assertTrue(status().contains(" 503"))
                extra.close()
                open.forEach { it.first.close() }
                repeat(200) { if (h.kovexy.webSockets.count > 0) delay(50) }
                assertEquals(MAX_WEBSOCKETS_PER_ADDRESS, wsSeen.get())
                assertEquals(DomainTraffic(requests = MAX_WEBSOCKETS_PER_ADDRESS + 1L, forwarded = MAX_WEBSOCKETS_PER_ADDRESS.toLong()), h.traffic())
                assertEquals("", h.kovexy.accessLog.latest(domain = "a.test", status = 5).single().backend)
            }
        } finally {
            backend.stop(100, 1000)
        }
    }

    @Test
    fun aRequestRefusedByTheForwardLimitIsNotForwarded(): Unit = runBlocking {
        try {
            Harness(config).use { h ->
                repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
                val held = (1..MAX_FORWARDS_PER_ADDRESS).map { send(h.ports.https, "GET /slow HTTP/1.1\r\nConnection: close\r\n", "203.0.113.6") }
                repeat(100) { if (httpSeen.get() < MAX_FORWARDS_PER_ADDRESS) delay(50) }
                val (extra, status) = send(h.ports.https, "GET /slow HTTP/1.1\r\nConnection: close\r\n", "203.0.113.6")
                assertTrue(status().contains(" 503"))
                extra.close()
                assertTrue(held.all { (socket, status) -> socket.use { status().contains(" 200") } })
                assertEquals(MAX_FORWARDS_PER_ADDRESS, httpSeen.get())
                assertEquals(DomainTraffic(requests = MAX_FORWARDS_PER_ADDRESS + 1L, forwarded = MAX_FORWARDS_PER_ADDRESS.toLong()), h.traffic())
                assertEquals("", h.kovexy.accessLog.latest(domain = "a.test", status = 5).single().backend)
            }
        } finally {
            backend.stop(100, 1000)
        }
    }
}
