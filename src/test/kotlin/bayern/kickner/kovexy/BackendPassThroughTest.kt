package bayern.kickner.kovexy

import io.ktor.http.ContentType
import io.ktor.http.HttpStatusCode
import io.ktor.server.cio.CIO
import io.ktor.server.engine.embeddedServer
import io.ktor.server.request.receive
import io.ktor.server.response.respondBytes
import io.ktor.server.response.respondText
import io.ktor.server.routing.get
import io.ktor.server.routing.post
import io.ktor.server.routing.routing
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import java.io.ByteArrayOutputStream
import java.util.zip.GZIPOutputStream
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import java.net.InetAddress
import java.net.ServerSocket
import kotlin.concurrent.thread

/**
 * What a backend answers reaches the visitor as it is, and nothing of one visitor's exchange reaches another. Jetty's
 * HttpClient keeps cookies, handles 401 itself and decodes gzip by default, Kovexy turns all of it off.
 */
class BackendPassThroughTest {
    private val backendPort = freePort()
    private val backend = embeddedServer(CIO, port = backendPort, host = "127.0.0.1") {
        routing {
            get("/login") {
                call.response.headers.append("Set-Cookie", "session=alice; Path=/; HttpOnly")
                call.respondText("logged in")
            }
            get("/whoami") { call.respondText("cookie=" + call.request.headers.getAll("Cookie").orEmpty().joinToString("|")) }
            get("/api") { call.respondText("{\"error\":\"not logged in\"}", ContentType.Application.Json, HttpStatusCode.Unauthorized) }
            post("/upload") {
                val bytes = call.receive<ByteArray>()
                call.respondText("got ${bytes.size}")
            }
            get("/encoding") { call.respondText("accept-encoding=" + call.request.headers.getAll("Accept-Encoding").orEmpty().joinToString("|")) }
            get("/gzip") {
                call.response.headers.append("Content-Encoding", "gzip")
                call.respondBytes(GZIPPED, ContentType.Text.Plain)
            }
            post("/limit") { call.respondText("too big", ContentType.Text.Plain, HttpStatusCode.PayloadTooLarge) }
            get("/big401") {
                call.response.headers.append("WWW-Authenticate", "Basic realm=\"app\"")
                call.respondText("x".repeat(20_000), ContentType.Text.Html, HttpStatusCode.Unauthorized)
            }
        }
    }.start(wait = false)
    private lateinit var harness: Harness

    @BeforeTest
    fun setUp() {
        harness = Harness(
            """
            {
              "admin": { "port": ADMIN_PORT },
              "backends": [ { "name": "app", "address": "127.0.0.1:$backendPort" } ],
              "domains": [
                { "name": "a.test", "target": { "type": "backend", "backend": "app" } }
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
        backend.stop(100, 1000)
    }

    /** Jetty's HttpClient keeps a cookie store by default: one visitor's session reached every other visitor. */
    @Test
    fun aCookieTheBackendSetForOneVisitorNeverReachesAnother(): Unit = runBlocking {
        assertEquals(200, harness.https("a.test", "/login").status)
        // Another visitor without any cookie
        val other = harness.https("a.test", "/whoami")
        assertEquals("cookie=", other.body.decodeToString())
    }

    /** Jetty's WWWAuthenticationProtocolHandler takes a 401 without WWW-Authenticate for a protocol violation. */
    @Test
    fun a401WithoutWwwAuthenticateReachesTheVisitor(): Unit = runBlocking {
        val response = harness.https("a.test", "/api")
        assertEquals(401, response.status)
        assertEquals("{\"error\":\"not logged in\"}", response.body.decodeToString())
    }

    /** The same handler buffers a 401 body and gives up above 16 KiB. */
    @Test
    fun a401WithALargeBodyReachesTheVisitor(): Unit = runBlocking {
        val response = harness.https("a.test", "/big401")
        assertEquals(401, response.status)
        assertEquals(20_000, response.body.size)
    }

    /** A backend that refuses an upload before reading it, like an app with a size limit. */
    @Test
    fun anEarlyAnswerToAnUploadReachesTheVisitor(): Unit = runBlocking {
        val response = harness.https("a.test", "/limit", method = "POST", body = testBytes(5_000_000))
        assertEquals(413, response.status)
        assertEquals("too big", response.body.decodeToString())
    }

    /** The client keeps handling `100 Continue`: an upload that asks for it still arrives whole. */
    @Test
    fun anUploadWithExpectContinueArrives(): Unit = runBlocking {
        val response = harness.https("a.test", "/upload", method = "POST", headers = listOf("Expect" to "100-continue"), body = testBytes(200_000))
        assertEquals(200, response.status)
        assertEquals("got 200000", response.body.decodeToString())
    }

    /** Jetty asks for gzip on its own unless its decoders are removed after the start. The backend must see what the visitor sent. */
    @Test
    fun theBackendGetsNoAcceptEncodingTheVisitorDidNotSend(): Unit = runBlocking {
        assertEquals("accept-encoding=", harness.https("a.test", "/encoding").body.decodeToString())
        assertEquals("accept-encoding=br", harness.https("a.test", "/encoding", headers = listOf("Accept-Encoding" to "br")).body.decodeToString())
    }

    /** A compressed answer reaches the visitor compressed, with its Content-Encoding, byte for byte. */
    @Test
    fun aGzipAnswerIsNotDecoded(): Unit = runBlocking {
        val response = harness.https("a.test", "/gzip", headers = listOf("Accept-Encoding" to "gzip"))
        assertEquals(200, response.status)
        assertEquals("gzip", response.header("Content-Encoding"))
        assertContentEquals(GZIPPED, response.body)
    }

    private companion object {
        val GZIPPED: ByteArray = ByteArrayOutputStream().also { out -> GZIPOutputStream(out).use { it.write("hello ".repeat(1000).toByteArray()) } }.toByteArray()
    }

    /** A backend that sends endless response headers gets 502 instead of filling Kovexy's memory. */
    @Test
    fun hugeBackendResponseHeadersAreRefused(): Unit = runBlocking {
        val server = ServerSocket(0, 50, InetAddress.getLoopbackAddress())
        thread(isDaemon = true) {
            while (server.isClosed.not()) {
                val socket = runCatching { server.accept() }.getOrNull() ?: break
                thread(isDaemon = true) {
                    quietly {
                        socket.use { s ->
                            // The whole request header first, closing on an unread request would reset the connection
                            val input = s.getInputStream()
                            val request = buildString { while (endsWith("\r\n\r\n").not()) append(input.read().takeIf { it >= 0 }?.toChar() ?: break) }
                            val out = s.getOutputStream().buffered()
                            out.write("HTTP/1.1 200 OK\r\n".toByteArray())
                            // 2 MB of headers for /big, a few for anything else
                            val lines = if ("/big" in request) 20_000 else 3
                            repeat(lines) { out.write("X-Line-$it: ${"y".repeat(90)}\r\n".toByteArray()) }
                            out.write("Content-Length: 2\r\n\r\nok".toByteArray())
                            out.flush()
                        }
                    }
                }
            }
        }
        try {
            Harness("""{ "admin": { "port": ADMIN_PORT }, "backends": [ { "name": "app", "address": "127.0.0.1:${server.localPort}" } ], "domains": [ { "name": "a.test", "target": { "type": "backend", "backend": "app" } } ] }""").use { h ->
                repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
                assertEquals(502, h.https("a.test", "/big").status)
                val normal = h.https("a.test", "/small")
                assertEquals(200, normal.status, "Ordinary headers pass")
                assertEquals("ok", normal.text)
            }
        } finally {
            server.close()
        }
    }

    /** What the limits of Kovexy allow reaches the other side, in both directions. Browsers with many cookies need it. */
    @Test
    fun headersWithinTheLimitsPass(): Unit = runBlocking {
        RawBackend { head ->
            val size = head.first().substringAfter("/answer/", "").substringBefore(' ').toIntOrNull() ?: 0
            send("HTTP/1.1 200 OK\r\n" + (1..size).joinToString("") { "X-Line-$it: ${"y".repeat(1000)}\r\n" } + "Content-Length: 2\r\nConnection: close\r\n\r\nok")
        }.use { backend ->
            Harness("""{ "admin": { "port": ADMIN_PORT }, "backends": [ { "name": "app", "address": "${backend.address}" } ], "domains": [ { "name": "a.test", "target": { "type": "backend", "backend": "app" } } ] }""").use { h ->
                repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
                fun cookies(count: Int) = listOf("Cookie" to (1..count).joinToString("; ") { "c$it=${"a".repeat(1000)}" })
                assertEquals(200, h.https("a.test", "/", headers = cookies(15)).status)
                assertEquals(1, backend.heads.last().count { it.startsWith("Cookie: ") && it.length > 15_000 })
                assertEquals(431, h.https("a.test", "/", headers = cookies(20)).status)
                h.kovexy.configStore.update { it.copy(limits = it.limits.copy(maxRequestHeaderBytes = 64 * 1024)) }
                assertEquals(200, h.https("a.test", "/", headers = cookies(50)).status, "A raised limit counts for the backend too")

                val answer = h.https("a.test", "/answer/60")
                assertEquals(200, answer.status)
                assertEquals(1000, answer.header("X-Line-60")?.length)
                assertEquals(502, h.https("a.test", "/answer/70").status)
            }
        }
    }
}
