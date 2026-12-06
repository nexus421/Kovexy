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

/**
 * What a backend answers reaches the visitor as it is, and nothing of one visitor's exchange reaches another. Jetty's
 * HttpClient kept cookies and handled 401 itself by default (review of 06.12.2026, R38-1 and R38-2), both tests were
 * red before the fix. It also decoded gzip on its own (review of 06.12.2026, R39-1).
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
}
