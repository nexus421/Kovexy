package bayern.kickner.kovexy

import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Visitors that speak HTTP/2 with Kovexy, which browsers do on the TLS port. Kovexy forwards each stream as an HTTP/1.1
 * request to the backend. The other proxy tests speak HTTP/1.1.
 */
class Http2VisitorTest {
    private val backend = TestBackend()
    private lateinit var harness: Harness
    private lateinit var base: String

    /** The JDK client, it checks the name against the certificate, so the domain is `localhost`. */
    private val client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_2).sslContext(trustAllContext).build()

    @BeforeTest
    fun setUp() {
        harness = Harness(
            """
            {
              "admin": { "port": ADMIN_PORT },
              "backends": [ { "name": "app", "address": "127.0.0.1:${backend.port}" } ],
              "domains": [ { "name": "localhost", "target": { "type": "backend", "backend": "app" } } ]
            }
            """.trimIndent(),
        )
        base = "https://localhost:${harness.ports.https}"
        runBlocking {
            repeat(100) {
                if (harness.kovexy.keyManager.certificateOf("localhost") != null) return@runBlocking
                delay(50)
            }
            error("No certificate for localhost")
        }
    }

    @AfterTest
    fun tearDown() {
        client.close()
        harness.close()
        backend.close()
    }

    private fun send(request: HttpRequest.Builder): HttpResponse<String> = client.send(request.build(), HttpResponse.BodyHandlers.ofString())

    @Test
    fun aGetIsForwardedOverHttp2(): Unit = runBlocking {
        val response = send(HttpRequest.newBuilder(URI("$base/echo?q=1")))
        assertEquals(HttpClient.Version.HTTP_2, response.version())
        assertEquals(200, response.statusCode())
        assertTrue("method=GET" in response.body() && "uri=/echo?q=1" in response.body(), response.body())
        assertTrue("x-forwarded-proto=https" in response.body(), response.body())
    }

    /** Browsers send one field per cookie over HTTP/2. RFC 9113, 8.2.3: they are joined before an HTTP/1.1 backend gets them. */
    @Test
    fun cookiesSentOneByOneReachTheBackendAsOneHeader(): Unit = runBlocking {
        val response = send(HttpRequest.newBuilder(URI("$base/echo")).header("Cookie", "theme=dark").header("Cookie", "sid=abc").header("Cookie", "last=1"))
        assertEquals(HttpClient.Version.HTTP_2, response.version())
        assertEquals(listOf("cookie=theme=dark; sid=abc; last=1"), response.body().lines().filter { it.startsWith("cookie=") })
    }

    @Test
    fun uploadsArriveWholeWithAndWithoutLength(): Unit = runBlocking {
        val data = testBytes(3_000_000)
        val withLength = send(HttpRequest.newBuilder(URI("$base/upload")).POST(HttpRequest.BodyPublishers.ofByteArray(data)))
        assertEquals(HttpClient.Version.HTTP_2, withLength.version())
        assertEquals(sha256(data), withLength.body())
        // HTTP/2 needs no Content-Length, the body ends with the stream
        val streamed = send(HttpRequest.newBuilder(URI("$base/upload")).POST(HttpRequest.BodyPublishers.ofInputStream { data.inputStream() }))
        assertEquals(sha256(data), streamed.body())
    }

    @Test
    fun aLargeDownloadArrivesWhole(): Unit = runBlocking {
        val size = 20_000_000
        val response = client.send(HttpRequest.newBuilder(URI("$base/big/$size")).build(), HttpResponse.BodyHandlers.ofByteArray())
        assertEquals(HttpClient.Version.HTTP_2, response.version())
        assertEquals(200, response.statusCode())
        assertEquals(sha256(testBytes(size)), sha256(response.body()))
    }

    @Test
    fun headKeepsTheLengthWithoutABody(): Unit = runBlocking {
        val get = send(HttpRequest.newBuilder(URI("$base/echo")))
        val head = send(HttpRequest.newBuilder(URI("$base/echo")).method("HEAD", HttpRequest.BodyPublishers.noBody()))
        assertEquals(200, head.statusCode())
        assertEquals("", head.body())
        assertTrue(head.headers().firstValue("content-length").isPresent, "HEAD must keep the Content-Length of the backend")
        assertTrue(get.body().isNotEmpty())
    }

    @Test
    fun manyStreamsOnOneConnectionAllGetTheirAnswer(): Unit = runBlocking {
        val answers = (1..20).map { client.sendAsync(HttpRequest.newBuilder(URI("$base/slow/200")).build(), HttpResponse.BodyHandlers.ofString()) }
            .map { it.join() }
        assertEquals(List(20) { 200 }, answers.map { it.statusCode() })
        assertEquals(List(20) { "late" }, answers.map { it.body() })
        assertTrue(answers.all { it.version() == HttpClient.Version.HTTP_2 })
    }
}
