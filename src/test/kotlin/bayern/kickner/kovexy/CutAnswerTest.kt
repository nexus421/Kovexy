package bayern.kickner.kovexy

import bayern.kickner.kovexy.proxy.CutAnswers
import bayern.kickner.kovexy.stats.AccessRecord
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.params.ParameterizedTest
import org.junit.jupiter.params.provider.EnumSource
import java.io.IOException
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.CountDownLatch
import java.util.concurrent.ExecutionException
import java.util.concurrent.TimeUnit
import kotlin.concurrent.thread
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * An answer without `Content-Length` that breaks off at the backend must break off at the visitor too, not end like a
 * complete one: half a download would pass for the whole one. A complete answer must never look cut.
 */
class CutAnswerTest {
    /**
     * A backend on raw sockets, one connection per request. Every answer is chunked.
     *
     * - `/full` is complete, `/empty` is complete without a body,
     * - `/cut` closes after one chunk, `/cut-late` 100 ms later, `/reset` resets the connection after it,
     * - `/cut-early` closes right after the headers,
     * - `/gated` sends one chunk, waits for [gate] and completes the answer.
     */
    private class ChunkedBackend : AutoCloseable {
        private val server = ServerSocket(0, 200, InetAddress.getLoopbackAddress())
        val port: Int = server.localPort
        val gate = CountDownLatch(1)
        val heads = CopyOnWriteArrayList<String>()

        init {
            thread(isDaemon = true) {
                while (server.isClosed.not()) {
                    val socket = runCatching { server.accept() }.getOrNull() ?: break
                    thread(isDaemon = true) { runCatching { socket.use(::serve) } }
                }
            }
        }

        private fun serve(socket: Socket) {
            val head = StringBuilder()
            while (head.endsWith("\r\n\r\n").not()) head.append(socket.inputStream.read().also { if (it < 0) return }.toChar())
            heads += head.toString()
            fun send(text: String) = socket.outputStream.run { write(text.toByteArray()); flush() }
            val chunk = "${PART.length.toString(16)}\r\n$PART\r\n"
            send("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n")
            when (head.split(' ')[1]) {
                "/full" -> send("$chunk${chunk}0\r\n\r\n")
                "/empty" -> send("0\r\n\r\n")
                "/cut" -> send(chunk)
                "/cut-late" -> { send(chunk); Thread.sleep(100) }
                // The pause lets the chunk through before the reset discards what is not read yet
                "/reset" -> { send(chunk); Thread.sleep(100); socket.setSoLinger(true, 0) }
                "/gated" -> { send(chunk); gate.await(20, TimeUnit.SECONDS); send("${chunk}0\r\n\r\n") }
            }
        }

        override fun close() {
            gate.countDown()
            server.close()
        }
    }

    private val backend = ChunkedBackend()
    private lateinit var harness: Harness

    /** The JDK client reports a body without its last chunk (HTTP/1.1) and a reset stream (HTTP/2) as an exception. */
    private val client = HttpClient.newBuilder().sslContext(trustAllContext).build()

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
        client.shutdownNow()
        harness.close()
        backend.close()
    }

    private fun request(path: String, version: HttpClient.Version) =
        HttpRequest.newBuilder(URI("https://localhost:${harness.ports.https}$path")).version(version)

    private fun send(request: HttpRequest.Builder): HttpResponse<String> = client.send(request.build(), HttpResponse.BodyHandlers.ofString())

    private suspend fun entries(path: String, count: Int): List<AccessRecord> {
        repeat(50) {
            harness.kovexy.accessLog.flush()
            val found = harness.kovexy.accessLog.latest(domain = "localhost").filter { it.path == path }
            if (found.size >= count) return found
            delay(100)
        }
        error("Fewer than $count access log entries for $path")
    }

    @ParameterizedTest
    @EnumSource(HttpClient.Version::class)
    fun anAnswerThatBreaksOffIsNeverTakenAsComplete(version: HttpClient.Version): Unit = runBlocking {
        for (path in listOf("/cut", "/cut-late", "/reset")) repeat(20) { i ->
            // Cut before the first part was passed on it is a 502, after that the body breaks off
            val complete = runCatching { send(request(path, version)) }.getOrNull()?.takeIf { it.statusCode() != 502 }
            assertEquals(null, complete?.statusCode(), "$path over $version, try $i, the visitor got a complete answer")
        }
        val late = entries("/cut-late", 20)
        assertEquals(setOf("backend aborted"), late.map { it.reason }.toSet())
        assertEquals(setOf(200), late.map { it.status }.toSet(), "The answer had started with 200")
    }

    @ParameterizedTest
    @EnumSource(HttpClient.Version::class)
    fun anAnswerThatBreaksOffBeforeItsBodyIsA502(version: HttpClient.Version): Unit = runBlocking {
        val response = send(request("/cut-early", version))
        assertEquals(502, response.statusCode())
        assertFalse("cut off" in response.body() || "Jetty" in response.body(), "The page must stay neutral: ${response.body()}")
        val record = entries("/cut-early", 1).first()
        assertEquals(502, record.status, "The log shows what the visitor got")
        assertEquals("backend aborted", record.reason)
    }

    @ParameterizedTest
    @EnumSource(HttpClient.Version::class)
    fun aCompleteAnswerStaysComplete(version: HttpClient.Version): Unit = runBlocking {
        repeat(20) {
            val full = send(request("/full", version))
            assertEquals(200, full.statusCode())
            assertEquals(version, full.version())
            assertEquals(PART + PART, full.body())
            val empty = send(request("/empty", version))
            assertEquals(200, empty.statusCode())
            assertEquals("", empty.body())
        }
        assertEquals(setOf(200), entries("/full", 20).map { it.status }.toSet())
    }

    /** A cut resets its own HTTP/2 stream only, a download beside it on the same connection goes on. */
    @Test
    fun aCutStreamLeavesTheOthersOfItsConnectionAlone(): Unit = runBlocking {
        val v2 = HttpClient.Version.HTTP_2
        send(request("/full", v2))
        val running = client.sendAsync(request("/gated", v2).build(), HttpResponse.BodyHandlers.ofString())
        repeat(100) { if (backend.heads.none { "/gated" in it }) delay(20) }
        assertFailsWith<IOException> { send(request("/cut-late", v2)) }
        assertFalse(running.isDone, "The other download must still run")
        backend.gate.countDown()
        assertEquals(PART + PART, running.get(10, TimeUnit.SECONDS).body())
    }

    /** A ban cuts a running download, that must be visible too. */
    @ParameterizedTest
    @EnumSource(HttpClient.Version::class)
    fun aDownloadCutByABanIsNotComplete(version: HttpClient.Version): Unit = runBlocking {
        val running = client.sendAsync(request("/gated", version).build(), HttpResponse.BodyHandlers.ofString())
        repeat(100) { if (backend.heads.none { "/gated" in it }) delay(20) }
        delay(300)
        harness.kovexy.webSockets.closeWhere(this, "for the test") { true }
        assertFailsWith<ExecutionException> { running.get(10, TimeUnit.SECONDS) }
    }

    /** The id Kovexy finds an answer by is internal: the backend never sees it, and a visitor cannot cut others with it. */
    @Test
    fun aVisitorCannotSetTheAnswerId(): Unit = runBlocking {
        val v1 = HttpClient.Version.HTTP_1_1
        val running = client.sendAsync(request("/gated", v1).build(), HttpResponse.BodyHandlers.ofString())
        repeat(100) { if (backend.heads.none { "/gated" in it }) delay(20) }
        for (id in 0..200) if (id % 20 == 0) runCatching { send(request("/cut-late", v1).apply { for (guess in id until id + 20) header("X-Kovexy-Answer", "$guess") }) }
        backend.gate.countDown()
        assertEquals(PART + PART, running.get(10, TimeUnit.SECONDS).body())
        assertTrue(backend.heads.none { "x-kovexy-answer" in it.lowercase() }, "The id must not reach a backend")
    }

    @Test
    fun endedAnswersAreForgotten(): Unit = runBlocking {
        val before = CutAnswers.runningCount
        for (path in listOf("/full", "/empty", "/cut", "/cut-early", "/reset")) for (version in HttpClient.Version.entries) runCatching { send(request(path, version)) }
        repeat(100) { if (CutAnswers.runningCount > before) delay(50) }
        assertTrue(CutAnswers.runningCount <= before, "${CutAnswers.runningCount} answers still held, $before before")
    }

    private companion object {
        val PART = "a".repeat(8000)
    }
}
