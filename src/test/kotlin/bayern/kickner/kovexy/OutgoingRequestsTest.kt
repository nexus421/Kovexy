package bayern.kickner.kovexy

import io.ktor.http.HttpMethod
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList
import java.util.concurrent.atomic.AtomicLong
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.milliseconds
import kotlin.time.Duration.Companion.seconds
import kotlin.time.measureTime

/** Kovexy's own requests against servers on raw sockets: time and size limits, redirects, and errors without secrets. */
class OutgoingRequestsTest {
    private val servers = mutableListOf<RawBackend>()
    private val dir: File = Files.createTempDirectory("kovexy-outgoing").toFile()

    @AfterTest
    fun tearDown() {
        servers.forEach { it.close() }
        dir.deleteRecursively()
    }

    private fun server(certificateName: String? = null, answer: Socket.(head: List<String>) -> Unit): RawBackend =
        RawBackend(certificateName, answer = answer).also { servers += it }

    /** `Connection: close`, because a [RawBackend] answers one request per connection. */
    private fun Socket.answer(status: String = "200 OK", body: String = "ok", headers: String = "") =
        send("HTTP/1.1 $status\r\nConnection: close\r\nContent-Length: ${body.toByteArray().size}\r\n$headers\r\n$body".toByteArray())

    /** Sends body until the other side is gone, [sent] counts the bytes. */
    private fun Socket.endless(sent: AtomicLong) {
        send("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n")
        val block = ByteArray(8192) { 'x'.code.toByte() }
        while (true) {
            send(block)
            sent.addAndGet(block.size.toLong())
        }
    }

    private fun Socket.readBody(head: List<String>): String {
        val length = head.single { it.startsWith("content-length:", ignoreCase = true) }.substringAfter(':').trim().toInt()
        return getInputStream().readNBytes(length).decodeToString()
    }

    /** The values of [name] in the first request, one per header line. */
    private fun RawBackend.sent(name: String): List<String> =
        heads.first().filter { it.startsWith("$name:", ignoreCase = true) }.map { it.substringAfter(':').trim() }

    /** The JDK lets a closed connection go with the next round of its network thread, that can take 3 seconds. */
    private suspend fun assertNothingOpen(server: RawBackend) {
        repeat(300) {
            if (server.open.get() == 0) return
            delay(20)
        }
        error("${server.open.get()} connection(s) left open")
    }

    private suspend fun get(url: String, maxBytes: Int = 1024, timeout: Duration = 5.seconds) = sendOutgoing(OutgoingRequest(url), maxBytes, timeout)

    // Time

    /** The JDK's own limit ends with the first byte of the answer on Java 21, a provider that hangs then would hold its slot forever. */
    @Test
    fun aHangingBodyEndsInTime(): Unit = runBlocking {
        val silent = server { }
        val headOnly = server { send("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n") }
        val trickling = server {
            send("HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n")
            while (true) {
                send("x")
                Thread.sleep(100)
            }
        }
        for ((name, server) in mapOf("silent" to silent, "head only" to headOnly, "trickling" to trickling)) {
            val took = measureTime {
                val error = assertFailsWith<OutgoingException>(name) { get("http://${server.address}/", timeout = 1.seconds) }
                assertEquals("${server.address}: no complete answer within 1s", error.message, name)
            }
            assertTrue(took in 900.milliseconds..3.seconds, "$name took $took")
            assertNothingOpen(server)
        }
    }

    @Test
    fun aDownloadHasATimeLimitToo(): Unit = runBlocking {
        val server = server { send("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nstart") }
        val took = measureTime {
            assertFailsWith<OutgoingException> { downloadOutgoing("http://${server.address}/", File(dir, "f"), 1000, 1.seconds) }
        }
        assertTrue(took < 3.seconds, "took $took")
        assertNothingOpen(server)
    }

    /** Kovexy stops or the visitor left: no failure of the other side, and nothing goes on in the background. */
    @Test
    fun aCancelledCallerEndsTheRequest(): Unit = runBlocking {
        val server = server { send("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n") }
        var seen: Throwable? = null
        val call = async(Dispatchers.Default) {
            try {
                get("http://${server.address}/", timeout = 60.seconds)
            } catch (e: Throwable) {
                seen = e
                throw e
            }
        }
        repeat(200) { if (server.open.get() == 0) delay(20) }
        delay(100)
        val took = measureTime { call.cancelAndJoin() }
        assertTrue(took < 2.seconds, "took $took")
        assertTrue(seen is CancellationException, "$seen")
        assertNothingOpen(server)
    }

    // Size

    @Test
    fun aLongAnswerIsCut(): Unit = runBlocking {
        val sent = AtomicLong()
        val server = server { endless(sent) }
        val answer = get("http://${server.address}/", maxBytes = 1000)
        assertEquals(200 to "x".repeat(1000), answer.status to answer.body)
        assertNothingOpen(server)
        assertTrue(sent.get() < 16 * 1024 * 1024, "${sent.get()} bytes sent")
    }

    /** A webhook only needs the status. */
    @Test
    fun withoutABodyToReadTheStatusIsEnough(): Unit = runBlocking {
        val server = server { send("HTTP/1.1 204 No Content\r\n\r\n") }
        val hanging = server { send("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n") }
        assertEquals(204, get("http://${server.address}/", maxBytes = 0).status)
        val took = measureTime { assertEquals(200 to "", get("http://${hanging.address}/", maxBytes = 0).run { status to body }) }
        assertTrue(took < 2.seconds, "took $took")
        assertNothingOpen(hanging)
    }

    @Test
    fun aShortAnswerArrivesWhole(): Unit = runBlocking {
        val refused = server { answer("401 Unauthorized", """{"error":"wrong token, gr${'\u00fc'}n"}""") }
        val chunked = server { send("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n") }
        val untilClosed = server {
            send("HTTP/1.1 200 OK\r\n\r\nabc")
            shutdownOutput()
        }
        assertEquals(401 to """{"error":"wrong token, gr${'\u00fc'}n"}""", get("http://${refused.address}/").run { status to body })
        assertEquals("abcde", get("http://${chunked.address}/", maxBytes = 5).body)
        assertEquals("abc", get("http://${untilClosed.address}/").body)
    }

    @Test
    fun aDownloadIsWrittenAsItIs(): Unit = runBlocking {
        val content = ByteArray(300_000) { (it * 31).toByte() }
        val server = server { send("HTTP/1.1 200 OK\r\nContent-Length: ${content.size}\r\n\r\n".toByteArray() + content) }
        val target = File(dir, "f")
        assertEquals(200, downloadOutgoing("http://${server.address}/", target, content.size.toLong(), 10.seconds))
        assertContentEquals(content, target.readBytes())
    }

    @Test
    fun downloadStopsAtItsLimit(): Unit = runBlocking {
        val sent = AtomicLong()
        val server = server { endless(sent) }
        val target = File(dir, "f")
        val error = assertFailsWith<OutgoingException> { downloadOutgoing("http://${server.address}/", target, 100_000, 10.seconds) }
        assertEquals("${server.address}: file larger than 100000 bytes", error.message)
        assertTrue(target.length() <= 100_000, "${target.length()} bytes written")
        assertNothingOpen(server)
        assertTrue(sent.get() < 16 * 1024 * 1024, "${sent.get()} bytes sent")
    }

    @Test
    fun aBrokenOffAnswerIsAnError(): Unit = runBlocking {
        val server = server {
            send("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\nhalf")
            shutdownOutput()
        }
        // Many times: Ktor tells the end and its cause apart only if the end comes while somebody reads
        val downloads = List(100) { runCatching { downloadOutgoing("http://${server.address}/", File(dir, "f"), 1000, 5.seconds) } }
        val answers = List(100) { runCatching { get("http://${server.address}/") } }
        assertEquals(0 to 0, downloads.count { it.isSuccess } to answers.count { it.isSuccess }, "Broken off, but taken for complete")
    }

    @Test
    fun anErrorPageIsNoDownload(): Unit = runBlocking {
        val server = server { answer("404 Not Found", "nothing here") }
        val target = File(dir, "f")
        assertEquals(404, downloadOutgoing("http://${server.address}/", target, 1000, 5.seconds))
        assertFalse(target.exists())
    }

    // Redirects

    /** The target could be a server of the attacker's choice, and the request may carry a token. */
    @Test
    fun redirectsAreNotFollowed(): Unit = runBlocking {
        val server = server { answer("302 Found", headers = "Location: /elsewhere\r\n") }
        assertEquals(302, get("http://${server.address}/").status)
        assertEquals(1, server.heads.size)
    }

    /** GitHub sends a download on to its storage. */
    @Test
    fun downloadsFollowHttpsRedirectsOnly(): Unit = runBlocking {
        val plain = server { answer(body = "from http") }
        val storage = server("localhost") { answer(body = "from https") }
        val start = server("localhost") { head ->
            val target = if ("/safe" in head.first()) "https://localhost:${storage.address.port}/f" else "http://${plain.address}/f"
            answer("302 Found", headers = "Location: $target\r\n")
        }
        outgoingClient(followRedirects = true, tls = trustAllContext).use { client ->
            val target = File(dir, "f")
            assertEquals(302, downloadOutgoing("https://localhost:${start.address.port}/unsafe", target, 1000, 5.seconds, client))
            assertFalse(target.exists())
            assertEquals(0, plain.heads.size, "Requests over http")
            assertEquals(200, downloadOutgoing("https://localhost:${start.address.port}/safe", target, 1000, 5.seconds, client))
            assertEquals("from https", target.readText())
        }
    }

    // What is sent

    @Test
    fun theRequestArrivesAsGiven(): Unit = runBlocking {
        val bodies = CopyOnWriteArrayList<String>()
        val server = server { head ->
            bodies += readBody(head)
            answer()
        }
        val path = "/a%2Fb/%7Bx%7D/c;d=1?b=1&a=2&b=3&flag&empty=&t=a+b%20c%2B&u=%C3%BC"
        for (method in listOf(HttpMethod.Post, HttpMethod.Put, HttpMethod.Patch)) {
            sendOutgoing(OutgoingRequest("http://${server.address}$path", method, mapOf("X-Token" to "s3cret"), "gr${'\u00fc'}n"), 10)
        }
        assertEquals(listOf("POST", "PUT", "PATCH").map { "$it $path HTTP/1.1" }, server.heads.map { it.first() })
        assertEquals(List(3) { "gr${'\u00fc'}n" }, bodies)
        assertEquals(listOf("s3cret"), server.sent("X-Token"))
        assertEquals(listOf(server.address.toString()), server.sent("Host"))
    }

    @Test
    fun contentTypeIsKept(): Unit = runBlocking {
        for ((own, expected) in listOf(null to "application/json", "text/plain; charset=utf-8" to "text/plain; charset=utf-8", "weird" to "weird")) {
            val server = server { head ->
                readBody(head)
                answer()
            }
            val headers = if (own == null) emptyMap() else mapOf("content-type" to own)
            sendOutgoing(OutgoingRequest("http://${server.address}/", HttpMethod.Post, headers, "{}"), 10)
            assertEquals(listOf(expected), server.sent("Content-Type"))
        }
    }

    @Test
    fun ownHeadersReplaceTheDefaults(): Unit = runBlocking {
        val server = server { answer() }
        get("http://${server.address}/")
        assertEquals(listOf("Kovexy"), server.sent("User-Agent"))
        assertEquals("GET / HTTP/1.1", server.heads.first().first())
        assertEquals(emptyList(), server.sent("Upgrade"), "No HTTP/2 upgrade on a plain connection")
        server.heads.clear()
        sendOutgoing(OutgoingRequest("http://${server.address}/", headers = mapOf("user-agent" to "mine", "Accept" to "application/vnd.github+json")), 10)
        assertEquals(listOf("mine") to listOf("application/vnd.github+json"), server.sent("User-Agent") to server.sent("Accept"))
    }

    // Errors

    /** The path of a webhook is its password, and so are headers. The message goes to the log, the UI and other webhooks. */
    @Test
    fun errorsNameOnlyTheHost(): Unit = runBlocking {
        val silent = server { }
        val closing = server { close() }
        val garbage = server { send("GEHEIM\r\n\r\n") }
        val untrusted = server("localhost") { answer() }
        val wrongName = server("other.test") { answer() }
        val nobody = freePort()
        val secret = "/hook/GEHEIM?token=GEHEIM"
        val cases = listOf(
            "http://${silent.address}" to "${silent.address}: no complete answer within 1s",
            "http://127.0.0.1:$nobody" to "127.0.0.1:$nobody: connection refused",
            "https://name.invalid" to "name.invalid: host not found",
            "http://${closing.address}" to "${closing.address}: ",
            "http://${garbage.address}" to "${garbage.address}: Invalid status line",
            "https://localhost:${untrusted.address.port}" to "localhost:${untrusted.address.port}: certificate refused (unable to find valid certification path",
            "https://localhost:${wrongName.address.port}" to "localhost:${wrongName.address.port}: certificate refused",
        )
        for ((base, expected) in cases) {
            val error = assertFailsWith<OutgoingException>(base) {
                sendOutgoing(OutgoingRequest(base + secret, headers = mapOf("Authorization" to "GEHEIM")), 100, 1.seconds)
            }
            assertTrue(error.message!!.startsWith(expected), "$base: ${error.message}")
            assertTrue(error.message!!.length > expected.length || expected.endsWith(": ").not(), "No reason: ${error.message}")
            assertFalse("GEHEIM" in error.stackTraceToString(), error.stackTraceToString())
            val download = assertFailsWith<OutgoingException>(base) { downloadOutgoing(base + secret, File(dir, "f"), 100, 1.seconds) }
            assertEquals(error.message, download.message)
            assertFalse("GEHEIM" in download.stackTraceToString(), download.stackTraceToString())
        }
    }

    /** A firewall that drops everything, here a server whose queue of new connections is full. */
    @Test
    fun aServerThatDoesNotAcceptIsNotCalledRefused(): Unit = runBlocking {
        ServerSocket(0, 1, InetAddress.getByName("127.0.0.1")).use { full ->
            val waiting = List(4) { Socket() }
            waiting.forEach { runCatching { it.connect(full.localSocketAddress, 200) } }
            outgoingClient(followRedirects = true, connectTimeout = 1.seconds).use { client ->
                val error = assertFailsWith<OutgoingException> {
                    downloadOutgoing("http://127.0.0.1:${full.localPort}/GEHEIM", File(dir, "f"), 1000, 20.seconds, client)
                }
                assertEquals("127.0.0.1:${full.localPort}: no connection in time", error.message)
            }
            waiting.forEach { it.close() }
        }
    }

    /** The JDK and Ktor quote what they refuse. */
    @Test
    fun aRefusedRequestIsNotQuoted(): Unit = runBlocking {
        val server = server { answer() }
        val requests = listOf(
            OutgoingRequest("https://example.com/hook/GEHEIM GEHEIM"),
            OutgoingRequest("https://exa mple.com/hook/GEHEIM"),
            OutgoingRequest("GEHEIM"),
            OutgoingRequest("ftp://example.com/GEHEIM"),
            OutgoingRequest("http://${server.address}/", headers = mapOf("X-Token" to "GEHEIM\r\nX-Other: 1")),
            OutgoingRequest("http://${server.address}/", headers = mapOf("GEHEIM GEHEIM" to "1")),
        )
        for (request in requests) {
            val error = assertFailsWith<OutgoingException>(request.url) { sendOutgoing(request, 100, 2.seconds) }
            assertFalse("GEHEIM" in error.stackTraceToString(), error.stackTraceToString())
            // Ktor sends a text that is no URL to localhost
            assertEquals(request.headers.isEmpty(), error.message == "Not a http or https URL", error.message)
        }
        assertEquals(0, server.heads.size)
    }
}
