package bayern.kickner.kovexy

import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.nio.file.Files
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** Small hardenings of the review of 03.12.2026 (H10 and the known limit of backend response headers). */
class SmallHardeningTest {
    private suspend fun Harness.waitForCertificate() {
        repeat(100) {
            if (kovexy.keyManager.certificateOf("a.test") != null) return
            delay(50)
        }
        error("No certificate for a.test")
    }

    /** Static files carry `nosniff`, so a browser never takes a text file for HTML or a script. */
    @Test
    fun staticFilesAreNeverSniffed(): Unit = runBlocking {
        val root = Files.createTempDirectory("static").toFile().apply { deleteOnExit() }
        File(root, "a.txt").writeText("<script>alert(1)</script>")
        Harness("""{ "admin": { "port": ADMIN_PORT }, "domains": [ { "names": ["a.test"], "routes": [ { "path": "/files", "target": { "type": "static", "root": "${root.absolutePath}" } } ] } ] }""").use { h ->
            h.waitForCertificate()
            val response = h.https("a.test", "/files/a.txt")
            assertEquals(200, response.status)
            assertEquals("nosniff", response.header("X-Content-Type-Options"))
        }
    }

    /** The listing shows only what can be opened: a link out of the root showed its name and gave 404. */
    @Test
    fun theListingHidesLinksOutOfTheRoot(): Unit = runBlocking {
        val root = Files.createTempDirectory("static").toFile().apply { deleteOnExit() }
        val outside = Files.createTempDirectory("outside").toFile().apply { deleteOnExit() }
        File(root, "inside.txt").writeText("ok")
        File(outside, "secret-names.txt").writeText("x")
        Files.createSymbolicLink(File(root, "link-out").toPath(), File(outside, "secret-names.txt").toPath())
        Files.createSymbolicLink(File(root, "link-in").toPath(), File(root, "inside.txt").toPath())
        Harness("""{ "admin": { "port": ADMIN_PORT }, "domains": [ { "names": ["a.test"], "routes": [ { "path": "/files", "target": { "type": "static", "root": "${root.absolutePath}", "directoryListing": true } } ] } ] }""").use { h ->
            h.waitForCertificate()
            val list = h.https("a.test", "/files/").text
            assertTrue("link-out" !in list, "A link out of the root is not listed")
            assertTrue("inside.txt" in list && "link-in" in list, "Files and links inside stay listed")
            assertEquals(404, h.https("a.test", "/files/link-out").status)
        }
    }

    /** A backend that sends endless response headers gets 502 instead of filling Kovexy's memory. */
    @Test
    fun hugeBackendResponseHeadersAreRefused(): Unit = runBlocking {
        val server = ServerSocket(0, 50, InetAddress.getLoopbackAddress())
        thread(isDaemon = true) {
            while (server.isClosed.not()) {
                val socket = runCatching { server.accept() }.getOrNull() ?: break
                thread(isDaemon = true) {
                    runCatching {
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
            Harness("""{ "admin": { "port": ADMIN_PORT }, "backends": [ { "name": "app", "address": "127.0.0.1:${server.localPort}" } ], "domains": [ { "names": ["a.test"], "routes": [ { "path": "/", "target": { "type": "backend", "backend": "app" } } ] } ] }""").use { h ->
                h.waitForCertificate()
                assertEquals(502, h.https("a.test", "/big").status)
                val normal = h.https("a.test", "/small")
                assertEquals(200, normal.status, "Ordinary headers pass")
                assertEquals("ok", normal.text)
            }
        } finally {
            server.close()
        }
    }
}
