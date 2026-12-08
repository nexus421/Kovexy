package bayern.kickner.kovexy

import java.io.File
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking

/** Static file targets: nothing of the data directory, no sniffing, no links out of the root. */
class StaticFilesTest {
    private suspend fun Harness.waitForCertificate() {
        repeat(100) {
            if (kovexy.keyManager.certificateOf("a.test") != null) return
            delay(50)
        }
        error("No certificate for a.test")
    }

    /** A static root that holds the data directory never serves it, its keys and database included. */
    @Test
    fun aStaticRootThatHoldsTheDataDirectoryServesNothing(): Unit = runBlocking {
        Harness(
            """{ "admin": { "port": ADMIN_PORT }, "domains": [ { "name": "a.test", "routes": [
                { "path": "/", "target": { "type": "static", "root": "." } },
                { "path": "/site", "target": { "type": "static", "root": "www" } } ] } ] }""",
        ).use { h ->
            repeat(100) { if (h.kovexy.keyManager.certificateOf("a.test") == null) delay(50) }
            listOf("/kovexy.json", "/kovexy.db", "/").forEach { assertEquals(404, h.https("a.test", it).status, it) }
            assertEquals(200, h.https("a.test", "/site/").status, "a root inside the data directory still works")
        }
    }

    /** Static files carry `nosniff`, so a browser never takes a text file for HTML or a script. */
    @Test
    fun staticFilesAreNeverSniffed(): Unit = runBlocking {
        val root = Files.createTempDirectory("static").toFile().apply { deleteOnExit() }
        File(root, "a.txt").writeText("<script>alert(1)</script>")
        Harness("""{ "admin": { "port": ADMIN_PORT }, "domains": [ { "name": "a.test", "routes": [ { "path": "/files", "target": { "type": "static", "root": "${root.absolutePath}" } } ] } ] }""").use { h ->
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
        Harness("""{ "admin": { "port": ADMIN_PORT }, "domains": [ { "name": "a.test", "routes": [ { "path": "/files", "target": { "type": "static", "root": "${root.absolutePath}", "directoryListing": true } } ] } ] }""").use { h ->
            h.waitForCertificate()
            val list = h.https("a.test", "/files/").text
            assertTrue("link-out" !in list, "A link out of the root is not listed")
            assertTrue("inside.txt" in list && "link-in" in list, "Files and links inside stay listed")
            assertEquals(404, h.https("a.test", "/files/link-out").status)
        }
    }
}
