package bayern.kickner.kovexy

import bayern.kickner.klogger.KLogger
import bayern.kickner.kovexy.access.Geo
import bayern.kickner.kovexy.access.GeoDatabase
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancel
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.job
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.io.File
import java.net.InetAddress
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds

/**
 * Country data is pure data: only IP literals and two letter codes count, nothing is resolved through DNS, and a
 * download replaces the stored files only after it loaded. A row that is no IP must never become a DNS lookup before
 * the proxy ports open.
 */
class GeoDataTest {
    @Test
    fun onlyIpLiteralsAndCountryCodesCount(): Unit {
        val dir = Files.createTempDirectory("kovexy-geo").toFile()
        try {
            val v4 = File(dir, "v4.csv").apply { writeText("1.0.0.0,1.0.0.255,AU\n1.0.1.0,1.0.1.255,<b>\n1.0.2.0,1.0.2.255,de\nlocalhost,localhost,DE\n") }
            val v6 = File(dir, "v6.csv").apply { writeText("2001:db8::,2001:db8::ffff,NL\n") }
            val db = GeoDatabase.load(v4, v6)
            assertNull(db.country(InetAddress.getByName("127.0.0.1")), "a host name is never resolved")
            assertNull(db.country(InetAddress.getByName("1.0.1.7")), "a country that is no two letter code is skipped")
            assertEquals("AU", db.country(InetAddress.getByName("1.0.0.7")))
            assertEquals("DE", db.country(InetAddress.getByName("1.0.2.7")), "lower case codes still count")
            assertEquals(3, db.rows)
        } finally {
            dir.deleteRecursively()
        }
    }

    @Test
    fun aDownloadThatDoesNotLoadKeepsTheOldData(): Unit = runBlocking {
        val dir = Files.createTempDirectory("kovexy-geo").toFile()
        try {
            val good = mapOf("user-country-ipv4.csv" to "5.0.0.0,5.255.255.255,DE\n", "user-country-ipv6.csv" to "2001:db8::,2001:db8::ffff,NL\n")
            // Matches its checksum but does not load: more lines than the limit
            val broken = good + ("user-country-ipv4.csv" to "x\n".repeat(1_500_001))
            var files = good
            fun fetch(url: String, target: File): Int {
                val name = url.substringAfterLast('/')
                if (name.endsWith(".sha256")) target.writeText(sha256(files.getValue(name.removeSuffix(".sha256")).toByteArray()))
                else target.writeText(files.getValue(name))
                return 200
            }
            Geo(dir, fetch = ::fetch).round()
            files = broken
            val geo = Geo(dir, fetch = ::fetch)
            geo.checkNow()
            geo.round()
            assertEquals(good.getValue("user-country-ipv4.csv"), File(dir, "user-country-ipv4.csv").readText(), "the stored file stays")
            assertNotNull(geo.status().lastError)
            assertTrue(geo.loaded)
            assertEquals("DE", geo.country(InetAddress.getByName("5.1.2.3")))
        } finally {
            dir.deleteRecursively()
        }
    }

    /** A check can take minutes. Stopping Kovexy meanwhile is no failed check, and no half file stays. */
    @Test
    fun stoppingDuringACheckIsNoFailure(): Unit = runBlocking {
        val dir = Files.createTempDirectory("kovexy-geo").toFile()
        val logs = CopyOnWriteArrayList<String>()
        KLogger.configure {
            minLevel = KLogger.Level.DEBUG
            logToCustom(KLogger.Level.DEBUG) { level, tag, message -> logs += "$level $tag $message" }
        }
        val scope = CoroutineScope(SupervisorJob())
        try {
            val downloading = CompletableDeferred<Unit>()
            val geo = Geo(dir, fetch = { url, target ->
                target.writeText("a".repeat(64))
                if (url.endsWith(".sha256").not()) {
                    downloading.complete(Unit)
                    awaitCancellation()
                }
                200
            })
            geo.start(scope)
            withTimeout(5.seconds) { downloading.await() }
            withTimeout(5.seconds) { scope.coroutineContext.job.cancelAndJoin() }
            assertNull(geo.status().lastError)
            assertEquals(emptyList(), logs)
            assertEquals(emptyList(), dir.list()!!.toList(), "Files left behind")
        } finally {
            scope.cancel()
            KLogger.configure { }
            dir.deleteRecursively()
        }
    }
}
