package bayern.kickner.kovexy

import bayern.kickner.kovexy.access.Geo
import bayern.kickner.kovexy.access.GeoDatabase
import java.io.File
import java.net.InetAddress
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Country data is pure data: only IP literals and two letter codes count, nothing is resolved through DNS, and a
 * download replaces the stored files only after it loaded. Before 07.12.2026 every row that was no IP became a DNS
 * lookup before the proxy ports opened, and a download replaced the files before any trial load (audit run 3, F16).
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
    fun aDownloadThatDoesNotLoadKeepsTheOldData(): Unit {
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
}
