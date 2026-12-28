package bayern.kickner.kovexy

import bayern.kickner.kovexy.audit.AuditAction
import bayern.kickner.kovexy.auth.hashPassword
import bayern.kickner.kovexy.backup.restoreBackup
import kotlinx.coroutines.runBlocking
import org.junit.jupiter.api.Assumptions.assumeFalse
import java.io.File
import java.net.URLEncoder
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.util.zip.ZipFile
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * A backup that fails half way is still a valid ZIP with files missing. It must neither be downloaded nor kept as
 * restore point, the admin would find out only when it is needed.
 */
class BackupFailureTest {
    private val password = "correct horse battery"
    private val harness = Harness("""{ "admin": { "port": ADMIN_PORT, "passwordHash": "${hashPassword(password)}" } }""")
    private val host = "127.0.0.1:${harness.adminPort}"

    @AfterTest
    fun tearDown() = harness.close()

    private fun post(path: String, body: ByteArray, cookie: String? = null) = rawRequest(
        harness.adminPort, host, path, method = "POST", body = body,
        headers = listOfNotNull("Content-Type" to "application/x-www-form-urlencoded", "Origin" to "http://$host", cookie?.let { "Cookie" to it }),
    )

    private fun form(vararg fields: Pair<String, String>): ByteArray =
        fields.joinToString("&") { (k, v) -> "$k=${URLEncoder.encode(v, Charsets.UTF_8)}" }.toByteArray()

    private fun login(): String =
        post("/login", form("password" to password)).headerAll("Set-Cookie").first { it.startsWith("__Host-kovexy-session") }.substringBefore(';')

    private fun certificateFile(): File = File(harness.kovexy.certStore.dir, "zzz.test/privkey.pem").apply { parentFile.mkdirs(); writeText("key") }

    /** A certificate file that cannot be read, the config before it already is in the ZIP then. */
    private fun unreadableFile(): File = certificateFile().also {
        Files.setPosixFilePermissions(it.toPath(), emptySet())
        assumeFalse(it.canRead(), "root reads every file")
    }

    private fun leftovers() = harness.dataDir.listFiles()!!.map { it.name }.filter { it.startsWith(".backup-") }

    private fun restorePoints() = harness.store.backupDir.listFiles().orEmpty().filter { it.name.startsWith("restore-") }

    private fun downloads() = harness.kovexy.audit.latest(AuditAction.BACKUP_DOWNLOADED, limit = 100).size

    private fun names(zip: ByteArray): Set<String> {
        val file = File.createTempFile("backup", ".zip").apply { writeBytes(zip) }
        return try {
            ZipFile(file).use { z -> z.entries().toList().map { it.name }.toSet() }
        } finally {
            file.delete()
        }
    }

    @Test
    fun aFailedBackupIsAnErrorPageAndNoDownload(): Unit = run {
        val cookie = login()
        unreadableFile()
        for (database in listOf(form(), form("database" to "on"))) {
            val response = post("/settings/backup", database, cookie)
            assertEquals(500, response.status)
            assertTrue(response.header("Content-Type")!!.startsWith("text/html"), "No ZIP: ${response.header("Content-Type")}")
            assertNull(response.header("Content-Disposition"), "The browser must show the page, not save it")
            assertTrue("No backup created" in response.text)
        }
        assertEquals(emptyList(), leftovers())
        assertEquals(0, downloads(), "The audit log must not show a download that never was")
    }

    @Test
    fun aBackupWorksAgainOnceTheCauseIsGone(): Unit = run {
        val cookie = login()
        val file = unreadableFile()
        assertEquals(500, post("/settings/backup", form(), cookie).status)
        Files.setPosixFilePermissions(file.toPath(), PosixFilePermissions.fromString("rw-------"))
        assertEquals(200, post("/settings/backup", form(), cookie).status)
    }

    @Test
    fun aCompleteBackupIsDownloadedWithItsLengthAndLeavesNoFile(): Unit = run {
        val cookie = login()
        certificateFile()
        val small = post("/settings/backup", form(), cookie)
        assertEquals(200, small.status)
        assertEquals("application/zip", small.header("Content-Type"))
        assertTrue(small.header("Content-Disposition")!!.startsWith("attachment"))
        assertEquals(small.body.size.toString(), small.header("Content-Length"), "With a length a cut download is visible")
        assertTrue(names(small.body).containsAll(setOf("kovexy.json", "certs/zzz.test/privkey.pem")))
        assertFalse("kovexy.db" in names(small.body))
        assertTrue("kovexy.db" in names(post("/settings/backup", form("database" to "on"), cookie).body))
        // Deleted right after the last byte was sent, the visitor may be faster
        repeat(100) { if (leftovers().isNotEmpty()) Thread.sleep(20) }
        assertEquals(emptyList(), leftovers(), "The file holds private keys, it must not stay")
        assertEquals(2, downloads())
    }

    /** Whatever lies in the data directory, a backup Kovexy hands out can be restored. */
    @Test
    fun everyBackupCanBeRestored(): Unit = runBlocking {
        val cookie = login()
        certificateFile()
        // Left there by certbot, and a file the admin just broke by hand
        File(harness.kovexy.certStore.dir, "zzz.test/chain.pem").writeText("chain")
        harness.kovexy.configStore.update { it.copy(trustedProxies = listOf("10.0.0.0/8")) }
        val good = harness.store.file.readText()
        harness.store.file.writeText(good.replaceFirst("{", "{ \"typo\": 1,"))
        harness.store.reloadFromDisk()
        val zip = File.createTempFile("backup", ".zip").apply { writeBytes(post("/settings/backup", form(), cookie).body) }
        try {
            assertEquals(setOf("kovexy.json", "certs/zzz.test/privkey.pem"), names(zip.readBytes()).filterNot { it.startsWith("certs/fallback/") || it.startsWith("certs/acme/") }.toSet())
            assertNull(harness.kovexy.restoreBackup(zip))
            assertEquals(good, harness.store.file.readText())
            assertNull(harness.kovexy.restoreBackup(restorePoints().single()), "The restore point too")
        } finally {
            zip.delete()
        }
    }

    /** Without a complete restore point nothing is replaced. */
    @Test
    fun aRestoreWithoutARestorePointChangesNothing(): Unit = runBlocking {
        val cookie = login()
        val zip = File.createTempFile("backup", ".zip").apply { writeBytes(post("/settings/backup", form(), cookie).body) }
        try {
            harness.kovexy.configStore.update { it.copy(trustedProxies = listOf("10.0.0.0/8")) }
            val version = harness.store.current.version
            val file = unreadableFile()
            val error = assertNotNull(runCatching { harness.kovexy.restoreBackup(zip) }.getOrThrow())
            assertTrue("restore point" in error, error)
            assertEquals(version, harness.store.current.version, "The config must stay")
            assertEquals(emptyList(), restorePoints(), "No half restore point that looks valid")
            assertEquals(emptyList(), leftovers())

            Files.setPosixFilePermissions(file.toPath(), PosixFilePermissions.fromString("rw-------"))
            assertNull(harness.kovexy.restoreBackup(zip))
            assertEquals(emptyList(), harness.kovexy.config.trustedProxies)
            val point = restorePoints().single()
            assertTrue(names(point.readBytes()).containsAll(setOf("kovexy.json", "kovexy.db", "certs/zzz.test/privkey.pem")))
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(point.toPath())))
        } finally {
            zip.delete()
        }
    }
}
