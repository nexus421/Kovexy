package bayern.kickner.kovexy

import bayern.kickner.kovexy.backup.restoreBackup
import kotlinx.coroutines.runBlocking
import java.io.File
import java.sql.DriverManager
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNotNull
import kotlin.test.assertTrue

/**
 * A restore reads only small entries into memory and takes no database with its own triggers or views. Before
 * 07.12.2026 the config and certificates of a backup could unpack to 1 GiB in the 512 MiB heap (a ZIP below 1 MB was
 * enough to end the process), and a trigger in the backup's database could bring an ended session back after every
 * logout (audit run 3, F13 and F14).
 */
class BackupLimitsTest {
    private fun zip(vararg entries: Pair<String, ByteArray>): File = File.createTempFile("backup", ".zip").also { file ->
        ZipOutputStream(file.outputStream()).use { zip ->
            entries.forEach { (name, bytes) ->
                zip.putNextEntry(ZipEntry(name))
                zip.write(bytes)
                zip.closeEntry()
            }
        }
        file.deleteOnExit()
    }

    @Test
    fun aBigConfigOrCertificateEntryIsRefused(): Unit = runBlocking {
        Harness("""{ "admin": { "port": ADMIN_PORT } }""").use { h ->
            val config = File(h.dataDir, "kovexy.json").readBytes()
            val bigConfig = h.kovexy.restoreBackup(zip("kovexy.json" to ByteArray(32 * 1024 * 1024) { ' '.code.toByte() }))
            assertNotNull(bigConfig)
            assertTrue("kovexy.json" in bigConfig && "larger" in bigConfig, bigConfig)
            val bigCert = h.kovexy.restoreBackup(zip("kovexy.json" to config, "certs/a.test/fullchain.pem" to ByteArray(512 * 1024)))
            assertNotNull(bigCert)
            assertTrue("fullchain.pem" in bigCert && "larger" in bigCert, bigCert)
        }
    }

    @Test
    fun aDatabaseWithATriggerOrViewIsRefused(): Unit = runBlocking {
        Harness("""{ "admin": { "port": ADMIN_PORT } }""").use { h ->
            val config = File(h.dataDir, "kovexy.json").readBytes()
            listOf(
                "CREATE TRIGGER keep AFTER DELETE ON sessions BEGIN SELECT 1; END",
                "CREATE VIEW everything AS SELECT * FROM sessions",
            ).forEach { statement ->
                val db = File.createTempFile("kovexy", ".db").also { it.delete() }
                h.kovexy.storage.copyTo(db)
                DriverManager.getConnection("jdbc:sqlite:${db.absolutePath}").use { it.createStatement().execute(statement) }
                val result = h.kovexy.restoreBackup(zip("kovexy.json" to config, "kovexy.db" to db.readBytes()))
                db.delete()
                assertEquals("The database in the backup is broken or no Kovexy database", result, statement)
            }
        }
    }

    @Test
    fun leftoverTempFilesAreDeletedAtStart(): Unit {
        val names = listOf(".upload-1.zip", ".restore-2.db", ".backup-3.db")
        Harness("""{ "admin": { "port": ADMIN_PORT } }""", prepare = { dir ->
            names.forEach { File(dir, it).writeText("x") }
            File(dir, ".keep-me").writeText("x")
        }).use { h ->
            names.forEach { assertFalse(File(h.dataDir, it).exists(), it) }
            assertTrue(File(h.dataDir, ".keep-me").exists(), "other files stay")
        }
    }
}
