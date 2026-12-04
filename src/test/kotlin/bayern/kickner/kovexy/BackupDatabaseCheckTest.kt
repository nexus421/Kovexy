package bayern.kickner.kovexy

import bayern.kickner.kovexy.audit.Actor
import bayern.kickner.kovexy.audit.AuditAction
import bayern.kickner.kovexy.backup.restoreBackup
import kotlinx.coroutines.runBlocking
import java.io.File
import java.sql.DriverManager
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * A backup whose database is broken or foreign is refused before anything changes. Before 04.12.2026 SQLite's
 * `restore from` took such a file without an error: text left the data as it was, an empty file wiped every table,
 * and both reported success after replacing config and certificates and ending every login (review of 03.12.2026, R1).
 */
class BackupDatabaseCheckTest {
    private lateinit var harness: Harness

    @BeforeTest
    fun setUp() {
        harness = Harness("""{ "admin": { "port": ADMIN_PORT } }""")
    }

    @AfterTest
    fun tearDown() = harness.close()

    /** A backup with the current config and [database] as `kovexy.db`. */
    private fun backupWith(database: ByteArray): File {
        val config = File(harness.dataDir, "kovexy.json").readBytes()
        return File.createTempFile("backup", ".zip").also { file ->
            ZipOutputStream(file.outputStream()).use { zip ->
                zip.putNextEntry(ZipEntry("kovexy.json"))
                zip.write(config)
                zip.closeEntry()
                zip.putNextEntry(ZipEntry("kovexy.db"))
                zip.write(database)
                zip.closeEntry()
            }
            file.deleteOnExit()
        }
    }

    /** A valid SQLite database of some other program. */
    private fun foreignDatabase(): ByteArray {
        val file = File.createTempFile("foreign", ".db")
        file.delete()
        DriverManager.getConnection("jdbc:sqlite:${file.absolutePath}").use { it.createStatement().execute("CREATE TABLE notes (text TEXT)") }
        return file.readBytes().also { file.delete() }
    }

    @Test
    fun aBrokenOrForeignDatabaseIsRefusedAndNothingChanges(): Unit = runBlocking {
        harness.kovexy.audit.record(Actor("local", "admin", "127.0.0.1"), AuditAction.LOGIN, detail = "marker")
        harness.kovexy.sessions.create("ua", "127.0.0.1")
        val version = harness.store.current.version
        listOf(
            "text" to "not a database".toByteArray(),
            "empty file" to ByteArray(0),
            "cut off" to "SQLite format 3\u0000".toByteArray() + ByteArray(200),
            "foreign database" to foreignDatabase(),
        ).forEach { (label, database) ->
            val error = harness.kovexy.restoreBackup(backupWith(database))
            assertEquals("The database in the backup is broken or no Kovexy database", error, label)
            assertTrue(harness.kovexy.audit.latest(AuditAction.LOGIN).any { it.detail == "marker" }, "$label: the data stays")
            assertEquals(1, harness.kovexy.sessions.list().size, "$label: the login stays")
            assertEquals(version, harness.store.current.version, "$label: the config stays")
            assertTrue(harness.store.backupDir.listFiles().orEmpty().none { it.name.startsWith("restore-") }, "$label: no restore point needed")
        }
    }
}
