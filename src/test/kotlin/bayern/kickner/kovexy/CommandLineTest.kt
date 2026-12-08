package bayern.kickner.kovexy

import bayern.kickner.kovexy.config.CONFIG_BACKUPS_KEPT
import bayern.kickner.kovexy.config.ConfigStore
import java.io.File
import java.nio.file.Files
import java.nio.file.attribute.PosixFilePermissions
import java.util.concurrent.atomic.AtomicBoolean
import kotlin.concurrent.thread
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** The command line runs as root: it follows no link in the data directory and still saves like the service. */
class CommandLineTest {
    @Test
    fun commandLineRefusesSymlinks() {
        val dir = java.nio.file.Files.createTempDirectory("kovexy-cli").toFile()
        try {
            val elsewhere = java.io.File(dir, "elsewhere.json").apply { writeText("{}") }
            java.nio.file.Files.createSymbolicLink(java.io.File(dir, "kovexy.json").toPath(), elsewhere.toPath())
            assertTrue(bayern.kickner.kovexy.config.ConfigStore(dir).read() is ResultOf2.Success, "The service follows links")
            assertTrue(bayern.kickner.kovexy.config.ConfigStore(dir, followLinks = false).read() is ResultOf2.Failure, "The command line does not")
        } finally {
            dir.deleteRecursively()
        }
    }

    /**
     * The command line runs as root and must not follow links that whoever controls the data directory plants. An
     * attacker thread swaps every new backup copy and temporary config file for a link to a file outside the data
     * directory while updates run like `reset-password` does them. Neither file may change.
     */
    @Test
    fun commandLineNeverFollowsPlantedLinks() {
        val root = Files.createTempDirectory("kovexy-cli").toFile()
        try {
            val dataDir = File(root, "data").apply { mkdirs() }
            val victimMode = File(root, "victim-mode").apply { writeText("untouched\n") }
            val victimWrite = File(root, "victim-write").apply { writeText("untouched\n") }
            listOf(victimMode, victimWrite).forEach { Files.setPosixFilePermissions(it.toPath(), PosixFilePermissions.fromString("rw-r--r--")) }
            File(dataDir, "kovexy.json").writeText("{}\n")
            val store = ConfigStore(dataDir, followLinks = false)
            assertTrue(store.load() is ResultOf2.Success)
            val backups = File(dataDir, "backups")
            val stop = AtomicBoolean(false)
            val attacker = thread(isDaemon = true) {
                val seen = HashSet<String>()
                fun plant(dir: File, name: String, victim: File) {
                    if (seen.add(name).not()) return
                    val path = File(dir, name).toPath()
                    runCatching { Files.delete(path); Files.createSymbolicLink(path, victim.toPath()) }
                }
                while (stop.get().not()) {
                    backups.list()?.filter { it.startsWith("kovexy-") }?.forEach { plant(backups, it, victimMode) }
                    dataDir.list()?.filter { it.startsWith(".kovexy.json.") && it.endsWith(".tmp") }?.forEach { plant(dataDir, it, victimWrite) }
                }
            }
            fun untouched() = PosixFilePermissions.toString(Files.getPosixFilePermissions(victimMode.toPath())) == "rw-r--r--" &&
                victimWrite.readText() == "untouched\n"
            val until = System.currentTimeMillis() + 20_000
            var round = 0
            var saved = 0
            while (untouched() && round < 3000 && System.currentTimeMillis() < until) {
                // A planted link may make a save fail, it must never make it touch the victim
                if (store.update { it.copy(updateCheck = round % 2 == 0) } is ResultOf2.Success) saved++
                round++
            }
            stop.set(true)
            attacker.join()
            assertTrue(saved > round / 2, "Only $saved of $round saves worked, the race did not run")
            assertEquals("rw-r--r--", PosixFilePermissions.toString(Files.getPosixFilePermissions(victimMode.toPath())), "Mode of a file outside the data directory changed")
            assertEquals("untouched\n", victimWrite.readText(), "A file outside the data directory was written")
        } finally {
            root.deleteRecursively()
        }
    }

    /** The command line still saves: new file `0600`, the old one as backup, at most the newest copies kept. */
    @Test
    fun commandLineSavesAndKeepsBackups() {
        val dataDir = Files.createTempDirectory("kovexy-cli").toFile()
        try {
            File(dataDir, "kovexy.json").writeText("{}\n")
            val store = ConfigStore(dataDir, followLinks = false)
            repeat(CONFIG_BACKUPS_KEPT + 3) { i ->
                // Ends with false, the default true is not written to the file
                val saved = store.update { it.copy(updateCheck = i % 2 == 1) }
                assertTrue(saved is ResultOf2.Success, "Save $i failed: $saved")
            }
            assertTrue(File(dataDir, "kovexy.json").readText().contains("\"updateCheck\""), "The new config is on disk")
            assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(File(dataDir, "kovexy.json").toPath())))
            val backups = File(dataDir, "backups").listFiles().orEmpty()
            assertEquals(CONFIG_BACKUPS_KEPT, backups.size, backups.map { it.name }.toString())
            assertEquals("rwx------", PosixFilePermissions.toString(Files.getPosixFilePermissions(File(dataDir, "backups").toPath())))
            assertTrue(backups.all { PosixFilePermissions.toString(Files.getPosixFilePermissions(it.toPath())) == "rw-------" })
            assertTrue(dataDir.list().orEmpty().none { it.endsWith(".tmp") }, "No temporary file is left")

            // A link as backup directory is refused, not followed
            File(dataDir, "backups").deleteRecursively()
            val elsewhere = Files.createTempDirectory("kovexy-elsewhere").toFile()
            Files.createSymbolicLink(File(dataDir, "backups").toPath(), elsewhere.toPath())
            assertTrue(store.update { it.copy(updateCheck = true) } is ResultOf2.Failure)
            assertTrue(elsewhere.list().orEmpty().isEmpty(), "Nothing was written through the link")
            elsewhere.deleteRecursively()
        } finally {
            dataDir.deleteRecursively()
        }
    }
}
