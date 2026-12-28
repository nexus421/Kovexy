package bayern.kickner.kovexy.backup

import bayern.kickner.kovexy.stats.isRestorableDatabase
import bayern.kickner.klogger.KLogger
import bayern.kickner.klogger.staticLog
import bayern.kickner.kovexy.Kovexy
import bayern.kickner.kovexy.OWNER_ONLY_FILE
import bayern.kickner.kovexy.config.CONFIG_FILE_NAME
import bayern.kickner.kovexy.config.KovexyConfig
import bayern.kickner.kovexy.config.SaveError
import bayern.kickner.kovexy.config.parseConfig
import bayern.kickner.kovexy.config.writeAtomically
import bayern.kickner.kovexy.ensurePrivateDir
import bayern.kickner.kovexy.setPermissions
import bayern.kickner.kovexy.stats.DATABASE_FILE_NAME
import bayern.kickner.kovexy.ResultOf2
import bayern.kickner.kovexy.audit.Actor
import bayern.kickner.kovexy.config.encodeConfig
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.time.Instant
import java.time.ZoneId
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream

private const val TAG = "Backup"

/** Largest backup accepted for a restore, compressed. */
const val MAX_BACKUP_BYTES = 512L * 1024 * 1024

/** Largest sum of the unpacked entries, so a zip bomb cannot fill the disk. Only the database goes to disk. */
private const val MAX_UNPACKED_BYTES = 1024L * 1024 * 1024

/**
 * Largest unpacked `kovexy.json` and certificate file. Both are kept in memory, a shared limit of 1 GiB let a ZIP
 * below 1 MB end the process in the 512 MiB heap before anything was checked.
 */
private const val MAX_CONFIG_BYTES = 4L * 1024 * 1024
private const val MAX_PEM_BYTES = 256L * 1024

/** Prefixes of the temporary files of uploads, restores and backups in the data directory. */
private val TEMP_FILE_PREFIXES = listOf(".upload-", ".restore-", ".backup-")

/**
 * Deletes temporary files an interrupted upload, restore or backup left in [dataDir], called at start before
 * anything else uses the directory.
 */
fun deleteLeftoverTempFiles(dataDir: File) {
    dataDir.listFiles { f -> f.isFile && TEMP_FILE_PREFIXES.any { f.name.startsWith(it) } }?.forEach { file ->
        if (file.delete()) staticLog(KLogger.Level.INFO, TAG) { "Deleted the leftover temporary file ${file.name}" }
    }
}

/** Most entries in a backup. */
private const val MAX_ENTRIES = 10_000

/** Restore points kept in `<dataDir>/backups`. */
private const val RESTORE_POINTS_KEPT = 10

/** The only certificate files a backup may contain: a key or chain in a domain directory or the ACME account key. */
private val certEntry = """certs/(?!\.{1,2}/)[a-z0-9.-]{1,253}/(fullchain|privkey|account)\.pem""".toRegex()

private val stampFormat = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss").withZone(ZoneId.systemDefault())

/** Restore point names in UTC with milliseconds, so they sort right across a DST change and never collide. */
private val restorePointFormat = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss-SSS").withZone(ZoneOffset.UTC)

/** File name of a backup download. */
fun backupFileName(now: Long): String = "kovexy-backup-${stampFormat.format(Instant.ofEpochMilli(now))}.zip"

/**
 * Writes a backup ZIP like Zoraxy's: `kovexy.json`, the certificates and keys below `certs/` and, if [includeDatabase],
 * a consistent copy of `kovexy.db`. Not encrypted, it holds the private keys of the certificates. Every file is
 * streamed, the database can be larger than the heap.
 */
fun Kovexy.writeBackup(out: OutputStream, includeDatabase: Boolean) {
    ZipOutputStream(out).use { zip ->
        // A file that was broken by hand would make the whole backup useless, the running config is the good one
        if (configStore.rejectedOnDisk != null) zip.add(CONFIG_FILE_NAME, encodeConfig(config).byteInputStream())
        else if (configStore.file.isFile) zip.add(CONFIG_FILE_NAME, configStore.file.inputStream())
        // Only what a restore takes: one more file, like the chain.pem of certbot, and it refuses the whole backup
        certStore.dir.walkTopDown().filter { it.isFile }.map { "certs/" + it.relativeTo(certStore.dir).invariantSeparatorsPath to it }
            .filter { (name, _) -> certEntry.matches(name) }.forEach { (name, file) -> zip.add(name, file.inputStream()) }
        if (includeDatabase) {
            val copy = File(dataDir, ".backup-${System.nanoTime()}.db")
            try {
                storage.copyTo(copy)
                zip.add(DATABASE_FILE_NAME, copy.inputStream())
            } finally {
                copy.delete()
            }
        }
    }
}

/**
 * Writes a backup to a temporary file in the data directory, for a download or a restore point. A backup that fails
 * half way is still a valid ZIP with files missing, so nothing is handed out before it is complete. The caller deletes
 * or moves the file.
 *
 * @throws Exception if anything could not be read or written, the file is deleted then.
 */
fun Kovexy.createBackupFile(includeDatabase: Boolean): File {
    val file = File(dataDir, ".backup-${System.nanoTime()}.zip")
    try {
        file.createNewFile()
        setPermissions(file.toPath(), OWNER_ONLY_FILE)
        file.outputStream().use { writeBackup(it, includeDatabase) }
        return file
    } catch (e: Throwable) {
        file.delete()
        throw e
    }
}

private fun ZipOutputStream.add(name: String, content: InputStream) {
    putNextEntry(ZipEntry(name))
    content.use { it.copyTo(this) }
    closeEntry()
}

/**
 * Restores a backup while running. The ZIP is checked completely first: only known entries, a valid config, a sound
 * database with Kovexy's tables ([isRestorableDatabase]), size limits. Then the current state is saved as restore point in `<dataDir>/backups`, the certificates and the
 * database (if contained) are replaced and the config is applied like any other change. The fallback certificate is
 * kept, it is generated per installation. A restored database ends every admin login, the restoring admin
 * logs in again.
 *
 * @param zip The uploaded backup on disk.
 * @param actor Who restores it, for the audit log.
 * @return `null` on success, else why nothing was restored.
 */
suspend fun Kovexy.restoreBackup(zip: File, actor: Actor = Actor.SYSTEM): String? {
    val database = File(dataDir, ".restore-${System.nanoTime()}.db")
    try {
        val entries = runCatching { readEntries(zip, database) }.getOrElse { return it.message ?: "Not a valid backup ZIP" }
        val configText = entries[CONFIG_FILE_NAME]?.decodeToString() ?: return "The backup has no $CONFIG_FILE_NAME"
        val config: KovexyConfig = when (val parsed = parseConfig(configText)) {
            is ResultOf2.Success -> parsed.value
            is ResultOf2.Failure -> return "The configuration in the backup is invalid: " + parsed.value.joinToString(", ")
        }
        // Before anything changes: SQLite would take a broken or empty file without a word
        if (database.isFile && isRestorableDatabase(database).not()) return "The database in the backup is broken or no Kovexy database"

        runCatching { saveRestorePoint() }.onFailure {
            staticLog(KLogger.Level.ERROR, TAG) { "Cannot save a restore point: ${it.message}" }
            return "The current state could not be saved as restore point: ${it.message}"
        }
        entries.filterKeys { certEntry.matches(it) && it.startsWith("certs/fallback/").not() }.forEach { (name, bytes) ->
            val target = File(certStore.dir, name.removePrefix("certs/"))
            ensurePrivateDir(target.parentFile)
            writeAtomically(target, bytes)
        }
        if (database.isFile) {
            storage.restoreFrom(database)
            bans.reload()
            // Sessions in the backup may have been ended since (logout, password change, removed subject). Restoring
            // them would let them back in, so a restore ends every admin login, the own one too
            sessions.removeAll()
        }
        certificates.loadStored()
        return when (val result = configStore.update(null, actor) { config }) {
            is ResultOf2.Success -> {
                staticLog(KLogger.Level.INFO, TAG) { "Backup restored" }
                null
            }

            is ResultOf2.Failure -> when (val error = result.value) {
                is SaveError.Invalid -> "The configuration in the backup is invalid: " + error.problems.joinToString(", ")
                is SaveError.Io -> "Writing the configuration failed: ${error.message}"
                SaveError.Conflict -> "The configuration changed meanwhile, try again"
            }
        }
    } finally {
        database.delete()
    }
}

/**
 * Reads and checks every entry of a backup. The config and the certificates are small and kept in memory, the
 * database is unpacked into [database].
 */
private fun readEntries(zipFile: File, database: File): Map<String, ByteArray> {
    val entries = mutableMapOf<String, ByteArray>()
    var count = 0
    var total = 0L
    val buffer = ByteArray(64 * 1024)
    ZipInputStream(zipFile.inputStream().buffered()).use { zip ->
        while (true) {
            val entry = zip.nextEntry ?: break
            if (entry.isDirectory) continue
            val name = entry.name
            require(name == CONFIG_FILE_NAME || name == DATABASE_FILE_NAME || certEntry.matches(name)) { "Unexpected file in the backup: $name" }
            require(++count <= MAX_ENTRIES) { "Too many files in the backup" }
            val out = if (name == DATABASE_FILE_NAME) database.outputStream() else ByteArrayOutputStream()
            val limit = when {
                name == DATABASE_FILE_NAME -> MAX_UNPACKED_BYTES
                name == CONFIG_FILE_NAME -> MAX_CONFIG_BYTES
                else -> MAX_PEM_BYTES
            }
            var size = 0L
            out.use {
                while (true) {
                    val n = zip.read(buffer)
                    if (n < 0) break
                    total += n
                    size += n
                    require(total <= MAX_UNPACKED_BYTES) { "The backup unpacks to more than 1 GiB" }
                    require(size <= limit) { "$name in the backup is larger than ${limit / 1024} KiB" }
                    it.write(buffer, 0, n)
                }
            }
            if (out is ByteArrayOutputStream) entries[name] = out.toByteArray()
        }
    }
    require(count > 0) { "The file is no backup ZIP" }
    if (database.isFile) setPermissions(database.toPath(), OWNER_ONLY_FILE)
    return entries
}

/** Saves the current state as `backups/restore-<time>.zip` and keeps the newest [RESTORE_POINTS_KEPT]. */
private fun Kovexy.saveRestorePoint() {
    val dir = ensurePrivateDir(File(dataDir, "backups"))
    val file = File(dir, "restore-${restorePointFormat.format(Instant.ofEpochMilli(clock()))}.zip")
    val complete = createBackupFile(includeDatabase = true)
    try {
        Files.move(complete.toPath(), file.toPath(), StandardCopyOption.ATOMIC_MOVE)
    } finally {
        complete.delete()
    }
    dir.listFiles { f -> f.name.startsWith("restore-") && f.name.endsWith(".zip") }
        ?.sortedByDescending { it.name }?.drop(RESTORE_POINTS_KEPT)?.forEach { it.delete() }
}
