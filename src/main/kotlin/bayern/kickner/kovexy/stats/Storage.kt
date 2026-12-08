package bayern.kickner.kovexy.stats

import bayern.kickner.klogger.KLogger
import bayern.kickner.klogger.staticLog
import bayern.kickner.kovexy.restrictToOwner
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.jetbrains.exposed.v1.core.Table
import org.jetbrains.exposed.v1.jdbc.Database
import org.jetbrains.exposed.v1.jdbc.JdbcTransaction
import org.jetbrains.exposed.v1.jdbc.SchemaUtils
import org.jetbrains.exposed.v1.jdbc.transactions.transaction
import java.io.File
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.sql.Connection
import java.sql.DriverManager
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import org.sqlite.SQLiteConfig
import org.sqlite.SQLiteErrorCode
import org.sqlite.SQLiteException

private const val TAG = "Storage"

/*
 * Column names of earlier versions are kept so an existing database keeps working: `site` holds the name of the
 * domain, `domain` in `access_log` the requested host, `location` the route and `upstream` the backend.
 */

/** Name of the database file in the data directory. */
const val DATABASE_FILE_NAME = "kovexy.db"

/** One line per request. */
object AccessLogTable : Table("access_log") {
    val id = long("id").autoIncrement()
    val time = long("time").index()
    val clientIp = varchar("client_ip", 64)
    val method = varchar("method", 16)
    val host = varchar("domain", 253)
    val path = varchar("path", 2048)
    val status = integer("status")
    val bytesIn = long("bytes_in")
    val bytesOut = long("bytes_out")
    val durationMs = long("duration_ms")
    val domain = varchar("site", 253).index()
    val route = varchar("location", 512)
    val backend = varchar("upstream", 300)
    val userAgent = varchar("user_agent", 512)
    val reason = varchar("reason", 200)

    /** [bayern.kickner.kovexy.access.BlockKind] name if the request was blocked, empty otherwise. */
    val block = varchar("block", 20).default("")
    override val primaryKey = PrimaryKey(id)
}

/** Columns shared by the hourly and the daily statistics. */
abstract class StatsTable(name: String) : Table(name) {
    val domain = varchar("site", 253)
    val bucket = long("bucket")
    val requests = long("requests")
    val status2xx = long("status_2xx")
    val status3xx = long("status_3xx")
    val status4xx = long("status_4xx")
    val status5xx = long("status_5xx")
    val bytesIn = long("bytes_in")
    val bytesOut = long("bytes_out")
    val durationSum = long("duration_sum_ms")
    val durationMax = long("duration_max_ms")
    val blocked = long("blocked").default(0)
    val redirected = long("redirected").default(0)
    val forwarded = long("forwarded").default(0)
    override val primaryKey = PrimaryKey(domain, bucket)
}

/** Statistics per domain and hour. `bucket` is the start of the hour in Unix milliseconds. */
object StatsHourlyTable : StatsTable("stats_hourly")

/** Statistics per domain and day. `bucket` is the start of the day in the host's time zone, Unix milliseconds. */
object StatsDailyTable : StatsTable("stats_daily")

/** Admin sessions. Only the SHA-256 of the token is stored, a copy of the database opens no session. */
object SessionTable : Table("sessions") {
    val tokenHash = varchar("token_hash", 64)
    val id = varchar("id", 32)
    val createdAt = long("created_at")
    val lastSeen = long("last_seen")
    val userAgent = varchar("user_agent", 200)
    val ip = varchar("ip", 64)
    val sub = varchar("sub", 256).default("local")
    val name = varchar("name", 100).default("admin")
    override val primaryKey = PrimaryKey(tokenHash)
}

/** IP bans from trap paths. `key` is the address, or the /64 prefix for IPv6. */
object BanTable : Table("bans") {
    val key = varchar("key", 64)
    val reason = varchar("reason", 300)
    val domain = varchar("site", 253)
    val createdAt = long("created_at")
    val expiresAt = long("expires_at").index()
    override val primaryKey = PrimaryKey(key)
}

/** The audit log: who changed what and when. */
object AuditTable : Table("audit") {
    val id = long("id").autoIncrement()
    val time = long("time").index()
    val actorSub = varchar("actor_sub", 256)
    val actorName = varchar("actor_name", 100)
    val ip = varchar("ip", 64)
    val action = varchar("action", 40)
    val target = varchar("target", 300)
    val detail = text("detail")
    override val primaryKey = PrimaryKey(id)
}

/** Security events: bans, blocked requests, failed logins. */
object SecurityEventTable : Table("security_events") {
    val id = long("id").autoIncrement()
    val time = long("time").index()
    val type = varchar("type", 40)
    val ip = varchar("ip", 64)
    val domain = varchar("site", 253)
    val detail = varchar("detail", 500)
    override val primaryKey = PrimaryKey(id)
}

/** Daily top lists per domain (Zoraxy `DailySummary`), at most 100 keys per list and day. */
object StatsTopTable : Table("stats_top") {
    val domain = varchar("site", 253)
    val day = long("day")
    val kind = varchar("kind", 20)
    val key = varchar("key", 512)
    val count = long("count")
    override val primaryKey = PrimaryKey(domain, day, kind, key)
}

/** Response time histogram per domain and hour, counts per bucket as comma separated text. */
object LatencyTable : Table("stats_latency") {
    val domain = varchar("site", 253)
    val bucket = long("bucket")
    val histogram = varchar("histogram", 1000)
    override val primaryKey = PrimaryKey(domain, bucket)
}

/** Every table, created on start. */
private val ALL_TABLES = arrayOf(
    AccessLogTable, StatsHourlyTable, StatsDailyTable, SessionTable, BanTable, AuditTable, SecurityEventTable,
    StatsTopTable, LatencyTable,
)

/**
 * Whether [file] is a sound Kovexy database to restore: SQLite opens it read-only, `PRAGMA quick_check` says `ok` and
 * every table of [ALL_TABLES] is there. All of them exist since the first release, so every backup Kovexy wrote has
 * them. SQLite's `restore from` checks nothing of that: it took text without an error and an empty file as an empty
 * database (review of 03.12.2026, R1). It has no trigger and no view either, Kovexy creates none. `restore from`
 * would make them live, a trigger could bring back a session after every logout (audit run 3, F14).
 */
fun isRestorableDatabase(file: File): Boolean = runCatching {
    val readOnly = SQLiteConfig().apply { setReadOnly(true) }.toProperties()
    DriverManager.getConnection("jdbc:sqlite:${file.absolutePath}", readOnly).use { connection ->
        val check = connection.createStatement().use { st -> st.executeQuery("PRAGMA quick_check").use { if (it.next()) it.getString(1) else null } }
        if (check != "ok") return@use false
        val tables = connection.createStatement().use { st ->
            st.executeQuery("SELECT name FROM sqlite_master WHERE type = 'table'").use { rows -> buildSet { while (rows.next()) add(rows.getString(1)) } }
        }
        val logic = connection.createStatement().use { st ->
            st.executeQuery("SELECT count(*) FROM sqlite_master WHERE type IN ('trigger', 'view')").use { if (it.next()) it.getInt(1) else 1 }
        }
        logic == 0 && ALL_TABLES.all { it.tableName in tables }
    }
}.getOrDefault(false)

/**
 * The SQLite database `<dataDir>/kovexy.db` with access log, statistics and sessions. Opened through Exposed, every
 * transaction gets its own connection, so the file can be swapped between transactions (backup restore).
 *
 * A file SQLite reports as broken (`SQLITE_CORRUPT`, `SQLITE_NOTADB`) when it is opened is moved aside as
 * `kovexy.db.broken-<time>` (with its `-wal` and `-shm` files) and a new database is started, so a broken database
 * never keeps the proxy from starting (decided on 29.11.2026). Any other error is thrown as before.
 *
 * @param file The database file.
 * @param clock Unix milliseconds, for the name of a file moved aside.
 */
class Storage(val file: File, clock: () -> Long = System::currentTimeMillis) {
    /** Serializes writers with a file swap. */
    val writeLock = Mutex()

    /** The Exposed database. */
    val db: Database

    /** The broken database file that was moved aside when it was opened, `null` if the file was fine. */
    val setAside: File?

    init {
        file.absoluteFile.parentFile.mkdirs()
        db = Database.connect(
            url = "jdbc:sqlite:${file.absolutePath}",
            driver = "org.sqlite.JDBC",
            setupConnection = { connection ->
                connection.createStatement().use {
                    it.execute("PRAGMA busy_timeout = 5000")
                    it.execute("PRAGMA synchronous = NORMAL")
                }
            },
            databaseConfig = org.jetbrains.exposed.v1.core.DatabaseConfig {
                defaultIsolationLevel = Connection.TRANSACTION_SERIALIZABLE
            },
        )
        setAside = runCatching { prepare() }.fold({ null }) { error ->
            if (error.isBrokenDatabase().not()) throw error
            val aside = moveAside(clock())
            staticLog(KLogger.Level.ERROR, TAG) {
                "${file.absolutePath} is broken (${error.message}). Moved it to ${aside.absolutePath} and started with a new database. " +
                    "Statistics, logs, sessions and bans start empty, kovexy.json and the certificates are not affected"
            }
            prepare()
            aside
        }
    }

    /** Creates the file if needed, switches to WAL and brings the schema up to date. */
    private fun prepare() {
        if (file.exists().not()) {
            file.createNewFile()
            restrictToOwner(file)
        }
        // Journal mode and VACUUM cannot run inside a transaction, Exposed always opens one
        rawSql("PRAGMA journal_mode = WAL")
        transaction(db) { SchemaUtils.create(*ALL_TABLES) }
        addMissingColumns()
        dropRemovedTables()
    }

    /** Moves the database and its `-wal` and `-shm` files to `<name>.broken-<time>`, they keep their suffixes. */
    private fun moveAside(now: Long): File {
        val target = File(file.parentFile, "${file.name}.broken-${brokenStampFormat.format(Instant.ofEpochMilli(now))}")
        listOf("", "-wal", "-shm").forEach { suffix ->
            val source = File(file.path + suffix)
            if (source.exists()) Files.move(source.toPath(), File(target.path + suffix).toPath(), StandardCopyOption.REPLACE_EXISTING)
        }
        return target
    }

    /** Tables of features Kovexy no longer has, so a database from an older version leaves no stale data behind. */
    private fun dropRemovedTables() {
        // The login before apps (removed on 19.11.2026) kept its sessions here
        rawSql("DROP TABLE IF EXISTS app_sessions")
    }

    /**
     * Adds columns that newer versions brought to existing tables. SQLite only knows `ALTER TABLE ADD COLUMN`, which
     * is all that is needed while columns are only added, never changed.
     */
    private fun addMissingColumns() {
        val added = listOf(
            Triple("sessions", "sub", "VARCHAR(256) NOT NULL DEFAULT 'local'"),
            Triple("sessions", "name", "VARCHAR(100) NOT NULL DEFAULT 'admin'"),
            Triple("access_log", "block", "VARCHAR(20) NOT NULL DEFAULT ''"),
            Triple("stats_hourly", "blocked", "BIGINT NOT NULL DEFAULT 0"),
            Triple("stats_hourly", "redirected", "BIGINT NOT NULL DEFAULT 0"),
            Triple("stats_daily", "blocked", "BIGINT NOT NULL DEFAULT 0"),
            Triple("stats_daily", "redirected", "BIGINT NOT NULL DEFAULT 0"),
            Triple("stats_hourly", "forwarded", "BIGINT NOT NULL DEFAULT 0"),
            Triple("stats_daily", "forwarded", "BIGINT NOT NULL DEFAULT 0"),
        )
        DriverManager.getConnection("jdbc:sqlite:${file.absolutePath}").use { connection ->
            added.forEach { (table, column, definition) ->
                val existing = connection.createStatement().use { st ->
                    st.executeQuery("PRAGMA table_info($table)").use { rs -> buildSet { while (rs.next()) add(rs.getString("name")) } }
                }
                if (column !in existing) connection.createStatement().use { it.execute("ALTER TABLE $table ADD COLUMN $column $definition") }
            }
        }
    }

    /** Runs one statement on its own connection, outside of any transaction. */
    private fun rawSql(sql: String) {
        DriverManager.getConnection("jdbc:sqlite:${file.absolutePath}").use { connection ->
            connection.createStatement().use { it.execute(sql) }
        }
    }

    /** Runs [block] in a transaction. */
    fun <T> tx(block: JdbcTransaction.() -> T): T = transaction(db) { block() }

    /**
     * Writes a consistent copy of the database to [target] (`VACUUM INTO`), for the backup. The target must not exist.
     */
    fun copyTo(target: File) {
        rawSql("VACUUM INTO '${target.absolutePath.replace("'", "''")}'")
        restrictToOwner(target)
    }

    /**
     * Replaces the content of the database with [source], for restoring a backup. SQLite's backup API copies it page
     * by page under SQLite's own locks, so writers that run at the same time wait instead of corrupting the file.
     */
    fun restoreFrom(source: File) {
        rawSql("restore from '${source.absolutePath.replace("'", "''")}'")
        tx { SchemaUtils.create(*ALL_TABLES) }
        addMissingColumns()
    }
}

/** Time in the name of a broken database file that was moved aside. */
private val brokenStampFormat = DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss-SSS").withZone(ZoneOffset.UTC)

/** Whether SQLite reported this (or a cause of it) as a broken or foreign file. */
private fun Throwable.isBrokenDatabase(): Boolean = generateSequence(this) { it.cause }.filterIsInstance<SQLiteException>().any {
    val primary = it.resultCode.code and 0xFF
    primary == SQLiteErrorCode.SQLITE_CORRUPT.code || primary == SQLiteErrorCode.SQLITE_NOTADB.code
}
