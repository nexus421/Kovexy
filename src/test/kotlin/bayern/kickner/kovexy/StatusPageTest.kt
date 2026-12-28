package bayern.kickner.kovexy

import bayern.kickner.kovexy.auth.hashPassword
import bayern.kickner.kovexy.stats.Storage
import bayern.kickner.kovexy.web.latestErrorsQuery
import org.jetbrains.exposed.v1.core.statements.StatementType
import org.jetbrains.exposed.v1.jdbc.JdbcTransaction
import java.io.File
import java.net.URLEncoder
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** The status page is rendered once per visit, and two indexes keep that cheap with a year of statistics. */
class StatusPageTest {
    private val password = "right password 123"

    @Test
    fun thePageIsStatic() {
        Harness("""{ "admin": { "port": ADMIN_PORT, "passwordHash": "${hashPassword(password)}" } }""").use { h ->
            val host = "127.0.0.1:${h.adminPort}"
            val cookie = rawRequest(
                h.adminPort, host, "/login", method = "POST", body = "password=${URLEncoder.encode(password, Charsets.UTF_8)}".toByteArray(),
                headers = listOf("Content-Type" to "application/x-www-form-urlencoded", "Origin" to "http://$host"),
            ).headerAll("Set-Cookie").first { it.startsWith("__Host-kovexy-session=") }.substringBefore(';')
            fun get(path: String) = rawRequest(h.adminPort, host, path, headers = listOf("Cookie" to cookie))

            val page = get("/")
            assertEquals(listOf("/static/app.js"), Regex("<script src=\"([^\"]*)\"").findAll(page.text).map { it.groupValues[1] }.toList())
            assertTrue("connect-src" !in page.header("Content-Security-Policy")!!, "No script talks to the server")
            assertEquals(404, get("/status/events").status)
        }
    }

    /** Exposed creates an index only together with its table, a database from an older version has the tables already. */
    @Test
    fun anExistingDatabaseGetsTheIndexes() {
        val dir = Files.createTempDirectory("kovexy-index").toFile()
        try {
            val old = File(dir, "old.db")
            Storage(old).tx { INDEXES.forEach { exec("DROP INDEX IF EXISTS $it") } }
            assertEquals(INDEXES, Storage(old).tx { indexes() }, "after a start")

            Storage(old).tx { INDEXES.forEach { exec("DROP INDEX IF EXISTS $it") } }
            val copy = File(dir, "copy.db")
            Storage(old).copyTo(copy)
            val running = Storage(File(dir, "kovexy.db"))
            running.restoreFrom(copy)
            assertEquals(INDEXES, running.tx { indexes() }, "after a restore")
        } finally {
            dir.deleteRecursively()
        }
    }

    /** SQLite takes the partial index only if the query names the number itself and no parameter. */
    @Test
    fun theLatestErrorsComeFromTheirIndex() {
        val dir = Files.createTempDirectory("kovexy-errors").toFile()
        try {
            val plan = Storage(File(dir, "kovexy.db")).tx { plan(latestErrorsQuery().prepareSQL(this)) }
            assertTrue("access_log_errors" in plan, plan)
        } finally {
            dir.deleteRecursively()
        }
    }

    private fun JdbcTransaction.indexes(): Set<String> = exec("SELECT name FROM sqlite_master WHERE type = 'index'") { rows ->
        buildSet { while (rows.next()) add(rows.getString(1)) }
    }!!.filter { it in INDEXES }.toSet()

    private fun JdbcTransaction.plan(sql: String): String = exec("EXPLAIN QUERY PLAN $sql", explicitStatementType = StatementType.SELECT) { rows ->
        buildString { while (rows.next()) append(rows.getString("detail")).append('\n') }
    }!!

    private companion object {
        val INDEXES = setOf("stats_top_kind_day", "access_log_errors")
    }
}
