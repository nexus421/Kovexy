package bayern.kickner.kovexy

import bayern.kickner.kovexy.auth.hashPassword
import bayern.kickner.kovexy.config.KovexyConfig
import bayern.kickner.kovexy.config.SessionConfig
import bayern.kickner.kovexy.config.validateConfig
import bayern.kickner.kovexy.web.sessionCookie
import java.net.URLEncoder
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Changing how to log in, the session lifetime, restoring a backup and changing the password need a login of the last
 * minutes, a taken over session alone cannot make itself permanent (security review of 30.11.2026, finding 5, and
 * review of 03.12.2026, A1).
 */
class FreshLoginTest {
    private val password = "test password 123"
    private var now = 1_800_000_000_000L
    private lateinit var harness: Harness
    private val origin get() = "http://127.0.0.1:${harness.adminPort}"
    private val host get() = "127.0.0.1:${harness.adminPort}"

    @BeforeTest
    fun setUp() {
        harness = Harness("""{ "admin": { "port": ADMIN_PORT, "passwordHash": "${hashPassword(password)}" } }""", clock = { now })
    }

    @AfterTest
    fun tearDown() = harness.close()

    private fun form(vararg fields: Pair<String, String>) =
        fields.joinToString("&") { (k, v) -> "${URLEncoder.encode(k, Charsets.UTF_8)}=${URLEncoder.encode(v, Charsets.UTF_8)}" }.toByteArray()

    private fun post(path: String, body: ByteArray, cookie: String? = null, type: String = "application/x-www-form-urlencoded") = rawRequest(
        harness.adminPort, host, path, method = "POST", body = body,
        headers = listOfNotNull("Content-Type" to type, "Origin" to origin, cookie?.let { "Cookie" to it }),
    )

    private fun login(): String = post("/login", form("password" to password))
        .headerAll("Set-Cookie").first { it.startsWith("__Host-kovexy-session=") }.substringBefore(';')

    private fun changePassword(cookie: String, current: String) =
        post("/settings/password", form("current" to current, "new" to "another password 456", "repeat" to "another password 456"), cookie)

    private val backup = "--b\r\nContent-Disposition: form-data; name=\"backup\"; filename=\"b.zip\"\r\nContent-Type: application/zip\r\n\r\nPK\r\n--b--\r\n".toByteArray()

    @Test
    fun sensitiveSettingsNeedAFreshLogin(): Unit {
        val cookie = login()
        now += 11 * 60_000L
        val hashBefore = harness.kovexy.config.admin.passwordHash

        val loginSettings = post("/settings/login", form("version" to harness.store.current.version, "loginMode" to "PASSWORD"), cookie)
        assertEquals(403, loginSettings.status)
        assertTrue(loginSettings.text.contains("needs a fresh login"), loginSettings.text)
        assertEquals(403, changePassword(cookie, password).status)
        assertEquals(hashBefore, harness.kovexy.config.admin.passwordHash, "The password stays")
        assertEquals(403, post("/settings/restore", backup, cookie, "multipart/form-data; boundary=b").status)

        assertEquals(200, rawRequest(harness.adminPort, host, "/domains", headers = listOf("Cookie" to cookie)).status, "The session itself goes on")
        val fresh = login()
        assertEquals(302, changePassword(fresh, password).status, "A fresh login may")
    }

    /** The settings form with every field as it is now, except the ones given. */
    private fun settings(cookie: String, idle: String? = null, maxAge: String? = null, retentionAccessLog: String? = null): RawResponse {
        val c = harness.kovexy.config
        return post("/settings", form(
            "version" to harness.store.current.version,
            "idleTimeout" to (idle ?: c.admin.session.idleTimeout.toString()),
            "maxAge" to (maxAge ?: c.admin.session.maxAge.toString()),
            "retentionAccessLog" to (retentionAccessLog ?: c.retention.accessLog.toString()),
            "retentionHourly" to c.retention.hourlyStats.toString(),
            "retentionAudit" to c.retention.audit.toString(),
            "retentionSecurity" to c.retention.securityEvents.toString(),
            "webSocketCloseDelay" to c.webSocketCloseDelay.toString(),
            "backendConnectTimeout" to c.limits.backendConnectTimeout.toString(),
            "backendKeepAlive" to c.limits.backendKeepAlive.toString(),
            "backendResponseTimeout" to c.limits.backendResponseTimeout.toString(),
            "clientIdleTimeout" to c.limits.clientIdleTimeout.toString(),
            "maxRequestHeaderBytes" to c.limits.maxRequestHeaderBytes.toString(),
            "maxConnections" to c.limits.maxConnections.toString(),
            "maxAcceptsPerSecond" to c.limits.maxAcceptsPerSecond.toString(),
            "maxConnectionsPerAddress" to c.limits.maxConnectionsPerAddress.toString(),
            "adminPort" to c.admin.port.toString(),
            "adminHost" to c.admin.host,
            "publicUrl" to c.admin.publicUrl,
            "language" to c.language,
        ), cookie)
    }

    /** A taken over session could set years before 03.12.2026 and stay valid, or lock every admin out. */
    @Test
    fun theSessionLifetimeNeedsAFreshLogin(): Unit {
        val cookie = login()
        now += 11 * 60_000L
        val before = harness.kovexy.config.admin.session

        val longer = settings(cookie, idle = "2h", maxAge = "20h")
        assertEquals(403, longer.status)
        assertTrue(longer.text.contains("needs a fresh login"), longer.text)
        assertEquals(before, harness.kovexy.config.admin.session, "The lifetime stays")

        assertEquals(302, settings(cookie, retentionAccessLog = "30d").status, "Other settings do not need a fresh login")
        assertEquals("30d", harness.kovexy.config.retention.accessLog.toString())

        assertEquals(302, settings(login(), idle = "2h", maxAge = "20h").status, "A fresh login may")
        assertEquals(SessionConfig(kotlin.time.Duration.parse("2h"), kotlin.time.Duration.parse("20h")), harness.kovexy.config.admin.session)
    }

    /** At most 6 hours idle and 24 hours in total (decided on 04.12.2026, Kovexy guards everything behind it). */
    @Test
    fun theSessionLifetimeHasUpperLimits(): Unit {
        fun problems(idle: String, maxAge: String) = validateConfig(
            KovexyConfig().let { it.copy(admin = it.admin.copy(session = SessionConfig(kotlin.time.Duration.parse(idle), kotlin.time.Duration.parse(maxAge)))) },
        ).filter { "admin.session" in it }
        assertEquals(emptyList(), problems("6h", "24h"))
        assertTrue(problems("6h1m", "24h").any { "at most 6h" in it }, problems("6h1m", "24h").toString())
        assertTrue(problems("1h", "24h1m").any { "at most 24h" in it }, problems("1h", "24h1m").toString())
        val before = harness.kovexy.config.admin.session
        val refused = settings(login(), idle = "3650d", maxAge = "3650d")
        assertTrue(refused.status != 302 && refused.text.contains("at most 6h"), "The form refuses it: ${refused.status}")
        assertEquals(before, harness.kovexy.config.admin.session)
    }

    /** Before 03.12.2026 a lifetime of 30000 days overflowed into a negative Max-Age, the browser dropped every login. */
    @Test
    fun theSessionCookieNeverGetsANegativeMaxAge(): Unit {
        assertEquals(24 * 3600, sessionCookie("token", kotlin.time.Duration.parse("24h")).maxAge)
        assertTrue((sessionCookie("token", kotlin.time.Duration.parse("30000d")).maxAge ?: 0) > 0)
        assertEquals(0, sessionCookie("", kotlin.time.Duration.ZERO).maxAge)
    }

    @Test
    fun passwordChangeIsThrottledLikeTheLogin(): Unit {
        val cookie = login()
        repeat(5) { assertTrue(changePassword(cookie, "wrong").text.contains("The current password is wrong")) }
        val locked = changePassword(cookie, password)
        assertEquals(429, locked.status)
        assertTrue(locked.text.contains("Too many failed attempts"), locked.text)
        assertEquals(429, post("/login", form("password" to password)).status, "The same lockout as the login")
    }
}
