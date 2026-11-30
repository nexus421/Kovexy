package bayern.kickner.kovexy

import bayern.kickner.kovexy.auth.hashPassword
import java.net.URLEncoder
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/**
 * Changing how to log in, restoring a backup and changing the password need a login of the last minutes, a taken over
 * session alone cannot make itself permanent (security review of 30.11.2026, finding 5).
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
