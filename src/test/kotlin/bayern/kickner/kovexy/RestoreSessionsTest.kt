package bayern.kickner.kovexy

import bayern.kickner.kovexy.auth.hashPassword
import java.io.ByteArrayOutputStream
import java.net.URLEncoder
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlinx.coroutines.runBlocking

/** A restore and the admin sessions. */
class RestoreSessionsTest {
    private val password = "test password 123"

    private fun form(vararg fields: Pair<String, String>) =
        fields.joinToString("&") { (k, v) -> "${URLEncoder.encode(k, Charsets.UTF_8)}=${URLEncoder.encode(v, Charsets.UTF_8)}" }.toByteArray()

    private fun Harness.login(): String = rawRequest(
        adminPort, "127.0.0.1:$adminPort", "/login", method = "POST", body = form("password" to password),
        headers = listOf("Content-Type" to "application/x-www-form-urlencoded", "Origin" to "http://127.0.0.1:$adminPort"),
    ).headerAll("Set-Cookie").first { it.startsWith("__Host-kovexy-session=") }.substringBefore(';')

    /** A restore that brings another admin password ends every other session, like a password change in the settings. */
    @Test
    fun restoreWithAnotherPasswordEndsOtherSessions(): Unit = runBlocking {
        Harness("""{ "admin": { "port": ADMIN_PORT, "passwordHash": "${hashPassword(password)}" } }""").use { h ->
            val own = h.login()
            val other = h.login()
            val zip = ByteArrayOutputStream().also { bytes ->
                ZipOutputStream(bytes).use { z ->
                    z.putNextEntry(ZipEntry("kovexy.json"))
                    z.write("""{ "admin": { "port": ${h.adminPort}, "passwordHash": "${hashPassword("another password 456")}" } }""".toByteArray())
                    z.closeEntry()
                }
            }.toByteArray()
            val body = ByteArrayOutputStream().apply {
                write("--b\r\nContent-Disposition: form-data; name=\"backup\"; filename=\"b.zip\"\r\nContent-Type: application/zip\r\n\r\n".toByteArray())
                write(zip)
                write("\r\n--b--\r\n".toByteArray())
            }.toByteArray()
            val restore = rawRequest(
                h.adminPort, "127.0.0.1:${h.adminPort}", "/settings/restore", method = "POST", body = body,
                headers = listOf("Content-Type" to "multipart/form-data; boundary=b", "Origin" to "http://127.0.0.1:${h.adminPort}", "Cookie" to own),
            )
            assertEquals("/settings?done=restored", restore.header("Location"))
            assertEquals(302, rawRequest(h.adminPort, "127.0.0.1:${h.adminPort}", "/settings", headers = listOf("Cookie" to other)).status, "The other session ended")
            assertEquals(200, rawRequest(h.adminPort, "127.0.0.1:${h.adminPort}", "/settings", headers = listOf("Cookie" to own)).status, "The own session stays")
        }
    }
}
