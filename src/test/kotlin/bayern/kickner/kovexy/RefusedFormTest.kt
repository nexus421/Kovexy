package bayern.kickner.kovexy

import bayern.kickner.kovexy.auth.hashPassword
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse

/** Saving a form keeps what it cannot show, and a refused one says which input it does not give back. */
class RefusedFormTest {
    private val h = Harness("""
        { "admin": { "port": ADMIN_PORT, "passwordHash": "$adminHash", "publicUrl": "https://admin.test",
                     "oidc": { "issuer": "https://id.test", "clientId": "kovexy", "clientSecret": "OLD" } },
          "accessProfiles": [ { "name": "dav", "allowedMethods": ["GET", "PROPFIND", "REPORT"],
                                "basicAuth": { "users": [ { "name": "bob", "hash": "$OLD_HASH" } ] } } ] }
    """.trimIndent())
    private val admin = AdminSession(h)

    @AfterTest
    fun tearDown() = h.close()

    private val profile get() = h.kovexy.config.accessProfiles.single()

    private fun save(vararg fields: Pair<String, String>) = admin.post(
        "/access/dav", "name" to "dav", "banDuration" to "1h", "basicEnabled" to "on", "userCount" to "1", "u0.name" to "bob", "u0.previous" to "bob", "realm" to "x", *fields,
    )

    @Test
    fun methodsOnlyTheFileNamesStay(): Unit {
        val page = admin.get("/access/dav").text
        listOf("GET", "PROPFIND", "REPORT").forEach { assertContains(page, Regex("name=\"method.$it\"[^>]*checked")) }
        assertEquals(302, save("method.GET" to "on", "method.PROPFIND" to "on", "method.REPORT" to "on").status)
        assertEquals(listOf("GET", "PROPFIND", "REPORT"), profile.allowedMethods)

        val usual = listOf("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
        assertEquals(302, save(*(usual + "PROPFIND").map { "method.$it" to "on" }.toTypedArray()).status)
        assertEquals(usual + "PROPFIND", profile.allowedMethods, "Not every method, REPORT was unticked")
        assertEquals(302, save(*usual.map { "method.$it" to "on" }.toTypedArray()).status)
        assertEquals(emptyList(), profile.allowedMethods, "All that are always offered means all")
    }

    @Test
    fun aTypedPasswordIsAskedForAgain(): Unit {
        val hint = "Enter the new password again"
        val refused = save("method.GET" to "on", "u0.password" to "NEW-PASSWORD", "denyIps" to "1.2.3.999")
        assertEquals(400, refused.status)
        assertContains(refused.text, hint)
        assertFalse("NEW-PASSWORD" in refused.text)
        assertFalse(hint in save("method.GET" to "on", "denyIps" to "1.2.3.999").text, "Nothing was typed")
        assertEquals(OLD_HASH, profile.basicAuth!!.users.single().hash)
    }

    @Test
    fun aTypedClientSecretIsAskedForAgain(): Unit {
        val hint = "Enter the client secret again"
        val fields = arrayOf("loginMode" to "PASSWORD", "issuer" to "no url", "clientId" to "kovexy")
        val refused = admin.post("/settings/login", *fields, "clientSecret" to "NEW-SECRET")
        assertEquals(400, refused.status)
        assertContains(refused.text, hint)
        assertFalse("NEW-SECRET" in refused.text)
        assertFalse(hint in admin.post("/settings/login", *fields).text, "Nothing was typed")
    }

    private companion object {
        val adminHash = hashPassword("test password 123")

        /** bcrypt of `old password`, only its form matters here. */
        const val OLD_HASH = "\$2a\$14\$abcdefghijklmnopqrstuuABCDEFGHIJKLMNOPQRSTUVWXYZ01234"
    }
}
