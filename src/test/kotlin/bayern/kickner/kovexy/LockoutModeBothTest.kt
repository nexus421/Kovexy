package bayern.kickner.kovexy

import bayern.kickner.kovexy.auth.hashPassword
import bayern.kickner.kovexy.dev.MockOidcProvider
import bayern.kickner.kovexy.dev.MockUser
import kotlinx.coroutines.runBlocking
import java.net.URLEncoder
import kotlin.test.Test
import kotlin.test.assertEquals

private const val PASSWORD = "lockout test password 1"

/**
 * In mode `both` the password step keeps its lockout: an OIDC step in between, of an allowed account or of one that
 * allowedSubjects refuses, does not clear the failures of the address. Only a finished login does.
 */
class LockoutModeBothTest {
    private fun host(h: Harness) = "localhost:${h.adminPort}"

    private fun password(h: Harness, pending: String, password: String) = rawRequest(
        h.adminPort, host(h), "/login", method = "POST", body = "password=${URLEncoder.encode(password, Charsets.UTF_8)}".toByteArray(),
        headers = listOf("Origin" to "http://localhost:${h.adminPort}", "Content-Type" to "application/x-www-form-urlencoded", "Cookie" to pending),
    ).status

    /** The OIDC step through the mock provider: callback status and the pending cookie, if any. */
    private fun oidcStep(h: Harness): Pair<Int, String?> {
        val start = rawRequest(h.adminPort, host(h), "/auth/start")
        check(start.status == 302) { "start ${start.status}" }
        val loginCookie = start.header("Set-Cookie")!!.substringBefore(';')
        val authorize = java.net.URI(start.header("Location")!!)
        val provider = rawRequest(authorize.port, "localhost:${authorize.port}", authorize.rawPath + "?" + authorize.rawQuery)
        val callback = java.net.URI(provider.header("Location")!!)
        val back = rawRequest(h.adminPort, host(h), callback.rawPath + "?" + callback.rawQuery, headers = listOf("Cookie" to loginCookie))
        return back.status to back.headerAll("Set-Cookie").firstOrNull { it.startsWith("__Host-kovexy-pending=") && it.contains("Max-Age=0").not() }?.substringBefore(';')
    }

    private fun config(oidc: MockOidcProvider, adminPort: Int) =
        """{ "admin": { "port": ADMIN_PORT, "publicUrl": "http://localhost:$adminPort", "loginMode": "both", "passwordHash": "${hashPassword(PASSWORD)}",
            "oidc": { "issuer": "${oidc.issuer}", "clientId": "kovexy-test", "clientSecret": "${oidc.clientSecret}", "forceReauth": false, "allowedSubjects": ["ada-sub"] } } }"""

    @Test
    fun anOidcStepDoesNotClearThePasswordFailures(): Unit = runBlocking {
        MockOidcProvider(autoLogin = MockUser("ada-sub", "Ada")).use { oidc ->
            val adminPort = freePort()
            Harness(config(oidc, adminPort), adminPort = adminPort).use { h ->
                val first = oidcStep(h).second!!
                val before = List(4) { password(h, first, "wrong") }
                val again = oidcStep(h).second!!
                val after = List(2) { password(h, again, "wrong") }
                assertEquals(listOf(401, 401, 401, 401, 401, 429), before + after)
            }
        }
    }

    @Test
    fun aRefusedAccountDoesNotClearThePasswordFailures(): Unit = runBlocking {
        MockOidcProvider(autoLogin = MockUser("ada-sub", "Ada")).use { oidc ->
            val adminPort = freePort()
            Harness(config(oidc, adminPort), adminPort = adminPort).use { h ->
                val pending = oidcStep(h).second!!
                val before = List(4) { password(h, pending, "wrong") }
                oidc.autoLogin = MockUser("eve-sub", "Eve")
                assertEquals(403, oidcStep(h).first)
                val after = List(2) { password(h, pending, "wrong") }
                assertEquals(listOf(401, 401, 401, 401, 401, 429), before + after)
            }
        }
    }

    @Test
    fun aFinishedLoginClearsTheFailures(): Unit = runBlocking {
        MockOidcProvider(autoLogin = MockUser("ada-sub", "Ada")).use { oidc ->
            val adminPort = freePort()
            Harness(config(oidc, adminPort), adminPort = adminPort).use { h ->
                val pending = oidcStep(h).second!!
                val before = List(4) { password(h, pending, "wrong") }
                assertEquals(200, password(h, pending, PASSWORD), "the right password signs in")
                val next = oidcStep(h).second!!
                val after = List(5) { password(h, next, "wrong") }
                assertEquals(List(4) { 401 } + List(5) { 401 }, before + after)
            }
        }
    }
}
