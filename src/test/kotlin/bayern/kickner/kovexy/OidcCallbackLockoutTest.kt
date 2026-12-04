package bayern.kickner.kovexy

import bayern.kickner.kovexy.audit.AuditAction
import bayern.kickner.kovexy.dev.MockOidcProvider
import bayern.kickner.kovexy.dev.MockUser
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Failed OIDC callbacks share the lockout of the password login: before 04.12.2026 every call of `/auth/callback`
 * wrote an audit entry and a security event without any limit (review of 03.12.2026, A2).
 */
class OidcCallbackLockoutTest {
    // Real time: the mock provider signs its ID tokens with the real clock
    private var now = System.currentTimeMillis()
    private lateinit var oidc: MockOidcProvider
    private lateinit var harness: Harness
    private val host get() = "localhost:${harness.adminPort}"

    @BeforeTest
    fun setUp() {
        oidc = MockOidcProvider(autoLogin = MockUser("ada-sub", "Ada"))
        val adminPort = freePort()
        harness = Harness(
            """{ "admin": { "port": ADMIN_PORT, "publicUrl": "http://localhost:$adminPort", "loginMode": "oidc",
                "oidc": { "issuer": "${oidc.issuer}", "clientId": "kovexy-test", "clientSecret": "${oidc.clientSecret}", "forceReauth": false } } }""",
            adminPort = adminPort,
            clock = { now },
        )
    }

    @AfterTest
    fun tearDown() {
        harness.close()
        oidc.close()
    }

    private fun forgedCallback() = rawRequest(harness.adminPort, host, "/auth/callback?code=x&state=y")

    private fun failedLogins() = harness.kovexy.audit.latest(AuditAction.LOGIN_FAILED, limit = 100_000).size

    /** A complete login through the mock provider, returns the status of the callback. */
    private fun realLogin(): Int {
        val start = rawRequest(harness.adminPort, host, "/auth/start")
        val loginCookie = start.header("Set-Cookie")!!.substringBefore(';')
        val authorize = java.net.URI(start.header("Location")!!)
        val provider = rawRequest(authorize.port, "localhost:${authorize.port}", authorize.rawPath + "?" + authorize.rawQuery)
        val callback = java.net.URI(provider.header("Location")!!)
        return rawRequest(harness.adminPort, host, callback.rawPath + "?" + callback.rawQuery, headers = listOf("Cookie" to loginCookie)).status
    }

    @Test
    fun forgedCallbacksLockTheAddressOutAfterFiveFailures(): Unit {
        repeat(5) { assertEquals(403, forgedCallback().status) }
        assertEquals(5, failedLogins())
        repeat(20) {
            val locked = forgedCallback()
            assertEquals(429, locked.status)
            assertTrue(locked.text.contains("Too many failed attempts"), locked.text)
        }
        assertEquals(5, failedLogins(), "A locked address writes nothing")
        assertEquals(429, realLogin(), "A real login from that address waits too")

        now += 15 * 60_000L + 1
        assertEquals(403, forgedCallback().status, "After 15 minutes the address may try again")
    }

    @Test
    fun theCallbackAndThePasswordLoginShareOneCounter(): Unit {
        repeat(5) { forgedCallback() }
        assertNotNull(harness.kovexy.loginThrottle.lockedUntil("127.0.0.1"), "The same lockout as the password login")
    }

    @Test
    fun aSuccessfulLoginClearsTheFailures(): Unit {
        repeat(4) { forgedCallback() }
        assertEquals(200, realLogin())
        assertNull(harness.kovexy.loginThrottle.lockedUntil("127.0.0.1"))
        repeat(4) { assertEquals(403, forgedCallback().status, "The count starts again") }
    }
}
