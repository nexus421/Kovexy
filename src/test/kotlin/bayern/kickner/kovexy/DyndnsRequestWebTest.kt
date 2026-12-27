package bayern.kickner.kovexy

import bayern.kickner.kovexy.auth.hashPassword
import bayern.kickner.kovexy.config.DyndnsRequest
import bayern.kickner.kovexy.config.RequestMethod
import bayern.kickner.kovexy.dyndns.FilledRequest
import bayern.kickner.kovexy.dyndns.RequestAnswer
import bayern.kickner.kovexy.dyndns.RequestState
import bayern.kickner.kovexy.dyndns.RequestStatus
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertContains
import kotlin.test.assertEquals
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The request of a DynDNS client in the admin UI: saving, the preview, sending by hand, and a token that never comes back. */
class DyndnsRequestWebTest {
    private val sent = CopyOnWriteArrayList<FilledRequest>()

    @Volatile
    private var answer = RequestAnswer(200, "")
    private lateinit var h: Harness
    private lateinit var admin: AdminSession

    private val config = """
        { "admin": { "port": ADMIN_PORT, "passwordHash": "$adminHash" },
          "accessProfiles": [ { "name": "p" }, { "name": "q" } ],
          "dyndnsClients": [ { "name": "home", "passwordHash": "${sha256Hex("secret")}", "profiles": ["p"] } ],
          "domains": [ { "name": "dyn.test", "dyndns": true } ] }
    """.trimIndent()

    @BeforeTest
    fun setUp() {
        h = Harness(config, dyndnsSend = {
            sent += it
            answer
        })
        admin = AdminSession(h)
    }

    @AfterTest
    fun tearDown() = h.close()

    private val stored get() = h.kovexy.config.dyndnsClients.single().request
    private val state get() = h.kovexy.dyndns.requestState("home")

    private val fields = mapOf(
        "method" to "POST", "url" to "https://dns.example.com/set?zone=1", "headers" to "Authorization: Bearer {{token}}\nX-Extra: 1",
        "body" to """{"value":"{{ipv4}}"}""", "token" to "GEHEIM",
    )

    private fun save(vararg changed: Pair<String, String>) = admin.post("/dyndns/home/request", *(fields + changed).toList().toTypedArray())

    private fun report(address: String) =
        h.https("dyn.test", "/nic/update?myip=$address", headers = listOf("Authorization" to "Basic " + Base64.getEncoder().encodeToString("home:secret".toByteArray())))

    private suspend fun waitFor(status: RequestStatus) {
        repeat(250) { if (state?.status != status) delay(20) }
        assertEquals(status, state?.status)
    }

    /** The page of the client, it must never contain the token. */
    private fun page(): String = admin.get("/dyndns/home").also { assertEquals(200, it.status) }.text.also { assertFalse("GEHEIM" in it, it) }

    @Test
    fun aRequestIsSavedAndDeleted(): Unit {
        assertEquals(302 to "/dyndns/home?done=request-saved", save().run { status to header("location") })
        assertEquals(
            DyndnsRequest(RequestMethod.POST, "https://dns.example.com/set?zone=1", mapOf("Authorization" to "Bearer {{token}}", "X-Extra" to "1"), """{"value":"{{ipv4}}"}""", "GEHEIM"),
            stored,
        )
        assertContains(page(), "https://dns.example.com/set?zone=1")
        // The form of the profiles and a new password leave it alone
        assertEquals(302, admin.post("/dyndns/home", "profile.q" to "on").status)
        assertEquals(200, admin.post("/dyndns/home/password").status)
        assertEquals("GEHEIM" to listOf("q"), stored?.token to h.kovexy.config.dyndnsClients.single().profiles)
        assertEquals(302 to "/dyndns/home?done=request-deleted", admin.post("/dyndns/home/request/delete").run { status to header("location") })
        assertNull(stored)
    }

    @Test
    fun onlyTheAdminMayChangeIt(): Unit {
        val version = "version" to h.store.current.version
        for (path in listOf("/dyndns/home/request", "/dyndns/home/request/send", "/dyndns/home/request/delete")) {
            val anonymous = admin.rawPost(path, null, version, *fields.toList().toTypedArray())
            assertTrue(anonymous.status in listOf(302, 303, 401, 403), "$path: ${anonymous.status}")
            assertEquals(403, admin.rawPost(path, admin.cookie, version, *fields.toList().toTypedArray(), origin = "https://evil.example.com").status, path)
        }
        assertNull(stored)
        assertEquals(400, admin.rawPost("/dyndns/home/request", admin.cookie, "version" to "stale", *fields.toList().toTypedArray()).status, "an old version of the config")
        assertNull(stored)
        for (path in listOf("/dyndns/nobody/request", "/dyndns/nobody/request/send", "/dyndns/nobody/request/delete")) assertEquals(404, admin.post(path, *fields.toList().toTypedArray()).status, path)
        assertEquals(0, sent.size)
    }

    @Test
    fun anEmptyTokenFieldKeepsTheToken(): Unit {
        save()
        assertEquals(302, save("token" to "", "body" to """{"new":"{{ipv4}}"}""").status)
        assertEquals("GEHEIM" to """{"new":"{{ipv4}}"}""", stored?.token to stored?.body)
        assertEquals(302, save("token" to "another").status)
        assertEquals("another", stored?.token)
    }

    /** Else a stolen session could have the token sent to its own server. */
    @Test
    fun anotherServerNeedsTheTokenAgain(): Unit {
        save()
        for (url in listOf("https://evil.example.com/set", "https://dns.example.com:8443/set", "https://dns.example.com.evil.example.com/", "http://localhost/set")) {
            val refused = save("token" to "", "url" to url)
            assertEquals(400, refused.status, url)
            assertContains(refused.text, "Enter the token again")
            assertEquals("https://dns.example.com/set?zone=1", stored?.url)
        }
        assertEquals(302, save("token" to "", "url" to "https://DNS.example.com/other").status, "the same server")
        assertEquals(302, save("url" to "https://new.example.com/set").status, "with the token")
        // Without {{token}} there is nothing to protect, and nothing is kept that nobody uses
        assertEquals(302, save("token" to "", "url" to "https://third.example.com/set", "headers" to "").status)
        assertEquals("", stored?.token)
    }

    @Test
    fun aRefusedRequestKeepsTheInputButNotTheToken(): Unit {
        val refused = save("body" to """{"my-value":{{ipv4}}}""", "url" to "https://dns.example.com/my-path", "headers" to "Authorization: Bearer {{token}}\nX-Mine: 1", "method" to "PUT")
        assertEquals(400, refused.status)
        listOf("body is no valid JSON", "my-value", "https://dns.example.com/my-path", "X-Mine: 1", "<option value=\"PUT\" selected", "Enter the token again").forEach { assertContains(refused.text, it) }
        assertFalse("GEHEIM" in refused.text, refused.text)
        assertNull(stored)
        assertContains(save("headers" to "no colon").text, "needs the form")
        assertContains(save("headers" to "").text, "token is not used")
        assertEquals(400, save("method" to "DELETE").status)
        assertNull(stored)
    }

    /** The field is hidden then, what is left in it must not be in the way. */
    @Test
    fun getDropsTheBody(): Unit {
        assertEquals(302, save("method" to "GET", "url" to "https://dns.example.com/{{ipv4}}").status)
        assertEquals(RequestMethod.GET to "", stored?.method to stored?.body)
    }

    /** Browsers send a text field with CRLF, the body shall go out as it was typed. */
    @Test
    fun lineEndingsStayAsTyped(): Unit {
        save("body" to "{\r\n  \"value\": \"{{ipv4}}\"\r\n}")
        assertEquals("{\n  \"value\": \"{{ipv4}}\"\n}", stored?.body)
    }

    @Test
    fun thePreviewShowsWhatIsSent(): Unit = runBlocking {
        save()
        val before = page()
        listOf("POST https://dns.example.com/set?zone=1", "Authorization: Bearer ***", "Content-Type: application/json", "{&quot;value&quot;:&quot;203.0.113.7&quot;}").forEach { assertContains(before, it) }
        assertContains(before, "after the first report")
        assertFalse("/dyndns/home/request/send" in before, "nothing to send yet")
        report("1.2.3.4")
        waitFor(RequestStatus.DELIVERED)
        val after = page()
        assertContains(after, "{&quot;value&quot;:&quot;1.2.3.4&quot;}")
        assertContains(after, "/dyndns/home/request/send")
        assertContains(after, "delivered")
        assertContains(admin.get("/dyndns").text, "delivered")
    }

    @Test
    fun sendNowShowsTheResult(): Unit = runBlocking {
        save()
        assertEquals(302, admin.post("/dyndns/home/request/send").status, "nobody reported yet")
        assertEquals(0, sent.size)
        report("1.2.3.4")
        waitFor(RequestStatus.DELIVERED)
        assertEquals("/dyndns/home?done=request-sent", admin.post("/dyndns/home/request/send").header("location"))
        assertEquals(2, sent.size)

        answer = RequestAnswer(422, "<script>alert(1)</script> wrong zone for GEHEIM")
        assertEquals("/dyndns/home#request", admin.post("/dyndns/home/request/send").header("location"))
        val page = page()
        listOf("status 422", "&lt;script&gt;alert(1)&lt;/script&gt; wrong zone for ***", "failed").forEach { assertContains(page, it) }
        assertFalse("<script>alert" in page)
        assertContains(admin.get("/dyndns").text, "failed")
    }

    @Test
    fun everyStateIsShown(): Unit {
        fun shown(state: RequestState?): String {
            h.kovexy.dyndns.setRequestState("home", state)
            return page()
        }
        save()
        assertContains(shown(null), "waiting for a report")
        assertContains(shown(RequestState("x", RequestStatus.RETRYING, 0)), "being sent")
        shown(RequestState("x", RequestStatus.RETRYING, 0, "status 503")).let {
            assertContains(it, "trying again")
            assertContains(it, "status 503")
        }
        shown(RequestState("", RequestStatus.SKIPPED, 0, "no IPv4 address reported")).let {
            assertContains(it, "not sent")
            assertContains(it, "no IPv4 address reported")
        }
    }

    private companion object {
        val adminHash = hashPassword("test password 123")
    }
}
