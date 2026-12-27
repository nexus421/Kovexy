package bayern.kickner.kovexy

import bayern.kickner.kovexy.dyndns.FilledRequest
import bayern.kickner.kovexy.dyndns.RequestAnswer
import bayern.kickner.kovexy.dyndns.RequestStatus
import bayern.kickner.kovexy.dyndns.credentialTag
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import java.io.File
import java.util.Base64
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlin.time.measureTimedValue

/** From the report of a router to the request, through the whole of Kovexy. Only the sending is replaced. */
class DyndnsRequestFlowTest {
    private val sent = CopyOnWriteArrayList<FilledRequest>()
    private var answer: suspend () -> RequestAnswer = { RequestAnswer(200, "") }
    private lateinit var h: Harness
    private val hash = sha256Hex("secret")

    @AfterTest
    fun tearDown() = h.close()

    private fun config(request: String? = request("GEHEIM")) = """
        { "admin": { "port": ADMIN_PORT, "passwordHash": "$adminHash" },
          "accessProfiles": [ { "name": "p" } ],
          "dyndnsClients": [ { "name": "home", "passwordHash": "$hash", "profiles": ["p"]${if (request == null) "" else ", \"request\": $request"} } ],
          "domains": [ { "name": "dyn.test", "dyndns": true } ] }
    """.trimIndent()

    private fun request(token: String) =
        """{ "url": "https://dns.example.com/set", "headers": { "Authorization": "Bearer {{token}}" }, "body": "{\"value\":\"{{ipv4}}\"}", "token": "$token" }"""

    private fun start(config: String = config(), prepare: (File) -> Unit = {}) {
        h = Harness(config, prepare = prepare, dyndnsSend = {
            sent += it
            answer()
        })
    }

    private fun report(address: String): String =
        h.https("dyn.test", "/nic/update?myip=$address", headers = listOf("Authorization" to "Basic " + Base64.getEncoder().encodeToString("home:secret".toByteArray()))).text

    private suspend fun waitUntil(what: String, condition: () -> Boolean) {
        repeat(250) { if (condition().not()) delay(20) }
        assertTrue(condition(), "$what: sent ${sent.size}, state $state")
    }

    private val state get() = h.kovexy.dyndns.requestState("home")

    @Test
    fun reportSendsTheRequest(): Unit = runBlocking {
        val go = CompletableDeferred<Unit>()
        answer = {
            go.await()
            RequestAnswer(200, "")
        }
        start()
        val (text, took) = measureTimedValue { report("1.2.3.4") }
        assertEquals("good 1.2.3.4", text)
        assertTrue(took < 3.seconds, "The router waited $took")
        waitUntil("sent") { sent.size == 1 }
        assertEquals("Bearer GEHEIM" to """{"value":"1.2.3.4"}""", sent.single().headers["Authorization"] to sent.single().body)
        assertEquals(RequestStatus.RETRYING, state?.status)
        go.complete(Unit)
        waitUntil("delivered") { state?.status == RequestStatus.DELIVERED }
        assertEquals("nochg 1.2.3.4", report("1.2.3.4"))
        delay(200)
        assertEquals(1, sent.size)
    }

    @Test
    fun sameAddressRetriesAFailedRequest(): Unit = runBlocking {
        answer = { RequestAnswer(401, "") }
        start()
        report("1.2.3.4")
        waitUntil("failed") { state?.status == RequestStatus.FAILED }
        assertTrue("1.2.3.4/32" in h.kovexy.routing.profile("p")!!.allowIps, "the allow list does not wait for the request")
        answer = { RequestAnswer(200, "") }
        assertEquals("nochg 1.2.3.4", report("1.2.3.4"))
        waitUntil("delivered") { state?.status == RequestStatus.DELIVERED }
        assertEquals(2, sent.size)
    }

    @Test
    fun savingARequestSendsIt(): Unit = runBlocking {
        start(config(request = null))
        assertEquals("good 1.2.3.4", report("1.2.3.4"))
        delay(200)
        assertEquals(0 to null, sent.size to state)
        h.writeConfigByHand(config())
        waitUntil("delivered") { state?.status == RequestStatus.DELIVERED }
        h.writeConfigByHand(config(request("other")))
        waitUntil("sent again") { sent.size == 2 }
        assertEquals(listOf("Bearer GEHEIM", "Bearer other"), sent.map { it.headers["Authorization"] })
        h.writeConfigByHand(config(request("other")).replace("\"domains\"", "\"language\": \"de\", \"domains\""))
        delay(200)
        assertEquals(2, sent.size, "another change of the config sends nothing")
    }

    /** Set up or reported while Kovexy was not running to the end. */
    @Test
    fun aStartSendsWhatIsOpen(): Unit = runBlocking {
        start(prepare = {
            File(it, "dyndns-state.json").writeText("""{ "clients": { "home": { "ipv4": "1.2.3.4/32", "updated": 1, "credential": "${credentialTag(hash)}" } } }""")
        })
        waitUntil("delivered") { state?.status == RequestStatus.DELIVERED }
        assertEquals("""{"value":"1.2.3.4"}""", sent.single().body)
    }

    @Test
    fun readdedClientStartsClean(): Unit = runBlocking {
        answer = { RequestAnswer(401, "") }
        start()
        report("1.2.3.4")
        waitUntil("failed") { state?.status == RequestStatus.FAILED }
        val admin = AdminSession(h)
        assertEquals(302, admin.post("/dyndns/home/delete").status)
        assertNull(state)
        assertEquals(200, admin.post("/dyndns/new", "name" to "home", "profile.p" to "on").status)
        delay(200)
        assertEquals(1 to null, sent.size to state)
    }

    private companion object {
        val adminHash = bayern.kickner.kovexy.auth.hashPassword("test password 123")
    }
}
