package bayern.kickner.kovexy

import bayern.kickner.klogger.KLogger
import bayern.kickner.kovexy.config.AccessProfile
import bayern.kickner.kovexy.config.DyndnsClient
import bayern.kickner.kovexy.config.DyndnsRequest
import bayern.kickner.kovexy.config.KovexyConfig
import bayern.kickner.kovexy.config.RequestMethod
import bayern.kickner.kovexy.config.WebhookEvent
import bayern.kickner.kovexy.dyndns.DyndnsRequests
import bayern.kickner.kovexy.dyndns.DyndnsStore
import bayern.kickner.kovexy.dyndns.FilledRequest
import bayern.kickner.kovexy.dyndns.RequestAnswer
import bayern.kickner.kovexy.dyndns.RequestStatus
import bayern.kickner.kovexy.dyndns.parseReported
import bayern.kickner.kovexy.dyndns.sendRequest
import bayern.kickner.kovexy.notify.Event
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitCancellation
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.job
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withContext
import java.io.File
import java.io.IOException
import java.nio.file.Files
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull
import kotlin.test.assertTrue
import kotlin.time.Duration
import kotlin.time.Duration.Companion.minutes
import kotlin.time.Duration.Companion.seconds
import kotlin.time.measureTime

/**
 * When the request of a DynDNS client goes out, how often it is tried again and when Kovexy gives up. Sending and
 * waiting are replaced, so eight minutes of retries take no time.
 */
class DyndnsRequestsTest {
    private val dir: File = Files.createTempDirectory("kovexy-requests").toFile()
    private val file = File(dir, "state.json")
    private var scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val logs = CopyOnWriteArrayList<String>()

    private val sent = CopyOnWriteArrayList<FilledRequest>()
    private val pauses = CopyOnWriteArrayList<Duration>()
    private val events = CopyOnWriteArrayList<Event>()

    /** What the target answers, and what happens while Kovexy waits for the next attempt. */
    private var answer: suspend (FilledRequest) -> RequestAnswer = { RequestAnswer(200, "") }
    private var pause: suspend () -> Unit = {}

    private val request = DyndnsRequest(
        url = "https://dns.example.com/hidden-path/{{token}}", headers = mapOf("Authorization" to "Bearer {{token}}"), body = """{"value":"{{ipv4}}"}""", token = "GEHEIM",
    )
    private var config = config(request)
    private var store = DyndnsStore(file)
    private var requests = create()

    private fun config(request: DyndnsRequest?, password: String = "hash") =
        KovexyConfig(accessProfiles = listOf(AccessProfile("p")), dyndnsClients = listOf(DyndnsClient("home", password, listOf("p"), request)))

    private fun create() = DyndnsRequests(
        scope, { config }, store, { events += it }, { 7 },
        send = {
            sent += it
            answer(it)
        },
        pause = {
            pauses += it
            pause()
        },
    )

    @BeforeTest
    fun captureLogs() = KLogger.configure {
        minLevel = KLogger.Level.DEBUG
        logToCustom(KLogger.Level.DEBUG) { level, tag, message -> logs += "$level $tag $message" }
    }

    @AfterTest
    fun tearDown(): Unit = runBlocking {
        scope.coroutineContext.job.cancelAndJoin()
        KLogger.configure { }
        dir.deleteRecursively()
    }

    private fun report(vararg addresses: String, password: String = "hash") {
        store.report("home", password, addresses.map { (parseReported(it) as ResultOf2.Success).value })
        requests.reported("home")
    }

    private suspend fun waitUntil(what: String, condition: () -> Boolean) {
        repeat(250) { if (condition().not()) delay(20) }
        assertTrue(condition(), "$what: sent ${sent.size}, pauses $pauses, state ${store.requestState("home")}")
    }

    private suspend fun waitFor(status: RequestStatus) = waitUntil("$status") { store.requestState("home")?.status == status }

    /** Long enough for a request that must not come. */
    private suspend fun quiet() = delay(150)

    private val addresses get() = sent.map { it.body.substringAfter(":\"").substringBefore('"') }

    @Test
    fun sendsOnceForAnAddress(): Unit = runBlocking {
        report("1.2.3.4")
        waitFor(RequestStatus.DELIVERED)
        report("1.2.3.4")
        requests.checkAll()
        quiet()
        val only = sent.single()
        assertEquals(RequestMethod.POST to "https://dns.example.com/hidden-path/GEHEIM", only.method to only.url)
        assertEquals("Bearer GEHEIM" to """{"value":"1.2.3.4"}""", only.headers["Authorization"] to only.body)
        assertEquals(emptyList<Any>() to emptyList(), events.toList<Any>() to pauses.toList())
        report("1.2.3.5")
        waitUntil("the next address") { sent.size == 2 }
        assertEquals(listOf("1.2.3.4", "1.2.3.5"), addresses)
    }

    @Test
    fun givesUpAfterFiveAttempts(): Unit = runBlocking {
        answer = { RequestAnswer(503, "down") }
        report("1.2.3.4", "2003:d5:df4a:a500::/56")
        waitFor(RequestStatus.FAILED)
        quiet()
        assertEquals(5, sent.size)
        assertEquals(listOf(10.seconds, 30.seconds, 2.minutes, 5.minutes), pauses.toList())
        assertEquals("status 503", store.requestState("home")?.detail)
        val event = events.single()
        assertEquals(WebhookEvent.DYNDNS_REQUEST_FAILED, event.type)
        assertTrue("home" in event.subject && "dns.example.com" in event.body && "status 503" in event.body && "1.2.3.4" in event.body, event.toString())
        assertTrue("2003:" !in event.body, "the request does not use the IPv6 prefix: ${event.body}")
    }

    @Test
    fun succeedsOnAThirdAttempt(): Unit = runBlocking {
        answer = { if (sent.size < 3) throw OutgoingException("dns.example.com: connection refused") else RequestAnswer(204, "") }
        report("1.2.3.4")
        waitFor(RequestStatus.DELIVERED)
        assertEquals(3 to 0, sent.size to events.size)
        assertEquals("", store.requestState("home")?.detail)
    }

    @Test
    fun whichAnswersAreTriedAgain(): Unit = runBlocking {
        for (status in listOf(408, 409, 423, 429, 500, 502, 503, 504, 599)) assertEquals(5, attemptsFor(status), "$status")
        for (status in listOf(301, 302, 304, 400, 401, 403, 404, 405, 422)) assertEquals(1, attemptsFor(status), "$status")
        for (status in listOf(200, 201, 202, 204)) assertEquals(1, attemptsFor(status), "$status")
        assertEquals(setOf(RequestStatus.DELIVERED), setOf(store.requestState("home")?.status))
    }

    private var lastOctet = 1

    private suspend fun attemptsFor(status: Int): Int {
        sent.clear()
        answer = { RequestAnswer(status, "") }
        report("1.2.3.${++lastOctet}")
        waitUntil("$status") { sent.isNotEmpty() && store.requestState("home")?.status != RequestStatus.RETRYING }
        return sent.size
    }

    @Test
    fun finalErrorIsNotRepeated(): Unit = runBlocking {
        answer = { RequestAnswer(401, "no") }
        report("1.2.3.4")
        waitFor(RequestStatus.FAILED)
        quiet()
        assertEquals(1 to 1, sent.size to events.size)
        // The router reports again, maybe the target works now
        report("1.2.3.4")
        waitUntil("a new try") { sent.size == 2 && store.requestState("home")?.status == RequestStatus.FAILED }
        quiet()
        assertEquals(2 to 1, sent.size to events.size, "one notification per address and request")
        report("1.2.3.5")
        waitUntil("another address") { events.size == 2 }
    }

    @Test
    fun givenUpStaysGivenUp(): Unit = runBlocking {
        answer = { RequestAnswer(401, "no") }
        report("1.2.3.4")
        waitFor(RequestStatus.FAILED)
        requests.checkAll()
        store = DyndnsStore(file)
        requests = create()
        requests.checkAll()
        quiet()
        assertEquals(1, sent.size, "neither a config change nor a restart")
        answer = { RequestAnswer(200, "") }
        config = config(request.copy(token = "better"))
        requests.checkAll()
        waitFor(RequestStatus.DELIVERED)
        assertEquals(listOf("Bearer GEHEIM", "Bearer better"), sent.map { it.headers["Authorization"] })
    }

    @Test
    fun newAddressReplacesTheOld(): Unit = runBlocking {
        answer = { if ("1.2.3.4" in it.body) RequestAnswer(503, "") else RequestAnswer(200, "") }
        pause = { awaitCancellation() }
        report("1.2.3.4")
        waitUntil("the first pause") { pauses.size == 1 }
        report("1.2.3.5")
        waitFor(RequestStatus.DELIVERED)
        quiet()
        assertEquals(listOf("1.2.3.4", "1.2.3.5"), addresses)
        assertEquals(0, events.size)
    }

    /** Both on their way at once, the old address could arrive last and stay. */
    @Test
    fun theOldRequestEndsBeforeTheNewOneStarts(): Unit = runBlocking {
        val steps = CopyOnWriteArrayList<String>()
        val started = CompletableDeferred<Unit>()
        answer = {
            val address = it.body.substringAfter(":\"").substringBefore('"')
            steps += "start $address"
            started.complete(Unit)
            withContext(NonCancellable) { delay(if (address == "1.2.3.4") 200 else 1) }
            steps += "end $address"
            RequestAnswer(if (address == "1.2.3.4") 401 else 200, "")
        }
        report("1.2.3.4")
        started.await()
        report("1.2.3.5")
        waitFor(RequestStatus.DELIVERED)
        quiet()
        assertEquals(listOf("start 1.2.3.4", "end 1.2.3.4", "start 1.2.3.5", "end 1.2.3.5"), steps.toList())
        assertEquals(RequestStatus.DELIVERED to 0, store.requestState("home")?.status to events.size, "the end of the old one changes nothing")
    }

    /** The one in the middle never starts, the last one still waits for the first. */
    @Test
    fun threeAddressesInARow(): Unit = runBlocking {
        val running = java.util.concurrent.atomic.AtomicInteger()
        val most = java.util.concurrent.atomic.AtomicInteger()
        val started = CompletableDeferred<Unit>()
        answer = {
            most.accumulateAndGet(running.incrementAndGet(), ::maxOf)
            started.complete(Unit)
            withContext(NonCancellable) { delay(200) }
            running.decrementAndGet()
            RequestAnswer(200, "")
        }
        report("1.2.3.4")
        started.await()
        report("1.2.3.5")
        delay(20)
        report("1.2.3.6")
        waitFor(RequestStatus.DELIVERED)
        quiet()
        assertEquals(listOf("1.2.3.4", "1.2.3.6"), addresses)
        assertEquals(1, most.get(), "requests at the same time")
    }

    @Test
    fun aDeletedClientEndsItsRound(): Unit = runBlocking {
        val go = CompletableDeferred<Unit>()
        answer = { RequestAnswer(503, "") }
        pause = { go.await() }
        report("1.2.3.4")
        waitUntil("the first pause") { pauses.size == 1 }
        config = config.copy(dyndnsClients = emptyList())
        store.retain(emptySet())
        requests.checkAll()
        go.complete(Unit)
        quiet()
        assertEquals(1 to 0, sent.size to events.size)
        assertNull(DyndnsStore(file).requestState("home"))
    }

    /** Some routers report every few minutes. Each report must not start the five attempts again. */
    @Test
    fun aRepeatedReportLeavesTheRoundAlone(): Unit = runBlocking {
        answer = { RequestAnswer(503, "") }
        pause = { awaitCancellation() }
        report("1.2.3.4")
        waitUntil("the first pause") { pauses.size == 1 }
        repeat(3) { report("1.2.3.4") }
        requests.checkAll()
        quiet()
        assertEquals(1 to 1, sent.size to pauses.size)
    }

    @Test
    fun oldPasswordDoesNotCount(): Unit = runBlocking {
        config = config(request, "new hash")
        report("1.2.3.4")
        requests.checkAll()
        quiet()
        assertEquals(0, sent.size)
        assertNull(requests.sendNow("home"))
        assertEquals(0, sent.size)
        // Delivered with the old password, then a new one: there is no address to send, and no success to show
        config = config(request)
        requests.checkAll()
        waitFor(RequestStatus.DELIVERED)
        config = config(request, "new hash")
        requests.checkAll()
        assertNull(requests.sendNow("home"))
        assertEquals(1, sent.size)
    }

    /** Whoever had the old password may have reported the address that waits. */
    @Test
    fun aNewPasswordEndsTheRound(): Unit = runBlocking {
        val go = CompletableDeferred<Unit>()
        answer = { RequestAnswer(503, "") }
        pause = { go.await() }
        report("1.2.3.4")
        waitUntil("the first pause") { pauses.size == 1 }
        config = config(request, "new hash")
        requests.checkAll()
        go.complete(Unit)
        quiet()
        assertEquals(1, sent.size)
        assertNull(store.requestState("home"), "nothing is tried again any more")
    }

    @Test
    fun aMissingAddressSendsNothing(): Unit = runBlocking {
        answer = { RequestAnswer(503, "") }
        pause = { awaitCancellation() }
        report("1.2.3.4")
        waitUntil("the first pause") { pauses.size == 1 }
        report("2003:d5:df4a:a500::/56")
        waitFor(RequestStatus.SKIPPED)
        assertEquals("no IPv4 address reported", store.requestState("home")?.detail)
        assertEquals(RequestStatus.SKIPPED, requests.sendNow("home")?.status)
        quiet()
        assertEquals(1 to 0, sent.size to events.size)
        answer = { RequestAnswer(200, "") }
        report("1.2.3.4")
        waitFor(RequestStatus.DELIVERED)
    }

    @Test
    fun aRemovedRequestIsForgotten(): Unit = runBlocking {
        val go = CompletableDeferred<Unit>()
        answer = { RequestAnswer(503, "why") }
        pause = { go.await() }
        report("1.2.3.4")
        waitUntil("the first pause") { pauses.size == 1 }
        config = config(null)
        requests.checkAll()
        go.complete(Unit)
        report("1.2.3.5")
        quiet()
        assertEquals(1, sent.size)
        assertNull(store.requestState("home"))
        assertNull(requests.lastAnswer("home"))
        assertNull(requests.sendNow("home"))
        // Set up again, it is sent like a new one
        answer = { RequestAnswer(200, "") }
        config = config(request)
        requests.checkAll()
        waitFor(RequestStatus.DELIVERED)
        assertEquals(listOf("1.2.3.4", "1.2.3.5"), addresses)
    }

    @Test
    fun resumesAfterARestart(): Unit = runBlocking {
        answer = { RequestAnswer(503, "") }
        pause = { awaitCancellation() }
        report("1.2.3.4")
        waitUntil("the first pause") { pauses.size == 1 }
        scope.coroutineContext.job.cancelAndJoin()
        assertEquals(RequestStatus.RETRYING, DyndnsStore(file).requestState("home")?.status)

        scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
        store = DyndnsStore(file)
        requests = create()
        answer = { RequestAnswer(200, "") }
        requests.checkAll()
        waitFor(RequestStatus.DELIVERED)
        assertEquals(2 to 0, sent.size to events.size)
        assertTrue(logs.none { "cancelled" in it }, logs.toString())
    }

    @Test
    fun stoppingWhileSendingIsNoFailure(): Unit = runBlocking {
        answer = { awaitCancellation() }
        report("1.2.3.4")
        waitUntil("on its way") { sent.size == 1 }
        scope.coroutineContext.job.cancelAndJoin()
        assertEquals(RequestStatus.RETRYING to "", DyndnsStore(file).requestState("home")?.run { status to detail })
        assertTrue(logs.none { "failed" in it }, logs.toString())
    }

    @Test
    fun sendNowTriesOnce(): Unit = runBlocking {
        assertNull(requests.sendNow("home"), "nobody reported yet")
        assertNull(requests.sendNow("nobody"))
        report("1.2.3.4")
        waitFor(RequestStatus.DELIVERED)
        assertEquals(RequestStatus.DELIVERED, requests.sendNow("home")?.status)
        assertEquals(2, sent.size, "also when it was delivered already")
        answer = { RequestAnswer(503, "") }
        assertEquals(RequestStatus.FAILED to "status 503", requests.sendNow("home")?.run { status to detail })
        quiet()
        assertEquals(3 to 0, sent.size to events.size, "the admin sees the answer, no retries and no notification")
        assertEquals(0, pauses.size)
    }

    @Test
    fun sendNowReplacesAWaitingRound(): Unit = runBlocking {
        val go = CompletableDeferred<Unit>()
        answer = { RequestAnswer(503, "") }
        pause = { go.await() }
        report("1.2.3.4")
        waitUntil("the first pause") { pauses.size == 1 }
        answer = { RequestAnswer(200, "") }
        assertEquals(RequestStatus.DELIVERED, requests.sendNow("home")?.status)
        go.complete(Unit)
        quiet()
        assertEquals(2, sent.size)
    }

    /** The router reports while the admin tries by hand: its five attempts must not get lost. */
    @Test
    fun aReportDuringSendNowStartsARound(): Unit = runBlocking {
        val first = CompletableDeferred<Unit>()
        answer = { RequestAnswer(503, "") }
        report("1.2.3.4")
        waitFor(RequestStatus.FAILED)
        sent.clear()
        answer = {
            if (sent.size == 1) {
                first.complete(Unit)
                delay(300)
            }
            RequestAnswer(503, "")
        }
        val manual = async(Dispatchers.Default) { requests.sendNow("home") }
        first.await()
        report("1.2.3.4")
        manual.await()
        waitUntil("the round of the report") { sent.size == 6 && store.requestState("home")?.status == RequestStatus.FAILED }
    }

    @Test
    fun theAnswerIsShownOnlyAfterAFailure(): Unit = runBlocking {
        answer = { RequestAnswer(400, "bad\u0000 value\n<b>1</b> for token GEHEIM " + "x".repeat(1000)) }
        report("1.2.3.4")
        waitFor(RequestStatus.FAILED)
        val shown = requests.lastAnswer("home")!!
        assertTrue(shown.startsWith("bad value <b>1</b> for token *** xxx"), shown)
        assertEquals(300, shown.length)
        assertTrue("bad" !in file.readText(), "not on disk")
        answer = { throw IOException("GEHEIM") }
        assertEquals("request failed", requests.sendNow("home")?.detail)
        assertNull(requests.lastAnswer("home"), "no answer this time")
        answer = { RequestAnswer(200, "fine") }
        requests.sendNow("home")
        assertNull(requests.lastAnswer("home"))
    }

    /** The config refuses such a URL. If one gets here anyway the round ends like any other and nothing quotes it. */
    @Test
    fun aBrokenUrlIsAFailureLikeAnyOther(): Unit = runBlocking {
        config = config(request.copy(url = "https://dns.example.com/{{token}}}}"))
        answer = { sendRequest(it) }
        report("1.2.3.4")
        waitFor(RequestStatus.FAILED)
        assertEquals(WebhookEvent.DYNDNS_REQUEST_FAILED, events.single().type)
        assertTrue((logs + events.map { "${it.subject} ${it.body}" } + store.requestState("home")!!.detail).none { "GEHEIM" in it })
    }

    /** Several clients have rounds of their own. */
    @Test
    fun clientsDoNotWaitForEachOther(): Unit = runBlocking {
        config = config.copy(dyndnsClients = listOf("home", "other").map { DyndnsClient(it, "hash", listOf("p"), request) })
        answer = { if ("1.2.3.4" in it.body) awaitCancellation() else RequestAnswer(200, "") }
        report("1.2.3.4")
        store.report("other", "hash", listOf((parseReported("8.8.8.8") as ResultOf2.Success).value))
        requests.reported("other")
        waitUntil("the other client") { store.requestState("other")?.status == RequestStatus.DELIVERED }
        assertEquals(RequestStatus.RETRYING, store.requestState("home")?.status)
    }

    @Test
    fun secretsStayOut(): Unit = runBlocking {
        answer = { RequestAnswer(503, "GEHEIM") }
        report("1.2.3.4")
        waitFor(RequestStatus.FAILED)
        answer = { throw OutgoingException("dns.example.com: connection refused") }
        report("1.2.3.4")
        waitUntil("the second round") { sent.size == 10 && store.requestState("home")?.status == RequestStatus.FAILED }
        val seen = logs + events.map { "${it.subject} ${it.body} ${it.item}" } + file.readText()
        assertTrue(logs.any { "attempt 5" in it && "dns.example.com" in it }, logs.toString())
        assertTrue(seen.none { "GEHEIM" in it || "hidden-path" in it }, seen.joinToString("\n"))
    }

    /** The real sending, against a server that never finishes its answer. */
    @Test
    fun slowAnswerEnds(): Unit = runBlocking {
        val slow = RawBackend { send("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n") }
        val redirecting = RawBackend { send("HTTP/1.1 302 Found\r\nLocation: http://${slow.address}/\r\nConnection: close\r\nContent-Length: 4\r\n\r\nmove") }
        try {
            val took = measureTime {
                val error = assertFailsWith<OutgoingException> { sendRequest(FilledRequest(RequestMethod.GET, "http://${slow.address}/a", emptyMap(), ""), 1.seconds) }
                assertEquals("${slow.address}: no complete answer within 1s", error.message)
            }
            assertTrue(took < 3.seconds, "took $took")
            val answer = sendRequest(FilledRequest(RequestMethod.PATCH, "http://${redirecting.address}/b", mapOf("X-A" to "1"), ""))
            assertEquals(302 to "move", answer.status to answer.text)
            assertEquals("PATCH /b HTTP/1.1", redirecting.heads.single().first())
            assertEquals(1, slow.heads.size, "the redirect is not followed")
        } finally {
            slow.close()
            redirecting.close()
        }
    }
}
