package bayern.kickner.kovexy

import bayern.kickner.klogger.KLogger
import bayern.kickner.kovexy.config.WebhookConfig
import bayern.kickner.kovexy.config.WebhookEvent
import bayern.kickner.kovexy.notify.Event
import bayern.kickner.kovexy.notify.Webhooks
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelAndJoin
import kotlinx.coroutines.delay
import kotlinx.coroutines.job
import kotlinx.coroutines.runBlocking
import java.net.Socket
import java.util.concurrent.CopyOnWriteArrayList
import kotlin.test.AfterTest
import kotlin.test.BeforeTest
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue
import kotlin.time.Duration.Companion.seconds
import kotlin.time.measureTimedValue

/** How a webhook goes over the wire, and what the log says when it does not. */
class WebhookSendTest {
    private val servers = mutableListOf<RawBackend>()
    private val logs = CopyOnWriteArrayList<String>()
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private val bodies = CopyOnWriteArrayList<String>()

    @BeforeTest
    fun captureLogs() = KLogger.configure {
        minLevel = KLogger.Level.DEBUG
        logToCustom(KLogger.Level.DEBUG) { level, tag, message -> logs += "$level $tag $message" }
    }

    @AfterTest
    fun tearDown(): Unit = runBlocking {
        scope.coroutineContext.job.cancelAndJoin()
        KLogger.configure { }
        servers.forEach { it.close() }
    }

    /** Takes the request with its body, then [answer] writes to the socket. */
    private fun server(answer: Socket.() -> Unit): RawBackend = RawBackend { head ->
        val length = head.single { it.startsWith("content-length:", ignoreCase = true) }.substringAfter(':').trim().toInt()
        bodies += getInputStream().readNBytes(length).decodeToString()
        answer()
    }.also { servers += it }

    private fun hook(url: String, headers: Map<String, String> = emptyMap()) =
        WebhookConfig("ops", url, headers = headers, template = """{"text":"{{subject}}"}""", events = listOf(WebhookEvent.CONFIG_CHANGED))

    private suspend fun test(hook: WebhookConfig): Boolean = Webhooks(scope, { listOf(hook) }).test(hook)

    @Test
    fun aWebhookIsAPostWithItsHeaders(): Unit = runBlocking {
        val server = server { send("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n") }
        assertTrue(test(hook("http://${server.address}/hook/abc?wait=true", mapOf("Authorization" to "Bearer s3cret"))))
        val head = server.heads.single()
        assertEquals("POST /hook/abc?wait=true HTTP/1.1", head.first())
        assertEquals(listOf("""{"text":"Kovexy test message"}"""), bodies)
        assertTrue(listOf("authorization: bearer s3cret", "content-type: application/json").all { it in head.map(String::lowercase) }, "$head")
    }

    /** The status says everything, the rest of the answer is neither read nor waited for. */
    @Test
    fun aWebhookThatHangsAfterItsStatusIsDelivered(): Unit = runBlocking {
        val server = server { send("HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n") }
        val (delivered, took) = measureTimedValue { kotlinx.coroutines.withTimeoutOrNull(5.seconds) { test(hook("http://${server.address}/")) } }
        assertEquals(true, delivered)
        assertTrue(took < 2.seconds, "took $took")
    }

    /** The path of a Discord, Slack or Telegram webhook is its password. */
    @Test
    fun aFailureNamesTheHostAndTheReasonOnly(): Unit = runBlocking {
        val nobody = freePort()
        val redirecting = server { send("HTTP/1.1 302 Found\r\nLocation: /GEHEIM\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") }
        assertEquals(false, test(hook("http://127.0.0.1:$nobody/hook/GEHEIM?token=GEHEIM", mapOf("X-Token" to "GEHEIM"))))
        assertEquals(false, test(hook("http://${redirecting.address}/hook/GEHEIM")))
        assertEquals(1, redirecting.heads.size, "Redirects are not followed")
        assertEquals(
            listOf(
                "WARN Webhooks Webhook \"ops\" attempt 1 failed: 127.0.0.1:$nobody: connection refused",
                "WARN Webhooks Webhook \"ops\" attempt 1 failed: status 302",
            ),
            logs.filter { "attempt" in it },
        )
        assertTrue(logs.none { "GEHEIM" in it }, logs.joinToString("\n"))
    }

    /** The client sets these itself. Dropped without a word, the admin would look for the reason forever. */
    @Test
    fun aHeaderKovexyCannotSendIsNamed(): Unit = runBlocking {
        val server = server { send("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n") }
        for (name in listOf("Host", "connection", "Content-Length", "Expect", "Upgrade")) {
            logs.clear()
            assertEquals(false, test(hook("http://${server.address}/", mapOf(name to "GEHEIM"))), name)
            assertTrue(logs.single { "attempt" in it }.endsWith(": header $name cannot be set"), logs.joinToString("\n"))
        }
        assertEquals(0, server.heads.size)
    }

    @Test
    fun threeAttemptsThenKovexyGivesUp(): Unit = runBlocking {
        val server = server { send("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n") }
        Webhooks(scope, { listOf(hook("http://${server.address}/")) }).emit(Event(WebhookEvent.CONFIG_CHANGED, "x", "", time = 0))
        delay(6.seconds)
        assertEquals(3, server.heads.size)
    }

    /** Kovexy stops while a message is on its way. */
    @Test
    fun stoppingIsNoFailureOfTheWebhook(): Unit = runBlocking {
        val server = server { }
        Webhooks(scope, { listOf(hook("http://${server.address}/")) }).emit(Event(WebhookEvent.CONFIG_CHANGED, "x", "", time = 0))
        repeat(200) { if (bodies.isEmpty()) delay(20) }
        scope.coroutineContext.job.cancelAndJoin()
        assertEquals(1, bodies.size)
        assertTrue(logs.none { "attempt" in it }, logs.joinToString("\n"))
    }
}
